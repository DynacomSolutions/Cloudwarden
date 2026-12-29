// Cloudwarden: zero-knowledge service for Entity & Owner Profiles backed by Secrets Manager.
// Discovers or lazily creates tier projects (`canonical-public`, `owner-profile-gated`,
// `owner-only`), encrypts all field names and values via SmApiService under the organisation key,
// and recreates secrets when moving across tiers so version history and direct access grants
// never carry over to a different tier.
//
// Tier project capture protection (N1):
// Because project names are encrypted EncStrings on the server, all name matching runs
// client-side after decryption. Before writing to a resolved project:
//   1. All projects matching the target after trimming Unicode whitespace (\s, \u00A0,
//      \u200B-\u200D, \uFEFF) and lowercasing are collected. Multiple matches are rejected.
//   2. A single match whose raw decrypted name does not strictly equal the canonical name
//      is rejected as a lookalike (for example " owner-only" or "\u00A0owner-profile-gated").
//   3. For Tier 2 and Tier 3 projects, on first use in a session (and on every same-tier edit),
//      access policies are queried via GET /projects/:id/access-policies/people (users and
//      groups) and .../service-accounts (machine accounts). Both read and write grants are
//      checked. For the default `owner-only` Tier 3 project, ANY grant is hard-blocked. For
//      Tier 2 and custom Tier 3 projects, any grant blocks the write unless the owner
//      explicitly confirms the listed grantee counts. Verified project IDs are pinned per
//      organisation and canonical name so a mid-session project swap is rejected.
//   4. Same-tier edits keep existing.projectId, verify it is not a lookalike, verify its
//      project access policies by ID, and verify via GET /secrets/:id/access-policies that
//      the secret has no direct user, group, or machine-account grants before updating.
import { Injectable, inject } from "@angular/core";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";

import {
  SM_DECRYPT_ERROR,
  SmApiService,
  SmProject,
  SmSecret,
  SmSecretAccess,
} from "./sm-api.service";
import {
  ProfileFieldRecord,
  ProfileTier,
  TIER1_PROJECT_NAME,
  TIER2_PROJECT_NAME,
  TIER3_DEFAULT_PROJECT_NAME,
  buildProfileSecretKey,
  extractProfileFields,
  findProjectsByNormalizedName,
  normalizeProfileKey,
  normalizeProjectName,
  projectNameForTier,
  tierForProjectName,
  trimUnicodeWhitespace,
} from "./sm-profiles";

/** Error raised when a cross-tier move fails to delete the old secret or needs a UI reload. */
export class ProfileMoveRollbackError extends Error {
  readonly needsReload = true;

  constructor(message: string) {
    super(message);
    this.name = "ProfileMoveRollbackError";
  }
}

export interface ProjectAccessGrantSummary {
  projectId: string;
  projectName: string;
  tier: ProfileTier;
  users: number;
  groups: number;
  machines: number;
}

/**
 * Error raised when a Tier 2 or custom Tier 3 project has existing read or write access grants
 * that the owner must explicitly confirm before saving. Never used for `owner-only`, which is
 * always hard-blocked.
 */
export class ProfileProjectAccessConfirmError extends Error {
  constructor(
    message: string,
    readonly summary: ProjectAccessGrantSummary,
  ) {
    super(message);
    this.name = "ProfileProjectAccessConfirmError";
  }
}

function isDecryptErrorValue(value: string | null | undefined): boolean {
  if (!value) {
    return false;
  }
  return value === SM_DECRYPT_ERROR || value.startsWith("[error:");
}

function assertDecryptableSecret(secret: { key: string; value: string; note: string }): void {
  if ([secret.key, secret.value, secret.note].some(isDecryptErrorValue)) {
    throw new Error(
      "Cannot move or update this profile field because its contents could not be decrypted.",
    );
  }
}

export interface ProfileSnapshot {
  projects: SmProject[];
  records: ProfileFieldRecord[];
  isAdmin: boolean;
}

export interface UpsertProfileFieldInput {
  entitySlug: string;
  fieldKey: string;
  value: string;
  note?: string;
  tier: ProfileTier;
  tier3ProjectName?: string;
  existingSecretId?: string;
  confirmedProjectIds?: ReadonlySet<string>;
}

@Injectable({ providedIn: "root" })
export class SmProfileService {
  private readonly smApi = inject(SmApiService);
  private readonly i18n = inject(I18nService, { optional: true });
  /** Per-org verified tier project IDs keyed by `${orgId}:${canonicalName}`. */
  private readonly pinnedProjectIds = new Map<string, string>();

  private t(key: string, fallback: string, ...args: string[]): string {
    const translated = this.i18n?.t(key, ...args);
    return translated && translated !== key ? translated : fallback;
  }

  private pinKey(orgId: string, canonicalName: string): string {
    return `${orgId}:${canonicalName}`;
  }

  /** Resolves a unique, exact-canonical project match or throws on duplicates or lookalikes. */
  private resolveUniqueCanonicalProject(
    projects: readonly SmProject[],
    canonicalName: string,
  ): SmProject | null {
    const matches = findProjectsByNormalizedName(projects, canonicalName);
    if (matches.length > 1) {
      throw new Error(
        this.t(
          "cwProfileDuplicateTierProject",
          `Multiple Secrets Manager projects match "${canonicalName}". Remove duplicates before saving this profile field.`,
          canonicalName,
        ),
      );
    }
    if (matches.length === 1) {
      const match = matches[0];
      if (match.name !== canonicalName) {
        throw new Error(
          this.t(
            "cwProfileLookalikeTierProject",
            `Refusing to write to lookalike project "${match.name}". Expected exact canonical name "${canonicalName}".`,
            match.name,
            canonicalName,
          ),
        );
      }
      return match;
    }
    return null;
  }

  /**
   * Verifies that a Tier 2 or Tier 3 project has not been pre-created or swapped by checking
   * pinned IDs and querying project people (users and groups) and machine-account access
   * policies (both read and write).
   *
   * Default `owner-only` (Tier 3) hard-blocks on ANY grant. Tier 2 and custom Tier 3 projects
   * raise `ProfileProjectAccessConfirmError` unless `project.id` is in `confirmedProjectIds`.
   */
  private async verifyAndPinTierProject(
    orgId: string,
    tier: ProfileTier,
    canonicalName: string,
    project: SmProject,
    options?: {
      confirmedProjectIds?: ReadonlySet<string>;
      alwaysVerify?: boolean;
    },
  ): Promise<void> {
    if (tier === "tier1") {
      return;
    }
    const key = this.pinKey(orgId, canonicalName);
    const pinnedId = this.pinnedProjectIds.get(key);
    if (pinnedId && pinnedId !== project.id) {
      throw new Error(
        this.t(
          "cwProfilePinnedTierProjectMismatch",
          `Project "${canonicalName}" changed to a different project ID during this session. Reload and verify access policies before writing.`,
          canonicalName,
        ),
      );
    }
    if (pinnedId === project.id && !options?.alwaysVerify) {
      return;
    }

    let people;
    let machines;
    try {
      [people, machines] = await Promise.all([
        this.smApi.getPeoplePolicies("projects", project.id),
        this.smApi.getProjectMachineAccounts(orgId, project.id),
      ]);
    } catch {
      throw new Error(
        this.t(
          "cwProfileProjectAccessCheckFailed",
          `Could not verify access policies for project "${canonicalName}". Refusing to write until access can be checked.`,
          canonicalName,
        ),
      );
    }

    const allPeople = people ?? [];
    const allMachines = machines ?? [];
    const userCount = allPeople.filter((p) => p.kind === "user").length;
    const groupCount = allPeople.filter((p) => p.kind === "group").length;
    const machineCount = allMachines.length;
    const hasAnyGrant = userCount > 0 || groupCount > 0 || machineCount > 0;

    if (hasAnyGrant) {
      if (normalizeProjectName(canonicalName) === TIER3_DEFAULT_PROJECT_NAME) {
        throw new Error(
          this.t(
            "cwProfileOwnerOnlyHasAccessGrants",
            `Refusing to write to project "${canonicalName}" because it has explicit user, group, or machine account access grants. The default owner-only project must not have explicit read or write grants.`,
            canonicalName,
          ),
        );
      }
      if (!options?.confirmedProjectIds?.has(project.id)) {
        throw new ProfileProjectAccessConfirmError(
          this.t(
            "cwProfileUnexpectedProjectAccess",
            `Refusing to write to project "${canonicalName}" because it has unexpected non-admin or machine account read or write access policies. Verify it was not pre-created and remove unintended access first.`,
            canonicalName,
          ),
          {
            projectId: project.id,
            projectName: canonicalName,
            tier,
            users: userCount,
            groups: groupCount,
            machines: machineCount,
          },
        );
      }
    }

    this.pinnedProjectIds.set(key, project.id);
  }

  /** Rejects updating a Tier 2 or Tier 3 profile secret that has direct access grants. */
  private async verifySecretHasNoDirectGrants(
    orgId: string,
    secretId: string,
    tier: ProfileTier,
  ): Promise<void> {
    if (tier === "tier1") {
      return;
    }
    let access: SmSecretAccess;
    try {
      access = await this.smApi.getSecretAccess(orgId, secretId);
    } catch {
      throw new Error(
        this.t(
          "cwProfileSecretAccessCheckFailed",
          "Could not verify direct access grants for this profile field. Refusing to update until access can be checked.",
        ),
      );
    }
    const peopleCount = (access?.people ?? []).length;
    const machineCount = (access?.machines ?? []).length;
    if (peopleCount > 0 || machineCount > 0) {
      throw new Error(
        this.t(
          "cwProfileUnexpectedSecretAccess",
          "Refusing to update this profile field because the secret has direct access grants. Remove direct access grants from the secret before saving.",
        ),
      );
    }
  }

  /** Checks whether a secret still exists after an ambiguous delete failure. */
  private async oldSecretStillExists(orgId: string, oldSecretId: string): Promise<boolean> {
    try {
      const secrets = await this.smApi.listSecrets(orgId);
      if (!Array.isArray(secrets)) {
        return true;
      }
      return secrets.some((s) => s.id === oldSecretId);
    } catch {
      // If we cannot confirm deletion, conservatively assume the old copy still exists.
      return true;
    }
  }

  /** Creates a secret in the target project and deletes the old one with safe rollback. */
  private async recreateInTargetProject(
    orgId: string,
    oldSecretId: string,
    body: { key: string; value: string; note: string; projectId: string | null },
  ): Promise<{ id: string }> {
    const created = await this.smApi.createSecret(orgId, body);
    try {
      await this.deleteField(oldSecretId);
    } catch (deleteError) {
      // Check if the server already deleted the old secret before rolling back the new copy (N3-a).
      const stillExists = await this.oldSecretStillExists(orgId, oldSecretId);
      if (!stillExists) {
        return created;
      }
      try {
        await this.deleteField(created.id);
      } catch {
        throw new ProfileMoveRollbackError(
          this.t(
            "cwProfileMoveRollbackFailed",
            "Moving this profile field failed to remove the old copy and could not roll back the new copy. Both copies currently exist; reload and remove the duplicate.",
          ),
        );
      }
      const msg =
        deleteError instanceof Error ? deleteError.message : String(deleteError);
      throw new ProfileMoveRollbackError(msg);
    }
    return created;
  }

  /** Loads projects and extracts all `profile.<entity>.<field>` records for an organisation. */
  async loadProfiles(orgId: string): Promise<ProfileSnapshot> {
    const [projects, secrets, isAdmin] = await Promise.all([
      this.smApi.listProjects(orgId),
      this.smApi.listSecrets(orgId),
      this.smApi.isOrgAdmin(orgId),
    ]);
    return {
      projects,
      records: extractProfileFields(secrets, projects),
      isAdmin,
    };
  }

  /** Decrypts a single profile secret value on demand. */
  async getFieldSecret(orgId: string, secretId: string): Promise<SmSecret> {
    return this.smApi.getSecret(orgId, secretId);
  }

  /** Finds or lazily creates the SM project backing the requested tier. */
  async ensureTierProject(
    orgId: string,
    tier: ProfileTier,
    knownProjects: SmProject[],
    tier3ProjectName?: string,
    confirmedProjectIds?: ReadonlySet<string>,
  ): Promise<{ project: SmProject; projects: SmProject[] }> {
    const targetName = projectNameForTier(tier, tier3ProjectName);
    const existing = this.resolveUniqueCanonicalProject(knownProjects, targetName);
    if (existing) {
      await this.verifyAndPinTierProject(orgId, tier, targetName, existing, {
        confirmedProjectIds,
        alwaysVerify: true,
      });
      return { project: existing, projects: knownProjects };
    }
    const fresh = await this.smApi.listProjects(orgId);
    const foundAfterRefresh = this.resolveUniqueCanonicalProject(fresh, targetName);
    if (foundAfterRefresh) {
      await this.verifyAndPinTierProject(orgId, tier, targetName, foundAfterRefresh, {
        confirmedProjectIds,
        alwaysVerify: true,
      });
      return { project: foundAfterRefresh, projects: fresh };
    }
    const created = await this.smApi.createProject(orgId, targetName);
    if (tier !== "tier1") {
      this.pinnedProjectIds.set(this.pinKey(orgId, targetName), created.id);
    }
    const updated = [...fresh, created].sort((a, b) => a.name.localeCompare(b.name));
    return { project: created, projects: updated };
  }

  /** Ensures no other secret already uses the same normalised profile key in any tier. */
  private async assertNoDuplicateProfileKey(
    orgId: string,
    key: string,
    excludeSecretId?: string,
  ): Promise<void> {
    const secrets = await this.smApi.listSecrets(orgId);
    const normalized = normalizeProfileKey(key);
    const duplicate = secrets.find(
      (s) => s.id !== excludeSecretId && normalizeProfileKey(s.key) === normalized,
    );
    if (duplicate) {
      throw new Error(`A profile field with key "${key}" already exists.`);
    }
  }

  /** Creates or updates a profile field encrypted under the organisation key. */
  async upsertField(
    orgId: string,
    input: UpsertProfileFieldInput,
    knownProjects: SmProject[],
  ): Promise<{ secretId: string; project: SmProject; projects: SmProject[] }> {
    const key = buildProfileSecretKey(input.entitySlug, input.fieldKey);
    // Reject reserved Tier 3 project names before any API call (H1).
    projectNameForTier(input.tier, input.tier3ProjectName);

    const bodyBase = {
      key,
      value: input.value,
      note: input.note ?? "",
    };

    if (input.existingSecretId) {
      const existing = await this.smApi.getSecret(orgId, input.existingSecretId);
      // Guard both same-tier edits and cross-tier moves against overwriting undecryptable data (N2).
      assertDecryptableSecret(existing);
      assertDecryptableSecret(bodyBase);
      const existingTier = tierForProjectName(existing.projectName);
      if (normalizeProfileKey(existing.key) !== normalizeProfileKey(key)) {
        await this.assertNoDuplicateProfileKey(orgId, key, input.existingSecretId);
      }

      const requestedTier3 = trimUnicodeWhitespace(input.tier3ProjectName);
      const sameTier3Project =
        input.tier !== "tier3" ||
        !requestedTier3 ||
        normalizeProjectName(existing.projectName) === normalizeProjectName(requestedTier3);

      // Keep existing.projectId on same-tier edits, but verify it is not a lookalike, verify its
      // project access policies by ID, and reject direct secret-level grants (N1-a, N1-b).
      if (existingTier === input.tier && sameTier3Project && existing.projectId) {
        const existingProject: SmProject = knownProjects.find((p) => p.id === existing.projectId) ?? {
          id: existing.projectId,
          name: existing.projectName ?? projectNameForTier(input.tier, input.tier3ProjectName),
          creationDate: existing.revisionDate,
          revisionDate: existing.revisionDate,
          read: existing.read,
          write: existing.write,
        };
        const expectedName =
          input.tier === "tier1"
            ? TIER1_PROJECT_NAME
            : input.tier === "tier2"
              ? TIER2_PROJECT_NAME
              : normalizeProjectName(existingProject.name) === TIER3_DEFAULT_PROJECT_NAME
                ? TIER3_DEFAULT_PROJECT_NAME
                : trimUnicodeWhitespace(existingProject.name);
        if (existingProject.name !== expectedName) {
          throw new Error(
            this.t(
              "cwProfileLookalikeTierProject",
              `Refusing to write to lookalike project "${existingProject.name}". Expected exact canonical name "${expectedName}".`,
              existingProject.name,
              expectedName,
            ),
          );
        }
        await this.verifyAndPinTierProject(orgId, input.tier, expectedName, existingProject, {
          confirmedProjectIds: input.confirmedProjectIds,
          alwaysVerify: true,
        });
        await this.verifySecretHasNoDirectGrants(orgId, input.existingSecretId, input.tier);

        const body = { ...bodyBase, projectId: existing.projectId };
        const updated = await this.smApi.updateSecret(orgId, input.existingSecretId, body);
        return { secretId: updated.id, project: existingProject, projects: knownProjects };
      }

      const ensured = await this.ensureTierProject(
        orgId,
        input.tier,
        knownProjects,
        input.tier3ProjectName,
        input.confirmedProjectIds,
      );
      const body = { ...bodyBase, projectId: ensured.project.id };
      if (existingTier !== input.tier) {
        const created = await this.recreateInTargetProject(orgId, input.existingSecretId, body);
        return { secretId: created.id, project: ensured.project, projects: ensured.projects };
      }
      await this.verifySecretHasNoDirectGrants(orgId, input.existingSecretId, input.tier);
      const updated = await this.smApi.updateSecret(orgId, input.existingSecretId, body);
      return { secretId: updated.id, project: ensured.project, projects: ensured.projects };
    }

    await this.assertNoDuplicateProfileKey(orgId, key);
    const ensured = await this.ensureTierProject(
      orgId,
      input.tier,
      knownProjects,
      input.tier3ProjectName,
      input.confirmedProjectIds,
    );
    const created = await this.smApi.createSecret(orgId, {
      ...bodyBase,
      projectId: ensured.project.id,
    });
    return { secretId: created.id, project: ensured.project, projects: ensured.projects };
  }

  /**
   * Moves an existing profile secret to another tier.
   * When moving to a different tier, creates a fresh secret in the target project and deletes
   * the old one only after creation succeeds so version history and stale direct access grants
   * never carry across tiers.
   */
  async moveFieldTier(
    orgId: string,
    secretId: string,
    targetTier: ProfileTier,
    knownProjects: SmProject[],
    tier3ProjectName?: string,
    confirmedProjectIds?: ReadonlySet<string>,
  ): Promise<{
    secretId: string;
    tier: ProfileTier;
    project: SmProject;
    projects: SmProject[];
    moved: boolean;
  }> {
    // Reject reserved Tier 3 project names before any API call (H1).
    projectNameForTier(targetTier, tier3ProjectName);

    const current = await this.smApi.getSecret(orgId, secretId);
    assertDecryptableSecret(current);

    const currentTier = tierForProjectName(current.projectName);
    const ensured = await this.ensureTierProject(
      orgId,
      targetTier,
      knownProjects,
      tier3ProjectName,
      confirmedProjectIds,
    );
    if (current.projectId === ensured.project.id && currentTier === targetTier) {
      return {
        secretId,
        tier: targetTier,
        project: ensured.project,
        projects: ensured.projects,
        moved: false,
      };
    }

    if (currentTier !== targetTier) {
      const created = await this.recreateInTargetProject(orgId, secretId, {
        key: current.key,
        value: current.value,
        note: current.note,
        projectId: ensured.project.id,
      });
      return {
        secretId: created.id,
        tier: targetTier,
        project: ensured.project,
        projects: ensured.projects,
        moved: true,
      };
    }

    await this.verifySecretHasNoDirectGrants(orgId, secretId, targetTier);
    await this.smApi.updateSecret(orgId, secretId, {
      key: current.key,
      value: current.value,
      note: current.note,
      projectId: ensured.project.id,
    });
    return {
      secretId,
      tier: targetTier,
      project: ensured.project,
      projects: ensured.projects,
      moved: true,
    };
  }

  /** Deletes a profile field secret by ID and throws if any bulk-delete row reports an error. */
  async deleteField(secretId: string): Promise<void> {
    const rows = await this.smApi.deleteSecrets([secretId]);
    const failed = rows.filter((r) => Boolean(r.error));
    if (failed.length > 0) {
      throw new Error(failed.map((r) => r.error).join(", "));
    }
  }
}
