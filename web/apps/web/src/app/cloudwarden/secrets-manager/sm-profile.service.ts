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
//   3. For Tier 2 and Tier 3 projects, on first use in a session, access policies are queried
//      via GET /projects/:id/access-policies/people and .../service-accounts. In Cloudwarden,
//      creatorPolicy (src/sm/access.ts) grants write access to any non-admin member or machine
//      account that creates a project, while returning no rows for admins. Any unexpected write
//      policy therefore blocks the write to defeat pre-creation capture. Verified project IDs are
//      pinned per organisation and canonical name so a mid-session project swap is rejected.
//   4. Same-tier edits keep existing.projectId without re-resolving the project by name unless
//      the user explicitly selects a different Tier 3 project.
import { Injectable, inject } from "@angular/core";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";

import { SM_DECRYPT_ERROR, SmApiService, SmProject, SmSecret } from "./sm-api.service";
import {
  ProfileFieldRecord,
  ProfileTier,
  buildProfileSecretKey,
  extractProfileFields,
  findProjectsByNormalizedName,
  normalizeProfileKey,
  normalizeProjectName,
  projectNameForTier,
  tierForProjectName,
  trimUnicodeWhitespace,
} from "./sm-profiles";

/** Error raised when a cross-tier move failed to delete the old secret and rollback also failed. */
export class ProfileMoveRollbackError extends Error {
  readonly needsReload = true;

  constructor(message: string) {
    super(message);
    this.name = "ProfileMoveRollbackError";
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
   * pinned IDs and querying project people and machine-account write access policies on first use.
   */
  private async verifyAndPinTierProject(
    orgId: string,
    tier: ProfileTier,
    canonicalName: string,
    project: SmProject,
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
    if (pinnedId === project.id) {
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

    const unexpectedPeopleWrite = (people ?? []).some((p) => p.write);
    const unexpectedMachineWrite = (machines ?? []).some((m) => m.write);
    if (unexpectedPeopleWrite || unexpectedMachineWrite) {
      throw new Error(
        this.t(
          "cwProfileUnexpectedProjectAccess",
          `Refusing to write to project "${canonicalName}" because it has unexpected non-admin or machine account write access policies. Verify it was not pre-created and remove unintended write access first.`,
          canonicalName,
        ),
      );
    }

    this.pinnedProjectIds.set(key, project.id);
  }

  /** Creates a secret in the target project and deletes the old one with best-effort rollback. */
  private async recreateInTargetProject(
    orgId: string,
    oldSecretId: string,
    body: { key: string; value: string; note: string; projectId: string | null },
  ): Promise<{ id: string }> {
    const created = await this.smApi.createSecret(orgId, body);
    try {
      await this.deleteField(oldSecretId);
    } catch (deleteError) {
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
      throw deleteError;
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
  ): Promise<{ project: SmProject; projects: SmProject[] }> {
    const targetName = projectNameForTier(tier, tier3ProjectName);
    const existing = this.resolveUniqueCanonicalProject(knownProjects, targetName);
    if (existing) {
      await this.verifyAndPinTierProject(orgId, tier, targetName, existing);
      return { project: existing, projects: knownProjects };
    }
    const fresh = await this.smApi.listProjects(orgId);
    const foundAfterRefresh = this.resolveUniqueCanonicalProject(fresh, targetName);
    if (foundAfterRefresh) {
      await this.verifyAndPinTierProject(orgId, tier, targetName, foundAfterRefresh);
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

      // Keep existing.projectId on same-tier edits unless the user explicitly changes the Tier 3 project (N1).
      if (existingTier === input.tier && sameTier3Project && existing.projectId) {
        const body = { ...bodyBase, projectId: existing.projectId };
        const updated = await this.smApi.updateSecret(orgId, input.existingSecretId, body);
        const existingProject: SmProject = knownProjects.find((p) => p.id === existing.projectId) ?? {
          id: existing.projectId,
          name: existing.projectName ?? projectNameForTier(input.tier, input.tier3ProjectName),
          creationDate: existing.revisionDate,
          revisionDate: existing.revisionDate,
          read: existing.read,
          write: existing.write,
        };
        return { secretId: updated.id, project: existingProject, projects: knownProjects };
      }

      const ensured = await this.ensureTierProject(
        orgId,
        input.tier,
        knownProjects,
        input.tier3ProjectName,
      );
      const body = { ...bodyBase, projectId: ensured.project.id };
      if (existingTier !== input.tier) {
        const created = await this.recreateInTargetProject(orgId, input.existingSecretId, body);
        return { secretId: created.id, project: ensured.project, projects: ensured.projects };
      }
      const updated = await this.smApi.updateSecret(orgId, input.existingSecretId, body);
      return { secretId: updated.id, project: ensured.project, projects: ensured.projects };
    }

    await this.assertNoDuplicateProfileKey(orgId, key);
    const ensured = await this.ensureTierProject(
      orgId,
      input.tier,
      knownProjects,
      input.tier3ProjectName,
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
