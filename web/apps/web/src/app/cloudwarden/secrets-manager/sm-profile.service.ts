// Cloudwarden: zero-knowledge service for Entity & Owner Profiles backed by Secrets Manager.
// Discovers or lazily creates tier projects (`canonical-public`, `owner-profile-gated`,
// `owner-only`), encrypts all field names and values via SmApiService under the organisation key,
// and recreates secrets when moving across tiers so version history and direct access grants
// never carry over to a different tier.
import { Injectable, inject } from "@angular/core";

import { SM_DECRYPT_ERROR, SmApiService, SmProject, SmSecret } from "./sm-api.service";
import {
  ProfileFieldRecord,
  ProfileTier,
  buildProfileSecretKey,
  extractProfileFields,
  findProjectByName,
  projectNameForTier,
  tierForProjectName,
} from "./sm-profiles";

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
    const existing = findProjectByName(knownProjects, targetName);
    if (existing) {
      return { project: existing, projects: knownProjects };
    }
    const fresh = await this.smApi.listProjects(orgId);
    const foundAfterRefresh = findProjectByName(fresh, targetName);
    if (foundAfterRefresh) {
      return { project: foundAfterRefresh, projects: fresh };
    }
    const created = await this.smApi.createProject(orgId, targetName);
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
    const normalized = key.trim().toLowerCase();
    const duplicate = secrets.find(
      (s) => s.id !== excludeSecretId && s.key.trim().toLowerCase() === normalized,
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
      const existingTier = tierForProjectName(existing.projectName);
      if (existing.key.trim().toLowerCase() !== key.trim().toLowerCase()) {
        await this.assertNoDuplicateProfileKey(orgId, key, input.existingSecretId);
      }
      const ensured = await this.ensureTierProject(
        orgId,
        input.tier,
        knownProjects,
        input.tier3ProjectName,
      );
      const body = { ...bodyBase, projectId: ensured.project.id };
      if (existingTier !== input.tier) {
        assertDecryptableSecret(existing);
        assertDecryptableSecret(bodyBase);
        const created = await this.smApi.createSecret(orgId, body);
        await this.deleteField(input.existingSecretId);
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
      const created = await this.smApi.createSecret(orgId, {
        key: current.key,
        value: current.value,
        note: current.note,
        projectId: ensured.project.id,
      });
      await this.deleteField(secretId);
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
