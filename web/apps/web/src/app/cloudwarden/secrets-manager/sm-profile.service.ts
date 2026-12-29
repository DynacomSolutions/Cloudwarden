// Cloudwarden: zero-knowledge service for Entity & Owner Profiles backed by Secrets Manager.
// Discovers or lazily creates tier projects (`canonical-public`, `owner-profile-gated`,
// `owner-only`), encrypts all field names and values via SmApiService under the organisation key,
// and moves secrets atomically between tiers by updating `projectIds`.
import { Injectable, inject } from "@angular/core";

import { SmApiService, SmProject, SmSecret } from "./sm-api.service";
import {
  ProfileFieldRecord,
  ProfileTier,
  buildProfileSecretKey,
  extractProfileFields,
  findProjectByName,
  projectNameForTier,
  tierForProjectName,
} from "./sm-profiles";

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

  /** Creates or updates a profile field encrypted under the organisation key. */
  async upsertField(
    orgId: string,
    input: UpsertProfileFieldInput,
    knownProjects: SmProject[],
  ): Promise<{ secretId: string; project: SmProject; projects: SmProject[] }> {
    const key = buildProfileSecretKey(input.entitySlug, input.fieldKey);
    const ensured = await this.ensureTierProject(
      orgId,
      input.tier,
      knownProjects,
      input.tier3ProjectName,
    );
    const body = {
      key,
      value: input.value,
      note: input.note ?? "",
      projectId: ensured.project.id,
    };
    const result = input.existingSecretId
      ? await this.smApi.updateSecret(orgId, input.existingSecretId, body)
      : await this.smApi.createSecret(orgId, body);
    return { secretId: result.id, project: ensured.project, projects: ensured.projects };
  }

  /**
   * Moves an existing profile secret to another tier by atomically updating its `projectIds`
   * while preserving its encrypted key, value, and note.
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
    const current = await this.smApi.getSecret(orgId, secretId);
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

  /** Deletes a profile field secret by ID. */
  async deleteField(secretId: string): Promise<void> {
    await this.smApi.deleteSecrets([secretId]);
  }
}
