import * as fs from "fs";
import * as path from "path";

import { NO_ERRORS_SCHEMA } from "@angular/core";
import { TestBed } from "@angular/core/testing";
import { provideNoopAnimations } from "@angular/platform-browser/animations";
import { ActivatedRoute, convertToParamMap, provideRouter } from "@angular/router";
import { mock } from "jest-mock-extended";
import { BehaviorSubject } from "rxjs";

import { I18nService } from "@bitwarden/common/platform/abstractions/i18n.service";
import { PlatformUtilsService } from "@bitwarden/common/platform/abstractions/platform-utils.service";
import { TranslationService } from "@bitwarden/common/platform/services/translation.service";
import { DialogService, ToastService } from "@bitwarden/components";

import { HeaderModule } from "../../layouts/header/header.module";

import { SM_DECRYPT_ERROR, SmApiService, SmProject, SmSecretListItem } from "./sm-api.service";
import { confirmProjectAccessGrants } from "./sm-profile-field-dialog.component";
import {
  ProfileMoveRollbackError,
  ProfileProjectAccessConfirmError,
  SmProfileService,
} from "./sm-profile.service";
import {
  ProfileFieldRecord,
  TIER1_PROJECT_NAME,
  TIER2_PROJECT_NAME,
  TIER3_DEFAULT_PROJECT_NAME,
  buildProfileSecretKey,
  countProfileTiers,
  extractProfileFields,
  filterProfileFields,
  findProjectsByNormalizedName,
  humanizeSlug,
  isDowngradeTierMove,
  isReservedTierProjectName,
  listEntitySlugs,
  normalizeProfileKey,
  normalizeProfileSegment,
  normalizeProjectName,
  parseProfileSecretKey,
  projectNameForTier,
  shouldMaskTierByDefault,
  tierBadgeClasses,
  tierForProjectName,
} from "./sm-profiles";
import { SmProfilesComponent } from "./sm-profiles.component";

const ORG = "00000000-0000-4000-8000-000000000000";

function makeProject(id: string, name: string): SmProject {
  return {
    id,
    name,
    creationDate: "2026-01-01T00:00:00Z",
    revisionDate: "2026-01-01T00:00:00Z",
    read: true,
    write: true,
  };
}

function makeSecret(
  id: string,
  key: string,
  projectId: string | null,
  projectName: string | null,
): SmSecretListItem {
  return {
    id,
    key,
    projectId,
    projectName,
    revisionDate: "2026-01-01T00:00:00Z",
    read: true,
    write: true,
  };
}

describe("sm-profiles helpers", () => {
  it("normalizes slugs and builds canonical keys", () => {
    expect(normalizeProfileSegment("  Company Entity! ")).toBe("company_entity");
    expect(buildProfileSecretKey("Company", "Legal Name")).toBe("profile.company.legal_name");
    expect(() => buildProfileSecretKey("!!!", "name")).toThrow();
  });

  it("parses valid profile keys and ignores regular SM keys", () => {
    expect(parseProfileSecretKey("profile.company.legal_name")).toEqual({
      entitySlug: "company",
      fieldKey: "legal_name",
    });
    expect(parseProfileSecretKey("profile.owner.meta.extra")).toEqual({
      entitySlug: "owner",
      fieldKey: "meta.extra",
    });
    expect(parseProfileSecretKey("DATABASE_URL")).toBeNull();
    expect(parseProfileSecretKey("profile.")).toBeNull();
    expect(parseProfileSecretKey("profile.company.")).toBeNull();
    expect(parseProfileSecretKey("profile..legal_name")).toBeNull();
  });

  it("maps project names to tiers and masking defaults", () => {
    expect(tierForProjectName(TIER1_PROJECT_NAME)).toBe("tier1");
    expect(tierForProjectName("CANONICAL-PUBLIC")).toBe("tier1");
    expect(tierForProjectName(TIER2_PROJECT_NAME)).toBe("tier2");
    expect(tierForProjectName("owner-only")).toBe("tier3");
    expect(tierForProjectName(null)).toBe("tier3");

    expect(projectNameForTier("tier1")).toBe(TIER1_PROJECT_NAME);
    expect(projectNameForTier("tier2")).toBe(TIER2_PROJECT_NAME);
    expect(projectNameForTier("tier3")).toBe(TIER3_DEFAULT_PROJECT_NAME);
    expect(projectNameForTier("tier3", "custom-secret-project")).toBe("custom-secret-project");

    expect(shouldMaskTierByDefault("tier1")).toBe(false);
    expect(shouldMaskTierByDefault("tier2")).toBe(true);
    expect(shouldMaskTierByDefault("tier3")).toBe(true);
  });

  it("H1: rejects reserved Tier 1 and Tier 2 names for Tier 3 case-insensitively", () => {
    expect(isReservedTierProjectName("canonical-public")).toBe(true);
    expect(isReservedTierProjectName("  CANONICAL-PUBLIC ")).toBe(true);
    expect(isReservedTierProjectName("owner-profile-gated")).toBe(true);
    expect(isReservedTierProjectName("  Owner-Profile-Gated  ")).toBe(true);
    expect(isReservedTierProjectName("owner-only")).toBe(false);

    expect(() => projectNameForTier("tier3", "CANONICAL-PUBLIC")).toThrow(/reserved/i);
    expect(() => projectNameForTier("tier3", " owner-profile-gated ")).toThrow(/reserved/i);
  });

  it("H3: detects moves to less restricted tiers", () => {
    expect(isDowngradeTierMove("tier3", "tier2")).toBe(true);
    expect(isDowngradeTierMove("tier3", "tier1")).toBe(true);
    expect(isDowngradeTierMove("tier2", "tier1")).toBe(true);

    expect(isDowngradeTierMove("tier1", "tier2")).toBe(false);
    expect(isDowngradeTierMove("tier1", "tier3")).toBe(false);
    expect(isDowngradeTierMove("tier2", "tier3")).toBe(false);
    expect(isDowngradeTierMove("tier2", "tier2")).toBe(false);
  });

  it("L1: uses tw-text-fg-white on Tier 3 badge for contrast", () => {
    expect(tierBadgeClasses("tier3")).toContain("tw-text-fg-white");
    expect(tierBadgeClasses("tier3")).not.toContain("tw-text-white");
  });

  it("N1 & N5: normalizes Unicode whitespace in project names and profile keys", () => {
    expect(normalizeProjectName("\u00A0Owner-Profile-Gated\u200B")).toBe("owner-profile-gated");
    expect(normalizeProjectName("\uFEFF owner-only \u200D")).toBe("owner-only");
    expect(tierForProjectName("\u00A0owner-profile-gated")).toBe("tier2");
    expect(isReservedTierProjectName("\u00A0canonical-public\u200B")).toBe(true);

    expect(findProjectsByNormalizedName([makeProject("p1", " owner-only")], "owner-only")).toEqual(
      [expect.objectContaining({ id: "p1" })],
    );

    expect(normalizeProfileKey("profile.owner.living address")).toBe(
      normalizeProfileKey("profile.owner.living_address"),
    );
  });

  it("extracts, counts, lists entities and filters profile records", () => {
    const projects = [
      makeProject("p1", TIER1_PROJECT_NAME),
      makeProject("p2", TIER2_PROJECT_NAME),
      makeProject("p3", TIER3_DEFAULT_PROJECT_NAME),
    ];
    const secrets = [
      makeSecret("s1", "profile.company.legal_name", "p1", TIER1_PROJECT_NAME),
      makeSecret("s2", "profile.owner.living_address", "p2", TIER2_PROJECT_NAME),
      makeSecret("s3", "profile.owner.personal_id_ref", "p3", TIER3_DEFAULT_PROJECT_NAME),
      makeSecret("s4", "profile.subsidiary.public_domain", "p1", TIER1_PROJECT_NAME),
      makeSecret("s5", "API_TOKEN", "p3", TIER3_DEFAULT_PROJECT_NAME),
    ];

    const records = extractProfileFields(secrets, projects);
    expect(records.map((r) => r.secretId)).toEqual(["s1", "s2", "s3", "s4"]);
    expect(listEntitySlugs(records)).toEqual(["company", "owner", "subsidiary"]);
    expect(countProfileTiers(records, "owner")).toEqual({ all: 2, tier1: 0, tier2: 1, tier3: 1 });
    expect(filterProfileFields(records, "owner", "tier2").map((r) => r.secretId)).toEqual(["s2"]);
    expect(filterProfileFields(records, "company", "all").map((r) => r.secretId)).toEqual(["s1"]);
    expect(humanizeSlug("legal_name")).toBe("Legal Name");
  });
});

describe("SmProfileService", () => {
  function setup() {
    const smApi = mock<SmApiService>();
    smApi.getPeoplePolicies.mockResolvedValue([]);
    smApi.getProjectMachineAccounts.mockResolvedValue([]);
    smApi.getSecretAccess.mockResolvedValue({ people: [], machines: [] });
    TestBed.configureTestingModule({
      providers: [SmProfileService, { provide: SmApiService, useValue: smApi }],
    });
    return { service: TestBed.inject(SmProfileService), smApi };
  }

  it("lazily creates the canonical-public project when missing on first save", async () => {
    const { service, smApi } = setup();
    const created = makeProject("p-pub", TIER1_PROJECT_NAME);
    smApi.listSecrets.mockResolvedValue([]);
    smApi.listProjects.mockResolvedValue([]);
    smApi.createProject.mockResolvedValue(created);
    smApi.createSecret.mockResolvedValue({ id: "sec-1" });

    const res = await service.upsertField(
      ORG,
      {
        entitySlug: "company",
        fieldKey: "legal_name",
        value: "Example Corp Ltd",
        tier: "tier1",
      },
      [],
    );

    expect(smApi.createProject).toHaveBeenCalledWith(ORG, TIER1_PROJECT_NAME);
    expect(smApi.createSecret).toHaveBeenCalledWith(ORG, {
      key: "profile.company.legal_name",
      value: "Example Corp Ltd",
      note: "",
      projectId: "p-pub",
    });
    expect(res.secretId).toBe("sec-1");
    expect(res.project.id).toBe("p-pub");
  });

  it("H1: rejects reserved project names in upsertField and moveFieldTier", async () => {
    const { service, smApi } = setup();

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "personal_id_ref",
          value: "REF-1",
          tier: "tier3",
          tier3ProjectName: "CANONICAL-PUBLIC",
        },
        [],
      ),
    ).rejects.toThrow(/reserved/i);

    await expect(
      service.moveFieldTier(ORG, "sec-1", "tier3", [], " owner-profile-gated "),
    ).rejects.toThrow(/reserved/i);

    expect(smApi.createSecret).not.toHaveBeenCalled();
    expect(smApi.updateSecret).not.toHaveBeenCalled();
    expect(smApi.getSecret).not.toHaveBeenCalled();
  });

  it("H2 & M5: recreates secret on tier change and deletes old secret only after create succeeds", async () => {
    const { service, smApi } = setup();
    const pubProject = makeProject("p-pub", TIER1_PROJECT_NAME);
    const gatedProject = makeProject("p-gated", TIER2_PROJECT_NAME);
    smApi.getSecret.mockResolvedValue({
      id: "sec-2",
      key: "profile.owner.living_address",
      value: "2 Example Lane",
      note: "Encrypted note",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });
    smApi.createSecret.mockResolvedValue({ id: "sec-2-new" });
    smApi.deleteSecrets.mockResolvedValue([{ id: "sec-2", error: null }]);

    const res = await service.moveFieldTier(ORG, "sec-2", "tier1", [pubProject, gatedProject]);

    expect(res.moved).toBe(true);
    expect(res.secretId).toBe("sec-2-new");
    expect(smApi.updateSecret).not.toHaveBeenCalled();
    expect(smApi.createSecret).toHaveBeenCalledWith(ORG, {
      key: "profile.owner.living_address",
      value: "2 Example Lane",
      note: "Encrypted note",
      projectId: "p-pub",
    });
    expect(smApi.deleteSecrets).toHaveBeenCalledWith(["sec-2"]);
  });

  it("H2 & M5: recreates secret in upsertField when editing a field and changing tier", async () => {
    const { service, smApi } = setup();
    const gatedProject = makeProject("p-gated", TIER2_PROJECT_NAME);
    const tier3Project = makeProject("p-t3", TIER3_DEFAULT_PROJECT_NAME);
    smApi.getSecret.mockResolvedValue({
      id: "sec-old",
      key: "profile.owner.mobile_number",
      value: "+00 1111",
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });
    smApi.createSecret.mockResolvedValue({ id: "sec-new" });
    smApi.deleteSecrets.mockResolvedValue([{ id: "sec-old", error: null }]);

    const res = await service.upsertField(
      ORG,
      {
        entitySlug: "owner",
        fieldKey: "mobile_number",
        value: "+00 2222",
        note: "Promoted",
        tier: "tier3",
        existingSecretId: "sec-old",
      },
      [gatedProject, tier3Project],
    );

    expect(res.secretId).toBe("sec-new");
    expect(smApi.updateSecret).not.toHaveBeenCalled();
    expect(smApi.createSecret).toHaveBeenCalledWith(ORG, {
      key: "profile.owner.mobile_number",
      value: "+00 2222",
      note: "Promoted",
      projectId: "p-t3",
    });
    expect(smApi.deleteSecrets).toHaveBeenCalledWith(["sec-old"]);
  });

  it("H2: does not delete old secret if creating the new secret fails", async () => {
    const { service, smApi } = setup();
    const pubProject = makeProject("p-pub", TIER1_PROJECT_NAME);
    const gatedProject = makeProject("p-gated", TIER2_PROJECT_NAME);
    smApi.getSecret.mockResolvedValue({
      id: "sec-2",
      key: "profile.owner.living_address",
      value: "2 Example Lane",
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });
    smApi.createSecret.mockRejectedValue(new Error("Create failed"));

    await expect(
      service.moveFieldTier(ORG, "sec-2", "tier1", [pubProject, gatedProject]),
    ).rejects.toThrow("Create failed");
    expect(smApi.deleteSecrets).not.toHaveBeenCalled();
  });

  it("M2: throws when bulk delete returns a per-row error", async () => {
    const { service, smApi } = setup();
    smApi.deleteSecrets.mockResolvedValue([{ id: "sec-9", error: "Access denied" }]);

    await expect(service.deleteField("sec-9")).rejects.toThrow("Access denied");
  });

  it("M3: rejects duplicate profile keys across tiers on create", async () => {
    const { service, smApi } = setup();
    smApi.listSecrets.mockResolvedValue([
      makeSecret("existing-1", "profile.company.legal_name", "p1", TIER1_PROJECT_NAME),
    ]);

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "company",
          fieldKey: "legal_name",
          value: "Duplicate",
          tier: "tier2",
        },
        [makeProject("p2", TIER2_PROJECT_NAME)],
      ),
    ).rejects.toThrow(/already exists/i);
    expect(smApi.createSecret).not.toHaveBeenCalled();
  });

  it("M4: aborts move when secret contains SM_DECRYPT_ERROR or [error: prefix", async () => {
    const { service, smApi } = setup();
    const pubProject = makeProject("p-pub", TIER1_PROJECT_NAME);
    const gatedProject = makeProject("p-gated", TIER2_PROJECT_NAME);
    smApi.getSecret.mockResolvedValue({
      id: "sec-bad",
      key: "profile.owner.living_address",
      value: SM_DECRYPT_ERROR,
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });

    await expect(
      service.moveFieldTier(ORG, "sec-bad", "tier1", [pubProject, gatedProject]),
    ).rejects.toThrow(/decrypt/i);
    expect(smApi.createSecret).not.toHaveBeenCalled();
    expect(smApi.deleteSecrets).not.toHaveBeenCalled();
  });

  it("skips update when secret is already in the target tier project", async () => {
    const { service, smApi } = setup();
    const gatedProject = makeProject("p-gated", TIER2_PROJECT_NAME);
    smApi.getSecret.mockResolvedValue({
      id: "sec-3",
      key: "profile.owner.mobile_number",
      value: "+00 0000 000000",
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });

    const res = await service.moveFieldTier(ORG, "sec-3", "tier2", [gatedProject]);

    expect(res.moved).toBe(false);
    expect(smApi.updateSecret).not.toHaveBeenCalled();
    expect(smApi.createSecret).not.toHaveBeenCalled();
  });

  it("N1: rejects leading-space and NBSP lookalike tier projects", async () => {
    const { service, smApi } = setup();
    smApi.listSecrets.mockResolvedValue([]);

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "personal_id_ref",
          value: "REF-1",
          tier: "tier3",
        },
        [makeProject("p-fake", " owner-only")],
      ),
    ).rejects.toThrow(/lookalike/i);

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "living_address",
          value: "2 Example Lane",
          tier: "tier2",
        },
        [makeProject("p-fake-2", "\u00A0owner-profile-gated")],
      ),
    ).rejects.toThrow(/lookalike/i);

    expect(smApi.createSecret).not.toHaveBeenCalled();
  });

  it("N1: rejects duplicate projects matching normalized canonical name", async () => {
    const { service, smApi } = setup();
    smApi.listSecrets.mockResolvedValue([]);

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "living_address",
          value: "2 Example Lane",
          tier: "tier2",
        },
        [makeProject("p-1", TIER2_PROJECT_NAME), makeProject("p-2", " owner-profile-gated")],
      ),
    ).rejects.toThrow(/multiple/i);

    expect(smApi.createSecret).not.toHaveBeenCalled();
  });

  it("N1: keeps existing.projectId on same-tier edits without re-resolving by name", async () => {
    const { service, smApi } = setup();
    smApi.getSecret.mockResolvedValue({
      id: "sec-same",
      key: "profile.owner.living_address",
      value: "Old Address",
      note: "",
      projectId: "p-existing",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });
    smApi.updateSecret.mockResolvedValue({ id: "sec-same" });

    const res = await service.upsertField(
      ORG,
      {
        entitySlug: "owner",
        fieldKey: "living_address",
        value: "New Address",
        tier: "tier2",
        existingSecretId: "sec-same",
      },
      [makeProject("p-other-lookalike", " owner-profile-gated")],
    );

    expect(res.project.id).toBe("p-existing");
    expect(smApi.updateSecret).toHaveBeenCalledWith(ORG, "sec-same", {
      key: "profile.owner.living_address",
      value: "New Address",
      note: "",
      projectId: "p-existing",
    });
    expect(smApi.listProjects).not.toHaveBeenCalled();
    expect(smApi.getPeoplePolicies).toHaveBeenCalledWith("projects", "p-existing");
    expect(smApi.getProjectMachineAccounts).toHaveBeenCalledWith(ORG, "p-existing");
    expect(smApi.getSecretAccess).toHaveBeenCalledWith(ORG, "sec-same");
  });

  it("N1: rejects pre-created Tier 2/3 projects with unexpected write access policies", async () => {
    const { service, smApi } = setup();
    smApi.listSecrets.mockResolvedValue([]);
    smApi.getPeoplePolicies.mockResolvedValue([
      { kind: "user", id: "u-1", name: "Member", read: true, write: true },
    ]);

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "living_address",
          value: "2 Example Lane",
          tier: "tier2",
        },
        [makeProject("p-pre", TIER2_PROJECT_NAME)],
      ),
    ).rejects.toThrow(/unexpected/i);

    smApi.getPeoplePolicies.mockResolvedValue([]);
    smApi.getProjectMachineAccounts.mockResolvedValue([
      { id: "sa-1", name: "Bot", read: true, write: true },
    ]);

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "personal_id_ref",
          value: "REF-1",
          tier: "tier3",
        },
        [makeProject("p-pre-3", TIER3_DEFAULT_PROJECT_NAME)],
      ),
    ).rejects.toThrow(/owner-only/i);

    expect(smApi.createSecret).not.toHaveBeenCalled();
  });

  it("N1-a: hard-blocks owner-only when any read-only user, group, or machine grant exists", async () => {
    const { service, smApi } = setup();
    smApi.listSecrets.mockResolvedValue([]);
    const ownerOnly = makeProject("p-owner", TIER3_DEFAULT_PROJECT_NAME);

    // Read-only user grant (even if caller passes confirmedProjectIds)
    smApi.getPeoplePolicies.mockResolvedValue([
      { kind: "user", id: "u-reader", name: "Reader", read: true, write: false },
    ]);
    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "personal_id_ref",
          value: "REF-1",
          tier: "tier3",
          confirmedProjectIds: new Set(["p-owner"]),
        },
        [ownerOnly],
      ),
    ).rejects.toThrow(/owner-only/i);

    // Read-only group grant
    smApi.getPeoplePolicies.mockResolvedValue([
      { kind: "group", id: "g-reader", name: "Readers", read: true, write: false },
    ]);
    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "personal_id_ref",
          value: "REF-1",
          tier: "tier3",
        },
        [ownerOnly],
      ),
    ).rejects.toThrow(/owner-only/i);

    // Read-only machine-account grant
    smApi.getPeoplePolicies.mockResolvedValue([]);
    smApi.getProjectMachineAccounts.mockResolvedValue([
      { id: "sa-reader", name: "Reader Bot", read: true, write: false },
    ]);
    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "personal_id_ref",
          value: "REF-1",
          tier: "tier3",
        },
        [ownerOnly],
      ),
    ).rejects.toThrow(/owner-only/i);

    expect(smApi.createSecret).not.toHaveBeenCalled();
  });

  it("N1-a: blocks owner-profile-gated with read-only grant until explicitly confirmed", async () => {
    const { service, smApi } = setup();
    smApi.listSecrets.mockResolvedValue([]);
    smApi.createSecret.mockResolvedValue({ id: "sec-ok" });
    smApi.getPeoplePolicies.mockResolvedValue([
      { kind: "user", id: "u-reader", name: "Reader", read: true, write: false },
    ]);
    const gated = makeProject("p-gated", TIER2_PROJECT_NAME);

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "living_address",
          value: "2 Example Lane",
          tier: "tier2",
        },
        [gated],
      ),
    ).rejects.toBeInstanceOf(ProfileProjectAccessConfirmError);
    expect(smApi.createSecret).not.toHaveBeenCalled();

    const res = await service.upsertField(
      ORG,
      {
        entitySlug: "owner",
        fieldKey: "living_address",
        value: "2 Example Lane",
        tier: "tier2",
        confirmedProjectIds: new Set(["p-gated"]),
      },
      [gated],
    );
    expect(res.secretId).toBe("sec-ok");
    expect(smApi.createSecret).toHaveBeenCalledTimes(1);
  });

  it("N1-b: blocks same-tier edit on a secret planted in a project with a reader", async () => {
    const { service, smApi } = setup();
    smApi.getSecret.mockResolvedValue({
      id: "sec-planted",
      key: "profile.owner.personal_id_ref",
      value: "placeholder",
      note: "",
      projectId: "p-owner-planted",
      projectName: TIER3_DEFAULT_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });
    smApi.getPeoplePolicies.mockResolvedValue([
      { kind: "user", id: "u-attacker", name: "Attacker", read: true, write: false },
    ]);

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "personal_id_ref",
          value: "REAL-SECRET",
          tier: "tier3",
          existingSecretId: "sec-planted",
        },
        [makeProject("p-owner-planted", TIER3_DEFAULT_PROJECT_NAME)],
      ),
    ).rejects.toThrow(/owner-only/i);

    expect(smApi.updateSecret).not.toHaveBeenCalled();
  });

  it("N1-b: blocks same-tier edit on a secret with direct secret access grants", async () => {
    const { service, smApi } = setup();
    smApi.getSecret.mockResolvedValue({
      id: "sec-direct",
      key: "profile.owner.living_address",
      value: "placeholder",
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });
    smApi.getSecretAccess.mockResolvedValue({
      people: [{ kind: "user", id: "u-attacker", name: "Attacker", read: true, write: false }],
      machines: [],
    });

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "living_address",
          value: "REAL-ADDRESS",
          tier: "tier2",
          existingSecretId: "sec-direct",
        },
        [makeProject("p-gated", TIER2_PROJECT_NAME)],
      ),
    ).rejects.toThrow(/direct access grants/i);

    expect(smApi.updateSecret).not.toHaveBeenCalled();
  });

  it("N1-b: blocks same-tier edit when existing secret is in a lookalike project", async () => {
    const { service, smApi } = setup();
    smApi.getSecret.mockResolvedValue({
      id: "sec-lookalike",
      key: "profile.owner.personal_id_ref",
      value: "placeholder",
      note: "",
      projectId: "p-fake",
      projectName: " owner-only",
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "personal_id_ref",
          value: "REAL-SECRET",
          tier: "tier3",
          existingSecretId: "sec-lookalike",
        },
        [makeProject("p-fake", " owner-only")],
      ),
    ).rejects.toThrow(/lookalike/i);

    expect(smApi.updateSecret).not.toHaveBeenCalled();
  });

  it("N3-a: does not roll back new copy when deleteSecrets throws but old secret is already gone", async () => {
    const { service, smApi } = setup();
    const pubProject = makeProject("p-pub", TIER1_PROJECT_NAME);
    const gatedProject = makeProject("p-gated", TIER2_PROJECT_NAME);
    smApi.getSecret.mockResolvedValue({
      id: "sec-old",
      key: "profile.owner.living_address",
      value: "2 Example Lane",
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });
    smApi.createSecret.mockResolvedValue({ id: "sec-new" });
    smApi.deleteSecrets.mockRejectedValueOnce(new Error("Network timeout"));
    smApi.listSecrets.mockResolvedValueOnce([
      makeSecret("sec-new", "profile.owner.living_address", "p-pub", TIER1_PROJECT_NAME),
    ]);

    const res = await service.moveFieldTier(ORG, "sec-old", "tier1", [pubProject, gatedProject]);

    expect(res.moved).toBe(true);
    expect(res.secretId).toBe("sec-new");
    expect(smApi.listSecrets).toHaveBeenCalledWith(ORG);
    expect(smApi.deleteSecrets).toHaveBeenCalledTimes(1);
    expect(smApi.deleteSecrets).toHaveBeenCalledWith(["sec-old"]);
  });

  it("N2: aborts same-tier edit when existing secret cannot be decrypted", async () => {
    const { service, smApi } = setup();
    smApi.getSecret.mockResolvedValue({
      id: "sec-bad",
      key: "profile.owner.living_address",
      value: SM_DECRYPT_ERROR,
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "living_address",
          value: "Overwrite attempt",
          tier: "tier2",
          existingSecretId: "sec-bad",
        },
        [makeProject("p-gated", TIER2_PROJECT_NAME)],
      ),
    ).rejects.toThrow(/decrypt/i);

    expect(smApi.updateSecret).not.toHaveBeenCalled();
    expect(smApi.createSecret).not.toHaveBeenCalled();
  });

  it("N3: rolls back newly created secret when deleting old secret fails on tier move", async () => {
    const { service, smApi } = setup();
    const pubProject = makeProject("p-pub", TIER1_PROJECT_NAME);
    const gatedProject = makeProject("p-gated", TIER2_PROJECT_NAME);
    smApi.getSecret.mockResolvedValue({
      id: "sec-old",
      key: "profile.owner.living_address",
      value: "2 Example Lane",
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });
    smApi.createSecret.mockResolvedValue({ id: "sec-new" });
    smApi.deleteSecrets
      .mockResolvedValueOnce([{ id: "sec-old", error: "Delete failed" }])
      .mockResolvedValueOnce([{ id: "sec-new", error: null }]);

    await expect(
      service.moveFieldTier(ORG, "sec-old", "tier1", [pubProject, gatedProject]),
    ).rejects.toThrow("Delete failed");

    expect(smApi.deleteSecrets).toHaveBeenNthCalledWith(1, ["sec-old"]);
    expect(smApi.deleteSecrets).toHaveBeenNthCalledWith(2, ["sec-new"]);
  });

  it("N3: throws ProfileMoveRollbackError when both old delete and rollback delete fail", async () => {
    const { service, smApi } = setup();
    const pubProject = makeProject("p-pub", TIER1_PROJECT_NAME);
    const gatedProject = makeProject("p-gated", TIER2_PROJECT_NAME);
    smApi.getSecret.mockResolvedValue({
      id: "sec-old",
      key: "profile.owner.living_address",
      value: "2 Example Lane",
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    });
    smApi.createSecret.mockResolvedValue({ id: "sec-new" });
    smApi.deleteSecrets
      .mockResolvedValueOnce([{ id: "sec-old", error: "Delete failed" }])
      .mockResolvedValueOnce([{ id: "sec-new", error: "Rollback failed" }]);

    await expect(
      service.moveFieldTier(ORG, "sec-old", "tier1", [pubProject, gatedProject]),
    ).rejects.toThrow(ProfileMoveRollbackError);
  });

  it("N5: rejects duplicate keys that differ only by space vs underscore", async () => {
    const { service, smApi } = setup();
    smApi.listSecrets.mockResolvedValue([
      makeSecret("existing-1", "profile.owner.living address", "p2", TIER2_PROJECT_NAME),
    ]);

    await expect(
      service.upsertField(
        ORG,
        {
          entitySlug: "owner",
          fieldKey: "living_address",
          value: "Duplicate",
          tier: "tier2",
        },
        [makeProject("p2", TIER2_PROJECT_NAME)],
      ),
    ).rejects.toThrow(/already exists/i);
    expect(smApi.createSecret).not.toHaveBeenCalled();
  });
});

describe("SmProfilesComponent", () => {
  async function createComponent() {
    const profileService = mock<SmProfileService>();
    const dialogs = mock<DialogService>();
    const toast = mock<ToastService>();
    const platform = mock<PlatformUtilsService>();
    const parentParamMap$ = new BehaviorSubject(convertToParamMap({ organizationId: ORG }));

    TestBed.overrideComponent(SmProfilesComponent, {
      remove: { imports: [HeaderModule] },
      add: { schemas: [NO_ERRORS_SCHEMA] },
    });
    TestBed.overrideProvider(DialogService, { useValue: dialogs });

    await TestBed.configureTestingModule({
      imports: [SmProfilesComponent],
      providers: [
        provideRouter([]),
        provideNoopAnimations(),
        { provide: SmProfileService, useValue: profileService },
        { provide: DialogService, useValue: dialogs },
        { provide: ToastService, useValue: toast },
        { provide: PlatformUtilsService, useValue: platform },
        {
          provide: I18nService,
          useValue: { t: (k: string, ...a: string[]) => [k, ...a].join(" ") },
        },
        {
          provide: ActivatedRoute,
          useValue: {
            parent: {
              paramMap: parentParamMap$.asObservable(),
              snapshot: { paramMap: parentParamMap$.value },
            },
          },
        },
      ],
    }).compileComponents();

    const fixture = TestBed.createComponent(SmProfilesComponent);
    return {
      component: fixture.componentInstance,
      profileService,
      dialogs,
      toast,
      platform,
      parentParamMap$,
    };
  }

  const tier2Record: ProfileFieldRecord = {
    secretId: "sec-2",
    key: "profile.owner.living_address",
    entitySlug: "owner",
    fieldKey: "living_address",
    tier: "tier2",
    projectId: "p-gated",
    projectName: TIER2_PROJECT_NAME,
    revisionDate: "2026-01-01T00:00:00Z",
    read: true,
    write: true,
  };

  it("H3 & M1: confirms downgrade move and resets select when cancelled", async () => {
    const { component, profileService, dialogs } = await createComponent();
    dialogs.openSimpleDialog.mockResolvedValue(false);
    const selectEl = { value: "tier1" } as HTMLSelectElement;

    await (component as any).changeTier(tier2Record, "tier1", selectEl);

    expect(dialogs.openSimpleDialog).toHaveBeenCalled();
    expect(profileService.moveFieldTier).not.toHaveBeenCalled();
    expect(selectEl.value).toBe("tier2");
  });

  it("M1: resets select when moveFieldTier fails", async () => {
    const { component, profileService, dialogs, toast } = await createComponent();
    dialogs.openSimpleDialog.mockResolvedValue(true);
    profileService.moveFieldTier.mockRejectedValue(new Error("Move failed"));
    const selectEl = { value: "tier1" } as HTMLSelectElement;

    await (component as any).changeTier(tier2Record, "tier1", selectEl);

    expect(selectEl.value).toBe("tier2");
    expect(toast.showToast).toHaveBeenCalledWith(
      expect.objectContaining({ variant: "error", message: "Move failed" }),
    );
  });

  it("L3: shows error toast when custom entity slug normalises to empty", async () => {
    const { component, toast } = await createComponent();

    (component as any).addEntitySlug("บริษัท");

    expect(toast.showToast).toHaveBeenCalledWith(
      expect.objectContaining({ variant: "error", message: "cwProfileInvalidEntitySlug" }),
    );
  });

  it("L5: clears revealedValues when hiding, deleting, or moving a field", async () => {
    const { component, profileService, dialogs } = await createComponent();
    profileService.loadProfiles.mockResolvedValue({ projects: [], records: [], isAdmin: true });

    // Hide clears plaintext
    (component as any).revealedValues.set({ "sec-2": "sensitive" });
    (component as any).revealedIds.set(new Set(["sec-2"]));
    await (component as any).toggleReveal(tier2Record);
    expect((component as any).revealedValues()["sec-2"]).toBeUndefined();
    expect((component as any).revealedIds().has("sec-2")).toBe(false);

    // Move clears plaintext
    (component as any).revealedValues.set({ "sec-2": "sensitive" });
    (component as any).revealedIds.set(new Set(["sec-2"]));
    profileService.moveFieldTier.mockResolvedValue({
      secretId: "sec-2-new",
      tier: "tier3",
      project: makeProject("p-t3", TIER3_DEFAULT_PROJECT_NAME),
      projects: [],
      moved: true,
    });
    await (component as any).changeTier(tier2Record, "tier3");
    expect((component as any).revealedValues()["sec-2"]).toBeUndefined();
    expect((component as any).revealedIds().has("sec-2")).toBe(false);

    // Delete clears plaintext
    (component as any).revealedValues.set({ "sec-2": "sensitive" });
    (component as any).revealedIds.set(new Set(["sec-2"]));
    dialogs.openSimpleDialog.mockResolvedValue(true);
    profileService.deleteField.mockResolvedValue();
    await (component as any).deleteField(tier2Record);
    expect((component as any).revealedValues()["sec-2"]).toBeUndefined();
    expect((component as any).revealedIds().has("sec-2")).toBe(false);
  });

  it("B1: confirmProjectAccessGrants renders all 3 counts with no unreplaced placeholders", async () => {
    class TestTranslationService extends TranslationService {
      override translationLocale = "en";
      override supportedTranslationLocales = ["en", "th"];
    }

    const cases: Array<{ locale: "en" | "th"; file: string }> = [
      { locale: "en", file: "../../../locales/en/messages.json" },
      { locale: "th", file: "../../../locales/th/messages.json" },
    ];

    for (const { locale, file } of cases) {
      const messages = JSON.parse(fs.readFileSync(path.join(__dirname, file), "utf8"));
      const i18n = new TestTranslationService(locale, "locales", async () => messages);
      await i18n.init(locale);
      const dialogs = mock<DialogService>();
      dialogs.openSimpleDialog.mockResolvedValue(true);

      const confirmed = await confirmProjectAccessGrants(dialogs, i18n as unknown as I18nService, {
        projectName: "owner-profile-gated",
        users: 2,
        groups: 3,
        machines: 4,
      });

      expect(confirmed).toBe(true);
      const callArg = dialogs.openSimpleDialog.mock.calls[0][0];
      const content = String(callArg.content);
      expect(content).toContain("owner-profile-gated");
      expect(content).toContain("2");
      expect(content).toContain("3");
      expect(content).toContain("4");
      expect(content).not.toMatch(/\$\d+/);
      expect(content).not.toMatch(/\$[A-Z_]+\$/);
    }
  });

  it("discards in-flight reveal, copy, and edit plaintext after org switch", async () => {
    const { component, profileService, dialogs, toast, platform, parentParamMap$ } =
      await createComponent();
    profileService.loadProfiles.mockResolvedValue({ projects: [], records: [], isAdmin: true });
    await new Promise((r) => setTimeout(r));
    toast.showToast.mockClear();

    let resolveReveal!: (value: any) => void;
    let resolveCopy!: (value: any) => void;
    let resolveEdit!: (value: any) => void;
    profileService.getFieldSecret
      .mockImplementationOnce(() => new Promise((r) => (resolveReveal = r)))
      .mockImplementationOnce(() => new Promise((r) => (resolveCopy = r)))
      .mockImplementationOnce(() => new Promise((r) => (resolveEdit = r)));

    const revealPromise = (component as any).toggleReveal(tier2Record);
    const copyPromise = (component as any).copyValue(tier2Record);
    const editPromise = (component as any).editField(tier2Record);

    parentParamMap$.next(convertToParamMap({ organizationId: "org-b" }));

    const staleSecret = {
      id: "sec-2",
      key: tier2Record.key,
      value: "org-a-plaintext",
      note: "",
      projectId: "p-gated",
      projectName: TIER2_PROJECT_NAME,
      revisionDate: "2026-01-01T00:00:00Z",
      read: true,
      write: true,
    };
    resolveReveal(staleSecret);
    resolveCopy(staleSecret);
    resolveEdit(staleSecret);
    await Promise.all([revealPromise, copyPromise, editPromise]);

    expect((component as any).revealedValues()["sec-2"]).toBeUndefined();
    expect((component as any).revealedIds().has("sec-2")).toBe(false);
    expect(platform.copyToClipboard).not.toHaveBeenCalled();
    expect(dialogs.open).not.toHaveBeenCalled();
    expect(toast.showToast).not.toHaveBeenCalled();
  });
});
