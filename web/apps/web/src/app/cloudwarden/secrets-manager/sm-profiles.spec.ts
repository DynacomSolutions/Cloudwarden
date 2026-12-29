import { TestBed } from "@angular/core/testing";
import { mock } from "jest-mock-extended";

import { SmApiService, SmProject, SmSecretListItem } from "./sm-api.service";
import { SmProfileService } from "./sm-profile.service";
import {
  TIER1_PROJECT_NAME,
  TIER2_PROJECT_NAME,
  TIER3_DEFAULT_PROJECT_NAME,
  buildProfileSecretKey,
  countProfileTiers,
  extractProfileFields,
  filterProfileFields,
  humanizeSlug,
  listEntitySlugs,
  normalizeProfileSegment,
  parseProfileSecretKey,
  projectNameForTier,
  shouldMaskTierByDefault,
  tierForProjectName,
} from "./sm-profiles";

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
    TestBed.configureTestingModule({
      providers: [SmProfileService, { provide: SmApiService, useValue: smApi }],
    });
    return { service: TestBed.inject(SmProfileService), smApi };
  }

  it("lazily creates the canonical-public project when missing on first save", async () => {
    const { service, smApi } = setup();
    const created = makeProject("p-pub", TIER1_PROJECT_NAME);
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

  it("moves a field between tiers atomically by updating projectId", async () => {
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
    smApi.updateSecret.mockResolvedValue({ id: "sec-2" });

    const res = await service.moveFieldTier(ORG, "sec-2", "tier1", [pubProject, gatedProject]);

    expect(res.moved).toBe(true);
    expect(smApi.updateSecret).toHaveBeenCalledWith(ORG, "sec-2", {
      key: "profile.owner.living_address",
      value: "2 Example Lane",
      note: "Encrypted note",
      projectId: "p-pub",
    });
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
  });
});
