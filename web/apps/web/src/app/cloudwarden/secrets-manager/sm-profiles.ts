// Cloudwarden: Entity & Owner Profile tier model, key convention and Secrets Manager mapping.
// Tier 1 (Public / Always-Applied) records live in the SM project `canonical-public`.
// Tier 2 (Permission-Gated PII) records live in the SM project `owner-profile-gated`.
// Tier 3 (Secret / Never-Printed) records live in other SM projects (for example `owner-only`).
import { SmProject, SmSecretListItem } from "./sm-api.service";

export type ProfileTier = "tier1" | "tier2" | "tier3";
export type ProfileTierFilter = "all" | ProfileTier;

export const TIER1_PROJECT_NAME = "canonical-public";
export const TIER2_PROJECT_NAME = "owner-profile-gated";
export const TIER3_DEFAULT_PROJECT_NAME = "owner-only";
export const RESERVED_TIER_PROJECT_NAMES: readonly string[] = [
  TIER1_PROJECT_NAME,
  TIER2_PROJECT_NAME,
];

const TIER_RESTRICTION_RANK: Record<ProfileTier, number> = {
  tier1: 1,
  tier2: 2,
  tier3: 3,
};

export const PROFILE_KEY_PREFIX = "profile.";

export const BUILTIN_ENTITY_SLUGS = ["company", "owner"] as const;
export type BuiltinEntitySlug = (typeof BUILTIN_ENTITY_SLUGS)[number];

export interface ParsedProfileKey {
  entitySlug: string;
  fieldKey: string;
}

export interface ProfileTemplateField {
  entitySlug: BuiltinEntitySlug;
  fieldKey: string;
  labelKey: string;
  defaultTier: ProfileTier;
  placeholderKey: string;
  multiline?: boolean;
}

export interface ProfileFieldRecord {
  secretId: string;
  key: string;
  entitySlug: string;
  fieldKey: string;
  tier: ProfileTier;
  projectId: string | null;
  projectName: string | null;
  revisionDate: string;
  read: boolean;
  write: boolean;
}

export interface ProfileTierCounts {
  all: number;
  tier1: number;
  tier2: number;
  tier3: number;
}

export const COMPANY_TEMPLATE_FIELDS: readonly ProfileTemplateField[] = [
  {
    entitySlug: "company",
    fieldKey: "legal_name",
    labelKey: "cwProfileFieldLegalName",
    defaultTier: "tier1",
    placeholderKey: "cwProfilePlaceholderLegalName",
  },
  {
    entitySlug: "company",
    fieldKey: "jurisdiction",
    labelKey: "cwProfileFieldJurisdiction",
    defaultTier: "tier1",
    placeholderKey: "cwProfilePlaceholderJurisdiction",
  },
  {
    entitySlug: "company",
    fieldKey: "registration_number",
    labelKey: "cwProfileFieldRegistrationNumber",
    defaultTier: "tier1",
    placeholderKey: "cwProfilePlaceholderRegistrationNumber",
  },
  {
    entitySlug: "company",
    fieldKey: "registered_address",
    labelKey: "cwProfileFieldRegisteredAddress",
    defaultTier: "tier1",
    placeholderKey: "cwProfilePlaceholderRegisteredAddress",
    multiline: true,
  },
  {
    entitySlug: "company",
    fieldKey: "public_domain",
    labelKey: "cwProfileFieldPublicDomain",
    defaultTier: "tier1",
    placeholderKey: "cwProfilePlaceholderPublicDomain",
  },
  {
    entitySlug: "company",
    fieldKey: "payment_processor",
    labelKey: "cwProfileFieldPaymentProcessor",
    defaultTier: "tier1",
    placeholderKey: "cwProfilePlaceholderPaymentProcessor",
  },
  {
    entitySlug: "company",
    fieldKey: "public_email",
    labelKey: "cwProfileFieldPublicEmail",
    defaultTier: "tier1",
    placeholderKey: "cwProfilePlaceholderPublicEmail",
  },
];

export const OWNER_TEMPLATE_FIELDS: readonly ProfileTemplateField[] = [
  {
    entitySlug: "owner",
    fieldKey: "display_name",
    labelKey: "cwProfileFieldDisplayName",
    defaultTier: "tier1",
    placeholderKey: "cwProfilePlaceholderDisplayName",
  },
  {
    entitySlug: "owner",
    fieldKey: "living_address",
    labelKey: "cwProfileFieldLivingAddress",
    defaultTier: "tier2",
    placeholderKey: "cwProfilePlaceholderLivingAddress",
    multiline: true,
  },
  {
    entitySlug: "owner",
    fieldKey: "mobile_number",
    labelKey: "cwProfileFieldMobileNumber",
    defaultTier: "tier2",
    placeholderKey: "cwProfilePlaceholderMobileNumber",
  },
  {
    entitySlug: "owner",
    fieldKey: "private_email",
    labelKey: "cwProfileFieldPrivateEmail",
    defaultTier: "tier2",
    placeholderKey: "cwProfilePlaceholderPrivateEmail",
  },
  {
    entitySlug: "owner",
    fieldKey: "personal_id_ref",
    labelKey: "cwProfileFieldPersonalIdRef",
    defaultTier: "tier3",
    placeholderKey: "cwProfilePlaceholderPersonalIdRef",
  },
];

export const ALL_TEMPLATE_FIELDS: readonly ProfileTemplateField[] = [
  ...COMPANY_TEMPLATE_FIELDS,
  ...OWNER_TEMPLATE_FIELDS,
];

/** Normalises an entity slug or field key segment to lowercase alphanumeric, hyphen or underscore. */
export function normalizeProfileSegment(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

/** Builds a canonical Secrets Manager key for a profile field: `profile.<entity_slug>.<field_key>`. */
export function buildProfileSecretKey(entitySlug: string, fieldKey: string): string {
  const entity = normalizeProfileSegment(entitySlug);
  const field = normalizeProfileSegment(fieldKey);
  if (!entity || !field) {
    throw new Error("Entity slug and field key must contain alphanumeric characters.");
  }
  return `${PROFILE_KEY_PREFIX}${entity}.${field}`;
}

/** Parses `profile.<entity_slug>.<field_key>` into its parts, or returns null for non-profile keys. */
export function parseProfileSecretKey(key: string): ParsedProfileKey | null {
  if (!key.startsWith(PROFILE_KEY_PREFIX)) {
    return null;
  }
  const rest = key.slice(PROFILE_KEY_PREFIX.length);
  const dot = rest.indexOf(".");
  if (dot <= 0 || dot >= rest.length - 1) {
    return null;
  }
  const entitySlug = rest.slice(0, dot).trim();
  const fieldKey = rest.slice(dot + 1).trim();
  if (!entitySlug || !fieldKey) {
    return null;
  }
  return { entitySlug, fieldKey };
}

const UNICODE_WS_TRIM_RE =
  /^[\s\u00A0\u200B-\u200D\uFEFF]+|[\s\u00A0\u200B-\u200D\uFEFF]+$/g;

/** Trims standard and invisible Unicode whitespace from both ends of a string. */
export function trimUnicodeWhitespace(raw: string | null | undefined): string {
  return (raw ?? "").replace(UNICODE_WS_TRIM_RE, "");
}

/** Normalises a project name for collision, reserved-name and lookalike checks. */
export function normalizeProjectName(name: string | null | undefined): string {
  return trimUnicodeWhitespace(name).toLowerCase();
}

/** Normalises a full `profile.<entity>.<field>` key for duplicate detection. */
export function normalizeProfileKey(key: string): string {
  const parsed = parseProfileSecretKey(key);
  if (!parsed) {
    return trimUnicodeWhitespace(key).toLowerCase();
  }
  const entity = normalizeProfileSegment(parsed.entitySlug);
  const field = normalizeProfileSegment(parsed.fieldKey);
  if (!entity || !field) {
    return trimUnicodeWhitespace(key).toLowerCase();
  }
  return `${PROFILE_KEY_PREFIX}${entity}.${field}`;
}

/** Resolves a field's tier from the name of the Secrets Manager project it belongs to. */
export function tierForProjectName(projectName: string | null | undefined): ProfileTier {
  const normalized = normalizeProjectName(projectName);
  if (normalized === TIER1_PROJECT_NAME) {
    return "tier1";
  }
  if (normalized === TIER2_PROJECT_NAME) {
    return "tier2";
  }
  return "tier3";
}

/** True when a custom Tier 3 project name collides with a reserved Tier 1 or Tier 2 project name. */
export function isReservedTierProjectName(name: string | null | undefined): boolean {
  const normalized = normalizeProjectName(name);
  return RESERVED_TIER_PROJECT_NAMES.includes(normalized);
}

/** True when moving from `fromTier` to `toTier` makes the field less restricted. */
export function isDowngradeTierMove(fromTier: ProfileTier, toTier: ProfileTier): boolean {
  return TIER_RESTRICTION_RANK[toTier] < TIER_RESTRICTION_RANK[fromTier];
}

/** Returns the canonical SM project name for a tier. */
export function projectNameForTier(tier: ProfileTier, tier3ProjectName?: string): string {
  if (tier === "tier1") {
    return TIER1_PROJECT_NAME;
  }
  if (tier === "tier2") {
    return TIER2_PROJECT_NAME;
  }
  const custom = trimUnicodeWhitespace(tier3ProjectName);
  if (custom && isReservedTierProjectName(custom)) {
    throw new Error(
      `Project name "${custom}" is reserved for Tier 1 or Tier 2 and cannot be used for Tier 3.`,
    );
  }
  return custom || TIER3_DEFAULT_PROJECT_NAME;
}

/** True when a tier's value must be masked by default in the UI. */
export function shouldMaskTierByDefault(tier: ProfileTier): boolean {
  return tier !== "tier1";
}

/** Finds all projects matching `name` after trimming Unicode whitespace and lowercasing. */
export function findProjectsByNormalizedName(
  projects: readonly SmProject[],
  name: string,
): SmProject[] {
  const target = normalizeProjectName(name);
  return projects.filter((p) => normalizeProjectName(p.name) === target);
}

/** Finds a project by normalised name. */
export function findProjectByName(projects: readonly SmProject[], name: string): SmProject | null {
  return findProjectsByNormalizedName(projects, name)[0] ?? null;
}

/** Maps SM secret list items that follow the `profile.<entity>.<field>` convention into records. */
export function extractProfileFields(
  secrets: readonly SmSecretListItem[],
  projects: readonly SmProject[] = [],
): ProfileFieldRecord[] {
  const projectNameById = new Map<string, string>();
  for (const p of projects) {
    projectNameById.set(p.id, p.name);
  }
  const records: ProfileFieldRecord[] = [];
  for (const s of secrets) {
    const parsed = parseProfileSecretKey(s.key);
    if (!parsed) {
      continue;
    }
    const resolvedProjectName =
      (s.projectId ? projectNameById.get(s.projectId) : undefined) ?? s.projectName ?? null;
    records.push({
      secretId: s.id,
      key: s.key,
      entitySlug: parsed.entitySlug,
      fieldKey: parsed.fieldKey,
      tier: tierForProjectName(resolvedProjectName),
      projectId: s.projectId,
      projectName: resolvedProjectName,
      revisionDate: s.revisionDate,
      read: s.read,
      write: s.write,
    });
  }
  return records.sort((a, b) => {
    const byEntity = a.entitySlug.localeCompare(b.entitySlug);
    if (byEntity !== 0) {
      return byEntity;
    }
    return a.fieldKey.localeCompare(b.fieldKey);
  });
}

/** Collects built-in entities first, followed by any additional entities present in records. */
export function listEntitySlugs(records: readonly ProfileFieldRecord[]): string[] {
  const extras = new Set<string>();
  for (const r of records) {
    if (!(BUILTIN_ENTITY_SLUGS as readonly string[]).includes(r.entitySlug)) {
      extras.add(r.entitySlug);
    }
  }
  return [...BUILTIN_ENTITY_SLUGS, ...[...extras].sort((a, b) => a.localeCompare(b))];
}

/** Filters profile records by entity slug and tier filter. */
export function filterProfileFields(
  records: readonly ProfileFieldRecord[],
  entitySlug: string | null,
  tierFilter: ProfileTierFilter,
): ProfileFieldRecord[] {
  return records.filter((r) => {
    if (entitySlug && r.entitySlug !== entitySlug) {
      return false;
    }
    if (tierFilter !== "all" && r.tier !== tierFilter) {
      return false;
    }
    return true;
  });
}

/** Counts records by tier for a given entity (or all entities when entitySlug is null). */
export function countProfileTiers(
  records: readonly ProfileFieldRecord[],
  entitySlug: string | null,
): ProfileTierCounts {
  const scoped = entitySlug ? records.filter((r) => r.entitySlug === entitySlug) : records;
  let tier1 = 0;
  let tier2 = 0;
  let tier3 = 0;
  for (const r of scoped) {
    if (r.tier === "tier1") {
      tier1++;
    } else if (r.tier === "tier2") {
      tier2++;
    } else {
      tier3++;
    }
  }
  return { all: scoped.length, tier1, tier2, tier3 };
}

/** Returns template fields for a built-in entity that are not yet present in records. */
export function templateFieldsForEntity(entitySlug: string): readonly ProfileTemplateField[] {
  if (entitySlug === "company") {
    return COMPANY_TEMPLATE_FIELDS;
  }
  if (entitySlug === "owner") {
    return OWNER_TEMPLATE_FIELDS;
  }
  return [];
}

/** Looks up metadata for a known template field, or returns null for custom fields. */
export function findTemplateField(
  entitySlug: string,
  fieldKey: string,
): ProfileTemplateField | null {
  return (
    ALL_TEMPLATE_FIELDS.find((t) => t.entitySlug === entitySlug && t.fieldKey === fieldKey) ?? null
  );
}

/** Converts a snake_case or kebab-case slug into a readable display label. */
export function humanizeSlug(slug: string): string {
  return slug
    .split(/[_-]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

/** Returns the target i18n key for a tier badge label. */
export function tierBadgeI18nKey(tier: ProfileTier): string {
  if (tier === "tier1") {
    return "cwProfileTier1Badge";
  }
  if (tier === "tier2") {
    return "cwProfileTier2Badge";
  }
  return "cwProfileTier3Badge";
}

/** Returns Tailwind classes for a tier badge using Cloudwarden design tokens. */
export function tierBadgeClasses(tier: ProfileTier): string {
  if (tier === "tier1") {
    return "tw-border tw-border-solid tw-border-secondary-300 tw-bg-background-alt tw-text-main";
  }
  if (tier === "tier2") {
    return "tw-border tw-border-solid tw-border-primary-300 tw-bg-primary-100 tw-text-primary-700";
  }
  return "tw-border tw-border-solid tw-border-primary-600 tw-bg-primary-600 tw-text-fg-white";
}
