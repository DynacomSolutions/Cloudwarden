// Validation schemas and types for GitHub Actions sync targets (mo-5pc8yw).
import { z } from 'zod'
import { ApiError } from '../errors'
import { headerSafe, httpsUrl } from '../integrations/destinations'
import { parseCron } from '../pam/cron'
import { canonicalRepositorySchema } from '../sm/project-namespace'

export const DEFAULT_GITHUB_API_BASE_URL = 'https://api.github.com'

export const SYNC_SCOPES = ['repository', 'organization'] as const
export type SyncScope = (typeof SYNC_SCOPES)[number]

export const ORG_VISIBILITIES = ['all', 'private', 'selected'] as const
export type OrgVisibility = (typeof ORG_VISIBILITIES)[number]

export const MAPPING_KINDS = ['secret', 'variable'] as const
export type MappingKind = (typeof MAPPING_KINDS)[number]

const GITHUB_OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/
const GITHUB_REPO_RE = /^[A-Za-z0-9._-]{1,100}$/
const GITHUB_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,254}$/
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

const repoIdsSchema = z.array(z.number().int().positive().max(Number.MAX_SAFE_INTEGER)).max(500)

export const mappingSchema = z
  .object({
    secretId: z.string().regex(UUID_RE, 'Must be a valid UUID.').nullish(),
    sourceKey: z.string().trim().min(1).max(255).nullish(),
    projectId: z.string().regex(UUID_RE, 'Must be a valid UUID.').nullish(),
    targetName: z
      .string()
      .regex(
        GITHUB_NAME_RE,
        'Use letters, digits and underscores; start with a letter or underscore.',
      )
      .refine((n) => !/^GITHUB_/i.test(n), 'Names starting with GITHUB_ are reserved by GitHub.'),
    kind: z.enum(MAPPING_KINDS),
    visibility: z.enum(ORG_VISIBILITIES).nullish(),
    selectedRepositoryIds: repoIdsSchema.nullish(),
  })
  .superRefine((m, ctx) => {
    const hasId = Boolean(m.secretId)
    const hasKey = Boolean(m.sourceKey)
    if (hasId === hasKey) {
      ctx.addIssue({
        code: 'custom',
        path: ['secretId'],
        message: 'Specify either secretId or sourceKey, not both.',
      })
    }
    if (hasId && m.projectId) {
      ctx.addIssue({
        code: 'custom',
        path: ['projectId'],
        message: 'projectId is only used with sourceKey.',
      })
    }
    if (
      m.visibility === 'selected' &&
      (!m.selectedRepositoryIds || m.selectedRepositoryIds.length === 0)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['selectedRepositoryIds'],
        message: 'Provide at least one repository id when visibility is selected.',
      })
    }
    if (m.visibility && m.visibility !== 'selected' && m.selectedRepositoryIds?.length) {
      ctx.addIssue({
        code: 'custom',
        path: ['selectedRepositoryIds'],
        message: 'selectedRepositoryIds is only allowed when visibility is selected.',
      })
    }
  })

export interface SyncMapping {
  secretId?: string | null
  sourceKey?: string | null
  projectId?: string | null
  targetName: string
  kind: MappingKind
  visibility?: OrgVisibility | null
  selectedRepositoryIds?: number[] | null
}

export interface TargetCredentials {
  githubToken: string
  smAccessToken: string
}

const credentialsSchema = z.object({
  githubToken: headerSafe(512, false),
  smAccessToken: z.string().trim().min(10).max(512),
})

const optionalCredentialsSchema = z.object({
  githubToken: z.string().max(512).nullish(),
  smAccessToken: z.string().max(512).nullish(),
})

const configBaseSchema = z.object({
  name: z.string().trim().min(1).max(100),
  enabled: z.boolean().nullish(),
  scope: z.enum(SYNC_SCOPES),
  owner: z
    .string()
    .trim()
    .regex(GITHUB_OWNER_RE, 'Enter a valid GitHub organisation or owner name.'),
  repo: z
    .string()
    .trim()
    .regex(GITHUB_REPO_RE, 'Enter a valid GitHub repository name.')
    .refine((r) => r !== '.' && r !== '..', 'Enter a valid GitHub repository name.')
    .nullish(),
  apiBaseUrl: httpsUrl.nullish(),
  defaultVisibility: z.enum(ORG_VISIBILITIES).nullish(),
  defaultSelectedRepositoryIds: repoIdsSchema.nullish(),
  mappings: z.array(mappingSchema).min(1, 'Add at least one secret or variable mapping.').max(100),
  scheduleCron: z.string().trim().max(100).nullish(),
  syncOnChange: z.boolean().nullish(),
  allowAppNamespaceSync: z.boolean().nullish(),
})

export const createTargetSchema = configBaseSchema.extend({
  credentials: credentialsSchema,
})

export const updateTargetSchema = configBaseSchema.extend({
  credentials: optionalCredentialsSchema.nullish(),
})

export interface ValidatedTargetConfig {
  name: string
  enabled: boolean
  scope: SyncScope
  owner: string
  repo: string | null
  apiBaseUrl: string
  defaultVisibility: OrgVisibility | null
  defaultSelectedRepositoryIds: number[] | null
  mappings: SyncMapping[]
  scheduleCron: string | null
  syncOnChange: boolean
  allowAppNamespaceSync: boolean
}

export function normalizeApiBaseUrl(raw: string | null | undefined): string {
  const url = (raw ?? DEFAULT_GITHUB_API_BASE_URL).replace(/\/+$/, '')
  return url
}

export function isDefaultGithubApiBaseUrl(raw: string | null | undefined): boolean {
  return normalizeApiBaseUrl(raw).toLowerCase() === DEFAULT_GITHUB_API_BASE_URL
}

/** Validates cross-field target configuration rules and normalises stored values. */
export function validateTargetConfig(
  input: z.infer<typeof configBaseSchema>,
): ValidatedTargetConfig {
  const errors: Record<string, string[]> = {}
  const add = (path: string, msg: string) => {
    errors[path] = [...(errors[path] ?? []), msg]
  }

  if (input.scope === 'repository') {
    if (!input.repo) add('repo', 'Repository name is required for repository scope.')
    if (input.defaultVisibility) {
      add('defaultVisibility', 'Visibility applies only to organization scope.')
    }
    if (input.defaultSelectedRepositoryIds?.length) {
      add('defaultSelectedRepositoryIds', 'Selected repositories apply only to organization scope.')
    }
  } else {
    if (input.repo) add('repo', 'Repository name must be omitted for organization scope.')
    if (
      input.defaultVisibility === 'selected' &&
      (!input.defaultSelectedRepositoryIds || input.defaultSelectedRepositoryIds.length === 0)
    ) {
      add(
        'defaultSelectedRepositoryIds',
        'Provide at least one repository id when defaultVisibility is selected.',
      )
    }
    if (
      input.defaultVisibility &&
      input.defaultVisibility !== 'selected' &&
      input.defaultSelectedRepositoryIds?.length
    ) {
      add(
        'defaultSelectedRepositoryIds',
        'defaultSelectedRepositoryIds is only allowed when defaultVisibility is selected.',
      )
    }
  }

  const scheduleCron =
    input.scheduleCron && input.scheduleCron.length > 0 ? input.scheduleCron : null
  if (scheduleCron && !parseCron(scheduleCron)) {
    add('scheduleCron', 'Enter a valid five-field UTC cron expression.')
  }

  const allowAppNamespaceSync = input.allowAppNamespaceSync === true
  const apiBaseUrl = normalizeApiBaseUrl(input.apiBaseUrl)
  if (allowAppNamespaceSync) {
    if (input.scope !== 'repository') {
      add('allowAppNamespaceSync', 'App namespace sync is only supported for repository scope.')
    } else if (input.repo) {
      const canonicalSlug = `${input.owner.toLowerCase()}/${input.repo.toLowerCase()}`
      if (!canonicalRepositorySchema.safeParse(canonicalSlug).success) {
        add(
          'allowAppNamespaceSync',
          'Owner and repository must form a valid lowercase canonical <owner>/<repo> slug.',
        )
      }
    }
    if (apiBaseUrl.toLowerCase() !== DEFAULT_GITHUB_API_BASE_URL) {
      add(
        'allowAppNamespaceSync',
        `App namespace sync is only allowed with the default GitHub API host (${DEFAULT_GITHUB_API_BASE_URL}).`,
      )
    }
  }

  const seen = new Set<string>()
  const mappings: SyncMapping[] = []
  for (const [i, m] of input.mappings.entries()) {
    const key = `${m.kind}:${m.targetName.toLowerCase()}`
    if (seen.has(key)) {
      add(`mappings.${i}.targetName`, `Duplicate ${m.kind} name ${m.targetName}.`)
    }
    seen.add(key)

    if (input.scope === 'repository') {
      if (m.visibility) {
        add(`mappings.${i}.visibility`, 'Visibility applies only to organization scope.')
      }
      if (m.selectedRepositoryIds?.length) {
        add(
          `mappings.${i}.selectedRepositoryIds`,
          'Selected repositories apply only to organization scope.',
        )
      }
    } else if (
      m.selectedRepositoryIds?.length &&
      !m.visibility &&
      input.defaultVisibility !== 'selected'
    ) {
      add(
        `mappings.${i}.selectedRepositoryIds`,
        'selectedRepositoryIds requires visibility to be selected.',
      )
    }

    mappings.push({
      ...(m.secretId ? { secretId: m.secretId.toLowerCase() } : {}),
      ...(m.sourceKey ? { sourceKey: m.sourceKey } : {}),
      ...(m.projectId ? { projectId: m.projectId.toLowerCase() } : {}),
      targetName: m.targetName,
      kind: m.kind,
      ...(m.visibility ? { visibility: m.visibility } : {}),
      ...(m.selectedRepositoryIds?.length
        ? { selectedRepositoryIds: [...new Set(m.selectedRepositoryIds)] }
        : {}),
    })
  }

  if (Object.keys(errors).length > 0) {
    throw new ApiError(400, 'The request is invalid.', errors)
  }

  const defaultVisibility: OrgVisibility | null =
    input.scope === 'organization' ? (input.defaultVisibility ?? 'private') : null
  const defaultSelectedRepositoryIds =
    input.scope === 'organization' && defaultVisibility === 'selected'
      ? [...new Set(input.defaultSelectedRepositoryIds ?? [])]
      : null

  return {
    name: input.name,
    enabled: input.enabled !== false,
    scope: input.scope,
    owner: input.owner,
    repo: input.scope === 'repository' ? (input.repo ?? null) : null,
    apiBaseUrl,
    defaultVisibility,
    defaultSelectedRepositoryIds,
    mappings,
    scheduleCron,
    syncOnChange: input.syncOnChange === true,
    allowAppNamespaceSync,
  }
}

/** Validates merged credentials (`githubToken` and `smAccessToken`). */
export function validateCredentials(raw: {
  githubToken?: string | null
  smAccessToken?: string | null
}): TargetCredentials {
  const parsed = credentialsSchema.safeParse(raw)
  if (!parsed.success) {
    const errors: Record<string, string[]> = {}
    for (const issue of parsed.error.issues) {
      errors[`credentials.${issue.path.join('.')}`] = [issue.message]
    }
    throw new ApiError(400, 'The request is invalid.', errors)
  }
  return parsed.data
}

/** True when changing `apiBaseUrl` moves outbound GitHub API requests to a different origin/base. */
export function isApiBaseRetargeted(prevApiBaseUrl: string, nextApiBaseUrl: string): boolean {
  return (
    normalizeApiBaseUrl(prevApiBaseUrl).toLowerCase() !==
    normalizeApiBaseUrl(nextApiBaseUrl).toLowerCase()
  )
}

export interface GithubDestinationRef {
  apiBaseUrl: string
  scope: string
  owner: string
  repo: string | null
}

/**
 * True when an update changes the outbound GitHub destination (`apiBaseUrl`, `scope`, `owner` or
 * `repo`). Callers must supply a fresh GitHub token on any destination change so a stored token
 * cannot be reused against a different host, scope, owner or repository.
 */
export function isGithubTargetRetargeted(
  prev: GithubDestinationRef,
  next: GithubDestinationRef,
): boolean {
  return (
    isApiBaseRetargeted(prev.apiBaseUrl, next.apiBaseUrl) ||
    prev.scope !== next.scope ||
    prev.owner !== next.owner ||
    (prev.repo ?? null) !== (next.repo ?? null)
  )
}
