import { sql } from 'drizzle-orm'
import { index, integer, primaryKey, sqliteTable, text, uniqueIndex } from 'drizzle-orm/sqlite-core'

// Conventions: text UUID primary keys, integer timestamps in epoch milliseconds,
// booleans as integer 0/1. Derived from the Bitwarden API contract (TASKS #14); it will evolve.

const id = () => text('uuid').primaryKey()
const createdAt = () => integer('created_at').notNull()
const updatedAt = () => integer('updated_at').notNull()

export const users = sqliteTable(
  'users',
  {
    uuid: id(),
    email: text('email').notNull(),
    name: text('name').notNull(),
    passwordHash: text('password_hash').notNull(),
    salt: text('salt').notNull(),
    passwordIterations: integer('password_iterations').notNull(),
    passwordHint: text('password_hint'),
    /** Identifier of the current user key, reported by clients after unlock; cleared on key rotation. */
    userKeyId: text('user_key_id'),
    akey: text('akey').notNull(),
    privateKey: text('private_key'),
    publicKey: text('public_key'),
    /**
     * JSON `{signedPublicKey, signatureKeyPair, securityState}` of an account with a V2 user key
     * (set by the V2 key rotation and the SSO JIT finish); null for V1 accounts.
     */
    accountKeysV2: text('account_keys_v2'),
    /**
     * JSON token of a V1 to V2 key rotation that kept the sessions alive. Clients read it from
     * sync to finish the upgrade; the next full rotation clears it.
     */
    v2UpgradeToken: text('v2_upgrade_token'),
    kdfType: integer('kdf_type').notNull().default(0),
    kdfIterations: integer('kdf_iterations').notNull().default(600000),
    kdfMemory: integer('kdf_memory'),
    kdfParallelism: integer('kdf_parallelism'),
    securityStamp: text('security_stamp').notNull(),
    stampException: text('stamp_exception'),
    totpRecover: text('totp_recover'),
    apiKey: text('api_key'),
    emailNew: text('email_new'),
    emailNewToken: text('email_new_token'),
    emailNewExpiresAt: integer('email_new_expires_at'),
    equivalentDomains: text('equivalent_domains').notNull().default('[]'),
    excludedGlobals: text('excluded_globals').notNull().default('[]'),
    clientKdfType: integer('client_kdf_type').notNull().default(0),
    clientKdfIter: integer('client_kdf_iter').notNull().default(600000),
    clientKdfMemory: integer('client_kdf_memory'),
    clientKdfParallelism: integer('client_kdf_parallelism'),
    verifiedAt: integer('verified_at'),
    /** Instance role granted in the database: 'admin' or 'user'. Owners come from ADMIN_EMAILS, never from here (TASKS #360). */
    instanceRole: text('instance_role').notNull().default('user'),
    /** Newest accepted passkey creation challenge time, so a creation token works once. */
    passkeyCreateAt: integer('passkey_create_at').notNull().default(0),
    /** Unlocks through an organisation's key connector instead of a master password (TASKS #285). */
    usesKeyConnector: integer('uses_key_connector', { mode: 'boolean' }).notNull().default(false),
    lastVerifyingAt: integer('last_verifying_at'),
    loginVerifyCount: integer('login_verify_count').notNull().default(0),
    enabled: integer('enabled', { mode: 'boolean' }).notNull().default(true),
    /** New-device login verification by emailed code (TASKS #260). Applies only when mail works. */
    verifyDevices: integer('verify_devices', { mode: 'boolean' }).notNull().default(true),
    /** Pending emailed one-time code: SHA-256 of `purpose:code`, its purpose, expiry, bad guesses. */
    otpHash: text('otp_hash'),
    otpPurpose: text('otp_purpose'),
    otpExpiresAt: integer('otp_expires_at'),
    otpAttempts: integer('otp_attempts').notNull().default(0),
    // Profile avatar colour (TASKS #231).
    avatarColor: text('avatar_color'),
    /** Set by an organisation account recovery: the next login must choose a new password. */
    forcePasswordReset: integer('force_password_reset', { mode: 'boolean' })
      .notNull()
      .default(false),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [uniqueIndex('users_email_unique').on(t.email)],
)

export const devices = sqliteTable(
  'devices',
  {
    uuid: id(),
    // Client-chosen device identifier. The same identifier may exist for several users.
    identifier: text('identifier').notNull(),
    userUuid: text('user_uuid')
      .notNull()
      .references(() => users.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    type: integer('type').notNull(),
    pushToken: text('push_token'),
    // Web Push subscription of a browser (TASKS #342): endpoint plus the P-256 key and auth secret.
    webPushEndpoint: text('web_push_endpoint'),
    webPushP256dh: text('web_push_p256dh'),
    webPushAuth: text('web_push_auth'),
    // SHA-256 (base64url) of the refresh token secret; empty string means revoked.
    refreshToken: text('refresh_token').notNull(),
    // Security stamp of the account when the refresh token was issued (TASKS #412). A refresh is
    // refused once the stamp differs; null for tokens issued before the column, which stay valid.
    refreshStamp: text('refresh_stamp'),
    twofactorRemember: text('twofactor_remember'),
    // Trusted device encryption (TASKS #284): the user key encrypted with the device public key,
    // the device public key encrypted with the user key, and the device private key encrypted with
    // the device key (which never leaves the device). All three or none.
    encryptedUserKey: text('encrypted_user_key'),
    encryptedPublicKey: text('encrypted_public_key'),
    encryptedPrivateKey: text('encrypted_private_key'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    index('devices_user_idx').on(t.userUuid),
    uniqueIndex('devices_user_identifier_unique').on(t.userUuid, t.identifier),
  ],
)

/** Login-with-device requests. The access code is stored as a SHA-256 (base64url) digest. */
export const authRequests = sqliteTable(
  'auth_requests',
  {
    uuid: id(),
    // Null for decoy rows created for unknown emails, so those are indistinguishable.
    userUuid: text('user_uuid').references(() => users.uuid, { onDelete: 'cascade' }),
    // 0 authenticate and unlock, 1 unlock, 2 admin approval (answered by an organisation).
    type: integer('type').notNull(),
    requestDeviceIdentifier: text('request_device_identifier').notNull(),
    requestDeviceType: integer('request_device_type').notNull(),
    requestIp: text('request_ip'),
    // Limit key of the source address (IPv6 /64 prefix); never shown. Null on older rows.
    requestIpKey: text('request_ip_key'),
    publicKey: text('public_key').notNull(),
    accessCodeHash: text('access_code_hash').notNull(),
    // Null while pending, then the approving device's decision.
    approved: integer('approved', { mode: 'boolean' }),
    // User key encrypted to `publicKey` by the approving device.
    key: text('key'),
    masterPasswordHash: text('master_password_hash'),
    responseDeviceUuid: text('response_device_uuid'),
    responseDate: integer('response_date'),
    // Set when the request was redeemed for tokens; a request is single use.
    authenticatedAt: integer('authenticated_at'),
    createdAt: createdAt(),
  },
  (t) => [
    index('auth_requests_user_idx').on(t.userUuid),
    index('auth_requests_created_idx').on(t.createdAt),
  ],
)

export const folders = sqliteTable(
  'folders',
  {
    uuid: id(),
    userUuid: text('user_uuid')
      .notNull()
      .references(() => users.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('folders_user_idx').on(t.userUuid)],
)

export const organizations = sqliteTable(
  'organizations',
  {
    uuid: id(),
    name: text('name').notNull(),
    billingEmail: text('billing_email').notNull(),
    privateKey: text('private_key'),
    publicKey: text('public_key'),
    // Last change to any Secrets Manager data of the organisation (TASKS #220); drives secrets sync.
    secretsRevisionDate: integer('secrets_revision_date'),
    // SSO identifier members type on the login page (TASKS #280); unique ignoring case.
    identifier: text('identifier'),
    // Collection management settings (TASKS #231), defaults match a newly created organisation.
    limitCollectionCreation: integer('limit_collection_creation', { mode: 'boolean' })
      .notNull()
      .default(true),
    limitCollectionDeletion: integer('limit_collection_deletion', { mode: 'boolean' })
      .notNull()
      .default(true),
    limitItemDeletion: integer('limit_item_deletion', { mode: 'boolean' }).notNull().default(false),
    allowAdminAccessToAllCollectionItems: integer('allow_admin_access_all_items', {
      mode: 'boolean',
    })
      .notNull()
      .default(true),
    // Cloudwarden federation (TASKS #377): collection managers may invite new external people.
    federationManagersInvite: integer('federation_managers_invite', { mode: 'boolean' })
      .notNull()
      .default(false),
    // Nonce of the latest emailed deletion link (TASKS #330); issuing a new link replaces it.
    deleteNonce: text('delete_nonce'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [uniqueIndex('organizations_identifier_unique').on(sql`lower(${t.identifier})`)],
)

/**
 * Seat, storage and machine account limits set through the Public API subscription endpoint
 * (TASKS #24.429). Null means no limit set. Nothing is billed: the values are stored for
 * reporting and for tools that read them back. One row per organisation.
 */
export const organizationSubscriptions = sqliteTable('organization_subscriptions', {
  organizationUuid: text('organization_uuid')
    .primaryKey()
    .references(() => organizations.uuid, { onDelete: 'cascade' }),
  seats: integer('seats'),
  maxAutoscaleSeats: integer('max_autoscale_seats'),
  storageGb: integer('storage_gb'),
  smSeats: integer('sm_seats'),
  smMaxAutoscaleSeats: integer('sm_max_autoscale_seats'),
  smServiceAccounts: integer('sm_service_accounts'),
  smMaxAutoscaleServiceAccounts: integer('sm_max_autoscale_service_accounts'),
  updatedAt: updatedAt(),
})

export const ciphers = sqliteTable(
  'ciphers',
  {
    uuid: id(),
    userUuid: text('user_uuid').references(() => users.uuid, { onDelete: 'cascade' }),
    organizationUuid: text('organization_uuid').references(() => organizations.uuid, {
      onDelete: 'cascade',
    }),
    atype: integer('atype').notNull(),
    name: text('name').notNull(),
    notes: text('notes'),
    fields: text('fields'),
    data: text('data').notNull(),
    passwordHistory: text('password_history'),
    reprompt: integer('reprompt'),
    key: text('akey'),
    favorite: integer('favorite', { mode: 'boolean' }).notNull().default(false),
    deletedAt: integer('deleted_at'),
    /** Personal items only; organisation items keep this per member in `cipher_user_state`. */
    archivedAt: integer('archived_at'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    index('ciphers_user_idx').on(t.userUuid),
    index('ciphers_organization_idx').on(t.organizationUuid),
    index('ciphers_deleted_idx').on(t.deletedAt),
  ],
)

/**
 * Per-member state of an organisation item (TASKS #250). Favourite and archive are personal
 * choices of each member, so they cannot live on the shared cipher row. Folders are per member
 * too and stay in `folders_ciphers`.
 */
export const cipherUserState = sqliteTable(
  'cipher_user_state',
  {
    userUuid: text('user_uuid')
      .notNull()
      .references(() => users.uuid, { onDelete: 'cascade' }),
    cipherUuid: text('cipher_uuid')
      .notNull()
      .references(() => ciphers.uuid, { onDelete: 'cascade' }),
    favorite: integer('favorite', { mode: 'boolean' }).notNull().default(false),
    archivedAt: integer('archived_at'),
  },
  (t) => [
    primaryKey({ columns: [t.userUuid, t.cipherUuid] }),
    index('cipher_user_state_cipher_idx').on(t.cipherUuid),
  ],
)

export const foldersCiphers = sqliteTable(
  'folders_ciphers',
  {
    cipherUuid: text('cipher_uuid')
      .notNull()
      .references(() => ciphers.uuid, { onDelete: 'cascade' }),
    folderUuid: text('folder_uuid')
      .notNull()
      .references(() => folders.uuid, { onDelete: 'cascade' }),
  },
  (t) => [
    primaryKey({ columns: [t.cipherUuid, t.folderUuid] }),
    index('folders_ciphers_folder_idx').on(t.folderUuid),
  ],
)

export const attachments = sqliteTable(
  'attachments',
  {
    id: text('id').primaryKey(),
    cipherUuid: text('cipher_uuid')
      .notNull()
      .references(() => ciphers.uuid, { onDelete: 'cascade' }),
    fileName: text('file_name').notNull(),
    fileSize: integer('file_size').notNull(),
    key: text('akey'),
    r2Key: text('r2_key').notNull(),
    /** Set once the blob is stored; rows without it are pending uploads. */
    uploadedAt: integer('uploaded_at'),
    /** Claim taken by an upload in progress; stops a second upload racing the first. */
    uploadStartedAt: integer('upload_started_at'),
    createdAt: createdAt(),
  },
  (t) => [index('attachments_cipher_idx').on(t.cipherUuid)],
)

export const usersOrganizations = sqliteTable(
  'users_organizations',
  {
    uuid: id(),
    // Null while an invited address has no account yet; set when the invitation is accepted.
    userUuid: text('user_uuid').references(() => users.uuid, { onDelete: 'cascade' }),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    email: text('email'),
    // JSON of custom permissions (role 4); null for other roles.
    permissions: text('permissions'),
    accessAll: integer('access_all', { mode: 'boolean' }).notNull().default(false),
    akey: text('akey').notNull(),
    status: integer('status').notNull(),
    atype: integer('atype').notNull(),
    resetPasswordKey: text('reset_password_key'),
    // JSON `{wrappedUserKey1, wrappedUserKey2}` left by a rotation to a V2 user key: the recovery
    // key above still wraps the old key until an administrator re-wraps it (`keys/v2-upgrades`).
    v2UpgradeToken: text('v2_upgrade_token'),
    externalId: text('external_id'),
    accessSecretsManager: integer('access_secrets_manager', { mode: 'boolean' })
      .notNull()
      .default(false),
    // Privileged access management seat (TASKS #231), toggled by `users/enable-pam`.
    accessPam: integer('access_pam', { mode: 'boolean' }).notNull().default(false),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    uniqueIndex('users_organizations_user_org_unique').on(t.userUuid, t.organizationUuid),
    index('users_organizations_org_idx').on(t.organizationUuid),
    index('users_organizations_email_idx').on(t.email),
  ],
)

export const collections = sqliteTable(
  'collections',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    externalId: text('external_id'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('collections_organization_idx').on(t.organizationUuid)],
)

export const ciphersCollections = sqliteTable(
  'ciphers_collections',
  {
    cipherUuid: text('cipher_uuid')
      .notNull()
      .references(() => ciphers.uuid, { onDelete: 'cascade' }),
    collectionUuid: text('collection_uuid')
      .notNull()
      .references(() => collections.uuid, { onDelete: 'cascade' }),
  },
  (t) => [
    primaryKey({ columns: [t.cipherUuid, t.collectionUuid] }),
    index('ciphers_collections_collection_idx').on(t.collectionUuid),
  ],
)

export const usersCollections = sqliteTable(
  'users_collections',
  {
    organizationUserUuid: text('organization_user_uuid')
      .notNull()
      .references(() => usersOrganizations.uuid, { onDelete: 'cascade' }),
    collectionUuid: text('collection_uuid')
      .notNull()
      .references(() => collections.uuid, { onDelete: 'cascade' }),
    readOnly: integer('read_only', { mode: 'boolean' }).notNull().default(false),
    hidePasswords: integer('hide_passwords', { mode: 'boolean' }).notNull().default(false),
    manage: integer('manage', { mode: 'boolean' }).notNull().default(false),
  },
  (t) => [
    primaryKey({ columns: [t.organizationUserUuid, t.collectionUuid] }),
    index('users_collections_collection_idx').on(t.collectionUuid),
  ],
)

export const sends = sqliteTable(
  'sends',
  {
    uuid: id(),
    userUuid: text('user_uuid').references(() => users.uuid, { onDelete: 'cascade' }),
    organizationUuid: text('organization_uuid').references(() => organizations.uuid, {
      onDelete: 'cascade',
    }),
    name: text('name').notNull(),
    notes: text('notes'),
    atype: integer('atype').notNull(),
    data: text('data').notNull(),
    akey: text('akey').notNull(),
    passwordHash: text('password_hash'),
    passwordSalt: text('password_salt'),
    passwordIter: integer('password_iter'),
    maxAccessCount: integer('max_access_count'),
    accessCount: integer('access_count').notNull().default(0),
    disabled: integer('disabled', { mode: 'boolean' }).notNull().default(false),
    hideEmail: integer('hide_email', { mode: 'boolean' }),
    /** Email-protected Sends: the allowed recipients, lowercase and comma separated. */
    emails: text('emails'),
    r2Key: text('r2_key'),
    /** File Sends only: set once the blob is stored. */
    uploadedAt: integer('uploaded_at'),
    uploadStartedAt: integer('upload_started_at'),
    expirationDate: integer('expiration_date'),
    deletionDate: integer('deletion_date').notNull(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    index('sends_user_idx').on(t.userUuid),
    index('sends_organization_idx').on(t.organizationUuid),
    index('sends_deletion_date_idx').on(t.deletionDate),
  ],
)

/** One-time codes mailed to a recipient of an email-protected Send (TASKS #252). */
export const sendEmailCodes = sqliteTable(
  'send_email_codes',
  {
    sendUuid: text('send_uuid')
      .notNull()
      .references(() => sends.uuid, { onDelete: 'cascade' }),
    email: text('email').notNull(),
    /** SHA-256 of the code bound to the Send and address; the code itself is never stored. */
    codeHash: text('code_hash').notNull(),
    expiresAt: integer('expires_at').notNull(),
    sentAt: integer('sent_at').notNull(),
    attempts: integer('attempts').notNull().default(0),
  },
  (t) => [primaryKey({ columns: [t.sendUuid, t.email] })],
)

export const twofactor = sqliteTable(
  'twofactor',
  {
    uuid: id(),
    userUuid: text('user_uuid')
      .notNull()
      .references(() => users.uuid, { onDelete: 'cascade' }),
    atype: integer('atype').notNull(),
    enabled: integer('enabled', { mode: 'boolean' }).notNull().default(true),
    data: text('data').notNull(),
    lastUsed: integer('last_used').notNull().default(0),
  },
  (t) => [uniqueIndex('twofactor_user_type_unique').on(t.userUuid, t.atype)],
)

/**
 * Organisation level second factor providers (Duo, type 6). `data` is JSON. As in the official
 * clients this is one more selectable provider (type 6) for confirmed members of the
 * organisation, not a mandatory extra step; the clients list it first (TASKS #124).
 */
export const organizationTwofactor = sqliteTable(
  'organization_twofactor',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    atype: integer('atype').notNull(),
    enabled: integer('enabled', { mode: 'boolean' }).notNull().default(true),
    data: text('data').notNull(),
  },
  (t) => [uniqueIndex('organization_twofactor_org_type_unique').on(t.organizationUuid, t.atype)],
)

/**
 * Passkeys used to log in without a password (TASKS #125). `encrypted*` hold the PRF wrapped
 * keyset (the user key sealed to a key pair whose private half is wrapped by the PRF output);
 * all three are null while the credential has no keyset.
 */
export const webauthnCredentials = sqliteTable(
  'webauthn_credentials',
  {
    uuid: id(),
    userUuid: text('user_uuid')
      .notNull()
      .references(() => users.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    credentialId: text('credential_id').notNull(),
    alg: integer('alg').notNull(),
    jwk: text('jwk').notNull(),
    signCount: integer('sign_count').notNull().default(0),
    transports: text('transports').notNull().default('[]'),
    supportsPrf: integer('supports_prf', { mode: 'boolean' }).notNull().default(false),
    encryptedUserKey: text('encrypted_user_key'),
    encryptedPublicKey: text('encrypted_public_key'),
    encryptedPrivateKey: text('encrypted_private_key'),
    /** Newest accepted challenge time, so a login or update challenge works only once. */
    lastChallengeAt: integer('last_challenge_at').notNull().default(0),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    uniqueIndex('webauthn_credentials_credential_id_unique').on(t.credentialId),
    index('webauthn_credentials_user_idx').on(t.userUuid),
  ],
)

export const events = sqliteTable(
  'events',
  {
    uuid: id(),
    eventType: integer('event_type').notNull(),
    userUuid: text('user_uuid'),
    organizationUuid: text('organization_uuid'),
    cipherUuid: text('cipher_uuid'),
    collectionUuid: text('collection_uuid'),
    groupUuid: text('group_uuid'),
    policyUuid: text('policy_uuid'),
    organizationUserUuid: text('organization_user_uuid'),
    actingUserUuid: text('acting_user_uuid'),
    secretUuid: text('secret_uuid'),
    projectUuid: text('project_uuid'),
    serviceAccountUuid: text('service_account_uuid'),
    grantedServiceAccountUuid: text('granted_service_account_uuid'),
    /** The Send an event about a Send (2500 to 2511) concerns. */
    sendUuid: text('send_uuid'),
    /** Non-member actor (TASKS #270): 1 SCIM, 2 domain verification, 3 Public API. */
    systemUser: integer('system_user'),
    deviceType: integer('device_type'),
    ipAddress: text('ip_address'),
    eventDate: integer('event_date').notNull(),
  },
  (t) => [
    index('events_organization_idx').on(t.organizationUuid),
    index('events_org_date_idx').on(t.organizationUuid, t.eventDate),
    index('events_user_idx').on(t.userUuid),
    index('events_date_idx').on(t.eventDate),
    index('events_send_idx').on(t.sendUuid),
  ],
)

export const policies = sqliteTable(
  'policies',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    atype: integer('atype').notNull(),
    enabled: integer('enabled', { mode: 'boolean' }).notNull().default(false),
    // JSON object with the policy settings, or null.
    data: text('data'),
    updatedAt: updatedAt(),
  },
  (t) => [uniqueIndex('policies_org_type_unique').on(t.organizationUuid, t.atype)],
)

export const groups = sqliteTable(
  'groups',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    accessAll: integer('access_all', { mode: 'boolean' }).notNull().default(false),
    externalId: text('external_id'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('groups_organization_idx').on(t.organizationUuid)],
)

export const groupsUsers = sqliteTable(
  'groups_users',
  {
    groupUuid: text('group_uuid')
      .notNull()
      .references(() => groups.uuid, { onDelete: 'cascade' }),
    organizationUserUuid: text('organization_user_uuid')
      .notNull()
      .references(() => usersOrganizations.uuid, { onDelete: 'cascade' }),
  },
  (t) => [
    primaryKey({ columns: [t.groupUuid, t.organizationUserUuid] }),
    index('groups_users_member_idx').on(t.organizationUserUuid),
  ],
)

export const collectionsGroups = sqliteTable(
  'collections_groups',
  {
    collectionUuid: text('collection_uuid')
      .notNull()
      .references(() => collections.uuid, { onDelete: 'cascade' }),
    groupUuid: text('group_uuid')
      .notNull()
      .references(() => groups.uuid, { onDelete: 'cascade' }),
    readOnly: integer('read_only', { mode: 'boolean' }).notNull().default(false),
    hidePasswords: integer('hide_passwords', { mode: 'boolean' }).notNull().default(false),
    manage: integer('manage', { mode: 'boolean' }).notNull().default(false),
  },
  (t) => [
    primaryKey({ columns: [t.collectionUuid, t.groupUuid] }),
    index('collections_groups_group_idx').on(t.groupUuid),
  ],
)

/** Emergency access grants. `status`: 0 invited, 1 accepted, 2 confirmed, 3 initiated, 4 approved. */
export const emergencyAccess = sqliteTable(
  'emergency_access',
  {
    uuid: id(),
    grantorUuid: text('grantor_uuid')
      .notNull()
      .references(() => users.uuid, { onDelete: 'cascade' }),
    granteeUuid: text('grantee_uuid').references(() => users.uuid, { onDelete: 'cascade' }),
    email: text('email').notNull(),
    // The grantor's user key encrypted to the grantee's public key (set on confirm).
    keyEncrypted: text('key_encrypted'),
    atype: integer('atype').notNull(),
    status: integer('status').notNull(),
    waitTimeDays: integer('wait_time_days').notNull(),
    recoveryInitiatedAt: integer('recovery_initiated_at'),
    /** Set when the grantee was told that the wait time elapsed (scheduled sweep). */
    recoveryNotifiedAt: integer('recovery_notified_at'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    index('emergency_access_grantor_idx').on(t.grantorUuid),
    index('emergency_access_grantee_idx').on(t.granteeUuid),
  ],
)

// ---------------------------------------------------------------------------
// Admin UI and invites (TASKS #140). Kept in one block at the end of the file.
// ---------------------------------------------------------------------------

/** Fixed-window counters for the D1 rate limit fallback (src/ratelimit.ts, src/admin/security.ts). */
export const adminRateLimits = sqliteTable(
  'admin_rate_limits',
  {
    key: text('key').notNull(),
    windowStart: integer('window_start').notNull(),
    count: integer('count').notNull().default(0),
  },
  (t) => [primaryKey({ columns: [t.key, t.windowStart] })],
)

/**
 * Organisation invite links (TASKS #231). `invite` is opaque client-made key material (JSON) the
 * server stores and returns; `code` is the public identifier in the join URL.
 */
export const orgInviteLinks = sqliteTable('org_invite_links', {
  uuid: id(),
  organizationUuid: text('organization_uuid')
    .notNull()
    .unique()
    .references(() => organizations.uuid, { onDelete: 'cascade' }),
  joinCode: text('code').notNull().unique(),
  allowedDomains: text('allowed_domains').notNull(),
  invite: text('invite'),
  supportsConfirmation: integer('supports_confirmation', { mode: 'boolean' })
    .notNull()
    .default(false),
  createdAt: createdAt(),
  updatedAt: updatedAt(),
})

/** Email invitations created by an admin. Registration gating (TASKS #22) consumes these. */
export const invitations = sqliteTable(
  'invitations',
  {
    uuid: id(),
    email: text('email').notNull(),
    invitedBy: text('invited_by').notNull(),
    createdAt: createdAt(),
    /** SHA-256 of the invite code shown to the admin when mail is off (TASKS #350). */
    tokenHash: text('token_hash'),
    tokenExpiresAt: integer('token_expires_at'),
  },
  (t) => [uniqueIndex('invitations_email_unique').on(t.email)],
)

/**
 * Consumed first-admin setup secrets (TASKS #350). Keyed by the SHA-256 of `ADMIN_SETUP_TOKEN`, so
 * the same secret can never create a second admin and rotating the secret re-arms recovery.
 */
export const adminSetupUses = sqliteTable('admin_setup_uses', {
  tokenHash: text('token_hash').primaryKey(),
  userUuid: text('user_uuid').notNull(),
  usedAt: integer('used_at').notNull(),
})

// ----- Secrets Manager (TASKS #220). Names, keys, values and notes are EncStrings; the server
// never sees plaintext. -----

export const smProjects = sqliteTable(
  'sm_projects',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('sm_projects_organization_idx').on(t.organizationUuid)],
)

export const smSecrets = sqliteTable(
  'sm_secrets',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    key: text('key').notNull(),
    value: text('value').notNull(),
    note: text('note').notNull(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
    /** Set when the secret is in the trash (soft deleted); trashed secrets are hidden from reads. */
    deletedAt: integer('deleted_at'),
    /** Server-visible custody flag: true when secret is strictly proxy-only (never readable with ordinary leases). */
    proxyOnly: integer('proxy_only', { mode: 'boolean' }).notNull().default(false),
  },
  (t) => [index('sm_secrets_org_deleted_idx').on(t.organizationUuid, t.deletedAt)],
)

export const smSecretsProjects = sqliteTable(
  'sm_secrets_projects',
  {
    secretUuid: text('secret_uuid')
      .notNull()
      .references(() => smSecrets.uuid, { onDelete: 'cascade' }),
    projectUuid: text('project_uuid')
      .notNull()
      .references(() => smProjects.uuid, { onDelete: 'cascade' }),
  },
  (t) => [
    primaryKey({ columns: [t.secretUuid, t.projectUuid] }),
    index('sm_secrets_projects_project_idx').on(t.projectUuid),
  ],
)

/**
 * Earlier values of a secret (TASKS #224). A row keeps the EncString value that a change replaced;
 * `versionDate` is when it was replaced. Editors are kept as references and read live.
 */
export const smSecretVersions = sqliteTable(
  'sm_secret_versions',
  {
    uuid: id(),
    secretUuid: text('secret_uuid')
      .notNull()
      .references(() => smSecrets.uuid, { onDelete: 'cascade' }),
    value: text('value').notNull(),
    versionDate: integer('version_date').notNull(),
    editorServiceAccountUuid: text('editor_service_account_uuid').references(
      () => smServiceAccounts.uuid,
      { onDelete: 'set null' },
    ),
    editorOrganizationUserUuid: text('editor_organization_user_uuid').references(
      () => usersOrganizations.uuid,
      { onDelete: 'set null' },
    ),
  },
  (t) => [
    index('sm_secret_versions_secret_idx').on(t.secretUuid, t.versionDate),
    index('sm_secret_versions_editor_org_user_idx').on(t.editorOrganizationUserUuid),
    index('sm_secret_versions_editor_sa_idx').on(t.editorServiceAccountUuid),
  ],
)

/** Machine accounts (`service-accounts` on the wire). */
export const smServiceAccounts = sqliteTable(
  'sm_service_accounts',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('sm_service_accounts_organization_idx').on(t.organizationUuid)],
)

/**
 * Machine account access tokens. Only a SHA-256 of the client secret is kept. `encryptedPayload`
 * (the organisation key under the token's own key) and `key` are opaque client data.
 */
export const smAccessTokens = sqliteTable(
  'sm_access_tokens',
  {
    uuid: id(),
    serviceAccountUuid: text('service_account_uuid')
      .notNull()
      .references(() => smServiceAccounts.uuid, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    clientSecretHash: text('client_secret_hash').notNull(),
    encryptedPayload: text('encrypted_payload').notNull(),
    key: text('key').notNull(),
    expiresAt: integer('expires_at'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('sm_access_tokens_service_account_idx').on(t.serviceAccountUuid)],
)

/**
 * Access policies. Exactly one grantee column (member, group or machine account) and exactly one
 * granted column (project, secret or machine account) is set per row.
 */
export const smAccessPolicies = sqliteTable(
  'sm_access_policies',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    organizationUserUuid: text('organization_user_uuid').references(() => usersOrganizations.uuid, {
      onDelete: 'cascade',
    }),
    groupUuid: text('group_uuid').references(() => groups.uuid, { onDelete: 'cascade' }),
    serviceAccountUuid: text('service_account_uuid').references(() => smServiceAccounts.uuid, {
      onDelete: 'cascade',
    }),
    grantedProjectUuid: text('granted_project_uuid').references(() => smProjects.uuid, {
      onDelete: 'cascade',
    }),
    grantedSecretUuid: text('granted_secret_uuid').references(() => smSecrets.uuid, {
      onDelete: 'cascade',
    }),
    grantedServiceAccountUuid: text('granted_service_account_uuid').references(
      () => smServiceAccounts.uuid,
      { onDelete: 'cascade' },
    ),
    read: integer('read', { mode: 'boolean' }).notNull().default(false),
    write: integer('write', { mode: 'boolean' }).notNull().default(false),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    index('sm_access_policies_organization_idx').on(t.organizationUuid),
    index('sm_access_policies_org_user_idx').on(t.organizationUserUuid),
    index('sm_access_policies_group_idx').on(t.groupUuid),
    index('sm_access_policies_project_idx').on(t.grantedProjectUuid),
    index('sm_access_policies_secret_idx').on(t.grantedSecretUuid),
    index('sm_access_policies_granted_sa_idx').on(t.grantedServiceAccountUuid),
    // Cover the machine grant lookup. The leading column still serves FK cascades.
    index('sm_access_policies_sa_grants_idx').on(
      t.serviceAccountUuid,
      t.organizationUuid,
      t.grantedProjectUuid,
      t.grantedSecretUuid,
      t.grantedServiceAccountUuid,
      t.read,
      t.write,
    ),
  ],
)

// ----- Organisation API keys, SCIM and event integrations (TASKS #270 to #276). Secrets are
// sealed with the instance key (src/orgs/sealed.ts); the server needs them back in clear to show
// the key again or to sign deliveries, so they are encrypted rather than hashed. -----

/** Organisation API keys. `atype`: 0 Public API (Default), 2 SCIM. */
export const organizationApiKeys = sqliteTable(
  'organization_api_keys',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    atype: integer('atype').notNull(),
    sealedKey: text('sealed_key').notNull(),
    revisionDate: integer('revision_date').notNull(),
  },
  (t) => [uniqueIndex('organization_api_keys_org_type_unique').on(t.organizationUuid, t.atype)],
)

/** SCIM provisioning switch per organisation. `provider` is informational (0 default, 1 Entra ID, 2 Okta, ...). */
export const organizationScim = sqliteTable('organization_scim', {
  organizationUuid: text('organization_uuid')
    .primaryKey()
    .references(() => organizations.uuid, { onDelete: 'cascade' }),
  enabled: integer('enabled', { mode: 'boolean' }).notNull().default(false),
  provider: integer('provider'),
  updatedAt: updatedAt(),
})

/**
 * Event integrations (webhook, Splunk HEC, Datadog, Microsoft Sentinel). `config` is the public
 * JSON settings; `sealedSecrets` holds the tokens. `cursor` is the `rowid` of the last event
 * delivered, so delivery follows insertion order even when a client reports an older date.
 */
export const orgIntegrations = sqliteTable(
  'org_integrations',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    atype: text('atype').notNull(),
    name: text('name').notNull(),
    enabled: integer('enabled', { mode: 'boolean' }).notNull().default(true),
    config: text('config').notNull(),
    sealedSecrets: text('sealed_secrets').notNull(),
    /** JSON array of event types to send, or null for every type. */
    eventTypes: text('event_types'),
    cursor: integer('cursor').notNull().default(0),
    failureCount: integer('failure_count').notNull().default(0),
    nextAttemptAt: integer('next_attempt_at').notNull().default(0),
    lastError: text('last_error'),
    lastSuccessAt: integer('last_success_at'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('org_integrations_organization_idx').on(t.organizationUuid)],
)

/**
 * Per-event settings of an event integration as the client integrations API sees them (TASKS
 * #332): an event type (null for every type), filters, a template and a configuration whose
 * secret fields are sealed. The owning integration delivers the union of the event types.
 */
export const orgIntegrationConfigurations = sqliteTable(
  'org_integration_configurations',
  {
    uuid: id(),
    integrationUuid: text('integration_uuid')
      .notNull()
      .references(() => orgIntegrations.uuid, { onDelete: 'cascade' }),
    eventType: integer('event_type'),
    filters: text('filters'),
    template: text('template'),
    /** Configuration JSON without secret fields. */
    config: text('config'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('org_integration_configurations_integration_idx').on(t.integrationUuid)],
)

// ----- Notification centre and security tasks (TASKS #231) -----

/**
 * End user notifications. `userUuid` targets one user; otherwise `organizationUuid` targets the
 * confirmed members of that organisation, and with both null the notification is global.
 */
export const notifications = sqliteTable(
  'notifications',
  {
    uuid: id(),
    userUuid: text('user_uuid').references(() => users.uuid, { onDelete: 'cascade' }),
    organizationUuid: text('organization_uuid').references(() => organizations.uuid, {
      onDelete: 'cascade',
    }),
    taskUuid: text('task_uuid').references(() => securityTasks.uuid, { onDelete: 'cascade' }),
    priority: integer('priority').notNull().default(0),
    title: text('title'),
    body: text('body'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    index('notifications_user_idx').on(t.userUuid),
    index('notifications_organization_idx').on(t.organizationUuid),
    index('notifications_task_idx').on(t.taskUuid),
  ],
)

/** Per user read and deleted state of a notification. */
export const notificationStatus = sqliteTable(
  'notification_status',
  {
    notificationUuid: text('notification_uuid')
      .notNull()
      .references(() => notifications.uuid, { onDelete: 'cascade' }),
    userUuid: text('user_uuid')
      .notNull()
      .references(() => users.uuid, { onDelete: 'cascade' }),
    readAt: integer('read_at'),
    deletedAt: integer('deleted_at'),
  },
  (t) => [
    primaryKey({ columns: [t.notificationUuid, t.userUuid] }),
    index('notification_status_user_idx').on(t.userUuid),
  ],
)

/** Security tasks raised by organisation admins, such as changing an at-risk password. */
export const securityTasks = sqliteTable(
  'security_tasks',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    cipherUuid: text('cipher_uuid').references(() => ciphers.uuid, { onDelete: 'cascade' }),
    type: integer('type').notNull().default(0),
    status: integer('status').notNull().default(0),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [
    index('security_tasks_organization_idx').on(t.organizationUuid),
    index('security_tasks_cipher_idx').on(t.cipherUuid),
  ],
)

// ----- Access Intelligence reports (TASKS #435) -----

/**
 * One Access Intelligence (risk insights) report of an organisation. Summary and application data
 * are small encrypted strings kept in the row; the large report blob lives in R2 under `blob_key`:
 * either the inline `reportData` of the original flow, or the uploaded file of the file flow
 * (`file_id` set, `file_validated` once the upload matched its declared size).
 */
export const organizationReports = sqliteTable(
  'organization_reports',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    contentEncryptionKey: text('content_encryption_key'),
    summaryData: text('summary_data'),
    applicationData: text('application_data'),
    /** JSON of the report metrics (counts of applications, members and passwords). */
    metrics: text('metrics'),
    blobKey: text('blob_key'),
    fileId: text('file_id'),
    fileName: text('file_name'),
    fileSize: integer('file_size'),
    fileValidated: integer('file_validated', { mode: 'boolean' }).notNull().default(false),
    uploadStartedAt: integer('upload_started_at'),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('organization_reports_org_created_idx').on(t.organizationUuid, t.createdAt)],
)

/** Applications (web addresses) an organisation marked as critical in the password health report. */
export const passwordHealthReportApplications = sqliteTable(
  'password_health_report_applications',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    uri: text('uri').notNull(),
    createdAt: createdAt(),
    updatedAt: updatedAt(),
  },
  (t) => [index('password_health_report_applications_org_idx').on(t.organizationUuid)],
)

// ----- Single sign-on, trusted devices and claimed domains (TASKS #280 to #289) -----

/** One SSO configuration per organisation. `data` is the client's `SsoConfigApi` JSON. */
export const ssoConfigs = sqliteTable('sso_configs', {
  organizationUuid: text('organization_uuid')
    .primaryKey()
    .references(() => organizations.uuid, { onDelete: 'cascade' }),
  enabled: integer('enabled', { mode: 'boolean' }).notNull().default(false),
  data: text('data').notNull(),
  // SAML service provider signing key (PKCS#8, base64) and its self-signed certificate (DER,
  // base64), created on first use. Published in the SP metadata; signs AuthnRequests.
  spPrivateKey: text('sp_private_key'),
  spCertificate: text('sp_certificate'),
  createdAt: createdAt(),
  updatedAt: updatedAt(),
})

/** Links an identity provider subject to a Cloudwarden account, per organisation. */
export const ssoUsers = sqliteTable(
  'sso_users',
  {
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    userUuid: text('user_uuid')
      .notNull()
      .references(() => users.uuid, { onDelete: 'cascade' }),
    externalId: text('external_id').notNull(),
    createdAt: createdAt(),
  },
  (t) => [
    primaryKey({ columns: [t.organizationUuid, t.externalId] }),
    uniqueIndex('sso_users_org_user_unique').on(t.organizationUuid, t.userUuid),
    index('sso_users_user_idx').on(t.userUuid),
  ],
)

/**
 * An SSO login in progress, from `/identity/connect/authorize` to the identity provider's
 * callback. The browser holds a cookie whose hash is `bindingHash`, so a callback only completes
 * in the browser that started the flow. Single use (`consumedAt`).
 */
export const ssoFlows = sqliteTable(
  'sso_flows',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    clientId: text('client_id').notNull(),
    redirectUri: text('redirect_uri').notNull(),
    codeChallenge: text('code_challenge').notNull(),
    clientState: text('client_state').notNull(),
    bindingHash: text('binding_hash').notNull(),
    // OIDC: nonce and PKCE verifier towards the identity provider. SAML: the AuthnRequest ID.
    nonce: text('nonce'),
    idpCodeVerifier: text('idp_code_verifier'),
    samlRequestId: text('saml_request_id'),
    // Set when an signed-in user links their account (`user_identifier`).
    linkUserUuid: text('link_user_uuid'),
    consumedAt: integer('consumed_at'),
    createdAt: createdAt(),
  },
  (t) => [
    index('sso_flows_created_idx').on(t.createdAt),
    index('sso_flows_org_idx').on(t.organizationUuid),
  ],
)

/** Authorization codes issued to the client after SSO, redeemed once at the token endpoint. */
export const ssoCodes = sqliteTable(
  'sso_codes',
  {
    // SHA-256 (base64url) of the code.
    codeHash: text('code_hash').primaryKey(),
    userUuid: text('user_uuid')
      .notNull()
      .references(() => users.uuid, { onDelete: 'cascade' }),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    clientId: text('client_id').notNull(),
    redirectUri: text('redirect_uri').notNull(),
    codeChallenge: text('code_challenge').notNull(),
    usedAt: integer('used_at'),
    createdAt: createdAt(),
  },
  (t) => [
    index('sso_codes_created_idx').on(t.createdAt),
    index('sso_codes_org_idx').on(t.organizationUuid),
    index('sso_codes_user_idx').on(t.userUuid),
  ],
)

/** SAML assertion IDs already accepted, kept until the assertion would have expired anyway. */
export const ssoReplay = sqliteTable(
  'sso_replay',
  {
    key: text('key').primaryKey(),
    expiresAt: integer('expires_at').notNull(),
  },
  (t) => [index('sso_replay_expires_idx').on(t.expiresAt)],
)

/** Domains an organisation claims, proven by a DNS TXT record (TASKS #286). */
export const organizationDomains = sqliteTable(
  'organization_domains',
  {
    uuid: id(),
    organizationUuid: text('organization_uuid')
      .notNull()
      .references(() => organizations.uuid, { onDelete: 'cascade' }),
    domainName: text('domain_name').notNull(),
    txt: text('txt').notNull(),
    verifiedAt: integer('verified_at'),
    lastCheckedAt: integer('last_checked_at'),
    nextRunAt: integer('next_run_at').notNull(),
    jobRunCount: integer('job_run_count').notNull().default(0),
    createdAt: createdAt(),
  },
  (t) => [
    uniqueIndex('organization_domains_org_domain_unique').on(t.organizationUuid, t.domainName),
    index('organization_domains_domain_idx').on(t.domainName),
    index('organization_domains_next_run_idx').on(t.nextRunAt),
  ],
)

/**
 * Instance wide settings managed by an instance admin (TASKS #277). One row per setting `key`;
 * `config` is non secret JSON and `sealed_secrets` holds secrets sealed under DATA_ENCRYPTION_KEY.
 */
export const instanceSettings = sqliteTable('instance_settings', {
  key: text('key').primaryKey(),
  config: text('config').notNull(),
  sealedSecrets: text('sealed_secrets'),
  updatedAt: updatedAt(),
  updatedBy: text('updated_by'),
})

// Federated organisations (TASKS #300); the tables live with the feature.
export * from '../federation/schema'
// GitHub Actions secret and variable sync (mo-5pc8yw).
export * from '../github-sync/schema'
// Privileged access management (docs/privileged-access.md).
export * from '../pam/schema'

// Doppler inbound sync for Secrets Manager (mo-fd4hu9).
export * from '../sm/doppler-schema'
// Project-scoped secret namespaces and standing RBAC (mo-955iys).
export * from '../sm/project-namespace-schema'
