export type UserRole = 'admin' | 'member';
export type AuthSource = 'local' | 'oidc';

export interface UserRecord {
  id: string;
  username: string;
  email: string;
  displayName: string;
  role: UserRole;
  authSource: AuthSource;
  ssoSubject?: string;
  active: boolean;
  canShare: boolean;
  passwordHash: string | null;
  webdavTokenHash: string;
  webdavTokenEnc: string;
  kdbxPasswordEnc: string;
  kdbxPasswordRotatedAt: string;
  webdavTokenRotatedAt: string;
  groupIds: string[];
  vaultSizeBytes: number;
  vaultEtag: string;
  vaultUpdatedAt: string;
  lastWebDavSyncAt: string | null;
  createdAt: string;
}

export interface PublicUser {
  id: string;
  username: string;
  email: string;
  displayName: string;
  role: UserRole;
  authSource: AuthSource;
  active: boolean;
  canShare: boolean;
  effectiveCanShare: boolean;
  groupIds: string[];
  vaultSizeBytes: number;
  vaultEtag: string;
  vaultUpdatedAt: string;
  lastWebDavSyncAt: string | null;
  kdbxPasswordRotatedAt: string;
  createdAt: string;
}

export interface GroupRecord {
  id: string;
  name: string;
  description: string;
  ssoGroupClaimValue: string;
  canShare: boolean;
  createdAt: string;
}

export interface PublicGroup {
  id: string;
  name: string;
  description: string;
  ssoGroupClaimValue: string;
  canShare: boolean;
  memberIds: string[];
  createdAt: string;
}

export type OidcClientSecretSource = 'env' | 'database' | 'none';

export interface SsoConfig {
  enabled: boolean;
  protocol: 'oidc';
  providerName: string;
  issuerUrl: string;
  clientId: string;
  scopes: string;
  groupClaim: string;
  adminGroupValue: string;
  autoProvisionUsers: boolean;
  allowLocalFallback: boolean;
  updatedAt: string;
  /** AES-256-GCM encrypted OIDC client secret stored at rest; stripped before API responses */
  oidcClientSecretEnc?: string;
}

export type SsoConfigUpdatePatch = Partial<Omit<SsoConfig, 'oidcClientSecretEnc' | 'updatedAt'>> & {
  oidcClientSecret?: string;
  clearOidcClientSecret?: boolean;
};

export interface VaultPolicyConfig {
  kdfProfile: 'standard' | 'balanced' | 'high';
  cipher: 'aes256' | 'chacha20';
  autoPasswordLength: 24 | 32 | 40;
  webdavEnabled: boolean;
  webdavRequireAppToken: boolean;
  /** Web session lifetime in minutes (15..43200, default 480 = 8 hours) */
  sessionTimeoutMinutes: number;
  /** Automatically extend active web sessions on user activity */
  slidingSessionRenewal: boolean;
}

export interface VaultFolderDto {
  id: string;
  parentId: string | null;
  name: string;
  path: string;
  depth: number;
  entryCount: number;
  totalEntryCount: number;
  childFolderCount: number;
  isRoot: boolean;
}

export interface VaultCustomField {
  key: string;
  value: string;
  protected: boolean;
}

export interface VaultAttachmentDto {
  name: string;
  sizeBytes: number;
  isProtected: boolean;
  isSshPrivateKey: boolean;
  isSshPublicKey: boolean;
  isKeeAgentSettings: boolean;
  textPreview?: string;
}

export interface VaultSshKeyDto {
  enabled: boolean;
  attachmentName: string;
  publicKey: string;
  fingerprint: string;
  addAtOpen: boolean;
  removeAtClose: boolean;
  confirmUse: boolean;
  privateKeyPreview?: string;
}

export interface VaultPasskeyDto {
  enabled: boolean;
  relyingParty: string;
  username: string;
  credentialId: string;
  userHandle: string;
  privateKeyPem: string;
  origin?: string;
  backupEligible: boolean;
  backupState: boolean;
}

export interface VaultAutoTypeItem {
  window: string;
  keystrokeSequence: string;
}

export interface VaultAutoTypeDto {
  enabled: boolean;
  defaultSequence: string;
  items: VaultAutoTypeItem[];
}

export interface VaultHistoryItemDto {
  index: number;
  modifiedAt: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  totpSecret: string;
  tags: string[];
  customFields: VaultCustomField[];
  attachmentNames: string[];
  expires: boolean;
  expiryTime: string | null;
}

export interface VaultEntryDto {
  id: string;
  folderId: string;
  folderName: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  totpSecret: string;
  tags: string[];
  customFields: VaultCustomField[];
  attachments: VaultAttachmentDto[];
  sshKey: VaultSshKeyDto | null;
  passkey: VaultPasskeyDto | null;
  expires: boolean;
  expiryTime: string | null;
  autoType: VaultAutoTypeDto;
  overrideUrl: string;
  historyCount: number;
  history: VaultHistoryItemDto[];
  customDataCount: number;
  isFavorite: boolean;
  createdAt: string;
  updatedAt: string;
  deletedAt?: string;
}

export interface VaultRecycleBinFolderDto {
  id: string;
  name: string;
  entryCount: number;
  deletedAt: string;
}

export interface VaultRecycleBinDto {
  enabled: boolean;
  folderId: string | null;
  entries: VaultEntryDto[];
  folders: VaultRecycleBinFolderDto[];
  itemCount: number;
}

export interface VaultHeaderInfo {
  formatVersion: string;
  kdf: string;
  cipher: string;
  compression: string;
  fileSizeBytes: number;
  etag: string;
  modifiedAt: string;
  entryCount: number;
  folderCount: number;
}

export interface VaultPayload {
  meta: VaultHeaderInfo;
  folders: VaultFolderDto[];
  entries: VaultEntryDto[];
  recycleBin: VaultRecycleBinDto;
}

export interface SessionRecord {
  token: string;
  userId: string;
  createdAt: number;
  expiresAt: number;
  lastActivityAt: number;
  authMethod: 'local' | 'sso';
}

export interface PersistedSessionRecord {
  tokenHash: string;
  userId: string;
  createdAt: number;
  expiresAt: number;
  lastActivityAt: number;
  authMethod: 'local' | 'sso';
}

export interface WebDavLockRecord {
  token: string;
  username: string;
  owner: string;
  expiresAt: number;
}

export type DatabaseEngine = 'sqlite' | 'mariadb';

export interface MariaDbConfigInput {
  host: string;
  port: number;
  user: string;
  password: string;
  database: string;
  ssl: boolean;
}

export interface DatabaseMigrationLogEntry {
  id: string;
  sourceEngine: DatabaseEngine;
  targetEngine: DatabaseEngine;
  usersMigrated: number;
  groupsMigrated: number;
  membershipsMigrated: number;
  settingsMigrated: number;
  status: 'completed' | 'failed';
  summary: string;
  migratedAt: string;
}

export interface DatabaseStatusDto {
  activeEngine: DatabaseEngine;
  configuredViaEnv: boolean;
  statelessMode: boolean;
  syncTargetEngine: DatabaseEngine;
  syncTargetConfigured: boolean;
  syncTargetLabel: string;
  sqlitePath: string;
  sqliteFileSizeBytes: number;
  sqliteJournalMode: string;
  mariadbConfigured: boolean;
  mariadbHost: string;
  mariadbPort: number;
  mariadbDatabase: string;
  mariadbUser: string;
  mariadbSsl: boolean;
  mariadbHasPassword: boolean;
  serverVersion: string;
  schemaVersion: number;
  tableCounts: {
    users: number;
    groups: number;
    memberships: number;
    settings: number;
    shares: number;
  };
  migrations: DatabaseMigrationLogEntry[];
}

export type StorageBackendType = 'local' | 's3' | 'webdav';
export type StorageSecretSource = 'env' | 'database' | 'none';
export type S3SecretSource = StorageSecretSource;

export interface S3ConfigInput {
  endpoint: string;
  region: string;
  bucket: string;
  prefix: string;
  accessKeyId: string;
  secretAccessKey: string;
  forcePathStyle: boolean;
  encryptObjects: boolean;
  obfuscateKeys: boolean;
}

export interface WebDavStorageConfigInput {
  url: string;
  username: string;
  password: string;
  prefix: string;
  encryptObjects: boolean;
  obfuscateKeys: boolean;
}

export interface PersistedStorageConfig {
  activeBackend: StorageBackendType;
  s3?: {
    endpoint: string;
    region: string;
    bucket: string;
    prefix: string;
    accessKeyId: string;
    secretAccessKeyEnc?: string;
    forcePathStyle: boolean;
    encryptObjects?: boolean;
    obfuscateKeys?: boolean;
  };
  webdav?: {
    url: string;
    username: string;
    passwordEnc?: string;
    prefix: string;
    encryptObjects?: boolean;
    obfuscateKeys?: boolean;
  };
  updatedAt: string;
}

export interface StorageMigrationLogEntry {
  id: string;
  sourceBackend: StorageBackendType;
  targetBackend: StorageBackendType;
  vaultsMigrated: number;
  bytesTransferred: number;
  verifiedCount: number;
  status: 'completed' | 'failed';
  summary: string;
  migratedAt: string;
}

export interface StorageStatusDto {
  activeBackend: StorageBackendType;
  dbEngine: DatabaseEngine;
  statelessMode: boolean;
  localVaultsDir: string;
  localObjectCount: number;
  localTotalBytes: number;
  activeObjectCount: number;
  activeTotalBytes: number;
  s3Configured: boolean;
  s3Endpoint: string;
  s3Region: string;
  s3Bucket: string;
  s3Prefix: string;
  s3AccessKeyId: string;
  s3ForcePathStyle: boolean;
  s3EncryptObjects: boolean;
  s3ObfuscateKeys: boolean;
  s3SecretConfigured: boolean;
  s3SecretSource: StorageSecretSource;
  s3SecretStoredInDb: boolean;
  s3SecretDecryptable: boolean;
  webdavConfigured: boolean;
  webdavUrl: string;
  webdavUsername: string;
  webdavPrefix: string;
  webdavEncryptObjects: boolean;
  webdavObfuscateKeys: boolean;
  webdavPasswordConfigured: boolean;
  webdavPasswordSource: StorageSecretSource;
  webdavPasswordStoredInDb: boolean;
  webdavPasswordDecryptable: boolean;
  persistenceConfigured: boolean;
  s3FallbackWarning: string | null;
  migrations: StorageMigrationLogEntry[];
}

export interface StorageTestResult {
  ok: boolean;
  backend: StorageBackendType;
  endpointLabel: string;
  latencyMs: number;
  writeVerified: boolean;
  objectCount: number;
}

export interface StorageMigrationReport {
  id: string;
  sourceBackend: StorageBackendType;
  targetBackend: StorageBackendType;
  vaultsMigrated: number;
  vaultsSkipped: number;
  bytesTransferred: number;
  verified: boolean;
  switchedActive: boolean;
  deletedSource: boolean;
  durationMs: number;
  migratedAt: string;
}

export type ShareItemType = 'entry' | 'folder';
export type ShareTargetType = 'user' | 'group';

export interface ShareFieldOptions {
  includeNotes: boolean;
  includeTotp: boolean;
  includeCustomFields: boolean;
  selectedCustomFieldKeys?: string[];
  includeAttachments: boolean;
  selectedAttachmentNames?: string[];
  includeSshKey: boolean;
  includePasskey: boolean;
  includeMeta: boolean;
}

export const DEFAULT_SHARE_FIELDS: ShareFieldOptions = {
  includeNotes: false,
  includeTotp: false,
  includeCustomFields: false,
  includeAttachments: false,
  includeSshKey: false,
  includePasskey: false,
  includeMeta: false,
};

export function normalizeShareFieldOptions(raw?: unknown): ShareFieldOptions {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_SHARE_FIELDS };
  }
  const obj = raw as Record<string, unknown>;
  const includeCustomFields = Boolean(obj.includeCustomFields);
  const includeAttachments = Boolean(obj.includeAttachments);

  const selectedCustomFieldKeys =
    includeCustomFields && Array.isArray(obj.selectedCustomFieldKeys)
      ? Array.from(
          new Set(
            obj.selectedCustomFieldKeys
              .map((k) => String(k || '').trim())
              .filter((k) => k.length > 0 && k.length <= 128)
          )
        )
      : undefined;

  const selectedAttachmentNames =
    includeAttachments && Array.isArray(obj.selectedAttachmentNames)
      ? Array.from(
          new Set(
            obj.selectedAttachmentNames
              .map((n) => String(n || '').trim())
              .filter((n) => n.length > 0 && n.length <= 160)
          )
        )
      : undefined;

  return {
    includeNotes: Boolean(obj.includeNotes),
    includeTotp: Boolean(obj.includeTotp),
    includeCustomFields,
    ...(selectedCustomFieldKeys !== undefined ? { selectedCustomFieldKeys } : {}),
    includeAttachments,
    ...(selectedAttachmentNames !== undefined ? { selectedAttachmentNames } : {}),
    includeSshKey: Boolean(obj.includeSshKey),
    includePasskey: Boolean(obj.includePasskey),
    includeMeta: Boolean(obj.includeMeta),
  };
}

export interface VaultShareRecord {
  id: string;
  ownerUserId: string;
  itemType: ShareItemType;
  sourceItemId: string;
  sourceLabel: string;
  targetType: ShareTargetType;
  targetId: string;
  note: string;
  sharedFields: ShareFieldOptions;
  createdAt: string;
}

export interface VaultShareImportRecord {
  shareId: string;
  userId: string;
  importCount: number;
  lastImportedAt: string;
}

export interface IncomingShareDto {
  id: string;
  ownerUserId: string;
  ownerUsername: string;
  ownerDisplayName: string;
  itemType: ShareItemType;
  sourceItemId: string;
  sourceLabel: string;
  targetType: ShareTargetType;
  targetId: string;
  targetName: string;
  note: string;
  sharedFields: ShareFieldOptions;
  createdAt: string;
  sourceAvailable: boolean;
  importCount: number;
  lastImportedAt: string | null;
  entries: VaultEntryDto[];
}

export interface OutgoingShareDto {
  id: string;
  itemType: ShareItemType;
  sourceItemId: string;
  sourceLabel: string;
  targetType: ShareTargetType;
  targetId: string;
  targetName: string;
  note: string;
  sharedFields: ShareFieldOptions;
  createdAt: string;
  totalImports: number;
}

export interface ShareDirectoryDto {
  users: Array<{ id: string; username: string; displayName: string }>;
  groups: Array<{ id: string; name: string; memberCount: number }>;
}

export type ImportFormatHint =
  | 'auto'
  | 'kdbx'
  | 'bitwarden_json'
  | 'bitwarden_csv'
  | 'onepassword_csv'
  | 'keepass_csv'
  | 'browser_csv'
  | 'lastpass_csv'
  | 'generic_csv';

export type ImportFolderMode = 'preserve' | 'single';
export type ImportDuplicateMode = 'skip' | 'import_all';

export interface ImportedEntryInput {
  folder: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  totpSecret: string;
  tags: string[];
  customFields: VaultCustomField[];
  passkey?: VaultPasskeyDto | null;
  isFavorite?: boolean;
  expires?: boolean;
  expiryTime?: string | null;
}

export interface VaultImportPreviewItemDto {
  title: string;
  username: string;
  url: string;
  folder: string;
  hasPassword: boolean;
  hasTotp: boolean;
  customFieldCount: number;
  attachmentCount: number;
  hasSshKey: boolean;
  hasPasskey: boolean;
  isDuplicate: boolean;
}

export interface VaultImportPreviewDto {
  detectedFormat: string;
  detectedFormatLabel: string;
  totalEntries: number;
  duplicateCount: number;
  newEntriesCount: number;
  folderCount: number;
  folders: string[];
  totpCount: number;
  customFieldEntryCount: number;
  attachmentCount: number;
  sshKeyCount: number;
  passkeyCount: number;
  warnings: string[];
  sampleEntries: VaultImportPreviewItemDto[];
}

export interface VaultImportResultDto {
  detectedFormat: string;
  detectedFormatLabel: string;
  importedCount: number;
  skippedDuplicates: number;
  createdFolders: string[];
  warnings: string[];
  vault: VaultPayload;
}

export interface RevokeShareEntryPlanDto {
  entryId: string;
  title: string;
  username: string;
  url: string;
  hasSharedPassword: boolean;
  hasSharedTotp: boolean;
  sharedProtectedCustomFields: Array<{ key: string }>;
  hasSharedSshKey: boolean;
  sshAttachmentName?: string;
  hasSharedPasskey: boolean;
  passkeyRelyingParty?: string;
  passkeyUsername?: string;
  sharedProtectedAttachments: Array<{ name: string; sizeBytes: number }>;
  protectedItemCount: number;
}

export interface RevokeSharePlanDto {
  share: OutgoingShareDto;
  sourceAvailable: boolean;
  totalProtectedItems: number;
  entries: RevokeShareEntryPlanDto[];
}

export interface RevokeShareEntryRotationInput {
  entryId: string;
  newPassword?: string;
  newTotpSecret?: string;
  clearTotp?: boolean;
  customFields?: Array<{ key: string; newValue: string }>;
  newSshKey?: {
    attachmentName: string;
    privateKeyPem: string;
    publicKey: string;
  };
  newPasskey?: VaultPasskeyDto;
  replaceAttachments?: Array<{
    name: string;
    newName?: string;
    contentBase64: string;
  }>;
  removeAttachmentNames?: string[];
}

export interface RevokeShareResultDto {
  revoked: boolean;
  skipped: boolean;
  rotatedItemsCount: number;
  rotatedEntriesCount: number;
  vault?: VaultPayload;
}



