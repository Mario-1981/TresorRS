export type UserRole = 'admin' | 'member';
export type AuthSource = 'local' | 'oidc';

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

export interface PublicGroup {
  id: string;
  name: string;
  description: string;
  ssoGroupClaimValue: string;
  canShare: boolean;
  memberIds: string[];
  createdAt: string;
}

export interface SsoPublicInfo {
  enabled: boolean;
  configured: boolean;
  protocol: 'oidc';
  providerName: string;
  allowLocalFallback: boolean;
}

export interface AuthStatusResponse {
  needsBootstrap: boolean;
  persistenceConfigured: boolean;
  sso: SsoPublicInfo;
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
}

export type SsoConfigUpdatePayload = Partial<SsoConfig> & {
  oidcClientSecret?: string;
  clearOidcClientSecret?: boolean;
};

export interface OidcDiscoveryTestResult {
  ok: boolean;
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  userinfoEndpoint: string | null;
  jwksUri: string;
  pkceS256Supported: boolean;
  authMethods: string[];
  signingAlgs: string[];
  supportedSigningAlgs?: string[];
  postQuantumSigningAlgs?: string[];
}

export interface VaultFolder {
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

export interface VaultAttachment {
  name: string;
  sizeBytes: number;
  isProtected: boolean;
  isSshPrivateKey: boolean;
  isSshPublicKey: boolean;
  isKeeAgentSettings: boolean;
  textPreview?: string;
}

export interface VaultSshKey {
  enabled: boolean;
  attachmentName: string;
  publicKey: string;
  fingerprint: string;
  addAtOpen: boolean;
  removeAtClose: boolean;
  confirmUse: boolean;
  privateKeyPreview?: string;
}

export interface VaultPasskey {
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

export interface VaultAutoType {
  enabled: boolean;
  defaultSequence: string;
  items: VaultAutoTypeItem[];
}

export interface VaultHistoryItem {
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

export interface VaultEntry {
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
  attachments: VaultAttachment[];
  sshKey: VaultSshKey | null;
  passkey: VaultPasskey | null;
  expires: boolean;
  expiryTime: string | null;
  autoType: VaultAutoType;
  overrideUrl: string;
  historyCount: number;
  history: VaultHistoryItem[];
  customDataCount: number;
  isFavorite: boolean;
  createdAt: string;
  updatedAt: string;
  deletedAt?: string;
}

export interface VaultEntryUpsertPayload {
  folderId?: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  totpSecret?: string;
  tags?: string[];
  customFields?: VaultCustomField[];
  passkey?: VaultPasskey | null;
  sshKey?: {
    enabled: boolean;
    attachmentName?: string;
    privateKeyPem?: string;
    publicKey?: string;
    addAtOpen?: boolean;
    removeAtClose?: boolean;
    confirmUse?: boolean;
  } | null;
  newAttachments?: Array<{
    name: string;
    contentBase64: string;
    protected?: boolean;
  }>;
  removeAttachmentNames?: string[];
  expires?: boolean;
  expiryTime?: string | null;
  autoType?: VaultAutoType;
  overrideUrl?: string;
  isFavorite?: boolean;
}

export interface GeneratedSshKeyResponse {
  privateKeyPem: string;
  publicKey: string;
  fingerprint: string;
  attachmentName: string;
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

export interface VaultRecycleBinFolder {
  id: string;
  name: string;
  entryCount: number;
  deletedAt: string;
}

export interface VaultRecycleBin {
  enabled: boolean;
  folderId: string | null;
  entries: VaultEntry[];
  folders: VaultRecycleBinFolder[];
  itemCount: number;
}

export interface VaultPayload {
  meta: VaultHeaderInfo;
  folders: VaultFolder[];
  entries: VaultEntry[];
  recycleBin: VaultRecycleBin;
}

export interface VaultCredentialsResponse {
  username: string;
  kdbxPassword: string;
  kdbxPasswordRotatedAt: string;
  webdavBaseUrl: string;
  webdavFileUrl: string;
  webdavUsername: string;
  webdavToken: string;
  webdavTokenRotatedAt: string;
  vaultSizeBytes: number;
  vaultEtag: string;
  vaultUpdatedAt: string;
  lastWebDavSyncAt: string | null;
}

export interface WebDavSelfTestResponse {
  ok: boolean;
  kdbxVersion: string;
  kdf: string;
  cipher: string;
  fileSizeBytes: number;
  etag: string;
  entryCount: number;
  basicAuthVerified: boolean;
  durationMs: number;
  checkedAt: string;
}

export interface VaultPolicyConfig {
  kdfProfile: 'standard' | 'balanced' | 'high';
  cipher: 'aes256' | 'chacha20';
  autoPasswordLength: 24 | 32 | 40;
  webdavEnabled: boolean;
  webdavRequireAppToken: boolean;
  sessionTimeoutMinutes: number;
  slidingSessionRenewal: boolean;
}

export interface InitialGroupInput {
  name: string;
  description: string;
  ssoGroupClaimValue: string;
}

export interface BootstrapResponse {
  token: string;
  user: PublicUser;
  credentials: {
    kdbxPassword: string;
    webdavFileUrl: string;
    webdavBaseUrl: string;
    webdavUsername: string;
    webdavToken: string;
  };
  policy: VaultPolicyConfig;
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

export interface DatabaseTestResult {
  ok: boolean;
  engine: DatabaseEngine;
  serverVersion: string;
  latencyMs: number;
  targetLabel: string;
}

export interface DatabaseMigrationReport {
  id: string;
  sourceEngine: DatabaseEngine;
  targetEngine: DatabaseEngine;
  usersMigrated: number;
  groupsMigrated: number;
  membershipsMigrated: number;
  settingsMigrated: number;
  sharesMigrated?: number;
  verified: boolean;
  durationMs: number;
  migratedAt: string;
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

export interface IncomingShare {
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
  entries: VaultEntry[];
}

export interface OutgoingShare {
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

export interface ShareDirectory {
  users: Array<{ id: string; username: string; displayName: string }>;
  groups: Array<{ id: string; name: string; memberCount: number }>;
}

export interface SharesResponse {
  canShare: boolean;
  incoming: IncomingShare[];
  outgoing: OutgoingShare[];
}

export interface ShareImportResponse {
  importedCount: number;
  importedEntryIds: string[];
  targetFolderId: string;
  targetFolderName: string;
  importCount: number;
  lastImportedAt: string;
  vault: VaultPayload;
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

export interface VaultImportPreviewItem {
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

export interface VaultImportPreview {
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
  sampleEntries: VaultImportPreviewItem[];
}

export interface VaultImportResult {
  detectedFormat: string;
  detectedFormatLabel: string;
  importedCount: number;
  skippedDuplicates: number;
  createdFolders: string[];
  warnings: string[];
  vault: VaultPayload;
}

export interface RevokeShareEntryPlan {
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

export interface RevokeSharePlan {
  share: OutgoingShare;
  sourceAvailable: boolean;
  totalProtectedItems: number;
  entries: RevokeShareEntryPlan[];
}

export interface RevokeShareEntryRotationPayload {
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
  newPasskey?: VaultPasskey;
  replaceAttachments?: Array<{
    name: string;
    newName?: string;
    contentBase64: string;
  }>;
  removeAttachmentNames?: string[];
}

export interface RevokeShareResult {
  revoked: boolean;
  skipped: boolean;
  rotatedItemsCount: number;
  rotatedEntriesCount: number;
  vault?: VaultPayload;
}





