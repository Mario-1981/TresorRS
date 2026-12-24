import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import {
  computeEtag,
  decryptSecret,
  encryptSecret,
  generateKdbxPassword,
  generateSessionToken,
  generateWebDavToken,
  hashSecret,
  hashSessionToken,
  hasPersistentEncryptionKey,
  verifyDummySecret,
  verifySecret,
} from './crypto.ts';
import { clearOidcCaches } from './oidc.ts';
import { assertLoginPasswordPolicy } from './passwordPolicy.ts';
import {
  createUserKdbx,
  generatePasskeyCredential,
  generateSshEd25519Keypair,
  rotateKdbxMasterPassword,
  type SeedEntryInput,
} from './kdbx.ts';
import {
  CURRENT_SCHEMA_VERSION,
  generateSqlExport,
  MariaDbAdapter,
  migrateBetweenAdapters,
  readEnvDbType,
  readEnvMariaDbConfig,
  resolveSafeSqlitePath,
  SqliteAdapter,
  type DatabaseAdapter,
  type MigrationReport,
} from './db.ts';
import {
  LocalVaultStorageAdapter,
  migrateVaultFilesBetweenAdapters,
  readEnvS3Config,
  readEnvWebDavStorageConfig,
  S3VaultStorageAdapter,
  validateS3Config,
  validateWebDavStorageConfig,
  WebDavVaultStorageAdapter,
  type StagingFileStat,
  type VaultStorageAdapter,
} from './storage.ts';
import {
  normalizeShareFieldOptions,
  type AuthSource,
  type DatabaseEngine,
  type DatabaseStatusDto,
  type GroupRecord,
  type MariaDbConfigInput,
  type OidcClientSecretSource,
  type OutgoingShareDto,
  type PersistedSessionRecord,
  type PersistedStorageConfig,
  type PublicGroup,
  type PublicUser,
  type S3ConfigInput,
  type SessionRecord,
  type ShareDirectoryDto,
  type ShareFieldOptions,
  type ShareItemType,
  type ShareTargetType,
  type SsoConfig,
  type SsoConfigUpdatePatch,
  type StorageBackendType,
  type StorageMigrationLogEntry,
  type StorageMigrationReport,
  type StorageSecretSource,
  type StorageStatusDto,
  type StorageTestResult,
  type UserRecord,
  type UserRole,
  type VaultPolicyConfig,
  type VaultShareImportRecord,
  type VaultShareRecord,
  type WebDavLockRecord,
  type WebDavStorageConfigInput,
} from './types.ts';

const DATA_DIR = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : path.resolve(process.cwd(), 'data');
const VAULTS_DIR = path.resolve(DATA_DIR, 'vaults');
const STAGING_DIR = path.resolve(DATA_DIR, 'webdav-staging');
const LEGACY_STATE_FILE = path.resolve(DATA_DIR, 'state.json');

const SAFE_ID_RE = /^[a-zA-Z0-9_-]{4,64}$/;
const SAFE_USERNAME_RE = /^[a-z0-9][a-z0-9._-]{1,48}$/;
const SAFE_STAGING_NAME_RE = /^[a-zA-Z0-9._-]{1,120}$/;

interface LegacyPersistedState {
  users: UserRecord[];
  groups: GroupRecord[];
  ssoConfig: SsoConfig;
  vaultPolicy?: VaultPolicyConfig;
}

const DEFAULT_VAULT_POLICY: VaultPolicyConfig = {
  kdfProfile: 'standard',
  cipher: 'aes256',
  autoPasswordLength: 32,
  webdavEnabled: true,
  webdavRequireAppToken: false,
  sessionTimeoutMinutes: 480,
  slidingSessionRenewal: true,
};

const LEGACY_DUMMY_ISSUER_URL = 'https://sso.unternehmen.example/realms/tresor';

const DEFAULT_SSO_CONFIG: SsoConfig = {
  enabled: false,
  protocol: 'oidc',
  providerName: 'OpenID Connect SSO',
  issuerUrl: '',
  clientId: '',
  scopes: 'openid profile email groups',
  groupClaim: 'groups',
  adminGroupValue: 'tresor-admins',
  autoProvisionUsers: true,
  allowLocalFallback: true,
  updatedAt: new Date().toISOString(),
};

function sanitizeLoadedSsoConfig(raw?: Partial<SsoConfig> | null): SsoConfig {
  if (!raw || typeof raw !== 'object') {
    return { ...DEFAULT_SSO_CONFIG };
  }
  const rawIssuer = typeof raw.issuerUrl === 'string' ? raw.issuerUrl.trim() : '';
  const isLegacyDummy = rawIssuer === LEGACY_DUMMY_ISSUER_URL;
  const issuerUrl = isLegacyDummy ? '' : rawIssuer;
  const clientId = isLegacyDummy && raw.clientId === 'tresor-rs-web'
    ? ''
    : typeof raw.clientId === 'string'
      ? raw.clientId.trim()
      : '';
  const enabled = isLegacyDummy ? false : Boolean(raw.enabled);
  const next: SsoConfig = {
    enabled,
    protocol: 'oidc',
    providerName:
      typeof raw.providerName === 'string' && raw.providerName.trim()
        ? raw.providerName.trim()
        : DEFAULT_SSO_CONFIG.providerName,
    issuerUrl,
    clientId,
    scopes:
      typeof raw.scopes === 'string' && raw.scopes.trim()
        ? raw.scopes.trim()
        : DEFAULT_SSO_CONFIG.scopes,
    groupClaim:
      typeof raw.groupClaim === 'string' && raw.groupClaim.trim()
        ? raw.groupClaim.trim()
        : DEFAULT_SSO_CONFIG.groupClaim,
    adminGroupValue:
      typeof raw.adminGroupValue === 'string'
        ? raw.adminGroupValue.trim()
        : DEFAULT_SSO_CONFIG.adminGroupValue,
    autoProvisionUsers:
      typeof raw.autoProvisionUsers === 'boolean'
        ? raw.autoProvisionUsers
        : DEFAULT_SSO_CONFIG.autoProvisionUsers,
    allowLocalFallback:
      typeof raw.allowLocalFallback === 'boolean'
        ? raw.allowLocalFallback
        : DEFAULT_SSO_CONFIG.allowLocalFallback,
    updatedAt: typeof raw.updatedAt === 'string' ? raw.updatedAt : new Date().toISOString(),
  };
  if (typeof raw.oidcClientSecretEnc === 'string' && raw.oidcClientSecretEnc.trim()) {
    next.oidcClientSecretEnc = raw.oidcClientSecretEnc.trim();
  }
  return next;
}

class VaultStore {
  private users = new Map<string, UserRecord>();
  private groups = new Map<string, GroupRecord>();
  private shares = new Map<string, VaultShareRecord>();
  private shareImports = new Map<string, VaultShareImportRecord>();
  private sessions = new Map<string, PersistedSessionRecord>();
  private locks = new Map<string, WebDavLockRecord>();
  private ssoConfig: SsoConfig = { ...DEFAULT_SSO_CONFIG };
  private vaultPolicy: VaultPolicyConfig = { ...DEFAULT_VAULT_POLICY };
  private initialized = false;
  private initPromise: Promise<void> | null = null;
  private bootstrapLock = false;
  private migrationLock = false;
  private storageMigrationLock = false;
  private vaultOpLocks = new Map<string, Promise<unknown>>();
  private ssoProvisionLocks = new Map<string, Promise<unknown>>();

  private db: DatabaseAdapter | null = null;
  private sqlitePath: string = resolveSafeSqlitePath();
  private mariadbConfig: MariaDbConfigInput | null = null;

  private localStorage = new LocalVaultStorageAdapter(VAULTS_DIR, STAGING_DIR);
  private storage: VaultStorageAdapter = this.localStorage;
  private storageConfig: PersistedStorageConfig = {
    activeBackend: 'local',
    updatedAt: new Date().toISOString(),
  };
  private storageMigrations: StorageMigrationLogEntry[] = [];
  private s3FallbackWarning: string | null = null;

  private getDb(): DatabaseAdapter {
    if (!this.db) {
      throw new Error('Datenbank-Adapter ist nicht initialisiert');
    }
    return this.db;
  }

  async init(): Promise<void> {
    if (this.initialized) return;
    if (this.initPromise) return this.initPromise;
    this.initPromise = this._initInternal();
    await this.initPromise;
  }

  private isStatelessMode(): boolean {
    return this.db?.engine === 'mariadb' && this.storage.backend !== 'local';
  }

  private async _initInternal(): Promise<void> {
    const desiredEngine = readEnvDbType();
    this.sqlitePath = resolveSafeSqlitePath(process.env.SQLITE_PATH);
    this.mariadbConfig = readEnvMariaDbConfig();

    if (desiredEngine === 'mariadb') {
      if (!this.mariadbConfig) {
        throw new Error(
          'DB_TYPE=mariadb ist gesetzt, aber MARIADB_HOST, MARIADB_USER oder MARIADB_DATABASE fehlen in den Umgebungsvariablen.'
        );
      }
      const mariaAdapter = new MariaDbAdapter(this.mariadbConfig);
      try {
        await mariaAdapter.initSchema();
        this.db = mariaAdapter;
      } catch (err) {
        await mariaAdapter.close().catch(() => undefined);
        throw new Error(
          `MariaDB (${this.mariadbConfig.host}:${this.mariadbConfig.port}/${this.mariadbConfig.database}) beim Start nicht erreichbar: ${
            err instanceof Error ? err.message : String(err)
          }`
        );
      }
    } else {
      const sqliteAdapter = new SqliteAdapter(this.sqlitePath);
      await sqliteAdapter.initSchema();
      this.db = sqliteAdapter;
    }

    const db = this.getDb();
    let snapshot = await db.readSnapshot();

    // One-time import from legacy data/state.json only in local SQLite mode (never touch local disk in MariaDB mode)
    if (db.engine === 'sqlite' && snapshot.users.length === 0 && hasPersistentEncryptionKey()) {
      try {
        const raw = await fs.readFile(LEGACY_STATE_FILE, 'utf8');
        const parsed = JSON.parse(raw) as LegacyPersistedState;
        if (Array.isArray(parsed.users) && parsed.users.length > 0) {
          decryptSecret(parsed.users[0].kdbxPasswordEnc);
          await db.writeSnapshotTransactional({
            users: parsed.users.map((u) => ({ ...u, canShare: Boolean(u.canShare) || u.role === 'admin' })),
            groups: (parsed.groups || []).map((g) => ({ ...g, canShare: Boolean(g.canShare) })),
            shares: [],
            shareImports: [],
            ssoConfig: sanitizeLoadedSsoConfig(parsed.ssoConfig),
            vaultPolicy: parsed.vaultPolicy
              ? { ...DEFAULT_VAULT_POLICY, ...parsed.vaultPolicy }
              : { ...DEFAULT_VAULT_POLICY },
            migrations: [],
          });
          snapshot = await db.readSnapshot();
        }
      } catch {
        // No legacy state.json or not decryptable
      }
    }

    if (snapshot.users.length > 0) {
      try {
        // Verify stored encrypted KDBX passwords are decryptable with current VAULT_ENCRYPTION_KEY
        decryptSecret(snapshot.users[0].kdbxPasswordEnc);
        for (const u of snapshot.users) this.users.set(u.id, u);
        for (const g of snapshot.groups) this.groups.set(g.id, g);
        const seenShareKeys = new Set<string>();
        const duplicateShareIds: string[] = [];
        for (const s of snapshot.shares || []) {
          const shareKey = `${s.ownerUserId}|${s.itemType}|${s.sourceItemId}|${s.targetType}|${s.targetId}`;
          if (seenShareKeys.has(shareKey)) {
            duplicateShareIds.push(s.id);
            continue;
          }
          seenShareKeys.add(shareKey);
          this.shares.set(s.id, s);
        }
        for (const dupId of duplicateShareIds) {
          await db.deleteShare(dupId);
        }
        for (const imp of snapshot.shareImports || []) {
          if (this.shares.has(imp.shareId)) {
            this.shareImports.set(`${imp.shareId}:${imp.userId}`, imp);
          }
        }
        if (snapshot.ssoConfig) this.ssoConfig = sanitizeLoadedSsoConfig(snapshot.ssoConfig);
        if (snapshot.vaultPolicy) this.vaultPolicy = { ...DEFAULT_VAULT_POLICY, ...snapshot.vaultPolicy };
      } catch {
        if (!hasPersistentEncryptionKey()) {
          // Ephemeral preview key rotated on restart: reset stale undecryptable rows cleanly
          await db.clearAllData();
        }
      }
    } else {
      if (snapshot.ssoConfig) this.ssoConfig = sanitizeLoadedSsoConfig(snapshot.ssoConfig);
      if (snapshot.vaultPolicy) this.vaultPolicy = { ...DEFAULT_VAULT_POLICY, ...snapshot.vaultPolicy };
    }

    if (snapshot.storageConfig) {
      this.storageConfig = snapshot.storageConfig;
    }
    if (Array.isArray(snapshot.storageMigrations)) {
      this.storageMigrations = snapshot.storageMigrations.slice(0, 20);
    }

    await this.initializeStorageBackend();

    await db.saveSetting('sso_config', this.ssoConfig);
    await db.saveSetting('vault_policy', this.vaultPolicy);
    await db.pruneExpiredSessions(Date.now()).catch(() => undefined);

    // If ADMIN_PASSWORD env var is set, ensure an admin user exists and matches it
    const envAdminPassword = process.env.ADMIN_PASSWORD?.trim();
    if (envAdminPassword) {
      const existingAdmin = Array.from(this.users.values()).find((u) => u.role === 'admin');
      if (!existingAdmin) {
        await this.bootstrapAdmin({
          username: 'admin',
          email: 'admin@tresor.local',
          displayName: 'System-Administrator',
          password: envAdminPassword,
          seedDemoData: false,
          skipPolicyCheck: true,
        });
      }
    }

    this.initialized = true;
  }

  needsBootstrap(): boolean {
    if (process.env.ADMIN_PASSWORD?.trim()) {
      return false;
    }
    return !Array.from(this.users.values()).some((u) => u.role === 'admin');
  }

  getSafeVaultPath(userId: string): string {
    if (!SAFE_ID_RE.test(userId)) {
      throw new Error('Ungültige Benutzer-ID für Tresorpfad');
    }
    const resolved = path.resolve(VAULTS_DIR, `${userId}.kdbx`);
    if (!resolved.startsWith(VAULTS_DIR + path.sep)) {
      throw new Error('Unzulässiger Dateipfad');
    }
    return resolved;
  }

  getSafeStagingPath(userId: string, filename: string): string {
    if (!SAFE_ID_RE.test(userId) || !SAFE_STAGING_NAME_RE.test(filename) || filename.includes('..')) {
      throw new Error('Ungültiger WebDAV-Dateiname');
    }
    const userDir = path.resolve(STAGING_DIR, userId);
    if (!userDir.startsWith(STAGING_DIR + path.sep)) {
      throw new Error('Unzulässiges Staging-Verzeichnis');
    }
    const resolved = path.resolve(userDir, filename);
    if (!resolved.startsWith(userDir + path.sep)) {
      throw new Error('Unzulässiger Staging-Dateipfad');
    }
    return resolved;
  }

  async readVaultBytes(userId: string): Promise<Uint8Array> {
    return this.storage.readVault(userId);
  }

  async writeVaultBytes(userId: string, bytes: Uint8Array, isWebDavSync = false): Promise<{ size: number; etag: string; updatedAt: string }> {
    await this.storage.writeVault(userId, bytes);

    const etag = computeEtag(bytes);
    const updatedAt = new Date().toISOString();
    const user = this.users.get(userId);
    if (user) {
      user.vaultSizeBytes = bytes.byteLength;
      user.vaultEtag = etag;
      user.vaultUpdatedAt = updatedAt;
      if (isWebDavSync) {
        user.lastWebDavSyncAt = updatedAt;
      }
      await this.getDb().upsertUser(user);
    }
    return { size: bytes.byteLength, etag, updatedAt };
  }

  async statStagingFile(userId: string, filename: string): Promise<StagingFileStat | null> {
    return this.storage.statStaging(userId, filename);
  }

  async readStagingFile(userId: string, filename: string): Promise<Uint8Array | null> {
    return this.storage.readStaging(userId, filename);
  }

  async writeStagingFile(userId: string, filename: string, bytes: Uint8Array): Promise<void> {
    await this.storage.writeStaging(userId, filename, bytes);
  }

  async deleteStagingFile(userId: string, filename: string): Promise<void> {
    await this.storage.deleteStaging(userId, filename);
  }

  normalizeUsername(raw: string): string {
    return raw.trim().toLowerCase().replace(/[^a-z0-9._-]/g, '');
  }

  validateUsername(username: string): boolean {
    return SAFE_USERNAME_RE.test(username);
  }

  userCanShare(user: UserRecord): boolean {
    if (!user.active) return false;
    if (user.role === 'admin' || user.canShare) return true;
    return user.groupIds.some((gid) => Boolean(this.groups.get(gid)?.canShare));
  }

  toPublicUser(user: UserRecord): PublicUser {
    return {
      id: user.id,
      username: user.username,
      email: user.email,
      displayName: user.displayName,
      role: user.role,
      authSource: user.authSource,
      active: user.active,
      canShare: user.canShare,
      effectiveCanShare: this.userCanShare(user),
      groupIds: [...user.groupIds],
      vaultSizeBytes: user.vaultSizeBytes,
      vaultEtag: user.vaultEtag,
      vaultUpdatedAt: user.vaultUpdatedAt,
      lastWebDavSyncAt: user.lastWebDavSyncAt,
      kdbxPasswordRotatedAt: user.kdbxPasswordRotatedAt,
      createdAt: user.createdAt,
    };
  }

  toPublicGroup(group: GroupRecord): PublicGroup {
    const memberIds = Array.from(this.users.values())
      .filter((u) => u.groupIds.includes(group.id))
      .map((u) => u.id);

    return {
      id: group.id,
      name: group.name,
      description: group.description,
      ssoGroupClaimValue: group.ssoGroupClaimValue,
      canShare: group.canShare,
      memberIds,
      createdAt: group.createdAt,
    };
  }

  getVaultPolicy(): VaultPolicyConfig {
    return { ...this.vaultPolicy };
  }

  async updateVaultPolicy(patch: Partial<VaultPolicyConfig>): Promise<VaultPolicyConfig> {
    const allowedLengths = new Set([24, 32, 40]);
    const rawTimeout =
      typeof patch.sessionTimeoutMinutes === 'number' && Number.isFinite(patch.sessionTimeoutMinutes)
        ? Math.min(43200, Math.max(15, Math.round(patch.sessionTimeoutMinutes)))
        : this.vaultPolicy.sessionTimeoutMinutes;
    this.vaultPolicy = {
      kdfProfile:
        patch.kdfProfile === 'high' || patch.kdfProfile === 'balanced' || patch.kdfProfile === 'standard'
          ? patch.kdfProfile
          : this.vaultPolicy.kdfProfile,
      cipher:
        patch.cipher === 'chacha20' || patch.cipher === 'aes256'
          ? patch.cipher
          : this.vaultPolicy.cipher,
      autoPasswordLength:
        patch.autoPasswordLength && allowedLengths.has(patch.autoPasswordLength)
          ? patch.autoPasswordLength
          : this.vaultPolicy.autoPasswordLength,
      webdavEnabled:
        typeof patch.webdavEnabled === 'boolean' ? patch.webdavEnabled : this.vaultPolicy.webdavEnabled,
      webdavRequireAppToken:
        typeof patch.webdavRequireAppToken === 'boolean'
          ? patch.webdavRequireAppToken
          : this.vaultPolicy.webdavRequireAppToken,
      sessionTimeoutMinutes: rawTimeout,
      slidingSessionRenewal:
        typeof patch.slidingSessionRenewal === 'boolean'
          ? patch.slidingSessionRenewal
          : this.vaultPolicy.slidingSessionRenewal,
    };
    await this.getDb().saveSetting('vault_policy', this.vaultPolicy);
    return this.getVaultPolicy();
  }

  async bootstrapAdmin(input: {
    username: string;
    email: string;
    displayName: string;
    password: string;
    seedDemoData: boolean;
    vaultPolicy?: Partial<VaultPolicyConfig>;
    initialGroups?: Array<{ name: string; description: string; ssoGroupClaimValue: string }>;
    ssoConfig?: SsoConfigUpdatePatch;
    skipPolicyCheck?: boolean;
  }): Promise<UserRecord> {
    if (this.bootstrapLock || !this.needsBootstrap()) {
      throw new Error('Administrator-Konto wurde bereits eingerichtet');
    }
    this.bootstrapLock = true;
    try {
      const username = this.normalizeUsername(input.username || 'admin');
      if (!this.validateUsername(username)) {
        throw new Error('Ungültiger Benutzername (erlaubt: a-z, 0-9, ., _, -)');
      }
      if (input.skipPolicyCheck) {
        if (!input.password || input.password.length < 8) {
          throw new Error('Administrator-Passwort muss mindestens 8 Zeichen lang sein');
        }
      } else {
        assertLoginPasswordPolicy(input.password || '');
      }

      if (input.vaultPolicy) {
        await this.updateVaultPolicy(input.vaultPolicy);
      }

      if (input.ssoConfig) {
        await this.updateSsoConfig(input.ssoConfig);
      }

      const createdGroups: GroupRecord[] = [];
      const customGroups = Array.isArray(input.initialGroups)
        ? input.initialGroups.filter((g) => g && typeof g.name === 'string' && g.name.trim().length > 0)
        : [];

      if (customGroups.length > 0) {
        const seenNames = new Set<string>();
        for (const g of customGroups) {
          const cleanName = g.name.trim();
          if (seenNames.has(cleanName.toLowerCase())) continue;
          seenNames.add(cleanName.toLowerCase());
          const created = await this.createGroupInternal({
            name: cleanName,
            description: (g.description || '').trim(),
            ssoGroupClaimValue: (g.ssoGroupClaimValue || '').trim(),
            canShare: true,
          });
          createdGroups.push(created);
        }
      } else if (input.seedDemoData) {
        createdGroups.push(
          await this.createGroupInternal({
            name: 'Infrastruktur',
            description: 'Cloud-Plattformen, Kubernetes-Cluster, DNS und Bastion-Zugänge',
            ssoGroupClaimValue: 'tresor-infra',
            canShare: true,
          }),
          await this.createGroupInternal({
            name: 'Entwicklung',
            description: 'Git-Repositories, CI/CD-Pipelines und Staging-Datenbanken',
            ssoGroupClaimValue: 'tresor-dev',
            canShare: true,
          }),
          await this.createGroupInternal({
            name: 'Finanzen',
            description: 'Zahlungsdienstleister, ERP-Zugänge und Steuerportale',
            ssoGroupClaimValue: 'tresor-finance',
            canShare: false,
          })
        );
      }

      const infra = createdGroups[0];
      const dev = createdGroups[1];
      const finance = createdGroups[2];

      const adminGroupIds = createdGroups.slice(0, 2).map((g) => g.id);

      const demoSsh = input.seedDemoData ? generateSshEd25519Keypair(`${username}@bastion-prod`) : null;
      const demoPasskey = input.seedDemoData ? generatePasskeyCredential('github.com', username) : null;
      const sixMonthsFromNow = new Date(Date.now() + 180 * 24 * 60 * 60 * 1000).toISOString();

      const seedEntries: SeedEntryInput[] = input.seedDemoData
        ? [
            {
              folder: 'Infrastruktur',
              title: 'Proxmox VE Cluster Root',
              username: 'root@pam',
              password: generateKdbxPassword(26),
              url: 'https://pve-01.intern.example:8006',
              notes: 'Notfall-Zugang für das 3-Node-Cluster in Rechenzentrum A.',
              totpSecret: 'KRUGS4ZANFZSAYJA',
              tags: ['Cluster', 'Kritisch'],
              isFavorite: true,
              customFields: [
                { key: 'Rechenzentrum', value: 'RZ-A / Falkenstein (DE)', protected: false },
                { key: 'PVE-API-Token', value: 'PVEAPIToken=root@pam!automation=7a9c1f4e-3b2d-4c8a', protected: true },
              ],
              attachments: [
                {
                  name: 'proxmox-recovery-codes.txt',
                  bytes: new Uint8Array(
                    Buffer.from(
                      'Proxmox VE Notfall-Wiederherstellungscodes (RZ-A)\n================================================\n1) 8F4K-29LM-Q7VP\n2) 3D9X-71NR-W2KC\n3) 6H2T-84BZ-M9JD\n',
                      'utf8'
                    )
                  ),
                  protected: true,
                },
              ],
              expires: true,
              expiryTime: sixMonthsFromNow,
              autoType: {
                enabled: true,
                defaultSequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}',
                items: [{ window: '*Proxmox Virtual Environment*', keystrokeSequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}' }],
              },
            },
            {
              folder: 'Infrastruktur',
              title: 'Produktions-Bastion SSH (Ed25519)',
              username: 'ops-deploy',
              password: generateKdbxPassword(24),
              url: 'ssh://bastion.prod.intern.example:2222',
              notes: 'Zentraler SSH-Jump-Host für Produktions-Cluster. Schlüssel wird über den KeePassXC SSH-Agent automatisch geladen.',
              tags: ['SSH', 'Produktion'],
              isFavorite: true,
              customFields: [
                { key: 'SSH-Port', value: '2222', protected: false },
                { key: 'Jump-Host', value: 'bastion.prod.intern.example', protected: false },
              ],
              sshKey: demoSsh
                ? {
                    enabled: true,
                    attachmentName: demoSsh.attachmentName,
                    privateKeyPem: demoSsh.privateKeyPem,
                    publicKey: demoSsh.publicKey,
                    addAtOpen: true,
                    removeAtClose: true,
                    confirmUse: false,
                  }
                : undefined,
            },
            {
              folder: 'Entwicklung',
              title: 'GitHub Enterprise Organisation',
              username: username,
              password: generateKdbxPassword(24),
              url: 'https://github.com/organizations',
              notes: 'Owner-Konto mit nativem KeePassXC-Passkey (WebAuthn) und TOTP-Fallback.',
              totpSecret: 'NB2W45DFOIZA2345',
              tags: ['Code', 'Git', 'WebAuthn'],
              isFavorite: true,
              customFields: [
                { key: 'Organisations-ID', value: 'org-tresor-rs-prod', protected: false },
              ],
              passkey: demoPasskey || undefined,
            },
            {
              folder: 'Entwicklung',
              title: 'PostgreSQL Staging Read-Write',
              username: 'app_staging',
              password: generateKdbxPassword(28),
              url: 'https://db-staging.intern.example',
              notes: 'Port 5432, TLS zwingend erforderlich.',
              tags: ['Datenbank'],
              customFields: [
                { key: 'Host', value: 'db-staging.intern.example', protected: false },
                { key: 'Port', value: '5432', protected: false },
                { key: 'Datenbank', value: 'tresor_staging', protected: false },
                { key: 'SSL-Modus', value: 'verify-full', protected: false },
              ],
            },
            {
              folder: 'Finanzen',
              title: 'Stripe Abrechnungsportal',
              username: input.email || 'admin@tresor.local',
              password: generateKdbxPassword(22),
              url: 'https://dashboard.stripe.com',
              notes: 'Rechnungen und SEPA-Mandate.',
              tags: ['Abrechnung'],
              customFields: [
                { key: 'Kundennummer', value: 'cus_Q9X2mL8vP4', protected: false },
              ],
            },
          ]
        : [];

      const admin = await this.createUser({
        username,
        email: input.email.trim().toLowerCase() || `${username}@tresor.local`,
        displayName: input.displayName.trim() || 'Administrator',
        role: 'admin',
        authSource: 'local',
        password: input.password,
        groupIds: adminGroupIds,
        seedEntries,
      });

      if (input.seedDemoData) {
        await this.createUser({
          username: 'lena.bergmann',
          email: 'lena.bergmann@unternehmen.de',
          displayName: 'Lena Bergmann',
          role: 'member',
          authSource: 'oidc',
          ssoSubject: 'oidc-sub-lena-01',
          password: null,
          groupIds: [dev?.id, infra?.id].filter((id): id is string => Boolean(id)),
          seedEntries: [
            {
              folder: 'Entwicklung',
              title: 'Rust Crates Private Registry',
              username: 'lena.bergmann',
              password: generateKdbxPassword(24),
              url: 'https://crates.intern.example',
              notes: 'Persönlicher Publish-Token für interne Crates.',
              tags: ['Rust'],
            },
          ],
        });

        await this.createUser({
          username: 'jonas.weber',
          email: 'jonas.weber@unternehmen.de',
          displayName: 'Jonas Weber',
          role: 'member',
          authSource: 'local',
          password: generateKdbxPassword(20),
          groupIds: finance ? [finance.id] : [],
          seedEntries: [
            {
              folder: 'Finanzen',
              title: 'Geschäftskonto Online-Portal',
              username: 'j.weber',
              password: generateKdbxPassword(22),
              url: 'https://banking.example.de',
              notes: 'Freigabe-Berechtigung bis 10.000 EUR.',
              tags: ['Banking'],
            },
          ],
        });
      }

      return admin;
    } finally {
      this.bootstrapLock = false;
    }
  }

  async createUser(input: {
    username: string;
    email: string;
    displayName: string;
    role: UserRole;
    authSource: AuthSource;
    ssoSubject?: string;
    password: string | null;
    canShare?: boolean;
    groupIds?: string[];
    seedEntries?: SeedEntryInput[];
  }): Promise<UserRecord> {
    const username = this.normalizeUsername(input.username);
    if (!this.validateUsername(username)) {
      throw new Error('Ungültiger Benutzername (2–49 Zeichen: a-z, 0-9, ., _, -)');
    }
    if (this.findUserByUsername(username)) {
      throw new Error(`Benutzername "${username}" existiert bereits`);
    }
    const email = input.email.trim().toLowerCase();
    if (!email || !email.includes('@')) {
      throw new Error('Gültige E-Mail-Adresse erforderlich');
    }
    if (this.findUserByEmail(email)) {
      throw new Error(`E-Mail "${email}" ist bereits vergeben`);
    }
    if (input.authSource === 'local') {
      assertLoginPasswordPolicy(input.password || '');
    }

    const id = `usr_${crypto.randomBytes(8).toString('hex')}`;
    const now = new Date().toISOString();
    const autoKdbxPassword = generateKdbxPassword(this.vaultPolicy.autoPasswordLength);
    const webdavToken = generateWebDavToken();
    const validGroupIds = (input.groupIds || []).filter((gid) => this.groups.has(gid));

    // Create genuine binary KDBX4 file for this user using active VaultPolicyConfig
    const kdbxBytes = await createUserKdbx(
      username,
      input.displayName.trim() || username,
      autoKdbxPassword,
      input.seedEntries || [],
      this.vaultPolicy
    );

    const etag = computeEtag(kdbxBytes);
    const user: UserRecord = {
      id,
      username,
      email,
      displayName: input.displayName.trim() || username,
      role: input.role,
      authSource: input.authSource,
      ssoSubject: input.ssoSubject,
      active: true,
      canShare: input.role === 'admin' ? true : Boolean(input.canShare),
      passwordHash: input.password ? hashSecret(input.password) : null,
      webdavTokenHash: hashSecret(webdavToken),
      webdavTokenEnc: encryptSecret(webdavToken),
      kdbxPasswordEnc: encryptSecret(autoKdbxPassword),
      kdbxPasswordRotatedAt: now,
      webdavTokenRotatedAt: now,
      groupIds: validGroupIds,
      vaultSizeBytes: kdbxBytes.byteLength,
      vaultEtag: etag,
      vaultUpdatedAt: now,
      lastWebDavSyncAt: null,
      createdAt: now,
    };

    this.users.set(id, user);
    await this.getDb().upsertUser(user);
    await this.writeVaultBytes(id, kdbxBytes, false);
    return user;
  }

  getUserById(id: string): UserRecord | undefined {
    return this.users.get(id);
  }

  findUserByUsername(username: string): UserRecord | undefined {
    const target = username.trim().toLowerCase();
    return Array.from(this.users.values()).find((u) => u.username.toLowerCase() === target);
  }

  findUserByEmail(email: string): UserRecord | undefined {
    const target = email.trim().toLowerCase();
    return Array.from(this.users.values()).find((u) => u.email.toLowerCase() === target);
  }

  listUsers(): UserRecord[] {
    return Array.from(this.users.values()).sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  }

  async updateUser(
    id: string,
    patch: {
      displayName?: string;
      email?: string;
      role?: UserRole;
      active?: boolean;
      canShare?: boolean;
      groupIds?: string[];
      password?: string;
    }
  ): Promise<UserRecord> {
    const user = this.users.get(id);
    if (!user) {
      throw new Error('Benutzer nicht gefunden');
    }

    if (patch.role && user.role === 'admin' && patch.role !== 'admin') {
      const otherAdmins = Array.from(this.users.values()).filter((u) => u.id !== id && u.role === 'admin' && u.active);
      if (otherAdmins.length === 0) {
        throw new Error('Mindestens ein aktiver Administrator muss erhalten bleiben');
      }
    }

    if (patch.active === false && user.role === 'admin') {
      const otherAdmins = Array.from(this.users.values()).filter((u) => u.id !== id && u.role === 'admin' && u.active);
      if (otherAdmins.length === 0) {
        throw new Error('Der letzte aktive Administrator kann nicht gesperrt werden');
      }
    }

    if (patch.displayName !== undefined) user.displayName = patch.displayName.trim() || user.displayName;
    if (patch.email !== undefined) {
      const nextEmail = patch.email.trim().toLowerCase();
      const conflict = this.findUserByEmail(nextEmail);
      if (conflict && conflict.id !== id) {
        throw new Error('E-Mail-Adresse wird bereits verwendet');
      }
      user.email = nextEmail;
    }
    if (patch.role !== undefined) user.role = patch.role;
    if (patch.active !== undefined) {
      user.active = patch.active;
      if (!user.active) {
        await this.revokeUserSessions(user.id);
      }
    }
    if (patch.canShare !== undefined) {
      user.canShare = user.role === 'admin' ? true : Boolean(patch.canShare);
    }
    if (patch.password !== undefined) {
      assertLoginPasswordPolicy(patch.password);
      user.passwordHash = hashSecret(patch.password);
    }

    if (patch.groupIds !== undefined) {
      user.groupIds = Array.from(new Set(patch.groupIds.filter((gid) => this.groups.has(gid))));
    }

    await this.getDb().upsertUser(user);
    return user;
  }

  async deleteUser(id: string): Promise<void> {
    const user = this.users.get(id);
    if (!user) throw new Error('Benutzer nicht gefunden');
    if (user.role === 'admin') {
      const otherAdmins = Array.from(this.users.values()).filter((u) => u.id !== id && u.role === 'admin' && u.active);
      if (otherAdmins.length === 0) {
        throw new Error('Der letzte aktive Administrator kann nicht gelöscht werden');
      }
    }
    await this.revokeUserSessions(id);
    this.users.delete(id);
    for (const [sid, s] of this.shares.entries()) {
      if (s.ownerUserId === id || (s.targetType === 'user' && s.targetId === id)) {
        this.shares.delete(sid);
      }
    }
    for (const [key, imp] of this.shareImports.entries()) {
      if (imp.userId === id || !this.shares.has(imp.shareId)) {
        this.shareImports.delete(key);
      }
    }
    try {
      await this.storage.deleteVault(id);
    } catch {
      // Ignore if file already absent
    }
    await this.getDb().deleteUser(id);
  }

  getUserKdbxPassword(userId: string): string {
    const user = this.users.get(userId);
    if (!user) throw new Error('Benutzer nicht gefunden');
    return decryptSecret(user.kdbxPasswordEnc);
  }

  getUserWebDavToken(userId: string): string {
    const user = this.users.get(userId);
    if (!user) throw new Error('Benutzer nicht gefunden');
    return decryptSecret(user.webdavTokenEnc);
  }

  /**
   * Serializes read-modify-write KDBX4 operations per user to prevent lost updates
   * and file corruption under concurrent browser or WebDAV requests.
   */
  async withUserVaultLock<T>(userId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.vaultOpLocks.get(userId) || Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = prev.catch(() => undefined).then(() => gate);
    this.vaultOpLocks.set(userId, chained);

    await prev.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      if (this.vaultOpLocks.get(userId) === chained) {
        this.vaultOpLocks.delete(userId);
      }
    }
  }

  private async withSsoProvisionLock<T>(lockKey: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.ssoProvisionLocks.get(lockKey) || Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = prev.catch(() => undefined).then(() => gate);
    this.ssoProvisionLocks.set(lockKey, chained);

    await prev.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      if (this.ssoProvisionLocks.get(lockKey) === chained) {
        this.ssoProvisionLocks.delete(lockKey);
      }
    }
  }

  async rotateUserKdbxPassword(userId: string): Promise<{ newPassword: string; rotatedAt: string }> {
    return this.withUserVaultLock(userId, async () => {
      const user = this.users.get(userId);
      if (!user) throw new Error('Benutzer nicht gefunden');

      const currentPassword = decryptSecret(user.kdbxPasswordEnc);
      const nextPassword = generateKdbxPassword(this.vaultPolicy.autoPasswordLength);
      const currentBytes = await this.readVaultBytes(userId);
      const nextBytes = await rotateKdbxMasterPassword(currentBytes, currentPassword, nextPassword);

      const rotatedAt = new Date().toISOString();
      user.kdbxPasswordEnc = encryptSecret(nextPassword);
      user.kdbxPasswordRotatedAt = rotatedAt;
      await this.writeVaultBytes(userId, nextBytes, false);
      return { newPassword: nextPassword, rotatedAt };
    });
  }

  async rotateUserWebDavToken(userId: string): Promise<{ token: string; rotatedAt: string }> {
    const user = this.users.get(userId);
    if (!user) throw new Error('Benutzer nicht gefunden');
    const token = generateWebDavToken();
    const rotatedAt = new Date().toISOString();
    user.webdavTokenHash = hashSecret(token);
    user.webdavTokenEnc = encryptSecret(token);
    user.webdavTokenRotatedAt = rotatedAt;
    await this.getDb().upsertUser(user);
    return { token, rotatedAt };
  }

  verifyLocalLogin(identifier: string, password: string): UserRecord | null {
    const trimmed = identifier.trim().toLowerCase();
    const user = Array.from(this.users.values()).find(
      (u) => u.username.toLowerCase() === trimmed || u.email.toLowerCase() === trimmed
    );
    if (!user || !user.active) {
      // Equalize response timing to prevent timing-based user enumeration
      verifyDummySecret(password);
      return null;
    }

    // If ADMIN_PASSWORD env var is configured, it takes precedence for admin account
    const envAdminPassword = process.env.ADMIN_PASSWORD?.trim();
    if (envAdminPassword && user.role === 'admin') {
      const a = Buffer.from(password, 'utf8');
      const b = Buffer.from(envAdminPassword, 'utf8');
      const matched = a.length === b.length && crypto.timingSafeEqual(a, b);
      if (!matched) {
        verifyDummySecret(password);
        return null;
      }
      return user;
    }

    if (!user.passwordHash) {
      verifyDummySecret(password);
      return null;
    }
    if (!verifySecret(password, user.passwordHash)) return null;
    return user;
  }

  async changeOwnPassword(
    userId: string,
    currentPassword: string,
    newPassword: string,
    keepSessionToken?: string
  ): Promise<void> {
    const user = this.users.get(userId);
    if (!user || !user.active) {
      throw new Error('Benutzerkonto nicht gefunden oder gesperrt');
    }
    if (user.authSource !== 'local') {
      throw new Error('SSO-Konten ändern ihr Anmeldepasswort direkt beim Identity Provider');
    }
    if (process.env.ADMIN_PASSWORD?.trim() && user.role === 'admin') {
      throw new Error('Das Administrator-Passwort wird über die Umgebungsvariable ADMIN_PASSWORD vorgegeben');
    }
    if (!user.passwordHash || !verifySecret(currentPassword, user.passwordHash)) {
      throw new Error('Das aktuelle Anmeldepasswort ist nicht korrekt');
    }
    assertLoginPasswordPolicy(newPassword);
    user.passwordHash = hashSecret(newPassword);
    await this.getDb().upsertUser(user);

    // Revoke all other active sessions for this user after password change
    const keepHash = keepSessionToken ? hashSessionToken(keepSessionToken) : null;
    for (const [tokenHash, sess] of this.sessions.entries()) {
      if (sess.userId === userId && tokenHash !== keepHash) {
        this.sessions.delete(tokenHash);
        await this.getDb().deleteSessionByHash(tokenHash).catch(() => undefined);
      }
    }
  }

  verifyWebDavCredentials(username: string, secret: string): UserRecord | null {
    if (!this.vaultPolicy.webdavEnabled) return null;
    const user = this.findUserByUsername(username) || this.findUserByEmail(username);
    if (!user || !user.active) {
      verifyDummySecret(secret);
      return null;
    }

    if (verifySecret(secret, user.webdavTokenHash)) {
      return user;
    }
    if (this.vaultPolicy.webdavRequireAppToken) {
      return null;
    }
    // Also permit local account password as fallback for convenience
    const envAdminPassword = process.env.ADMIN_PASSWORD?.trim();
    if (envAdminPassword && user.role === 'admin') {
      const a = Buffer.from(secret, 'utf8');
      const b = Buffer.from(envAdminPassword, 'utf8');
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        return user;
      }
    }
    if (user.passwordHash && verifySecret(secret, user.passwordHash)) {
      return user;
    }
    return null;
  }

  private getSessionTtlMs(): number {
    const mins = Number.isFinite(this.vaultPolicy.sessionTimeoutMinutes)
      ? Math.min(43200, Math.max(15, Math.round(this.vaultPolicy.sessionTimeoutMinutes)))
      : 480;
    return mins * 60 * 1000;
  }

  async createSession(userId: string, authMethod: 'local' | 'sso'): Promise<SessionRecord> {
    const now = Date.now();
    const token = generateSessionToken();
    const tokenHash = hashSessionToken(token);
    const expiresAt = now + this.getSessionTtlMs();
    const persisted: PersistedSessionRecord = {
      tokenHash,
      userId,
      createdAt: now,
      expiresAt,
      lastActivityAt: now,
      authMethod,
    };
    this.sessions.set(tokenHash, persisted);
    await this.getDb().upsertSession(persisted);
    return {
      token,
      userId,
      createdAt: now,
      expiresAt,
      lastActivityAt: now,
      authMethod,
    };
  }

  async getSession(
    token: string
  ): Promise<{ session: PersistedSessionRecord; user: UserRecord; renewed: boolean } | null> {
    const tokenHash = hashSessionToken(token);
    let session = this.sessions.get(tokenHash);
    if (!session) {
      const fromDb = await this.getDb().getSessionByHash(tokenHash);
      if (!fromDb) return null;
      session = fromDb;
      this.sessions.set(tokenHash, session);
    }

    const now = Date.now();
    if (session.expiresAt <= now) {
      this.sessions.delete(tokenHash);
      await this.getDb().deleteSessionByHash(tokenHash).catch(() => undefined);
      return null;
    }

    const user = this.users.get(session.userId);
    if (!user || !user.active) {
      this.sessions.delete(tokenHash);
      await this.getDb().deleteSessionByHash(tokenHash).catch(() => undefined);
      return null;
    }

    let renewed = false;
    if (this.vaultPolicy.slidingSessionRenewal !== false) {
      const ttlMs = this.getSessionTtlMs();
      const refreshThresholdMs = Math.min(2 * 60 * 1000, Math.max(15 * 1000, Math.floor(ttlMs * 0.1)));
      if (now - session.lastActivityAt >= refreshThresholdMs || session.expiresAt - now < Math.floor(ttlMs * 0.85)) {
        session.lastActivityAt = now;
        session.expiresAt = now + ttlMs;
        this.sessions.set(tokenHash, session);
        await this.getDb().upsertSession(session).catch(() => undefined);
        renewed = true;
      }
    }

    return { session, user, renewed };
  }

  async revokeSession(token: string): Promise<void> {
    const tokenHash = hashSessionToken(token);
    this.sessions.delete(tokenHash);
    await this.getDb().deleteSessionByHash(tokenHash).catch(() => undefined);
  }

  async revokeUserSessions(userId: string): Promise<void> {
    for (const [tokenHash, sess] of this.sessions.entries()) {
      if (sess.userId === userId) {
        this.sessions.delete(tokenHash);
      }
    }
    await this.getDb().deleteSessionsByUser(userId).catch(() => undefined);
  }

  clearInMemorySessionCache(): void {
    this.sessions.clear();
  }

  // Group management
  private async createGroupInternal(input: {
    name: string;
    description: string;
    ssoGroupClaimValue: string;
    canShare?: boolean;
  }): Promise<GroupRecord> {
    const id = `grp_${crypto.randomBytes(6).toString('hex')}`;
    const group: GroupRecord = {
      id,
      name: input.name.trim(),
      description: input.description.trim(),
      ssoGroupClaimValue: input.ssoGroupClaimValue.trim(),
      canShare: Boolean(input.canShare),
      createdAt: new Date().toISOString(),
    };
    this.groups.set(id, group);
    await this.getDb().upsertGroup(group);
    return group;
  }

  listGroups(): GroupRecord[] {
    return Array.from(this.groups.values()).sort((a, b) => a.name.localeCompare(b.name, 'de'));
  }

  getGroupById(id: string): GroupRecord | undefined {
    return this.groups.get(id);
  }

  async createGroup(input: {
    name: string;
    description: string;
    ssoGroupClaimValue: string;
    canShare?: boolean;
    memberIds?: string[];
  }): Promise<GroupRecord> {
    const name = input.name.trim();
    if (!name) throw new Error('Gruppenname erforderlich');
    if (Array.from(this.groups.values()).some((g) => g.name.toLowerCase() === name.toLowerCase())) {
      throw new Error(`Gruppe "${name}" existiert bereits`);
    }
    const group = await this.createGroupInternal({
      name,
      description: input.description || '',
      ssoGroupClaimValue: input.ssoGroupClaimValue || '',
      canShare: Boolean(input.canShare),
    });

    const assignedMembers: string[] = [];
    if (input.memberIds && input.memberIds.length > 0) {
      for (const uid of input.memberIds) {
        const user = this.users.get(uid);
        if (user && !user.groupIds.includes(group.id)) {
          user.groupIds.push(group.id);
          assignedMembers.push(user.id);
        }
      }
    }

    await this.getDb().upsertGroup(group, assignedMembers);
    return group;
  }

  async updateGroup(
    groupId: string,
    patch: {
      name?: string;
      description?: string;
      ssoGroupClaimValue?: string;
      canShare?: boolean;
      memberIds?: string[];
    }
  ): Promise<GroupRecord> {
    const group = this.groups.get(groupId);
    if (!group) throw new Error('Gruppe nicht gefunden');

    if (patch.name !== undefined && patch.name.trim()) {
      group.name = patch.name.trim();
    }
    if (patch.description !== undefined) {
      group.description = patch.description.trim();
    }
    if (patch.ssoGroupClaimValue !== undefined) {
      group.ssoGroupClaimValue = patch.ssoGroupClaimValue.trim();
    }
    if (patch.canShare !== undefined) {
      group.canShare = Boolean(patch.canShare);
    }

    let nextMemberIds: string[] | undefined;
    if (patch.memberIds !== undefined) {
      const nextSet = new Set(patch.memberIds.filter((uid) => this.users.has(uid)));
      for (const u of this.users.values()) {
        const has = u.groupIds.includes(groupId);
        const shouldHave = nextSet.has(u.id);
        if (has && !shouldHave) {
          u.groupIds = u.groupIds.filter((g) => g !== groupId);
        } else if (!has && shouldHave) {
          u.groupIds.push(groupId);
        }
      }
      nextMemberIds = Array.from(nextSet);
    }

    await this.getDb().upsertGroup(group, nextMemberIds);
    return group;
  }

  async deleteGroup(groupId: string): Promise<void> {
    if (!this.groups.has(groupId)) throw new Error('Gruppe nicht gefunden');
    for (const u of this.users.values()) {
      if (u.groupIds.includes(groupId)) {
        u.groupIds = u.groupIds.filter((g) => g !== groupId);
      }
    }
    this.groups.delete(groupId);
    for (const [sid, s] of this.shares.entries()) {
      if (s.targetType === 'group' && s.targetId === groupId) {
        this.shares.delete(sid);
      }
    }
    for (const [key, imp] of this.shareImports.entries()) {
      if (!this.shares.has(imp.shareId)) {
        this.shareImports.delete(key);
      }
    }
    await this.getDb().deleteGroup(groupId);
  }

  // ============================================================================
  // Read-Only Web Shares (never written automatically to recipient KDBX files)
  // ============================================================================
  listShareDirectory(excludeUserId: string): ShareDirectoryDto {
    const users = Array.from(this.users.values())
      .filter((u) => u.active && u.id !== excludeUserId)
      .sort((a, b) => a.displayName.localeCompare(b.displayName, 'de'))
      .map((u) => ({
        id: u.id,
        username: u.username,
        displayName: u.displayName,
      }));

    const groups = Array.from(this.groups.values())
      .sort((a, b) => a.name.localeCompare(b.name, 'de'))
      .map((g) => ({
        id: g.id,
        name: g.name,
        memberCount: Array.from(this.users.values()).filter((u) => u.active && u.groupIds.includes(g.id)).length,
      }));

    return { users, groups };
  }

  private resolveTargetName(targetType: ShareTargetType, targetId: string): string {
    if (targetType === 'user') {
      const u = this.users.get(targetId);
      return u ? `${u.displayName} (${u.username})` : 'Unbekannter Benutzer';
    }
    const g = this.groups.get(targetId);
    return g ? g.name : 'Unbekannte Gruppe';
  }

  async createShare(
    owner: UserRecord,
    input: {
      itemType: ShareItemType;
      sourceItemId: string;
      sourceLabel: string;
      targetType: ShareTargetType;
      targetId: string;
      note?: string;
      sharedFields?: ShareFieldOptions;
    }
  ): Promise<{ share: OutgoingShareDto; updated: boolean }> {
    if (!this.userCanShare(owner)) {
      throw new Error('Sie besitzen keine Benutzer- oder Gruppenberechtigung zum Teilen von Einträgen');
    }
    if (input.targetType === 'user') {
      if (input.targetId === owner.id) {
        throw new Error('Sie können Einträge nicht mit sich selbst teilen');
      }
      const targetUser = this.users.get(input.targetId);
      if (!targetUser || !targetUser.active) {
        throw new Error('Ziel-Benutzer nicht gefunden oder gesperrt');
      }
    } else {
      const targetGroup = this.groups.get(input.targetId);
      if (!targetGroup) {
        throw new Error('Ziel-Gruppe nicht gefunden');
      }
    }

    const matchingShares = Array.from(this.shares.values()).filter(
      (s) =>
        s.ownerUserId === owner.id &&
        s.itemType === input.itemType &&
        s.sourceItemId === input.sourceItemId &&
        s.targetType === input.targetType &&
        s.targetId === input.targetId
    );
    if (matchingShares.length > 0) {
      // Update the existing share in-place instead of creating a duplicate
      matchingShares.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
      const [primary, ...duplicates] = matchingShares;
      primary.sourceLabel = input.sourceLabel.trim() || primary.sourceLabel;
      primary.note = (input.note || '').trim().slice(0, 400);
      primary.sharedFields = normalizeShareFieldOptions(input.sharedFields);
      await this.getDb().upsertShare(primary);

      // Clean up any legacy duplicate records for the exact same item + recipient
      for (const dup of duplicates) {
        this.shares.delete(dup.id);
        for (const [key, imp] of this.shareImports.entries()) {
          if (imp.shareId === dup.id) {
            this.shareImports.delete(key);
          }
        }
        await this.getDb().deleteShare(dup.id);
      }

      return { share: this.toOutgoingShareDto(primary), updated: true };
    }

    const record: VaultShareRecord = {
      id: `shr_${crypto.randomBytes(6).toString('hex')}`,
      ownerUserId: owner.id,
      itemType: input.itemType,
      sourceItemId: input.sourceItemId,
      sourceLabel: input.sourceLabel.trim() || (input.itemType === 'folder' ? 'Ordner' : 'Eintrag'),
      targetType: input.targetType,
      targetId: input.targetId,
      note: (input.note || '').trim().slice(0, 400),
      sharedFields: normalizeShareFieldOptions(input.sharedFields),
      createdAt: new Date().toISOString(),
    };

    this.shares.set(record.id, record);
    await this.getDb().upsertShare(record);
    return { share: this.toOutgoingShareDto(record), updated: false };
  }

  async updateShare(
    requestingUser: UserRecord,
    shareId: string,
    patch: {
      note?: string;
      sharedFields?: ShareFieldOptions;
    }
  ): Promise<OutgoingShareDto> {
    const share = this.shares.get(shareId);
    if (!share) {
      throw new Error('Freigabe nicht gefunden');
    }
    if (share.ownerUserId !== requestingUser.id && requestingUser.role !== 'admin') {
      throw new Error('Sie dürfen nur eigene Freigaben bearbeiten');
    }
    if (patch.note !== undefined) {
      share.note = patch.note.trim().slice(0, 400);
    }
    if (patch.sharedFields !== undefined) {
      share.sharedFields = normalizeShareFieldOptions(patch.sharedFields);
    }
    await this.getDb().upsertShare(share);
    return this.toOutgoingShareDto(share);
  }

  getOwnedShare(requestingUser: UserRecord, shareId: string): VaultShareRecord {
    const share = this.shares.get(shareId);
    if (!share) {
      throw new Error('Freigabe nicht gefunden');
    }
    if (share.ownerUserId !== requestingUser.id && requestingUser.role !== 'admin') {
      throw new Error('Sie dürfen nur eigene Freigaben widerrufen');
    }
    return share;
  }

  async deleteShare(requestingUser: UserRecord, shareId: string): Promise<void> {
    const share = this.getOwnedShare(requestingUser, shareId);
    this.shares.delete(share.id);
    for (const [key, imp] of this.shareImports.entries()) {
      if (imp.shareId === shareId) {
        this.shareImports.delete(key);
      }
    }
    await this.getDb().deleteShare(shareId);
  }

  async syncRenamedFolderShares(ownerUserId: string, folderId: string, newFolderName: string): Promise<number> {
    let updated = 0;
    for (const share of this.shares.values()) {
      if (share.ownerUserId === ownerUserId && share.itemType === 'folder' && share.sourceItemId === folderId) {
        share.sourceLabel = newFolderName;
        await this.getDb().upsertShare(share);
        updated += 1;
      }
    }
    return updated;
  }

  async cleanupDeletedFolderShares(ownerUserId: string, folderId: string): Promise<number> {
    const toRemove: string[] = [];
    for (const share of this.shares.values()) {
      if (share.ownerUserId === ownerUserId && share.itemType === 'folder' && share.sourceItemId === folderId) {
        toRemove.push(share.id);
      }
    }
    for (const shareId of toRemove) {
      this.shares.delete(shareId);
      for (const [key, imp] of this.shareImports.entries()) {
        if (imp.shareId === shareId) {
          this.shareImports.delete(key);
        }
      }
      await this.getDb().deleteShare(shareId);
    }
    return toRemove.length;
  }

  toOutgoingShareDto(share: VaultShareRecord): OutgoingShareDto {
    let totalImports = 0;
    for (const imp of this.shareImports.values()) {
      if (imp.shareId === share.id) totalImports += imp.importCount;
    }
    return {
      id: share.id,
      itemType: share.itemType,
      sourceItemId: share.sourceItemId,
      sourceLabel: share.sourceLabel,
      targetType: share.targetType,
      targetId: share.targetId,
      targetName: this.resolveTargetName(share.targetType, share.targetId),
      note: share.note,
      sharedFields: normalizeShareFieldOptions(share.sharedFields),
      createdAt: share.createdAt,
      totalImports,
    };
  }

  listOutgoingShares(ownerUserId: string): OutgoingShareDto[] {
    return Array.from(this.shares.values())
      .filter((s) => s.ownerUserId === ownerUserId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((s) => this.toOutgoingShareDto(s));
  }

  listIncomingShareRecords(recipient: UserRecord): Array<{ share: VaultShareRecord; owner: UserRecord; targetName: string }> {
    const out: Array<{ share: VaultShareRecord; owner: UserRecord; targetName: string }> = [];
    for (const share of this.shares.values()) {
      if (share.ownerUserId === recipient.id) continue;
      const owner = this.users.get(share.ownerUserId);
      if (!owner || !owner.active) continue;
      const isRecipient =
        (share.targetType === 'user' && share.targetId === recipient.id) ||
        (share.targetType === 'group' && recipient.groupIds.includes(share.targetId));
      if (!isRecipient) continue;
      out.push({
        share,
        owner,
        targetName: this.resolveTargetName(share.targetType, share.targetId),
      });
    }
    return out.sort((a, b) => b.share.createdAt.localeCompare(a.share.createdAt));
  }

  getAuthorizedShareForRecipient(
    recipient: UserRecord,
    shareId: string
  ): { share: VaultShareRecord; owner: UserRecord; targetName: string } | null {
    const share = this.shares.get(shareId);
    if (!share || share.ownerUserId === recipient.id) return null;
    const owner = this.users.get(share.ownerUserId);
    if (!owner || !owner.active) return null;
    const isRecipient =
      (share.targetType === 'user' && share.targetId === recipient.id) ||
      (share.targetType === 'group' && recipient.groupIds.includes(share.targetId));
    if (!isRecipient) return null;
    return {
      share,
      owner,
      targetName: this.resolveTargetName(share.targetType, share.targetId),
    };
  }

  getShareImportInfo(shareId: string, userId: string): { importCount: number; lastImportedAt: string | null } {
    const rec = this.shareImports.get(`${shareId}:${userId}`);
    return {
      importCount: rec?.importCount || 0,
      lastImportedAt: rec?.lastImportedAt || null,
    };
  }

  async recordShareImport(shareId: string, userId: string): Promise<VaultShareImportRecord> {
    const key = `${shareId}:${userId}`;
    const existing = this.shareImports.get(key);
    const next: VaultShareImportRecord = {
      shareId,
      userId,
      importCount: (existing?.importCount || 0) + 1,
      lastImportedAt: new Date().toISOString(),
    };
    this.shareImports.set(key, next);
    await this.getDb().recordShareImport(next);
    return next;
  }

  // SSO configuration & JIT user provisioning
  getSsoConfig(): Omit<SsoConfig, 'oidcClientSecretEnc'> {
    const { oidcClientSecretEnc: _redacted, ...publicConfig } = this.ssoConfig;
    return { ...publicConfig };
  }

  getOidcClientSecretStatus(): {
    configured: boolean;
    source: OidcClientSecretSource;
    storedInDb: boolean;
    decryptable: boolean;
  } {
    const hasEnv = Boolean(process.env.OIDC_CLIENT_SECRET?.trim());
    const storedEnc = this.ssoConfig.oidcClientSecretEnc?.trim() || '';
    const storedInDb = Boolean(storedEnc);
    let decryptable = false;
    if (storedInDb) {
      try {
        decryptable = decryptSecret(storedEnc).length > 0;
      } catch {
        decryptable = false;
      }
    }
    if (hasEnv) {
      return { configured: true, source: 'env', storedInDb, decryptable };
    }
    if (storedInDb && decryptable) {
      return { configured: true, source: 'database', storedInDb: true, decryptable: true };
    }
    return { configured: false, source: 'none', storedInDb, decryptable };
  }

  getEffectiveOidcClientSecret(): string | null {
    const envSecret = process.env.OIDC_CLIENT_SECRET?.trim();
    if (envSecret) {
      return envSecret;
    }
    const storedEnc = this.ssoConfig.oidcClientSecretEnc?.trim();
    if (!storedEnc) {
      return null;
    }
    try {
      const plaintext = decryptSecret(storedEnc).trim();
      return plaintext || null;
    } catch {
      return null;
    }
  }

  async updateSsoConfig(patch: SsoConfigUpdatePatch): Promise<Omit<SsoConfig, 'oidcClientSecretEnc'>> {
    let nextEncryptedSecret = this.ssoConfig.oidcClientSecretEnc;
    if (patch.clearOidcClientSecret) {
      nextEncryptedSecret = undefined;
    } else if (typeof patch.oidcClientSecret === 'string' && patch.oidcClientSecret.trim().length > 0) {
      const trimmedSecret = patch.oidcClientSecret.trim();
      if (trimmedSecret.length > 1024) {
        throw new Error('OIDC Client Secret darf maximal 1024 Zeichen lang sein');
      }
      nextEncryptedSecret = encryptSecret(trimmedSecret);
    }

    const nextConfig: SsoConfig = {
      enabled: patch.enabled ?? this.ssoConfig.enabled,
      protocol: 'oidc',
      providerName: patch.providerName !== undefined ? patch.providerName.trim() : this.ssoConfig.providerName,
      issuerUrl: patch.issuerUrl !== undefined ? patch.issuerUrl.trim() : this.ssoConfig.issuerUrl,
      clientId: patch.clientId !== undefined ? patch.clientId.trim() : this.ssoConfig.clientId,
      scopes: patch.scopes !== undefined ? patch.scopes.trim() : this.ssoConfig.scopes,
      groupClaim: patch.groupClaim !== undefined ? patch.groupClaim.trim() : this.ssoConfig.groupClaim,
      adminGroupValue: patch.adminGroupValue !== undefined ? patch.adminGroupValue.trim() : this.ssoConfig.adminGroupValue,
      autoProvisionUsers: patch.autoProvisionUsers ?? this.ssoConfig.autoProvisionUsers,
      allowLocalFallback: patch.allowLocalFallback ?? this.ssoConfig.allowLocalFallback,
      updatedAt: new Date().toISOString(),
    };
    if (nextConfig.enabled && (!nextConfig.issuerUrl || !nextConfig.clientId)) {
      throw new Error('Für aktiviertes OpenID Connect sind Issuer / Discovery URL und Client ID erforderlich');
    }
    if (!nextConfig.enabled) {
      nextConfig.allowLocalFallback = true;
    }
    if (nextEncryptedSecret) {
      nextConfig.oidcClientSecretEnc = nextEncryptedSecret;
    } else {
      delete nextConfig.oidcClientSecretEnc;
    }

    this.ssoConfig = nextConfig;
    clearOidcCaches();
    await this.getDb().saveSetting('sso_config', this.ssoConfig);
    return this.getSsoConfig();
  }

  async authenticateOrProvisionSsoUser(claims: {
    subject: string;
    email: string;
    emailVerified?: boolean;
    displayName: string;
    preferredUsername?: string;
    groups: string[];
  }): Promise<{ user: UserRecord; provisioned: boolean }> {
    const email = claims.email.trim().toLowerCase();
    const lockKey = email || claims.subject;

    return this.withSsoProvisionLock(lockKey, async () => {
      const mappedGroupIds = Array.from(this.groups.values())
        .filter(
          (g) =>
            g.ssoGroupClaimValue &&
            claims.groups.some((cg) => cg.toLowerCase() === g.ssoGroupClaimValue.toLowerCase())
        )
        .map((g) => g.id);

      const isAdminByClaim =
        Boolean(this.ssoConfig.adminGroupValue) &&
        claims.groups.some((cg) => cg.toLowerCase() === this.ssoConfig.adminGroupValue.toLowerCase());

      // 1. Primary lookup by immutable OIDC issuer|sub binding
      let user = Array.from(this.users.values()).find(
        (u) => u.ssoSubject && u.ssoSubject === claims.subject
      );

      // 2. Fallback email-based lookup with strict Pre-Hijacking protection
      if (!user && email) {
        const emailMatch = this.findUserByEmail(email);
        if (emailMatch) {
          // Never allow a different OIDC subject to take over an already-bound SSO account
          if (emailMatch.ssoSubject && emailMatch.ssoSubject !== claims.subject) {
            throw new Error(
              'Diese E-Mail-Adresse ist bereits mit einer anderen SSO-Identität verknüpft'
            );
          }
          // Reject unverified email claims from auto-linking to any existing account
          if (claims.emailVerified === false) {
            throw new Error(
              'Automatische Kontoverknüpfung abgelehnt: Die E-Mail-Adresse ist beim SSO-Anbieter nicht verifiziert'
            );
          }
          // Existing local password accounts require an explicitly verified email from the IdP
          if (emailMatch.authSource === 'local' && claims.emailVerified !== true) {
            throw new Error(
              'Für die Verknüpfung eines bestehenden lokalen Kontos mit SSO muss der Anbieter eine verifizierte E-Mail-Adresse (email_verified=true) bestätigen'
            );
          }
          user = emailMatch;
        }
      }

      if (user) {
        if (!user.active) {
          throw new Error('Dieses Benutzerkonto ist gesperrt');
        }
        if (!user.ssoSubject && claims.subject) {
          user.ssoSubject = claims.subject;
        }
        const nextGroups = Array.from(new Set([...user.groupIds, ...mappedGroupIds]));
        user.groupIds = nextGroups;
        user.displayName = claims.displayName.trim() || user.displayName;
        if (isAdminByClaim) user.role = 'admin';
        await this.getDb().upsertUser(user);
        return { user, provisioned: false };
      }

      if (!this.ssoConfig.autoProvisionUsers) {
        throw new Error('Benutzer nicht gefunden und automatische SSO-Bereitstellung ist deaktiviert');
      }

      let baseUsername = this.normalizeUsername(claims.preferredUsername || email.split('@')[0] || 'sso-user');
      if (!this.validateUsername(baseUsername)) {
        baseUsername = `sso_${crypto.randomBytes(4).toString('hex')}`;
      }
      let candidate = baseUsername;
      let suffix = 1;
      while (this.findUserByUsername(candidate)) {
        candidate = `${baseUsername}.${suffix++}`;
      }

      user = await this.createUser({
        username: candidate,
        email,
        displayName: claims.displayName.trim() || candidate,
        role: isAdminByClaim ? 'admin' : 'member',
        authSource: 'oidc',
        ssoSubject: claims.subject,
        password: null,
        groupIds: mappedGroupIds,
        seedEntries: [],
      });

      return { user, provisioned: true };
    });
  }

  // WebDAV Class 2 Lock management
  acquireWebDavLock(username: string, owner: string): WebDavLockRecord {
    const key = username.toLowerCase();
    const existing = this.locks.get(key);
    if (existing && existing.expiresAt > Date.now()) {
      existing.expiresAt = Date.now() + 5 * 60 * 1000;
      return existing;
    }
    const lock: WebDavLockRecord = {
      token: `opaquelocktoken:${crypto.randomUUID()}`,
      username: key,
      owner: owner || username,
      expiresAt: Date.now() + 5 * 60 * 1000,
    };
    this.locks.set(key, lock);
    return lock;
  }

  releaseWebDavLock(username: string, token?: string): boolean {
    const key = username.toLowerCase();
    const existing = this.locks.get(key);
    if (!existing) return true;
    if (token && !token.includes(existing.token)) {
      return false;
    }
    this.locks.delete(key);
    return true;
  }

  // ============================================================================
  // Database Status, Env-Configured DB Sync & Offline SQL Export
  // ============================================================================
  async getDatabaseStatus(): Promise<DatabaseStatusDto> {
    const db = this.getDb();
    this.mariadbConfig = readEnvMariaDbConfig();
    this.sqlitePath = resolveSafeSqlitePath(process.env.SQLITE_PATH);

    const [serverVersion, tableCounts, snapshot] = await Promise.all([
      db.getServerVersion(),
      db.getTableCounts(),
      db.readSnapshot(),
    ]);

    const statelessMode = this.isStatelessMode();
    let sqliteFileSizeBytes = 0;
    let sqliteJournalMode = 'wal';
    if (db instanceof SqliteAdapter) {
      sqliteFileSizeBytes = await db.getFileSizeBytes();
      sqliteJournalMode = db.getJournalMode();
    } else if (!statelessMode) {
      try {
        const st = await fs.stat(this.sqlitePath);
        sqliteFileSizeBytes = st.size;
      } catch {
        sqliteFileSizeBytes = 0;
      }
    }

    const syncTargetEngine: DatabaseEngine = db.engine === 'sqlite' ? 'mariadb' : 'sqlite';
    const syncTargetConfigured =
      syncTargetEngine === 'mariadb'
        ? Boolean(this.mariadbConfig)
        : !statelessMode || Boolean(process.env.SQLITE_PATH?.trim());
    const syncTargetLabel =
      syncTargetEngine === 'mariadb'
        ? this.mariadbConfig
          ? `${this.mariadbConfig.user}@${this.mariadbConfig.host}:${this.mariadbConfig.port}/${this.mariadbConfig.database}${this.mariadbConfig.ssl ? ' (TLS)' : ''}`
          : 'Nicht über Umgebungsvariablen (MARIADB_*) konfiguriert'
        : path.relative(process.cwd(), this.sqlitePath) || this.sqlitePath;

    return {
      activeEngine: db.engine,
      configuredViaEnv: true,
      statelessMode,
      syncTargetEngine,
      syncTargetConfigured,
      syncTargetLabel,
      sqlitePath: path.relative(process.cwd(), this.sqlitePath) || this.sqlitePath,
      sqliteFileSizeBytes,
      sqliteJournalMode,
      mariadbConfigured: Boolean(this.mariadbConfig),
      mariadbHost: this.mariadbConfig?.host || '',
      mariadbPort: this.mariadbConfig?.port || 3306,
      mariadbDatabase: this.mariadbConfig?.database || 'tresor_rs',
      mariadbUser: this.mariadbConfig?.user || '',
      mariadbSsl: Boolean(this.mariadbConfig?.ssl),
      mariadbHasPassword: Boolean(this.mariadbConfig?.password),
      serverVersion,
      schemaVersion: CURRENT_SCHEMA_VERSION,
      tableCounts,
      migrations: snapshot.migrations,
    };
  }

  async testDatabaseConnection(input: {
    engine: DatabaseEngine;
  }): Promise<{
    ok: boolean;
    engine: DatabaseEngine;
    serverVersion: string;
    latencyMs: number;
    targetLabel: string;
  }> {
    const started = performance.now();
    this.mariadbConfig = readEnvMariaDbConfig();
    this.sqlitePath = resolveSafeSqlitePath(process.env.SQLITE_PATH);

    if (input.engine === 'mariadb') {
      if (!this.mariadbConfig) {
        throw new Error(
          'MariaDB ist nicht über Umgebungsvariablen konfiguriert (erforderlich: MARIADB_HOST, MARIADB_USER, MARIADB_PASSWORD, MARIADB_DATABASE).'
        );
      }
      const cfg = this.mariadbConfig;
      const adapter = new MariaDbAdapter(cfg);
      try {
        const serverVersion = await adapter.getServerVersion();
        return {
          ok: true,
          engine: 'mariadb',
          serverVersion,
          latencyMs: Math.round(performance.now() - started),
          targetLabel: `${cfg.host}:${cfg.port}/${cfg.database}`,
        };
      } finally {
        await adapter.close().catch(() => undefined);
      }
    }

    const safePath = this.sqlitePath;
    const adapter = new SqliteAdapter(safePath);
    try {
      await adapter.initSchema();
      const serverVersion = await adapter.getServerVersion();
      return {
        ok: true,
        engine: 'sqlite',
        serverVersion,
        latencyMs: Math.round(performance.now() - started),
        targetLabel: path.relative(process.cwd(), safePath) || safePath,
      };
    } finally {
      await adapter.close().catch(() => undefined);
    }
  }

  async migrateDatabase(input: {
    targetEngine: DatabaseEngine;
  }): Promise<{ report: MigrationReport; status: DatabaseStatusDto }> {
    if (this.migrationLock) {
      throw new Error('Eine Datenbank-Synchronisation läuft bereits');
    }
    this.migrationLock = true;
    let targetAdapter: DatabaseAdapter | null = null;

    try {
      const source = this.getDb();
      this.mariadbConfig = readEnvMariaDbConfig();
      this.sqlitePath = resolveSafeSqlitePath(process.env.SQLITE_PATH);

      if (input.targetEngine === source.engine) {
        throw new Error(
          `Quell- und Ziel-Datenbank sind identisch (${source.engine.toUpperCase()}). Zum Wechsel der aktiven Datenbank setzen Sie DB_TYPE in den Umgebungsvariablen und starten den Container neu.`
        );
      }

      if (input.targetEngine === 'mariadb') {
        if (!this.mariadbConfig) {
          throw new Error(
            'MariaDB ist nicht über Umgebungsvariablen konfiguriert (erforderlich: MARIADB_HOST, MARIADB_USER, MARIADB_PASSWORD, MARIADB_DATABASE).'
          );
        }
        targetAdapter = new MariaDbAdapter(this.mariadbConfig);
      } else {
        targetAdapter = new SqliteAdapter(this.sqlitePath);
      }

      const report = await migrateBetweenAdapters(source, targetAdapter);

      // Record sync log entry in active source DB (never switches active engine at runtime; DB_TYPE env controls active engine)
      await source.appendMigrationLog({
        id: `${report.id}_src`,
        sourceEngine: report.sourceEngine,
        targetEngine: report.targetEngine,
        usersMigrated: report.usersMigrated,
        groupsMigrated: report.groupsMigrated,
        membershipsMigrated: report.membershipsMigrated,
        settingsMigrated: report.settingsMigrated,
        status: 'completed',
        summary: `Datenbank-Sync: ${report.sourceEngine.toUpperCase()} → ${report.targetEngine.toUpperCase()} (${report.usersMigrated} Benutzer, ${report.groupsMigrated} Gruppen, ${report.durationMs} ms)`,
        migratedAt: report.migratedAt,
      });

      const status = await this.getDatabaseStatus();
      return { report, status };
    } finally {
      if (targetAdapter) {
        await targetAdapter.close().catch(() => undefined);
      }
      this.migrationLock = false;
    }
  }

  async exportDatabaseSql(targetEngine: DatabaseEngine): Promise<{
    filename: string;
    sql: string;
    targetEngine: DatabaseEngine;
  }> {
    const snapshot = await this.getDb().readSnapshot();
    const sql = generateSqlExport(snapshot, targetEngine);
    const stamp = new Date().toISOString().slice(0, 10);
    return {
      filename: `tresor-rs-migration-${targetEngine}-${stamp}.sql`,
      sql,
      targetEngine,
    };
  }

  // ============================================================================
  // Vault & WebDAV Object Storage (Local Filesystem <-> S3 <-> External WebDAV)
  // ============================================================================
  private getS3SecretStatus(): {
    configured: boolean;
    source: StorageSecretSource;
    storedInDb: boolean;
    decryptable: boolean;
    secret: string;
  } {
    const envSecret = process.env.S3_SECRET_ACCESS_KEY?.trim() || '';
    const enc = this.storageConfig.s3?.secretAccessKeyEnc?.trim() || '';
    let dbSecret = '';
    let decryptable = false;
    if (enc) {
      try {
        dbSecret = decryptSecret(enc);
        decryptable = dbSecret.length > 0;
      } catch {
        dbSecret = '';
        decryptable = false;
      }
    }

    if (envSecret) {
      return {
        configured: true,
        source: 'env',
        storedInDb: Boolean(enc),
        decryptable,
        secret: envSecret,
      };
    }
    if (dbSecret) {
      return {
        configured: true,
        source: 'database',
        storedInDb: true,
        decryptable: true,
        secret: dbSecret,
      };
    }
    return {
      configured: false,
      source: 'none',
      storedInDb: Boolean(enc),
      decryptable: false,
      secret: '',
    };
  }

  private getWebDavPasswordStatus(): {
    configured: boolean;
    source: StorageSecretSource;
    storedInDb: boolean;
    decryptable: boolean;
    secret: string;
  } {
    const envSecret = process.env.WEBDAV_STORAGE_PASSWORD ?? '';
    const enc = this.storageConfig.webdav?.passwordEnc?.trim() || '';
    let dbSecret = '';
    let decryptable = false;
    if (enc) {
      try {
        dbSecret = decryptSecret(enc);
        decryptable = dbSecret.length > 0;
      } catch {
        dbSecret = '';
        decryptable = false;
      }
    }

    if (envSecret) {
      return {
        configured: true,
        source: 'env',
        storedInDb: Boolean(enc),
        decryptable,
        secret: envSecret,
      };
    }
    if (dbSecret) {
      return {
        configured: true,
        source: 'database',
        storedInDb: true,
        decryptable: true,
        secret: dbSecret,
      };
    }
    return {
      configured: false,
      source: 'none',
      storedInDb: Boolean(enc),
      decryptable: false,
      secret: '',
    };
  }

  private resolveS3ConfigInput(input?: Partial<S3ConfigInput>, options: { requireSecret?: boolean } = {}): S3ConfigInput {
    const envCfg = (() => {
      try {
        return readEnvS3Config();
      } catch {
        return null;
      }
    })();
    const dbCfg = this.storageConfig.s3;
    const secretStatus = this.getS3SecretStatus();

    const providedSecret =
      typeof input?.secretAccessKey === 'string' && input.secretAccessKey.trim().length > 0
        ? input.secretAccessKey.trim()
        : secretStatus.secret;

    const endpoint =
      input?.endpoint !== undefined
        ? input.endpoint
        : dbCfg?.endpoint ?? envCfg?.endpoint ?? '';
    const region =
      input?.region !== undefined
        ? input.region
        : dbCfg?.region ?? envCfg?.region ?? 'eu-central-1';
    const bucket =
      input?.bucket !== undefined
        ? input.bucket
        : dbCfg?.bucket ?? envCfg?.bucket ?? '';
    const prefix =
      input?.prefix !== undefined
        ? input.prefix
        : dbCfg?.prefix ?? envCfg?.prefix ?? '';
    const accessKeyId =
      input?.accessKeyId !== undefined
        ? input.accessKeyId
        : dbCfg?.accessKeyId ?? envCfg?.accessKeyId ?? '';
    const forcePathStyle =
      typeof input?.forcePathStyle === 'boolean'
        ? input.forcePathStyle
        : dbCfg?.forcePathStyle ?? envCfg?.forcePathStyle;
    const encryptObjects =
      typeof input?.encryptObjects === 'boolean'
        ? input.encryptObjects
        : dbCfg?.encryptObjects ?? envCfg?.encryptObjects ?? false;
    const obfuscateKeys =
      typeof input?.obfuscateKeys === 'boolean'
        ? input.obfuscateKeys
        : dbCfg?.obfuscateKeys ?? envCfg?.obfuscateKeys ?? false;

    return validateS3Config(
      {
        endpoint,
        region,
        bucket,
        prefix,
        accessKeyId,
        secretAccessKey: providedSecret,
        forcePathStyle,
        encryptObjects,
        obfuscateKeys,
      },
      options
    );
  }

  private resolveWebDavConfigInput(
    input?: Partial<WebDavStorageConfigInput>,
    options: { requireSecret?: boolean } = {}
  ): WebDavStorageConfigInput {
    const envCfg = (() => {
      try {
        return readEnvWebDavStorageConfig();
      } catch {
        return null;
      }
    })();
    const dbCfg = this.storageConfig.webdav;
    const secretStatus = this.getWebDavPasswordStatus();

    const providedPassword =
      typeof input?.password === 'string' && input.password.length > 0
        ? input.password
        : secretStatus.secret;

    const url =
      input?.url !== undefined
        ? input.url
        : dbCfg?.url ?? envCfg?.url ?? '';
    const username =
      input?.username !== undefined
        ? input.username
        : dbCfg?.username ?? envCfg?.username ?? '';
    const prefix =
      input?.prefix !== undefined
        ? input.prefix
        : dbCfg?.prefix ?? envCfg?.prefix ?? '';
    const encryptObjects =
      typeof input?.encryptObjects === 'boolean'
        ? input.encryptObjects
        : dbCfg?.encryptObjects ?? envCfg?.encryptObjects ?? false;
    const obfuscateKeys =
      typeof input?.obfuscateKeys === 'boolean'
        ? input.obfuscateKeys
        : dbCfg?.obfuscateKeys ?? envCfg?.obfuscateKeys ?? false;

    return validateWebDavStorageConfig(
      {
        url,
        username,
        password: providedPassword,
        prefix,
        encryptObjects,
        obfuscateKeys,
      },
      options
    );
  }

  private async initializeStorageBackend(): Promise<void> {
    this.s3FallbackWarning = null;

    const envStorageType = process.env.STORAGE_TYPE?.trim().toLowerCase() || '';
    if (envStorageType && envStorageType !== 'local' && envStorageType !== 's3' && envStorageType !== 'webdav') {
      throw new Error(`Ungültiger Wert für STORAGE_TYPE="${process.env.STORAGE_TYPE}" (erwartet: "local", "s3" oder "webdav")`);
    }

    const desiredBackend: StorageBackendType =
      envStorageType === 's3' || envStorageType === 'webdav' || envStorageType === 'local'
        ? envStorageType
        : this.storageConfig.activeBackend === 's3' || this.storageConfig.activeBackend === 'webdav'
          ? this.storageConfig.activeBackend
          : 'local';

    const strictRemote = this.db?.engine === 'mariadb' && (envStorageType === 's3' || envStorageType === 'webdav');

    if (desiredBackend === 's3') {
      try {
        const s3Cfg = this.resolveS3ConfigInput(undefined, { requireSecret: true });
        const s3Adapter = new S3VaultStorageAdapter(s3Cfg);
        await s3Adapter.listVaultSummary();
        this.storage = s3Adapter;
        this.storageConfig = {
          ...this.storageConfig,
          activeBackend: 's3',
          s3: {
            endpoint: s3Cfg.endpoint,
            region: s3Cfg.region,
            bucket: s3Cfg.bucket,
            prefix: s3Cfg.prefix,
            accessKeyId: s3Cfg.accessKeyId,
            secretAccessKeyEnc: this.storageConfig.s3?.secretAccessKeyEnc,
            forcePathStyle: s3Cfg.forcePathStyle,
            encryptObjects: s3Cfg.encryptObjects,
            obfuscateKeys: s3Cfg.obfuscateKeys,
          },
          updatedAt: this.storageConfig.updatedAt || new Date().toISOString(),
        };
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (strictRemote) {
          throw new Error(
            `Zustandsloser Modus (DB_TYPE=mariadb + STORAGE_TYPE=s3): S3-Speicher beim Start nicht erreichbar (${msg}). Kein lokaler Fallback aktiviert.`
          );
        }
        this.s3FallbackWarning = `S3-Speicher beim Start nicht erreichbar (${msg}) — Fallback auf lokales Dateisystem aktiv.`;
        console.warn('[TresorRS]', this.s3FallbackWarning);
      }
    } else if (desiredBackend === 'webdav') {
      try {
        const wdCfg = this.resolveWebDavConfigInput(undefined, { requireSecret: true });
        const wdAdapter = new WebDavVaultStorageAdapter(wdCfg);
        await wdAdapter.listVaultSummary();
        this.storage = wdAdapter;
        this.storageConfig = {
          ...this.storageConfig,
          activeBackend: 'webdav',
          webdav: {
            url: wdCfg.url,
            username: wdCfg.username,
            passwordEnc: this.storageConfig.webdav?.passwordEnc,
            prefix: wdCfg.prefix,
            encryptObjects: wdCfg.encryptObjects,
            obfuscateKeys: wdCfg.obfuscateKeys,
          },
          updatedAt: this.storageConfig.updatedAt || new Date().toISOString(),
        };
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (strictRemote) {
          throw new Error(
            `Zustandsloser Modus (DB_TYPE=mariadb + STORAGE_TYPE=webdav): WebDAV-Speicher beim Start nicht erreichbar (${msg}). Kein lokaler Fallback aktiviert.`
          );
        }
        this.s3FallbackWarning = `WebDAV-Speicher beim Start nicht erreichbar (${msg}) — Fallback auf lokales Dateisystem aktiv.`;
        console.warn('[TresorRS]', this.s3FallbackWarning);
      }
    }

    // Only create local directories when local storage is actually active
    await this.localStorage.ensureDirectories();
    this.storage = this.localStorage;
  }

  async getStorageStatus(): Promise<StorageStatusDto> {
    const statelessMode = this.isStatelessMode();
    const localSummary = statelessMode
      ? { objectCount: 0, totalBytes: 0 }
      : await this.localStorage.listVaultSummary();

    let activeSummary = localSummary;
    if (this.storage.backend !== 'local') {
      try {
        activeSummary = await this.storage.listVaultSummary();
      } catch {
        activeSummary = { objectCount: this.users.size, totalBytes: 0 };
      }
    }

    const envS3 = (() => {
      try {
        return readEnvS3Config();
      } catch {
        return null;
      }
    })();
    const dbS3 = this.storageConfig.s3;
    const s3Secret = this.getS3SecretStatus();

    const s3Endpoint = dbS3?.endpoint ?? envS3?.endpoint ?? '';
    const s3Region = dbS3?.region ?? envS3?.region ?? 'eu-central-1';
    const s3Bucket = dbS3?.bucket ?? envS3?.bucket ?? '';
    const s3Prefix = dbS3?.prefix ?? envS3?.prefix ?? '';
    const s3AccessKeyId = dbS3?.accessKeyId ?? envS3?.accessKeyId ?? '';
    const s3ForcePathStyle = dbS3?.forcePathStyle ?? envS3?.forcePathStyle ?? true;
    const s3EncryptObjects = dbS3?.encryptObjects ?? envS3?.encryptObjects ?? false;
    const s3ObfuscateKeys = dbS3?.obfuscateKeys ?? envS3?.obfuscateKeys ?? false;
    const s3Configured = Boolean(s3Bucket && s3AccessKeyId && s3Secret.configured);

    const envWebDav = (() => {
      try {
        return readEnvWebDavStorageConfig();
      } catch {
        return null;
      }
    })();
    const dbWebDav = this.storageConfig.webdav;
    const webdavSecret = this.getWebDavPasswordStatus();

    const webdavUrl = dbWebDav?.url ?? envWebDav?.url ?? '';
    const webdavUsername = dbWebDav?.username ?? envWebDav?.username ?? '';
    const webdavPrefix = dbWebDav?.prefix ?? envWebDav?.prefix ?? '';
    const webdavEncryptObjects = dbWebDav?.encryptObjects ?? envWebDav?.encryptObjects ?? false;
    const webdavObfuscateKeys = dbWebDav?.obfuscateKeys ?? envWebDav?.obfuscateKeys ?? false;
    const webdavConfigured = Boolean(webdavUrl && webdavUsername && webdavSecret.configured);

    return {
      activeBackend: this.storage.backend,
      dbEngine: this.getDb().engine,
      statelessMode,
      localVaultsDir: path.relative(process.cwd(), VAULTS_DIR) || VAULTS_DIR,
      localObjectCount: localSummary.objectCount,
      localTotalBytes: localSummary.totalBytes,
      activeObjectCount: activeSummary.objectCount,
      activeTotalBytes: activeSummary.totalBytes,
      s3Configured,
      s3Endpoint,
      s3Region,
      s3Bucket,
      s3Prefix,
      s3AccessKeyId,
      s3ForcePathStyle,
      s3EncryptObjects,
      s3ObfuscateKeys,
      s3SecretConfigured: s3Secret.configured,
      s3SecretSource: s3Secret.source,
      s3SecretStoredInDb: s3Secret.storedInDb,
      s3SecretDecryptable: s3Secret.decryptable,
      webdavConfigured,
      webdavUrl,
      webdavUsername,
      webdavPrefix,
      webdavEncryptObjects,
      webdavObfuscateKeys,
      webdavPasswordConfigured: webdavSecret.configured,
      webdavPasswordSource: webdavSecret.source,
      webdavPasswordStoredInDb: webdavSecret.storedInDb,
      webdavPasswordDecryptable: webdavSecret.decryptable,
      persistenceConfigured: hasPersistentEncryptionKey(),
      s3FallbackWarning: this.s3FallbackWarning,
      migrations: [...this.storageMigrations],
    };
  }

  async testStorageConnection(input: {
    backend: StorageBackendType;
    s3?: Partial<S3ConfigInput>;
    webdav?: Partial<WebDavStorageConfigInput>;
  }): Promise<StorageTestResult> {
    if (input.backend === 'local') {
      const probe = await this.localStorage.testConnection();
      return {
        ok: true,
        backend: 'local',
        ...probe,
      };
    }

    if (input.backend === 'webdav') {
      const cfg = this.resolveWebDavConfigInput(input.webdav, { requireSecret: true });
      const adapter = new WebDavVaultStorageAdapter(cfg);
      const probe = await adapter.testConnection();
      return {
        ok: true,
        backend: 'webdav',
        ...probe,
      };
    }

    const cfg = this.resolveS3ConfigInput(input.s3, { requireSecret: true });
    const adapter = new S3VaultStorageAdapter(cfg);
    const probe = await adapter.testConnection();
    return {
      ok: true,
      backend: 's3',
      ...probe,
    };
  }

  async updateStorageConfig(input: {
    activeBackend?: StorageBackendType;
    s3?: Partial<S3ConfigInput>;
    webdav?: Partial<WebDavStorageConfigInput>;
    clearSecretAccessKey?: boolean;
    clearWebdavPassword?: boolean;
  }): Promise<StorageStatusDto> {
    const nextBackend: StorageBackendType =
      input.activeBackend === 's3' || input.activeBackend === 'webdav' || input.activeBackend === 'local'
        ? input.activeBackend
        : this.storage.backend;

    // --- S3 config ---
    const existingS3 = this.storageConfig.s3;
    let nextS3SecretEnc = existingS3?.secretAccessKeyEnc;
    if (input.clearSecretAccessKey) {
      nextS3SecretEnc = undefined;
    } else if (typeof input.s3?.secretAccessKey === 'string' && input.s3.secretAccessKey.trim().length > 0) {
      const rawSecret = input.s3.secretAccessKey.trim();
      if (rawSecret.length < 6 || rawSecret.length > 256) {
        throw new Error('S3 Secret Access Key muss zwischen 6 und 256 Zeichen lang sein');
      }
      nextS3SecretEnc = encryptSecret(rawSecret);
    }

    let nextS3Persisted = existingS3;
    let verifiedS3Adapter: S3VaultStorageAdapter | null = null;

    if (input.s3 || nextBackend === 's3') {
      const cfg = this.resolveS3ConfigInput(input.s3, { requireSecret: nextBackend === 's3' });

      if (
        this.storage instanceof S3VaultStorageAdapter &&
        nextBackend === 's3' &&
        this.users.size > 0 &&
        (cfg.encryptObjects !== this.storage.config.encryptObjects ||
          cfg.obfuscateKeys !== this.storage.config.obfuscateKeys ||
          cfg.bucket !== this.storage.config.bucket ||
          cfg.prefix !== this.storage.config.prefix)
      ) {
        throw new Error(
          'Änderungen an S3-Verschlüsselung, Dateinamen-Verschleierung, Bucket oder Präfix bei aktivem S3-Speicher erfordern „Live-Migration starten & umschalten“, damit alle bestehenden Tresore sauber umgewandelt werden.'
        );
      }

      nextS3Persisted = {
        endpoint: cfg.endpoint,
        region: cfg.region,
        bucket: cfg.bucket,
        prefix: cfg.prefix,
        accessKeyId: cfg.accessKeyId,
        ...(nextS3SecretEnc ? { secretAccessKeyEnc: nextS3SecretEnc } : {}),
        forcePathStyle: cfg.forcePathStyle,
        encryptObjects: cfg.encryptObjects,
        obfuscateKeys: cfg.obfuscateKeys,
      };

      if (nextBackend === 's3') {
        verifiedS3Adapter = new S3VaultStorageAdapter(cfg);
        await verifiedS3Adapter.testConnection();
      }
    }

    // --- WebDAV storage config ---
    const existingWebDav = this.storageConfig.webdav;
    let nextWebDavPasswordEnc = existingWebDav?.passwordEnc;
    if (input.clearWebdavPassword) {
      nextWebDavPasswordEnc = undefined;
    } else if (typeof input.webdav?.password === 'string' && input.webdav.password.length > 0) {
      if (input.webdav.password.length > 256) {
        throw new Error('WebDAV-Passwort darf maximal 256 Zeichen lang sein');
      }
      nextWebDavPasswordEnc = encryptSecret(input.webdav.password);
    }

    let nextWebDavPersisted = existingWebDav;
    let verifiedWebDavAdapter: WebDavVaultStorageAdapter | null = null;

    if (input.webdav || nextBackend === 'webdav') {
      const cfg = this.resolveWebDavConfigInput(input.webdav, { requireSecret: nextBackend === 'webdav' });

      if (
        this.storage instanceof WebDavVaultStorageAdapter &&
        nextBackend === 'webdav' &&
        this.users.size > 0 &&
        (cfg.encryptObjects !== this.storage.config.encryptObjects ||
          cfg.obfuscateKeys !== this.storage.config.obfuscateKeys ||
          cfg.url !== this.storage.config.url ||
          cfg.prefix !== this.storage.config.prefix)
      ) {
        throw new Error(
          'Änderungen an WebDAV-Verschlüsselung, Dateinamen-Verschleierung, URL oder Präfix bei aktivem WebDAV-Speicher erfordern „Live-Migration starten & umschalten“, damit alle bestehenden Tresore sauber umgewandelt werden.'
        );
      }

      nextWebDavPersisted = {
        url: cfg.url,
        username: cfg.username,
        ...(nextWebDavPasswordEnc ? { passwordEnc: nextWebDavPasswordEnc } : {}),
        prefix: cfg.prefix,
        encryptObjects: cfg.encryptObjects,
        obfuscateKeys: cfg.obfuscateKeys,
      };

      if (nextBackend === 'webdav') {
        verifiedWebDavAdapter = new WebDavVaultStorageAdapter(cfg);
        await verifiedWebDavAdapter.testConnection();
      }
    }

    // Prevent switching directly to a backend that is missing existing users' KDBX vaults
    if (nextBackend !== this.storage.backend && this.users.size > 0) {
      const targetAdapter: VaultStorageAdapter =
        nextBackend === 's3' && verifiedS3Adapter
          ? verifiedS3Adapter
          : nextBackend === 'webdav' && verifiedWebDavAdapter
            ? verifiedWebDavAdapter
            : this.localStorage;
      let missingCount = 0;
      for (const user of this.users.values()) {
        if (!(await targetAdapter.vaultExists(user.id))) {
          missingCount++;
        }
      }
      if (missingCount > 0) {
        throw new Error(
          `Direktes Umschalten abgebrochen: Im Zielspeicher fehlen ${missingCount} von ${this.users.size} KDBX4-Tresordateien. Bitte nutzen Sie „Live-Migration starten“, um alle Tresore mit SHA-256-Prüfung zu übertragen.`
        );
      }
    }

    this.storageConfig = {
      activeBackend: nextBackend,
      ...(nextS3Persisted ? { s3: nextS3Persisted } : {}),
      ...(nextWebDavPersisted ? { webdav: nextWebDavPersisted } : {}),
      updatedAt: new Date().toISOString(),
    };

    if (nextBackend === 's3' && verifiedS3Adapter) {
      this.storage = verifiedS3Adapter;
      this.s3FallbackWarning = null;
    } else if (nextBackend === 'webdav' && verifiedWebDavAdapter) {
      this.storage = verifiedWebDavAdapter;
      this.s3FallbackWarning = null;
    } else if (nextBackend === 'local') {
      await this.localStorage.ensureDirectories();
      this.storage = this.localStorage;
      this.s3FallbackWarning = null;
    }

    await this.getDb().saveSetting('storage_config', this.storageConfig);
    return this.getStorageStatus();
  }

  async migrateStorage(input: {
    targetBackend: StorageBackendType;
    s3?: Partial<S3ConfigInput>;
    webdav?: Partial<WebDavStorageConfigInput>;
    switchActive?: boolean;
    deleteSource?: boolean;
  }): Promise<{ report: StorageMigrationReport; status: StorageStatusDto }> {
    if (this.storageMigrationLock) {
      throw new Error('Eine Tresor-Speicher-Migration läuft bereits');
    }
    this.storageMigrationLock = true;

    try {
      const source = this.storage;
      let target: VaultStorageAdapter;
      let nextS3Cfg: S3ConfigInput | null = null;
      let nextWebDavCfg: WebDavStorageConfigInput | null = null;
      let nextS3SecretEnc = this.storageConfig.s3?.secretAccessKeyEnc;
      let nextWebDavPasswordEnc = this.storageConfig.webdav?.passwordEnc;

      if (input.targetBackend === 's3') {
        nextS3Cfg = this.resolveS3ConfigInput(input.s3, { requireSecret: true });
        if (
          source instanceof S3VaultStorageAdapter &&
          source.config.endpoint === nextS3Cfg.endpoint &&
          source.config.bucket === nextS3Cfg.bucket &&
          source.config.prefix === nextS3Cfg.prefix &&
          source.config.encryptObjects === nextS3Cfg.encryptObjects &&
          source.config.obfuscateKeys === nextS3Cfg.obfuscateKeys
        ) {
          throw new Error(
            'Quell- und Ziel-S3-Konfiguration (Bucket, Präfix, Verschlüsselung & Verschleierung) sind identisch'
          );
        }
        if (
          source instanceof S3VaultStorageAdapter &&
          input.switchActive === false &&
          source.config.endpoint === nextS3Cfg.endpoint &&
          source.config.bucket === nextS3Cfg.bucket &&
          source.config.prefix === nextS3Cfg.prefix &&
          source.config.obfuscateKeys === nextS3Cfg.obfuscateKeys
        ) {
          throw new Error(
            'Eine In-Place-Umstellung der S3-Verschlüsselung im selben Bucket/Pfad erfordert das direkte Umschalten („Nach bestandener SHA-256-Prüfung sofort auf den Zielspeicher umschalten“).'
          );
        }
        if (typeof input.s3?.secretAccessKey === 'string' && input.s3.secretAccessKey.trim().length > 0) {
          nextS3SecretEnc = encryptSecret(input.s3.secretAccessKey.trim());
        }
        target = new S3VaultStorageAdapter(nextS3Cfg);
      } else if (input.targetBackend === 'webdav') {
        nextWebDavCfg = this.resolveWebDavConfigInput(input.webdav, { requireSecret: true });
        if (
          source instanceof WebDavVaultStorageAdapter &&
          source.config.url === nextWebDavCfg.url &&
          source.config.prefix === nextWebDavCfg.prefix &&
          source.config.encryptObjects === nextWebDavCfg.encryptObjects &&
          source.config.obfuscateKeys === nextWebDavCfg.obfuscateKeys
        ) {
          throw new Error(
            'Quell- und Ziel-WebDAV-Konfiguration (URL, Präfix, Verschlüsselung & Verschleierung) sind identisch'
          );
        }
        if (
          source instanceof WebDavVaultStorageAdapter &&
          input.switchActive === false &&
          source.config.url === nextWebDavCfg.url &&
          source.config.prefix === nextWebDavCfg.prefix &&
          source.config.obfuscateKeys === nextWebDavCfg.obfuscateKeys
        ) {
          throw new Error(
            'Eine In-Place-Umstellung der WebDAV-Verschlüsselung im selben Pfad erfordert das direkte Umschalten („Nach bestandener SHA-256-Prüfung sofort auf den Zielspeicher umschalten“).'
          );
        }
        if (typeof input.webdav?.password === 'string' && input.webdav.password.length > 0) {
          nextWebDavPasswordEnc = encryptSecret(input.webdav.password);
        }
        target = new WebDavVaultStorageAdapter(nextWebDavCfg);
      } else {
        if (source.backend === 'local') {
          throw new Error('Lokales Dateisystem ist bereits als aktiver Tresor-Speicher ausgewählt');
        }
        await this.localStorage.ensureDirectories();
        target = this.localStorage;
      }

      // Verify target read/write/delete before copying real user vaults
      await target.testConnection();

      const report = await migrateVaultFilesBetweenAdapters(source, target, this.listUsers(), {
        deleteSource: input.deleteSource === true,
        switchActive: input.switchActive !== false,
      });

      const shouldSwitch = input.switchActive !== false;
      const nextS3Persisted = nextS3Cfg
        ? {
            endpoint: nextS3Cfg.endpoint,
            region: nextS3Cfg.region,
            bucket: nextS3Cfg.bucket,
            prefix: nextS3Cfg.prefix,
            accessKeyId: nextS3Cfg.accessKeyId,
            ...(nextS3SecretEnc ? { secretAccessKeyEnc: nextS3SecretEnc } : {}),
            forcePathStyle: nextS3Cfg.forcePathStyle,
            encryptObjects: nextS3Cfg.encryptObjects,
            obfuscateKeys: nextS3Cfg.obfuscateKeys,
          }
        : this.storageConfig.s3;

      const nextWebDavPersisted = nextWebDavCfg
        ? {
            url: nextWebDavCfg.url,
            username: nextWebDavCfg.username,
            ...(nextWebDavPasswordEnc ? { passwordEnc: nextWebDavPasswordEnc } : {}),
            prefix: nextWebDavCfg.prefix,
            encryptObjects: nextWebDavCfg.encryptObjects,
            obfuscateKeys: nextWebDavCfg.obfuscateKeys,
          }
        : this.storageConfig.webdav;

      if (shouldSwitch) {
        this.storage = target;
        this.s3FallbackWarning = null;
        this.storageConfig = {
          activeBackend: target.backend,
          ...(nextS3Persisted ? { s3: nextS3Persisted } : {}),
          ...(nextWebDavPersisted ? { webdav: nextWebDavPersisted } : {}),
          updatedAt: report.migratedAt,
        };
      } else {
        // Persist standby remote credentials only if not overriding the active remote backend
        this.storageConfig = {
          ...this.storageConfig,
          ...(nextS3Persisted && this.storage.backend !== 's3' ? { s3: nextS3Persisted } : {}),
          ...(nextWebDavPersisted && this.storage.backend !== 'webdav' ? { webdav: nextWebDavPersisted } : {}),
          updatedAt: report.migratedAt,
        };
      }

      const modeNotes: string[] = [];
      if (nextS3Cfg?.encryptObjects || nextWebDavCfg?.encryptObjects) modeNotes.push('AES-256-GCM');
      if (nextS3Cfg?.obfuscateKeys || nextWebDavCfg?.obfuscateKeys) modeNotes.push('verschleierte IDs');
      const modeSuffix = modeNotes.length > 0 ? ` [${modeNotes.join(', ')}]` : '';

      const logEntry: StorageMigrationLogEntry = {
        id: report.id,
        sourceBackend: report.sourceBackend,
        targetBackend: report.targetBackend,
        vaultsMigrated: report.vaultsMigrated,
        bytesTransferred: report.bytesTransferred,
        verifiedCount: report.vaultsMigrated,
        status: 'completed',
        summary: `${shouldSwitch ? '' : 'Kopie ohne Umschaltung: '}${report.sourceBackend.toUpperCase()} → ${report.targetBackend.toUpperCase()}${modeSuffix} (${report.vaultsMigrated} Tresore, ${report.bytesTransferred} Bytes, SHA-256 geprüft, ${report.durationMs} ms)`,
        migratedAt: report.migratedAt,
      };
      this.storageMigrations = [logEntry, ...this.storageMigrations].slice(0, 20);

      await this.getDb().saveSetting('storage_config', this.storageConfig);
      await this.getDb().saveSetting('storage_migrations', this.storageMigrations);

      const status = await this.getStorageStatus();
      return { report, status };
    } finally {
      this.storageMigrationLock = false;
    }
  }
}

export const store = new VaultStore();
