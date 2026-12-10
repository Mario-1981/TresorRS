import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import mysql from 'mysql2/promise';
import type { Pool, RowDataPacket } from 'mysql2/promise';
import {
  DEFAULT_SHARE_FIELDS,
  normalizeShareFieldOptions,
  type AuthSource,
  type DatabaseEngine,
  type DatabaseMigrationLogEntry,
  type GroupRecord,
  type MariaDbConfigInput,
  type PersistedSessionRecord,
  type PersistedStorageConfig,
  type SsoConfig,
  type StorageMigrationLogEntry,
  type UserRecord,
  type UserRole,
  type VaultPolicyConfig,
  type VaultShareImportRecord,
  type VaultShareRecord,
} from './types.ts';

export const CURRENT_SCHEMA_VERSION = 4;
const DEFAULT_FIELDS_JSON = JSON.stringify(DEFAULT_SHARE_FIELDS);

const DATA_DIR = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : path.resolve(process.cwd(), 'data');
const SAFE_HOST_RE = /^[a-zA-Z0-9._:-]{1,253}$/;
const SAFE_DB_NAME_RE = /^[a-zA-Z0-9_$-]{1,64}$/;

export interface DatabaseSnapshot {
  users: UserRecord[];
  groups: GroupRecord[];
  shares: VaultShareRecord[];
  shareImports: VaultShareImportRecord[];
  ssoConfig: SsoConfig | null;
  vaultPolicy: VaultPolicyConfig | null;
  storageConfig?: PersistedStorageConfig | null;
  storageMigrations?: StorageMigrationLogEntry[];
  migrations: DatabaseMigrationLogEntry[];
}

export interface TableCounts {
  users: number;
  groups: number;
  memberships: number;
  settings: number;
  shares: number;
}

export interface MigrationReport {
  id: string;
  sourceEngine: DatabaseEngine;
  targetEngine: DatabaseEngine;
  usersMigrated: number;
  groupsMigrated: number;
  membershipsMigrated: number;
  settingsMigrated: number;
  sharesMigrated: number;
  verified: boolean;
  durationMs: number;
  migratedAt: string;
}

export interface DatabaseAdapter {
  readonly engine: DatabaseEngine;
  initSchema(): Promise<void>;
  getServerVersion(): Promise<string>;
  getTableCounts(): Promise<TableCounts>;
  readSnapshot(): Promise<DatabaseSnapshot>;
  writeSnapshotTransactional(snapshot: DatabaseSnapshot): Promise<void>;
  upsertUser(user: UserRecord): Promise<void>;
  deleteUser(userId: string): Promise<void>;
  upsertGroup(group: GroupRecord, memberIds?: string[]): Promise<void>;
  deleteGroup(groupId: string): Promise<void>;
  upsertShare(share: VaultShareRecord): Promise<void>;
  deleteShare(shareId: string): Promise<void>;
  deleteSharesByTarget(targetType: 'user' | 'group', targetId: string): Promise<void>;
  recordShareImport(record: VaultShareImportRecord): Promise<void>;
  upsertSession(session: PersistedSessionRecord): Promise<void>;
  getSessionByHash(tokenHash: string): Promise<PersistedSessionRecord | null>;
  deleteSessionByHash(tokenHash: string): Promise<void>;
  deleteSessionsByUser(userId: string): Promise<void>;
  pruneExpiredSessions(nowMs: number): Promise<void>;
  saveSetting(key: string, value: unknown): Promise<void>;
  appendMigrationLog(entry: DatabaseMigrationLogEntry): Promise<void>;
  clearAllData(): Promise<void>;
  close(): Promise<void>;
}

export function readEnvDbType(): DatabaseEngine {
  const raw = process.env.DB_TYPE?.trim().toLowerCase();
  if (!raw || raw === 'sqlite') {
    return 'sqlite';
  }
  if (raw === 'mariadb' || raw === 'mysql') {
    return 'mariadb';
  }
  throw new Error(`Ungültiger Wert für DB_TYPE="${process.env.DB_TYPE}" (erwartet: "sqlite" oder "mariadb")`);
}

export function resolveSafeSqlitePath(rawPath?: string): string {
  const rel = (rawPath || process.env.SQLITE_PATH || 'data/tresor.db').trim();
  const baseName = path.basename(rel).replace(/[^a-zA-Z0-9._-]/g, '_') || 'tresor.db';
  const fileName = baseName.endsWith('.db') || baseName.endsWith('.sqlite') ? baseName : `${baseName}.db`;
  const resolved = path.resolve(DATA_DIR, fileName);
  if (!resolved.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Ungültiger SQLite-Dateipfad');
  }
  return resolved;
}

export function validateMariaDbConfig(input: Partial<MariaDbConfigInput>): MariaDbConfigInput {
  const host = String(input.host || '').trim();
  if (!host || !SAFE_HOST_RE.test(host)) {
    throw new Error('Ungültiger MariaDB-Host');
  }
  // Block cloud instance metadata endpoints
  if (host === '169.254.169.254' || host.toLowerCase() === 'metadata.google.internal') {
    throw new Error('Dieser Host ist aus Sicherheitsgründen nicht zulässig');
  }
  const port = Number(input.port ?? 3306);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('MariaDB-Port muss zwischen 1 und 65535 liegen');
  }
  const database = String(input.database || '').trim();
  if (!database || !SAFE_DB_NAME_RE.test(database)) {
    throw new Error('Ungültiger MariaDB-Datenbankname (erlaubt: Buchstaben, Ziffern, _, -, $)');
  }
  const user = String(input.user || '').trim();
  if (!user || user.length > 64) {
    throw new Error('MariaDB-Benutzername erforderlich (max. 64 Zeichen)');
  }
  const password = typeof input.password === 'string' ? input.password : '';
  const ssl = Boolean(input.ssl);
  return { host, port, user, password, database, ssl };
}

export function readEnvMariaDbConfig(): MariaDbConfigInput | null {
  const host = process.env.MARIADB_HOST?.trim();
  const database = process.env.MARIADB_DATABASE?.trim();
  const user = process.env.MARIADB_USER?.trim();
  if (!host || !database || !user) {
    return null;
  }
  return validateMariaDbConfig({
    host,
    port: Number(process.env.MARIADB_PORT || 3306),
    user,
    password: process.env.MARIADB_PASSWORD || '',
    database,
    ssl: process.env.MARIADB_SSL === 'true',
  });
}

interface RawUserRow {
  id: string;
  username: string;
  email: string;
  display_name: string;
  role: string;
  auth_source: string;
  sso_subject: string | null;
  active: number;
  can_share?: number;
  password_hash: string | null;
  webdav_token_hash: string;
  webdav_token_enc: string;
  kdbx_password_enc: string;
  kdbx_password_rotated_at: string;
  webdav_token_rotated_at: string;
  vault_size_bytes: number;
  vault_etag: string;
  vault_updated_at: string;
  last_webdav_sync_at: string | null;
  created_at: string;
}

interface RawGroupRow {
  id: string;
  name: string;
  description: string;
  sso_group_claim_value: string;
  can_share?: number;
  created_at: string;
}

interface RawMembershipRow {
  user_id: string;
  group_id: string;
}

interface RawSettingRow {
  key_name: string;
  value_json: string;
}

interface RawMigrationRow {
  id: string;
  source_engine: string;
  target_engine: string;
  users_migrated: number;
  groups_migrated: number;
  memberships_migrated: number;
  settings_migrated: number;
  status: string;
  summary: string;
  migrated_at: string;
}

interface RawShareRow {
  id: string;
  owner_user_id: string;
  item_type: string;
  source_item_id: string;
  source_label: string;
  target_type: string;
  target_id: string;
  note: string;
  fields_json?: string;
  created_at: string;
}

interface RawShareImportRow {
  share_id: string;
  user_id: string;
  import_count: number;
  last_imported_at: string;
}

function hydrateUsers(userRows: RawUserRow[], memberships: RawMembershipRow[]): UserRecord[] {
  const byUser = new Map<string, string[]>();
  for (const m of memberships) {
    const arr = byUser.get(m.user_id) || [];
    arr.push(m.group_id);
    byUser.set(m.user_id, arr);
  }
  return userRows.map((r) => ({
    id: r.id,
    username: r.username,
    email: r.email,
    displayName: r.display_name,
    role: (r.role === 'admin' ? 'admin' : 'member') as UserRole,
    authSource: (r.auth_source === 'oidc' || r.auth_source === 'saml' ? 'oidc' : 'local') as AuthSource,
    ssoSubject: r.sso_subject ?? undefined,
    active: Boolean(r.active),
    canShare: Boolean(r.can_share) || r.role === 'admin',
    passwordHash: r.password_hash ?? null,
    webdavTokenHash: r.webdav_token_hash,
    webdavTokenEnc: r.webdav_token_enc,
    kdbxPasswordEnc: r.kdbx_password_enc,
    kdbxPasswordRotatedAt: r.kdbx_password_rotated_at,
    webdavTokenRotatedAt: r.webdav_token_rotated_at,
    groupIds: byUser.get(r.id) || [],
    vaultSizeBytes: Number(r.vault_size_bytes) || 0,
    vaultEtag: r.vault_etag,
    vaultUpdatedAt: r.vault_updated_at,
    lastWebDavSyncAt: r.last_webdav_sync_at ?? null,
    createdAt: r.created_at,
  }));
}

function hydrateGroups(groupRows: RawGroupRow[]): GroupRecord[] {
  return groupRows.map((r) => ({
    id: r.id,
    name: r.name,
    description: r.description,
    ssoGroupClaimValue: r.sso_group_claim_value,
    canShare: Boolean(r.can_share),
    createdAt: r.created_at,
  }));
}

function hydrateShares(rows: RawShareRow[]): VaultShareRecord[] {
  return rows.map((r) => {
    let parsed: unknown = undefined;
    if (r.fields_json) {
      try {
        parsed = JSON.parse(r.fields_json);
      } catch {
        parsed = undefined;
      }
    }
    return {
      id: r.id,
      ownerUserId: r.owner_user_id,
      itemType: r.item_type === 'folder' ? 'folder' : 'entry',
      sourceItemId: r.source_item_id,
      sourceLabel: r.source_label,
      targetType: r.target_type === 'group' ? 'group' : 'user',
      targetId: r.target_id,
      note: r.note || '',
      sharedFields: normalizeShareFieldOptions(parsed),
      createdAt: r.created_at,
    };
  });
}

function hydrateShareImports(rows: RawShareImportRow[]): VaultShareImportRecord[] {
  return rows.map((r) => ({
    shareId: r.share_id,
    userId: r.user_id,
    importCount: Number(r.import_count) || 0,
    lastImportedAt: r.last_imported_at,
  }));
}

function hydrateMigrations(rows: RawMigrationRow[]): DatabaseMigrationLogEntry[] {
  return rows.map((r) => ({
    id: r.id,
    sourceEngine: r.source_engine === 'mariadb' ? 'mariadb' : 'sqlite',
    targetEngine: r.target_engine === 'mariadb' ? 'mariadb' : 'sqlite',
    usersMigrated: Number(r.users_migrated) || 0,
    groupsMigrated: Number(r.groups_migrated) || 0,
    membershipsMigrated: Number(r.memberships_migrated) || 0,
    settingsMigrated: Number(r.settings_migrated) || 0,
    status: r.status === 'failed' ? 'failed' : 'completed',
    summary: r.summary,
    migratedAt: r.migrated_at,
  }));
}

// ============================================================================
// SQLite Adapter (Node.js 22 native node:sqlite DatabaseSync)
// ============================================================================
export class SqliteAdapter implements DatabaseAdapter {
  readonly engine: DatabaseEngine = 'sqlite';
  readonly filePath: string;
  private db: DatabaseSync | null = null;
  private journalMode = 'wal';

  constructor(filePath: string) {
    this.filePath = resolveSafeSqlitePath(filePath);
  }

  private getDb(): DatabaseSync {
    if (!this.db) {
      throw new Error('SQLite-Verbindung ist nicht initialisiert');
    }
    return this.db;
  }

  getJournalMode(): string {
    return this.journalMode;
  }

  async getFileSizeBytes(): Promise<number> {
    try {
      const st = await fs.stat(this.filePath);
      return st.size;
    } catch {
      return 0;
    }
  }

  async initSchema(): Promise<void> {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    if (!this.db) {
      this.db = new DatabaseSync(this.filePath);
    }
    const db = this.db;
    const jmRow = db.prepare('PRAGMA journal_mode = WAL').get() as { journal_mode?: string } | undefined;
    this.journalMode = jmRow?.journal_mode || 'wal';
    db.exec('PRAGMA foreign_keys = ON');
    db.exec('PRAGMA busy_timeout = 5000');

    db.exec(`
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL,
        auth_source TEXT NOT NULL,
        sso_subject TEXT,
        active INTEGER NOT NULL DEFAULT 1,
        can_share INTEGER NOT NULL DEFAULT 0,
        password_hash TEXT,
        webdav_token_hash TEXT NOT NULL,
        webdav_token_enc TEXT NOT NULL,
        kdbx_password_enc TEXT NOT NULL,
        kdbx_password_rotated_at TEXT NOT NULL,
        webdav_token_rotated_at TEXT NOT NULL,
        vault_size_bytes INTEGER NOT NULL DEFAULT 0,
        vault_etag TEXT NOT NULL,
        vault_updated_at TEXT NOT NULL,
        last_webdav_sync_at TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS user_groups (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL DEFAULT '',
        sso_group_claim_value TEXT NOT NULL DEFAULT '',
        can_share INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS user_group_members (
        user_id TEXT NOT NULL,
        group_id TEXT NOT NULL,
        PRIMARY KEY (user_id, group_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (group_id) REFERENCES user_groups(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS vault_shares (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        item_type TEXT NOT NULL,
        source_item_id TEXT NOT NULL,
        source_label TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        fields_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS vault_share_imports (
        share_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        import_count INTEGER NOT NULL DEFAULT 1,
        last_imported_at TEXT NOT NULL,
        PRIMARY KEY (share_id, user_id),
        FOREIGN KEY (share_id) REFERENCES vault_shares(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS app_settings (
        key_name TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS db_migrations_log (
        id TEXT PRIMARY KEY,
        source_engine TEXT NOT NULL,
        target_engine TEXT NOT NULL,
        users_migrated INTEGER NOT NULL DEFAULT 0,
        groups_migrated INTEGER NOT NULL DEFAULT 0,
        memberships_migrated INTEGER NOT NULL DEFAULT 0,
        settings_migrated INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL,
        summary TEXT NOT NULL,
        migrated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS user_sessions (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        auth_method TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        last_activity_at INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id ON user_sessions(user_id);
      CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions(expires_at);
    `);

    // Backward-compatible schema upgrade for existing v1/v2 SQLite files
    const userCols = db.prepare('PRAGMA table_info(users)').all() as Array<{ name?: string }>;
    if (!userCols.some((c) => c.name === 'can_share')) {
      db.exec('ALTER TABLE users ADD COLUMN can_share INTEGER NOT NULL DEFAULT 0');
    }
    const grpCols = db.prepare('PRAGMA table_info(user_groups)').all() as Array<{ name?: string }>;
    if (!grpCols.some((c) => c.name === 'can_share')) {
      db.exec('ALTER TABLE user_groups ADD COLUMN can_share INTEGER NOT NULL DEFAULT 0');
    }
    const shareCols = db.prepare('PRAGMA table_info(vault_shares)').all() as Array<{ name?: string }>;
    if (!shareCols.some((c) => c.name === 'fields_json')) {
      db.exec("ALTER TABLE vault_shares ADD COLUMN fields_json TEXT NOT NULL DEFAULT '{}'");
    }

    await this.saveSetting('schema_version', CURRENT_SCHEMA_VERSION);
  }

  async getServerVersion(): Promise<string> {
    const db = this.getDb();
    const row = db.prepare('SELECT sqlite_version() AS v').get() as { v?: string } | undefined;
    return `SQLite ${row?.v || '3.x'}`;
  }

  async getTableCounts(): Promise<TableCounts> {
    const db = this.getDb();
    const count = (sql: string) => Number((db.prepare(sql).get() as { c?: number } | undefined)?.c || 0);
    return {
      users: count('SELECT COUNT(*) AS c FROM users'),
      groups: count('SELECT COUNT(*) AS c FROM user_groups'),
      memberships: count('SELECT COUNT(*) AS c FROM user_group_members'),
      settings: count('SELECT COUNT(*) AS c FROM app_settings'),
      shares: count('SELECT COUNT(*) AS c FROM vault_shares'),
    };
  }

  async readSnapshot(): Promise<DatabaseSnapshot> {
    const db = this.getDb();
    const userRows = db.prepare('SELECT * FROM users ORDER BY created_at ASC').all() as unknown as RawUserRow[];
    const groupRows = db.prepare('SELECT * FROM user_groups ORDER BY name ASC').all() as unknown as RawGroupRow[];
    const memRows = db.prepare('SELECT user_id, group_id FROM user_group_members').all() as unknown as RawMembershipRow[];
    const shareRows = db
      .prepare('SELECT * FROM vault_shares ORDER BY created_at DESC')
      .all() as unknown as RawShareRow[];
    const importRows = db
      .prepare('SELECT share_id, user_id, import_count, last_imported_at FROM vault_share_imports')
      .all() as unknown as RawShareImportRow[];
    const setRows = db.prepare('SELECT key_name, value_json FROM app_settings').all() as unknown as RawSettingRow[];
    const migRows = db
      .prepare('SELECT * FROM db_migrations_log ORDER BY migrated_at DESC LIMIT 20')
      .all() as unknown as RawMigrationRow[];

    let ssoConfig: SsoConfig | null = null;
    let vaultPolicy: VaultPolicyConfig | null = null;
    let storageConfig: PersistedStorageConfig | null = null;
    let storageMigrations: StorageMigrationLogEntry[] = [];
    for (const row of setRows) {
      try {
        if (row.key_name === 'sso_config') ssoConfig = JSON.parse(row.value_json) as SsoConfig;
        if (row.key_name === 'vault_policy') vaultPolicy = JSON.parse(row.value_json) as VaultPolicyConfig;
        if (row.key_name === 'storage_config') storageConfig = JSON.parse(row.value_json) as PersistedStorageConfig;
        if (row.key_name === 'storage_migrations') {
          const parsed = JSON.parse(row.value_json);
          if (Array.isArray(parsed)) storageMigrations = parsed as StorageMigrationLogEntry[];
        }
      } catch {
        // Ignore malformed setting
      }
    }

    return {
      users: hydrateUsers(userRows, memRows),
      groups: hydrateGroups(groupRows),
      shares: hydrateShares(shareRows),
      shareImports: hydrateShareImports(importRows),
      ssoConfig,
      vaultPolicy,
      storageConfig,
      storageMigrations,
      migrations: hydrateMigrations(migRows),
    };
  }

  async writeSnapshotTransactional(snapshot: DatabaseSnapshot): Promise<void> {
    const db = this.getDb();
    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec('DELETE FROM vault_share_imports');
      db.exec('DELETE FROM vault_shares');
      db.exec('DELETE FROM user_group_members');
      db.exec('DELETE FROM users');
      db.exec('DELETE FROM user_groups');

      const insUser = db.prepare(`
        INSERT INTO users (
          id, username, email, display_name, role, auth_source, sso_subject, active, can_share,
          password_hash, webdav_token_hash, webdav_token_enc, kdbx_password_enc,
          kdbx_password_rotated_at, webdav_token_rotated_at, vault_size_bytes,
          vault_etag, vault_updated_at, last_webdav_sync_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const u of snapshot.users) {
        insUser.run(
          u.id,
          u.username,
          u.email,
          u.displayName,
          u.role,
          u.authSource,
          u.ssoSubject ?? null,
          u.active ? 1 : 0,
          u.canShare ? 1 : 0,
          u.passwordHash ?? null,
          u.webdavTokenHash,
          u.webdavTokenEnc,
          u.kdbxPasswordEnc,
          u.kdbxPasswordRotatedAt,
          u.webdavTokenRotatedAt,
          u.vaultSizeBytes,
          u.vaultEtag,
          u.vaultUpdatedAt,
          u.lastWebDavSyncAt ?? null,
          u.createdAt
        );
      }

      const insGroup = db.prepare(`
        INSERT INTO user_groups (id, name, description, sso_group_claim_value, can_share, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `);
      for (const g of snapshot.groups) {
        insGroup.run(g.id, g.name, g.description, g.ssoGroupClaimValue, g.canShare ? 1 : 0, g.createdAt);
      }

      const validUserIds = new Set(snapshot.users.map((u) => u.id));
      const validGroupIds = new Set(snapshot.groups.map((g) => g.id));
      const insMem = db.prepare('INSERT OR IGNORE INTO user_group_members (user_id, group_id) VALUES (?, ?)');
      for (const u of snapshot.users) {
        for (const gid of u.groupIds) {
          if (validGroupIds.has(gid)) {
            insMem.run(u.id, gid);
          }
        }
      }

      const insShare = db.prepare(`
        INSERT INTO vault_shares (
          id, owner_user_id, item_type, source_item_id, source_label, target_type, target_id, note, fields_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      const validShareIds = new Set<string>();
      for (const s of snapshot.shares || []) {
        if (!validUserIds.has(s.ownerUserId)) continue;
        insShare.run(
          s.id,
          s.ownerUserId,
          s.itemType,
          s.sourceItemId,
          s.sourceLabel,
          s.targetType,
          s.targetId,
          s.note || '',
          JSON.stringify(normalizeShareFieldOptions(s.sharedFields)),
          s.createdAt
        );
        validShareIds.add(s.id);
      }

      const insImp = db.prepare(`
        INSERT OR IGNORE INTO vault_share_imports (share_id, user_id, import_count, last_imported_at)
        VALUES (?, ?, ?, ?)
      `);
      for (const imp of snapshot.shareImports || []) {
        if (validShareIds.has(imp.shareId) && validUserIds.has(imp.userId)) {
          insImp.run(imp.shareId, imp.userId, imp.importCount, imp.lastImportedAt);
        }
      }

      const now = new Date().toISOString();
      const insSetting = db.prepare(`
        INSERT INTO app_settings (key_name, value_json, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(key_name) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
      `);
      if (snapshot.ssoConfig) {
        insSetting.run('sso_config', JSON.stringify(snapshot.ssoConfig), now);
      }
      if (snapshot.vaultPolicy) {
        insSetting.run('vault_policy', JSON.stringify(snapshot.vaultPolicy), now);
      }
      if (snapshot.storageConfig) {
        insSetting.run('storage_config', JSON.stringify(snapshot.storageConfig), now);
      }
      if (snapshot.storageMigrations && snapshot.storageMigrations.length > 0) {
        insSetting.run('storage_migrations', JSON.stringify(snapshot.storageMigrations), now);
      }
      insSetting.run('schema_version', JSON.stringify(CURRENT_SCHEMA_VERSION), now);

      const insMig = db.prepare(`
        INSERT OR IGNORE INTO db_migrations_log (
          id, source_engine, target_engine, users_migrated, groups_migrated,
          memberships_migrated, settings_migrated, status, summary, migrated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const m of snapshot.migrations) {
        insMig.run(
          m.id,
          m.sourceEngine,
          m.targetEngine,
          m.usersMigrated,
          m.groupsMigrated,
          m.membershipsMigrated,
          m.settingsMigrated,
          m.status,
          m.summary,
          m.migratedAt
        );
      }

      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  async upsertUser(u: UserRecord): Promise<void> {
    const db = this.getDb();
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(`
        INSERT INTO users (
          id, username, email, display_name, role, auth_source, sso_subject, active, can_share,
          password_hash, webdav_token_hash, webdav_token_enc, kdbx_password_enc,
          kdbx_password_rotated_at, webdav_token_rotated_at, vault_size_bytes,
          vault_etag, vault_updated_at, last_webdav_sync_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          username = excluded.username,
          email = excluded.email,
          display_name = excluded.display_name,
          role = excluded.role,
          auth_source = excluded.auth_source,
          sso_subject = excluded.sso_subject,
          active = excluded.active,
          can_share = excluded.can_share,
          password_hash = excluded.password_hash,
          webdav_token_hash = excluded.webdav_token_hash,
          webdav_token_enc = excluded.webdav_token_enc,
          kdbx_password_enc = excluded.kdbx_password_enc,
          kdbx_password_rotated_at = excluded.kdbx_password_rotated_at,
          webdav_token_rotated_at = excluded.webdav_token_rotated_at,
          vault_size_bytes = excluded.vault_size_bytes,
          vault_etag = excluded.vault_etag,
          vault_updated_at = excluded.vault_updated_at,
          last_webdav_sync_at = excluded.last_webdav_sync_at
      `).run(
        u.id,
        u.username,
        u.email,
        u.displayName,
        u.role,
        u.authSource,
        u.ssoSubject ?? null,
        u.active ? 1 : 0,
        u.canShare ? 1 : 0,
        u.passwordHash ?? null,
        u.webdavTokenHash,
        u.webdavTokenEnc,
        u.kdbxPasswordEnc,
        u.kdbxPasswordRotatedAt,
        u.webdavTokenRotatedAt,
        u.vaultSizeBytes,
        u.vaultEtag,
        u.vaultUpdatedAt,
        u.lastWebDavSyncAt ?? null,
        u.createdAt
      );

      db.prepare('DELETE FROM user_group_members WHERE user_id = ?').run(u.id);
      const insMem = db.prepare('INSERT OR IGNORE INTO user_group_members (user_id, group_id) VALUES (?, ?)');
      for (const gid of u.groupIds) {
        insMem.run(u.id, gid);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  async deleteUser(userId: string): Promise<void> {
    const db = this.getDb();
    db.prepare("DELETE FROM vault_shares WHERE target_type = 'user' AND target_id = ?").run(userId);
    db.prepare('DELETE FROM users WHERE id = ?').run(userId);
  }

  async upsertGroup(group: GroupRecord, memberIds?: string[]): Promise<void> {
    const db = this.getDb();
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(`
        INSERT INTO user_groups (id, name, description, sso_group_claim_value, can_share, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          description = excluded.description,
          sso_group_claim_value = excluded.sso_group_claim_value,
          can_share = excluded.can_share
      `).run(
        group.id,
        group.name,
        group.description,
        group.ssoGroupClaimValue,
        group.canShare ? 1 : 0,
        group.createdAt
      );

      if (memberIds !== undefined) {
        db.prepare('DELETE FROM user_group_members WHERE group_id = ?').run(group.id);
        const insMem = db.prepare('INSERT OR IGNORE INTO user_group_members (user_id, group_id) VALUES (?, ?)');
        for (const uid of memberIds) {
          insMem.run(uid, group.id);
        }
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  async deleteGroup(groupId: string): Promise<void> {
    const db = this.getDb();
    db.prepare("DELETE FROM vault_shares WHERE target_type = 'group' AND target_id = ?").run(groupId);
    db.prepare('DELETE FROM user_groups WHERE id = ?').run(groupId);
  }

  async upsertShare(share: VaultShareRecord): Promise<void> {
    const db = this.getDb();
    db.prepare(`
      INSERT INTO vault_shares (
        id, owner_user_id, item_type, source_item_id, source_label, target_type, target_id, note, fields_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO UPDATE SET
        source_label = excluded.source_label,
        note = excluded.note,
        fields_json = excluded.fields_json
    `).run(
      share.id,
      share.ownerUserId,
      share.itemType,
      share.sourceItemId,
      share.sourceLabel,
      share.targetType,
      share.targetId,
      share.note || '',
      JSON.stringify(normalizeShareFieldOptions(share.sharedFields)),
      share.createdAt
    );
  }

  async deleteShare(shareId: string): Promise<void> {
    const db = this.getDb();
    db.prepare('DELETE FROM vault_shares WHERE id = ?').run(shareId);
  }

  async deleteSharesByTarget(targetType: 'user' | 'group', targetId: string): Promise<void> {
    const db = this.getDb();
    db.prepare('DELETE FROM vault_shares WHERE target_type = ? AND target_id = ?').run(targetType, targetId);
  }

  async recordShareImport(record: VaultShareImportRecord): Promise<void> {
    const db = this.getDb();
    db.prepare(`
      INSERT INTO vault_share_imports (share_id, user_id, import_count, last_imported_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(share_id, user_id) DO UPDATE SET
        import_count = excluded.import_count,
        last_imported_at = excluded.last_imported_at
    `).run(record.shareId, record.userId, record.importCount, record.lastImportedAt);
  }

  async upsertSession(session: PersistedSessionRecord): Promise<void> {
    const db = this.getDb();
    db.prepare(`
      INSERT INTO user_sessions (token_hash, user_id, auth_method, created_at, expires_at, last_activity_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(token_hash) DO UPDATE SET
        expires_at = excluded.expires_at,
        last_activity_at = excluded.last_activity_at
    `).run(
      session.tokenHash,
      session.userId,
      session.authMethod,
      session.createdAt,
      session.expiresAt,
      session.lastActivityAt
    );
  }

  async getSessionByHash(tokenHash: string): Promise<PersistedSessionRecord | null> {
    const db = this.getDb();
    const row = db
      .prepare(
        `SELECT token_hash, user_id, auth_method, created_at, expires_at, last_activity_at
         FROM user_sessions WHERE token_hash = ?`
      )
      .get(tokenHash) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      tokenHash: String(row.token_hash),
      userId: String(row.user_id),
      authMethod: row.auth_method === 'sso' ? 'sso' : 'local',
      createdAt: Number(row.created_at),
      expiresAt: Number(row.expires_at),
      lastActivityAt: Number(row.last_activity_at),
    };
  }

  async deleteSessionByHash(tokenHash: string): Promise<void> {
    const db = this.getDb();
    db.prepare('DELETE FROM user_sessions WHERE token_hash = ?').run(tokenHash);
  }

  async deleteSessionsByUser(userId: string): Promise<void> {
    const db = this.getDb();
    db.prepare('DELETE FROM user_sessions WHERE user_id = ?').run(userId);
  }

  async pruneExpiredSessions(nowMs: number): Promise<void> {
    const db = this.getDb();
    db.prepare('DELETE FROM user_sessions WHERE expires_at <= ?').run(nowMs);
  }

  async saveSetting(key: string, value: unknown): Promise<void> {
    const db = this.getDb();
    db.prepare(`
      INSERT INTO app_settings (key_name, value_json, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(key_name) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
    `).run(key, JSON.stringify(value), new Date().toISOString());
  }

  async appendMigrationLog(entry: DatabaseMigrationLogEntry): Promise<void> {
    const db = this.getDb();
    db.prepare(`
      INSERT INTO db_migrations_log (
        id, source_engine, target_engine, users_migrated, groups_migrated,
        memberships_migrated, settings_migrated, status, summary, migrated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      entry.id,
      entry.sourceEngine,
      entry.targetEngine,
      entry.usersMigrated,
      entry.groupsMigrated,
      entry.membershipsMigrated,
      entry.settingsMigrated,
      entry.status,
      entry.summary,
      entry.migratedAt
    );
  }

  async clearAllData(): Promise<void> {
    const db = this.getDb();
    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec('DELETE FROM user_sessions');
      db.exec('DELETE FROM vault_share_imports');
      db.exec('DELETE FROM vault_shares');
      db.exec('DELETE FROM user_group_members');
      db.exec('DELETE FROM users');
      db.exec('DELETE FROM user_groups');
      db.exec('DELETE FROM app_settings');
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  async close(): Promise<void> {
    if (this.db) {
      this.db.close();
      this.db = null;
    }
  }
}

// ============================================================================
// MariaDB / MySQL Adapter (mysql2/promise connection pool)
// ============================================================================
export class MariaDbAdapter implements DatabaseAdapter {
  readonly engine: DatabaseEngine = 'mariadb';
  readonly config: MariaDbConfigInput;
  private pool: Pool | null = null;

  constructor(config: MariaDbConfigInput) {
    this.config = validateMariaDbConfig(config);
  }

  private getPool(): Pool {
    if (!this.pool) {
      this.pool = mysql.createPool({
        host: this.config.host,
        port: this.config.port,
        user: this.config.user,
        password: this.config.password,
        database: this.config.database,
        ssl: this.config.ssl ? { rejectUnauthorized: true } : undefined,
        waitForConnections: true,
        connectionLimit: 8,
        connectTimeout: 5000,
        charset: 'utf8mb4',
      });
    }
    return this.pool;
  }

  async initSchema(): Promise<void> {
    const pool = this.getPool();
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id VARCHAR(64) PRIMARY KEY,
        username VARCHAR(128) NOT NULL UNIQUE,
        email VARCHAR(255) NOT NULL UNIQUE,
        display_name VARCHAR(255) NOT NULL,
        role VARCHAR(32) NOT NULL,
        auth_source VARCHAR(32) NOT NULL,
        sso_subject VARCHAR(255) NULL,
        active TINYINT(1) NOT NULL DEFAULT 1,
        can_share TINYINT(1) NOT NULL DEFAULT 0,
        password_hash TEXT NULL,
        webdav_token_hash TEXT NOT NULL,
        webdav_token_enc TEXT NOT NULL,
        kdbx_password_enc TEXT NOT NULL,
        kdbx_password_rotated_at VARCHAR(64) NOT NULL,
        webdav_token_rotated_at VARCHAR(64) NOT NULL,
        vault_size_bytes BIGINT NOT NULL DEFAULT 0,
        vault_etag VARCHAR(128) NOT NULL,
        vault_updated_at VARCHAR(64) NOT NULL,
        last_webdav_sync_at VARCHAR(64) NULL,
        created_at VARCHAR(64) NOT NULL
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS user_groups (
        id VARCHAR(64) PRIMARY KEY,
        name VARCHAR(128) NOT NULL UNIQUE,
        description TEXT NOT NULL,
        sso_group_claim_value VARCHAR(255) NOT NULL DEFAULT '',
        can_share TINYINT(1) NOT NULL DEFAULT 0,
        created_at VARCHAR(64) NOT NULL
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS user_group_members (
        user_id VARCHAR(64) NOT NULL,
        group_id VARCHAR(64) NOT NULL,
        PRIMARY KEY (user_id, group_id),
        CONSTRAINT fk_ugm_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        CONSTRAINT fk_ugm_group FOREIGN KEY (group_id) REFERENCES user_groups(id) ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS vault_shares (
        id VARCHAR(64) PRIMARY KEY,
        owner_user_id VARCHAR(64) NOT NULL,
        item_type VARCHAR(16) NOT NULL,
        source_item_id VARCHAR(128) NOT NULL,
        source_label VARCHAR(255) NOT NULL,
        target_type VARCHAR(16) NOT NULL,
        target_id VARCHAR(64) NOT NULL,
        note TEXT NOT NULL,
        fields_json TEXT NOT NULL,
        created_at VARCHAR(64) NOT NULL,
        CONSTRAINT fk_vs_owner FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS vault_share_imports (
        share_id VARCHAR(64) NOT NULL,
        user_id VARCHAR(64) NOT NULL,
        import_count INT NOT NULL DEFAULT 1,
        last_imported_at VARCHAR(64) NOT NULL,
        PRIMARY KEY (share_id, user_id),
        CONSTRAINT fk_vsi_share FOREIGN KEY (share_id) REFERENCES vault_shares(id) ON DELETE CASCADE,
        CONSTRAINT fk_vsi_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS app_settings (
        key_name VARCHAR(128) PRIMARY KEY,
        value_json LONGTEXT NOT NULL,
        updated_at VARCHAR(64) NOT NULL
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS db_migrations_log (
        id VARCHAR(64) PRIMARY KEY,
        source_engine VARCHAR(32) NOT NULL,
        target_engine VARCHAR(32) NOT NULL,
        users_migrated INT NOT NULL DEFAULT 0,
        groups_migrated INT NOT NULL DEFAULT 0,
        memberships_migrated INT NOT NULL DEFAULT 0,
        settings_migrated INT NOT NULL DEFAULT 0,
        status VARCHAR(32) NOT NULL,
        summary TEXT NOT NULL,
        migrated_at VARCHAR(64) NOT NULL
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS user_sessions (
        token_hash VARCHAR(64) PRIMARY KEY,
        user_id VARCHAR(64) NOT NULL,
        auth_method VARCHAR(16) NOT NULL,
        created_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL,
        last_activity_at BIGINT NOT NULL,
        INDEX idx_user_sessions_user_id (user_id),
        INDEX idx_user_sessions_expires_at (expires_at),
        CONSTRAINT fk_us_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    // Backward-compatible upgrade for existing MariaDB v1 tables
    try {
      await pool.query('ALTER TABLE users ADD COLUMN can_share TINYINT(1) NOT NULL DEFAULT 0');
    } catch {
      // Column already exists
    }
    try {
      await pool.query('ALTER TABLE user_groups ADD COLUMN can_share TINYINT(1) NOT NULL DEFAULT 0');
    } catch {
      // Column already exists
    }
    try {
      await pool.query('ALTER TABLE vault_shares ADD COLUMN fields_json TEXT NULL');
      await pool.query('UPDATE vault_shares SET fields_json = ? WHERE fields_json IS NULL', [DEFAULT_FIELDS_JSON]);
    } catch {
      // Column already exists
    }

    await this.saveSetting('schema_version', CURRENT_SCHEMA_VERSION);
  }

  async getServerVersion(): Promise<string> {
    const [rows] = await this.getPool().query<RowDataPacket[]>('SELECT VERSION() AS v');
    const v = String(rows[0]?.v || 'MariaDB');
    return v.toLowerCase().includes('mariadb') ? v : `MariaDB / MySQL ${v}`;
  }

  async getTableCounts(): Promise<TableCounts> {
    const pool = this.getPool();
    const count = async (sql: string) => {
      const [rows] = await pool.query<RowDataPacket[]>(sql);
      return Number(rows[0]?.c || 0);
    };
    return {
      users: await count('SELECT COUNT(*) AS c FROM users'),
      groups: await count('SELECT COUNT(*) AS c FROM user_groups'),
      memberships: await count('SELECT COUNT(*) AS c FROM user_group_members'),
      settings: await count('SELECT COUNT(*) AS c FROM app_settings'),
      shares: await count('SELECT COUNT(*) AS c FROM vault_shares'),
    };
  }

  async readSnapshot(): Promise<DatabaseSnapshot> {
    const pool = this.getPool();
    const [userRows] = await pool.query<RowDataPacket[]>('SELECT * FROM users ORDER BY created_at ASC');
    const [groupRows] = await pool.query<RowDataPacket[]>('SELECT * FROM user_groups ORDER BY name ASC');
    const [memRows] = await pool.query<RowDataPacket[]>('SELECT user_id, group_id FROM user_group_members');
    const [shareRows] = await pool.query<RowDataPacket[]>('SELECT * FROM vault_shares ORDER BY created_at DESC');
    const [importRows] = await pool.query<RowDataPacket[]>(
      'SELECT share_id, user_id, import_count, last_imported_at FROM vault_share_imports'
    );
    const [setRows] = await pool.query<RowDataPacket[]>('SELECT key_name, value_json FROM app_settings');
    const [migRows] = await pool.query<RowDataPacket[]>(
      'SELECT * FROM db_migrations_log ORDER BY migrated_at DESC LIMIT 20'
    );

    let ssoConfig: SsoConfig | null = null;
    let vaultPolicy: VaultPolicyConfig | null = null;
    let storageConfig: PersistedStorageConfig | null = null;
    let storageMigrations: StorageMigrationLogEntry[] = [];
    for (const row of setRows as unknown as RawSettingRow[]) {
      try {
        if (row.key_name === 'sso_config') ssoConfig = JSON.parse(row.value_json) as SsoConfig;
        if (row.key_name === 'vault_policy') vaultPolicy = JSON.parse(row.value_json) as VaultPolicyConfig;
        if (row.key_name === 'storage_config') storageConfig = JSON.parse(row.value_json) as PersistedStorageConfig;
        if (row.key_name === 'storage_migrations') {
          const parsed = JSON.parse(row.value_json);
          if (Array.isArray(parsed)) storageMigrations = parsed as StorageMigrationLogEntry[];
        }
      } catch {
        // Ignore malformed setting
      }
    }

    return {
      users: hydrateUsers(userRows as unknown as RawUserRow[], memRows as unknown as RawMembershipRow[]),
      groups: hydrateGroups(groupRows as unknown as RawGroupRow[]),
      shares: hydrateShares(shareRows as unknown as RawShareRow[]),
      shareImports: hydrateShareImports(importRows as unknown as RawShareImportRow[]),
      ssoConfig,
      vaultPolicy,
      storageConfig,
      storageMigrations,
      migrations: hydrateMigrations(migRows as unknown as RawMigrationRow[]),
    };
  }

  async writeSnapshotTransactional(snapshot: DatabaseSnapshot): Promise<void> {
    const conn = await this.getPool().getConnection();
    await conn.beginTransaction();
    try {
      await conn.execute('DELETE FROM vault_share_imports');
      await conn.execute('DELETE FROM vault_shares');
      await conn.execute('DELETE FROM user_group_members');
      await conn.execute('DELETE FROM users');
      await conn.execute('DELETE FROM user_groups');

      for (const u of snapshot.users) {
        await conn.execute(
          `INSERT INTO users (
            id, username, email, display_name, role, auth_source, sso_subject, active, can_share,
            password_hash, webdav_token_hash, webdav_token_enc, kdbx_password_enc,
            kdbx_password_rotated_at, webdav_token_rotated_at, vault_size_bytes,
            vault_etag, vault_updated_at, last_webdav_sync_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            u.id,
            u.username,
            u.email,
            u.displayName,
            u.role,
            u.authSource,
            u.ssoSubject ?? null,
            u.active ? 1 : 0,
            u.canShare ? 1 : 0,
            u.passwordHash ?? null,
            u.webdavTokenHash,
            u.webdavTokenEnc,
            u.kdbxPasswordEnc,
            u.kdbxPasswordRotatedAt,
            u.webdavTokenRotatedAt,
            u.vaultSizeBytes,
            u.vaultEtag,
            u.vaultUpdatedAt,
            u.lastWebDavSyncAt ?? null,
            u.createdAt,
          ]
        );
      }

      for (const g of snapshot.groups) {
        await conn.execute(
          'INSERT INTO user_groups (id, name, description, sso_group_claim_value, can_share, created_at) VALUES (?, ?, ?, ?, ?, ?)',
          [g.id, g.name, g.description, g.ssoGroupClaimValue, g.canShare ? 1 : 0, g.createdAt]
        );
      }

      const validUserIds = new Set(snapshot.users.map((u) => u.id));
      const validGroupIds = new Set(snapshot.groups.map((g) => g.id));
      for (const u of snapshot.users) {
        for (const gid of u.groupIds) {
          if (validGroupIds.has(gid)) {
            await conn.execute('INSERT IGNORE INTO user_group_members (user_id, group_id) VALUES (?, ?)', [u.id, gid]);
          }
        }
      }

      const validShareIds = new Set<string>();
      for (const s of snapshot.shares || []) {
        if (!validUserIds.has(s.ownerUserId)) continue;
        await conn.execute(
          `INSERT INTO vault_shares (
            id, owner_user_id, item_type, source_item_id, source_label, target_type, target_id, note, fields_json, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            s.id,
            s.ownerUserId,
            s.itemType,
            s.sourceItemId,
            s.sourceLabel,
            s.targetType,
            s.targetId,
            s.note || '',
            JSON.stringify(normalizeShareFieldOptions(s.sharedFields)),
            s.createdAt,
          ]
        );
        validShareIds.add(s.id);
      }

      for (const imp of snapshot.shareImports || []) {
        if (validShareIds.has(imp.shareId) && validUserIds.has(imp.userId)) {
          await conn.execute(
            'INSERT IGNORE INTO vault_share_imports (share_id, user_id, import_count, last_imported_at) VALUES (?, ?, ?, ?)',
            [imp.shareId, imp.userId, imp.importCount, imp.lastImportedAt]
          );
        }
      }

      const now = new Date().toISOString();
      const upsertSetting = async (k: string, v: unknown) => {
        await conn.execute(
          `INSERT INTO app_settings (key_name, value_json, updated_at)
           VALUES (?, ?, ?)
           ON DUPLICATE KEY UPDATE value_json = VALUES(value_json), updated_at = VALUES(updated_at)`,
          [k, JSON.stringify(v), now]
        );
      };
      if (snapshot.ssoConfig) await upsertSetting('sso_config', snapshot.ssoConfig);
      if (snapshot.vaultPolicy) await upsertSetting('vault_policy', snapshot.vaultPolicy);
      if (snapshot.storageConfig) await upsertSetting('storage_config', snapshot.storageConfig);
      if (snapshot.storageMigrations && snapshot.storageMigrations.length > 0) {
        await upsertSetting('storage_migrations', snapshot.storageMigrations);
      }
      await upsertSetting('schema_version', CURRENT_SCHEMA_VERSION);

      for (const m of snapshot.migrations) {
        await conn.execute(
          `INSERT IGNORE INTO db_migrations_log (
            id, source_engine, target_engine, users_migrated, groups_migrated,
            memberships_migrated, settings_migrated, status, summary, migrated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            m.id,
            m.sourceEngine,
            m.targetEngine,
            m.usersMigrated,
            m.groupsMigrated,
            m.membershipsMigrated,
            m.settingsMigrated,
            m.status,
            m.summary,
            m.migratedAt,
          ]
        );
      }

      await conn.commit();
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
  }

  async upsertUser(u: UserRecord): Promise<void> {
    const conn = await this.getPool().getConnection();
    await conn.beginTransaction();
    try {
      await conn.execute(
        `INSERT INTO users (
          id, username, email, display_name, role, auth_source, sso_subject, active, can_share,
          password_hash, webdav_token_hash, webdav_token_enc, kdbx_password_enc,
          kdbx_password_rotated_at, webdav_token_rotated_at, vault_size_bytes,
          vault_etag, vault_updated_at, last_webdav_sync_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE
          username = VALUES(username),
          email = VALUES(email),
          display_name = VALUES(display_name),
          role = VALUES(role),
          auth_source = VALUES(auth_source),
          sso_subject = VALUES(sso_subject),
          active = VALUES(active),
          can_share = VALUES(can_share),
          password_hash = VALUES(password_hash),
          webdav_token_hash = VALUES(webdav_token_hash),
          webdav_token_enc = VALUES(webdav_token_enc),
          kdbx_password_enc = VALUES(kdbx_password_enc),
          kdbx_password_rotated_at = VALUES(kdbx_password_rotated_at),
          webdav_token_rotated_at = VALUES(webdav_token_rotated_at),
          vault_size_bytes = VALUES(vault_size_bytes),
          vault_etag = VALUES(vault_etag),
          vault_updated_at = VALUES(vault_updated_at),
          last_webdav_sync_at = VALUES(last_webdav_sync_at)`,
        [
          u.id,
          u.username,
          u.email,
          u.displayName,
          u.role,
          u.authSource,
          u.ssoSubject ?? null,
          u.active ? 1 : 0,
          u.canShare ? 1 : 0,
          u.passwordHash ?? null,
          u.webdavTokenHash,
          u.webdavTokenEnc,
          u.kdbxPasswordEnc,
          u.kdbxPasswordRotatedAt,
          u.webdavTokenRotatedAt,
          u.vaultSizeBytes,
          u.vaultEtag,
          u.vaultUpdatedAt,
          u.lastWebDavSyncAt ?? null,
          u.createdAt,
        ]
      );
      await conn.execute('DELETE FROM user_group_members WHERE user_id = ?', [u.id]);
      for (const gid of u.groupIds) {
        await conn.execute('INSERT IGNORE INTO user_group_members (user_id, group_id) VALUES (?, ?)', [u.id, gid]);
      }
      await conn.commit();
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
  }

  async deleteUser(userId: string): Promise<void> {
    await this.getPool().execute("DELETE FROM vault_shares WHERE target_type = 'user' AND target_id = ?", [userId]);
    await this.getPool().execute('DELETE FROM users WHERE id = ?', [userId]);
  }

  async upsertGroup(group: GroupRecord, memberIds?: string[]): Promise<void> {
    const conn = await this.getPool().getConnection();
    await conn.beginTransaction();
    try {
      await conn.execute(
        `INSERT INTO user_groups (id, name, description, sso_group_claim_value, can_share, created_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
           name = VALUES(name),
           description = VALUES(description),
           sso_group_claim_value = VALUES(sso_group_claim_value),
           can_share = VALUES(can_share)`,
        [group.id, group.name, group.description, group.ssoGroupClaimValue, group.canShare ? 1 : 0, group.createdAt]
      );
      if (memberIds !== undefined) {
        await conn.execute('DELETE FROM user_group_members WHERE group_id = ?', [group.id]);
        for (const uid of memberIds) {
          await conn.execute('INSERT IGNORE INTO user_group_members (user_id, group_id) VALUES (?, ?)', [uid, group.id]);
        }
      }
      await conn.commit();
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
  }

  async deleteGroup(groupId: string): Promise<void> {
    await this.getPool().execute("DELETE FROM vault_shares WHERE target_type = 'group' AND target_id = ?", [groupId]);
    await this.getPool().execute('DELETE FROM user_groups WHERE id = ?', [groupId]);
  }

  async upsertShare(share: VaultShareRecord): Promise<void> {
    await this.getPool().execute(
      `INSERT INTO vault_shares (
        id, owner_user_id, item_type, source_item_id, source_label, target_type, target_id, note, fields_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON DUPLICATE KEY UPDATE
        source_label = VALUES(source_label),
        note = VALUES(note),
        fields_json = VALUES(fields_json)`,
      [
        share.id,
        share.ownerUserId,
        share.itemType,
        share.sourceItemId,
        share.sourceLabel,
        share.targetType,
        share.targetId,
        share.note || '',
        JSON.stringify(normalizeShareFieldOptions(share.sharedFields)),
        share.createdAt,
      ]
    );
  }

  async deleteShare(shareId: string): Promise<void> {
    await this.getPool().execute('DELETE FROM vault_shares WHERE id = ?', [shareId]);
  }

  async deleteSharesByTarget(targetType: 'user' | 'group', targetId: string): Promise<void> {
    await this.getPool().execute('DELETE FROM vault_shares WHERE target_type = ? AND target_id = ?', [
      targetType,
      targetId,
    ]);
  }

  async recordShareImport(record: VaultShareImportRecord): Promise<void> {
    await this.getPool().execute(
      `INSERT INTO vault_share_imports (share_id, user_id, import_count, last_imported_at)
       VALUES (?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         import_count = VALUES(import_count),
         last_imported_at = VALUES(last_imported_at)`,
      [record.shareId, record.userId, record.importCount, record.lastImportedAt]
    );
  }

  async upsertSession(session: PersistedSessionRecord): Promise<void> {
    await this.getPool().execute(
      `INSERT INTO user_sessions (token_hash, user_id, auth_method, created_at, expires_at, last_activity_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         expires_at = VALUES(expires_at),
         last_activity_at = VALUES(last_activity_at)`,
      [
        session.tokenHash,
        session.userId,
        session.authMethod,
        session.createdAt,
        session.expiresAt,
        session.lastActivityAt,
      ]
    );
  }

  async getSessionByHash(tokenHash: string): Promise<PersistedSessionRecord | null> {
    const [rows] = await this.getPool().execute<RowDataPacket[]>(
      `SELECT token_hash, user_id, auth_method, created_at, expires_at, last_activity_at
       FROM user_sessions WHERE token_hash = ?`,
      [tokenHash]
    );
    const row = rows[0];
    if (!row) return null;
    return {
      tokenHash: String(row.token_hash),
      userId: String(row.user_id),
      authMethod: row.auth_method === 'sso' ? 'sso' : 'local',
      createdAt: Number(row.created_at),
      expiresAt: Number(row.expires_at),
      lastActivityAt: Number(row.last_activity_at),
    };
  }

  async deleteSessionByHash(tokenHash: string): Promise<void> {
    await this.getPool().execute('DELETE FROM user_sessions WHERE token_hash = ?', [tokenHash]);
  }

  async deleteSessionsByUser(userId: string): Promise<void> {
    await this.getPool().execute('DELETE FROM user_sessions WHERE user_id = ?', [userId]);
  }

  async pruneExpiredSessions(nowMs: number): Promise<void> {
    await this.getPool().execute('DELETE FROM user_sessions WHERE expires_at <= ?', [nowMs]);
  }

  async saveSetting(key: string, value: unknown): Promise<void> {
    await this.getPool().execute(
      `INSERT INTO app_settings (key_name, value_json, updated_at)
       VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE value_json = VALUES(value_json), updated_at = VALUES(updated_at)`,
      [key, JSON.stringify(value), new Date().toISOString()]
    );
  }

  async appendMigrationLog(entry: DatabaseMigrationLogEntry): Promise<void> {
    await this.getPool().execute(
      `INSERT INTO db_migrations_log (
        id, source_engine, target_engine, users_migrated, groups_migrated,
        memberships_migrated, settings_migrated, status, summary, migrated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        entry.id,
        entry.sourceEngine,
        entry.targetEngine,
        entry.usersMigrated,
        entry.groupsMigrated,
        entry.membershipsMigrated,
        entry.settingsMigrated,
        entry.status,
        entry.summary,
        entry.migratedAt,
      ]
    );
  }

  async clearAllData(): Promise<void> {
    const conn = await this.getPool().getConnection();
    await conn.beginTransaction();
    try {
      await conn.execute('DELETE FROM user_sessions');
      await conn.execute('DELETE FROM vault_share_imports');
      await conn.execute('DELETE FROM vault_shares');
      await conn.execute('DELETE FROM user_group_members');
      await conn.execute('DELETE FROM users');
      await conn.execute('DELETE FROM user_groups');
      await conn.execute('DELETE FROM app_settings');
      await conn.commit();
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
  }

  async close(): Promise<void> {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
    }
  }
}

// ============================================================================
// Live Transactional Migration Engine (SQLite <-> MariaDB)
// ============================================================================
export async function migrateBetweenAdapters(
  source: DatabaseAdapter,
  target: DatabaseAdapter
): Promise<MigrationReport> {
  const started = performance.now();
  await target.initSchema();

  const snapshot = await source.readSnapshot();
  const validUserIds = new Set(snapshot.users.map((u) => u.id));
  const validGroupIds = new Set(snapshot.groups.map((g) => g.id));
  const expectedMemberships = snapshot.users.reduce(
    (sum, u) => sum + u.groupIds.filter((gid) => validGroupIds.has(gid)).length,
    0
  );
  const expectedShares = (snapshot.shares || []).filter((s) => validUserIds.has(s.ownerUserId)).length;
  const expectedSettings =
    (snapshot.ssoConfig ? 1 : 0) + (snapshot.vaultPolicy ? 1 : 0) + 1; // + schema_version

  await target.writeSnapshotTransactional(snapshot);

  const counts = await target.getTableCounts();
  const verified =
    counts.users === snapshot.users.length &&
    counts.groups === snapshot.groups.length &&
    counts.memberships === expectedMemberships &&
    counts.shares === expectedShares &&
    counts.settings >= expectedSettings;

  if (!verified) {
    throw new Error(
      `Integritätsprüfung nach Migration fehlgeschlagen (Benutzer: ${counts.users}/${snapshot.users.length}, Gruppen: ${counts.groups}/${snapshot.groups.length}, Freigaben: ${counts.shares}/${expectedShares})`
    );
  }

  const migratedAt = new Date().toISOString();
  const durationMs = Math.round(performance.now() - started);
  const logEntry: DatabaseMigrationLogEntry = {
    id: `mig_${crypto.randomBytes(6).toString('hex')}`,
    sourceEngine: source.engine,
    targetEngine: target.engine,
    usersMigrated: counts.users,
    groupsMigrated: counts.groups,
    membershipsMigrated: counts.memberships,
    settingsMigrated: counts.settings,
    status: 'completed',
    summary: `${source.engine.toUpperCase()} → ${target.engine.toUpperCase()} (${counts.users} Benutzer, ${counts.groups} Gruppen, ${counts.shares} Freigaben, ${durationMs} ms)`,
    migratedAt,
  };
  await target.appendMigrationLog(logEntry);

  return {
    id: logEntry.id,
    sourceEngine: source.engine,
    targetEngine: target.engine,
    usersMigrated: counts.users,
    groupsMigrated: counts.groups,
    membershipsMigrated: counts.memberships,
    settingsMigrated: counts.settings,
    sharesMigrated: counts.shares,
    verified,
    durationMs,
    migratedAt,
  };
}

// ============================================================================
// Dialect-Specific Offline SQL Export (SQLite or MariaDB)
// ============================================================================
function sqlLiteral(val: string | number | null | undefined): string {
  if (val === null || val === undefined) return 'NULL';
  if (typeof val === 'number') return Number.isFinite(val) ? String(val) : '0';
  return `'${val.replace(/\\/g, '\\\\').replace(/'/g, "''").replace(/\r/g, '\\r').replace(/\n/g, '\\n')}'`;
}

function sqliteLiteral(val: string | number | null | undefined): string {
  if (val === null || val === undefined) return 'NULL';
  if (typeof val === 'number') return Number.isFinite(val) ? String(val) : '0';
  return `'${val.replace(/'/g, "''")}'`;
}

export function generateSqlExport(snapshot: DatabaseSnapshot, targetEngine: DatabaseEngine): string {
  const isMaria = targetEngine === 'mariadb';
  const esc = isMaria ? sqlLiteral : sqliteLiteral;
  const lines: string[] = [
    `-- TresorRS Datenbank-Migrationsskript (Ziel: ${isMaria ? 'MariaDB / MySQL 8+' : 'SQLite 3'})`,
    `-- Erzeugt am: ${new Date().toISOString()}`,
    `-- Hinweis: Tresor-Passwörter bleiben ausschließlich in den jeweiligen .kdbx-Dateien.`,
    '',
  ];

  if (isMaria) {
    lines.push('SET NAMES utf8mb4;');
    lines.push('SET FOREIGN_KEY_CHECKS = 0;');
    lines.push('START TRANSACTION;');
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(64) PRIMARY KEY,
  username VARCHAR(128) NOT NULL UNIQUE,
  email VARCHAR(255) NOT NULL UNIQUE,
  display_name VARCHAR(255) NOT NULL,
  role VARCHAR(32) NOT NULL,
  auth_source VARCHAR(32) NOT NULL,
  sso_subject VARCHAR(255) NULL,
  active TINYINT(1) NOT NULL DEFAULT 1,
  can_share TINYINT(1) NOT NULL DEFAULT 0,
  password_hash TEXT NULL,
  webdav_token_hash TEXT NOT NULL,
  webdav_token_enc TEXT NOT NULL,
  kdbx_password_enc TEXT NOT NULL,
  kdbx_password_rotated_at VARCHAR(64) NOT NULL,
  webdav_token_rotated_at VARCHAR(64) NOT NULL,
  vault_size_bytes BIGINT NOT NULL DEFAULT 0,
  vault_etag VARCHAR(128) NOT NULL,
  vault_updated_at VARCHAR(64) NOT NULL,
  last_webdav_sync_at VARCHAR(64) NULL,
  created_at VARCHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS user_groups (
  id VARCHAR(64) PRIMARY KEY,
  name VARCHAR(128) NOT NULL UNIQUE,
  description TEXT NOT NULL,
  sso_group_claim_value VARCHAR(255) NOT NULL DEFAULT '',
  can_share TINYINT(1) NOT NULL DEFAULT 0,
  created_at VARCHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS user_group_members (
  user_id VARCHAR(64) NOT NULL,
  group_id VARCHAR(64) NOT NULL,
  PRIMARY KEY (user_id, group_id),
  CONSTRAINT fk_ugm_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_ugm_group FOREIGN KEY (group_id) REFERENCES user_groups(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS vault_shares (
  id VARCHAR(64) PRIMARY KEY,
  owner_user_id VARCHAR(64) NOT NULL,
  item_type VARCHAR(16) NOT NULL,
  source_item_id VARCHAR(128) NOT NULL,
  source_label VARCHAR(255) NOT NULL,
  target_type VARCHAR(16) NOT NULL,
  target_id VARCHAR(64) NOT NULL,
  note TEXT NOT NULL,
  fields_json TEXT NOT NULL,
  created_at VARCHAR(64) NOT NULL,
  CONSTRAINT fk_vs_owner FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS vault_share_imports (
  share_id VARCHAR(64) NOT NULL,
  user_id VARCHAR(64) NOT NULL,
  import_count INT NOT NULL DEFAULT 1,
  last_imported_at VARCHAR(64) NOT NULL,
  PRIMARY KEY (share_id, user_id),
  CONSTRAINT fk_vsi_share FOREIGN KEY (share_id) REFERENCES vault_shares(id) ON DELETE CASCADE,
  CONSTRAINT fk_vsi_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS app_settings (
  key_name VARCHAR(128) PRIMARY KEY,
  value_json LONGTEXT NOT NULL,
  updated_at VARCHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS db_migrations_log (
  id VARCHAR(64) PRIMARY KEY,
  source_engine VARCHAR(32) NOT NULL,
  target_engine VARCHAR(32) NOT NULL,
  users_migrated INT NOT NULL DEFAULT 0,
  groups_migrated INT NOT NULL DEFAULT 0,
  memberships_migrated INT NOT NULL DEFAULT 0,
  settings_migrated INT NOT NULL DEFAULT 0,
  status VARCHAR(32) NOT NULL,
  summary TEXT NOT NULL,
  migrated_at VARCHAR(64) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS user_sessions (
  token_hash VARCHAR(64) PRIMARY KEY,
  user_id VARCHAR(64) NOT NULL,
  auth_method VARCHAR(16) NOT NULL,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  last_activity_at BIGINT NOT NULL,
  INDEX idx_user_sessions_user_id (user_id),
  INDEX idx_user_sessions_expires_at (expires_at),
  CONSTRAINT fk_us_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`);
  } else {
    lines.push('PRAGMA foreign_keys = OFF;');
    lines.push('BEGIN TRANSACTION;');
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL,
  auth_source TEXT NOT NULL,
  sso_subject TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  can_share INTEGER NOT NULL DEFAULT 0,
  password_hash TEXT,
  webdav_token_hash TEXT NOT NULL,
  webdav_token_enc TEXT NOT NULL,
  kdbx_password_enc TEXT NOT NULL,
  kdbx_password_rotated_at TEXT NOT NULL,
  webdav_token_rotated_at TEXT NOT NULL,
  vault_size_bytes INTEGER NOT NULL DEFAULT 0,
  vault_etag TEXT NOT NULL,
  vault_updated_at TEXT NOT NULL,
  last_webdav_sync_at TEXT,
  created_at TEXT NOT NULL
);`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS user_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  sso_group_claim_value TEXT NOT NULL DEFAULT '',
  can_share INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS user_group_members (
  user_id TEXT NOT NULL,
  group_id TEXT NOT NULL,
  PRIMARY KEY (user_id, group_id),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (group_id) REFERENCES user_groups(id) ON DELETE CASCADE
);`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS vault_shares (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  item_type TEXT NOT NULL,
  source_item_id TEXT NOT NULL,
  source_label TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  fields_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  FOREIGN KEY (owner_user_id) REFERENCES users(id) ON DELETE CASCADE
);`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS vault_share_imports (
  share_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  import_count INTEGER NOT NULL DEFAULT 1,
  last_imported_at TEXT NOT NULL,
  PRIMARY KEY (share_id, user_id),
  FOREIGN KEY (share_id) REFERENCES vault_shares(id) ON DELETE CASCADE,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS app_settings (
  key_name TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS db_migrations_log (
  id TEXT PRIMARY KEY,
  source_engine TEXT NOT NULL,
  target_engine TEXT NOT NULL,
  users_migrated INTEGER NOT NULL DEFAULT 0,
  groups_migrated INTEGER NOT NULL DEFAULT 0,
  memberships_migrated INTEGER NOT NULL DEFAULT 0,
  settings_migrated INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  summary TEXT NOT NULL,
  migrated_at TEXT NOT NULL
);`);
    lines.push('');
    lines.push(`CREATE TABLE IF NOT EXISTS user_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  auth_method TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_activity_at INTEGER NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);`);
  }

  lines.push('');
  lines.push('DELETE FROM vault_share_imports;');
  lines.push('DELETE FROM vault_shares;');
  lines.push('DELETE FROM user_group_members;');
  lines.push('DELETE FROM users;');
  lines.push('DELETE FROM user_groups;');
  lines.push('');

  for (const u of snapshot.users) {
    lines.push(
      `INSERT INTO users (id, username, email, display_name, role, auth_source, sso_subject, active, can_share, password_hash, webdav_token_hash, webdav_token_enc, kdbx_password_enc, kdbx_password_rotated_at, webdav_token_rotated_at, vault_size_bytes, vault_etag, vault_updated_at, last_webdav_sync_at, created_at) VALUES (${[
        esc(u.id),
        esc(u.username),
        esc(u.email),
        esc(u.displayName),
        esc(u.role),
        esc(u.authSource),
        esc(u.ssoSubject ?? null),
        u.active ? '1' : '0',
        u.canShare ? '1' : '0',
        esc(u.passwordHash ?? null),
        esc(u.webdavTokenHash),
        esc(u.webdavTokenEnc),
        esc(u.kdbxPasswordEnc),
        esc(u.kdbxPasswordRotatedAt),
        esc(u.webdavTokenRotatedAt),
        String(u.vaultSizeBytes),
        esc(u.vaultEtag),
        esc(u.vaultUpdatedAt),
        esc(u.lastWebDavSyncAt ?? null),
        esc(u.createdAt),
      ].join(', ')});`
    );
  }

  for (const g of snapshot.groups) {
    lines.push(
      `INSERT INTO user_groups (id, name, description, sso_group_claim_value, can_share, created_at) VALUES (${[
        esc(g.id),
        esc(g.name),
        esc(g.description),
        esc(g.ssoGroupClaimValue),
        g.canShare ? '1' : '0',
        esc(g.createdAt),
      ].join(', ')});`
    );
  }

  const validUserIds = new Set(snapshot.users.map((u) => u.id));
  const validGroupIds = new Set(snapshot.groups.map((g) => g.id));
  for (const u of snapshot.users) {
    for (const gid of u.groupIds) {
      if (validGroupIds.has(gid)) {
        lines.push(`INSERT INTO user_group_members (user_id, group_id) VALUES (${esc(u.id)}, ${esc(gid)});`);
      }
    }
  }

  const validShareIds = new Set<string>();
  for (const s of snapshot.shares || []) {
    if (!validUserIds.has(s.ownerUserId)) continue;
    lines.push(
      `INSERT INTO vault_shares (id, owner_user_id, item_type, source_item_id, source_label, target_type, target_id, note, fields_json, created_at) VALUES (${[
        esc(s.id),
        esc(s.ownerUserId),
        esc(s.itemType),
        esc(s.sourceItemId),
        esc(s.sourceLabel),
        esc(s.targetType),
        esc(s.targetId),
        esc(s.note || ''),
        esc(JSON.stringify(normalizeShareFieldOptions(s.sharedFields))),
        esc(s.createdAt),
      ].join(', ')});`
    );
    validShareIds.add(s.id);
  }

  for (const imp of snapshot.shareImports || []) {
    if (validShareIds.has(imp.shareId) && validUserIds.has(imp.userId)) {
      lines.push(
        `INSERT INTO vault_share_imports (share_id, user_id, import_count, last_imported_at) VALUES (${[
          esc(imp.shareId),
          esc(imp.userId),
          String(imp.importCount),
          esc(imp.lastImportedAt),
        ].join(', ')});`
      );
    }
  }

  const now = new Date().toISOString();
  const settingClause = (k: string, v: unknown) =>
    isMaria
      ? `INSERT INTO app_settings (key_name, value_json, updated_at) VALUES (${esc(k)}, ${esc(JSON.stringify(v))}, ${esc(now)}) ON DUPLICATE KEY UPDATE value_json = VALUES(value_json), updated_at = VALUES(updated_at);`
      : `INSERT OR REPLACE INTO app_settings (key_name, value_json, updated_at) VALUES (${esc(k)}, ${esc(JSON.stringify(v))}, ${esc(now)});`;

  if (snapshot.ssoConfig) lines.push(settingClause('sso_config', snapshot.ssoConfig));
  if (snapshot.vaultPolicy) lines.push(settingClause('vault_policy', snapshot.vaultPolicy));
  if (snapshot.storageConfig) lines.push(settingClause('storage_config', snapshot.storageConfig));
  if (snapshot.storageMigrations && snapshot.storageMigrations.length > 0) {
    lines.push(settingClause('storage_migrations', snapshot.storageMigrations));
  }
  lines.push(settingClause('schema_version', CURRENT_SCHEMA_VERSION));

  lines.push('');
  lines.push('COMMIT;');
  lines.push(isMaria ? 'SET FOREIGN_KEY_CHECKS = 1;' : 'PRAGMA foreign_keys = ON;');
  lines.push('');
  return lines.join('\n');
}
