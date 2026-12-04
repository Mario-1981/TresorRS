//! Datenbank-Abstraktion für TresorRS (SQLite 3 & MariaDB / MySQL)
//!
//! Speichert ausschließlich Anwendungs-Metadaten (Benutzer, Gruppen, SSO-Konfiguration,
//! Tresor-Richtlinien und Migrationsprotokolle). Verschlüsselte Passwörter, Anhänge,
//! SSH-Schlüssel und Passkeys verbleiben immer in der jeweiligen KDBX4-Datei pro Benutzer.

use serde::{Deserialize, Serialize};
use sqlx::{MySqlPool, SqlitePool};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("SQLite-Fehler: {0}")]
    Sqlite(#[from] sqlx::Error),
    #[error("Integritätsprüfung nach Migration fehlgeschlagen: {0}")]
    IntegrityMismatch(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DatabaseEngine {
    Sqlite,
    MariaDb,
}

#[derive(Clone)]
pub enum DbPool {
    Sqlite(SqlitePool),
    MariaDb(MySqlPool),
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct UserRow {
    pub id: String,
    pub username: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub auth_source: String,
    pub sso_subject: Option<String>,
    pub active: bool,
    pub can_share: bool,
    pub password_hash: Option<String>,
    pub webdav_token_hash: String,
    pub webdav_token_enc: String,
    pub kdbx_password_enc: String,
    pub kdbx_password_rotated_at: String,
    pub webdav_token_rotated_at: String,
    pub vault_size_bytes: i64,
    pub vault_etag: String,
    pub vault_updated_at: String,
    pub last_webdav_sync_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct GroupRow {
    pub id: String,
    pub name: String,
    pub description: String,
    pub sso_group_claim_value: String,
    pub can_share: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct MembershipRow {
    pub user_id: String,
    pub group_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct SettingRow {
    pub key_name: String,
    pub value_json: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationReport {
    pub source_engine: DatabaseEngine,
    pub target_engine: DatabaseEngine,
    pub users_migrated: usize,
    pub groups_migrated: usize,
    pub memberships_migrated: usize,
    pub settings_migrated: usize,
    pub verified: bool,
}

impl DbPool {
    pub fn engine(&self) -> DatabaseEngine {
        match self {
            DbPool::Sqlite(_) => DatabaseEngine::Sqlite,
            DbPool::MariaDb(_) => DatabaseEngine::MariaDb,
        }
    }

    pub async fn connect_sqlite(url: &str) -> Result<Self, DbError> {
        let pool = SqlitePool::connect(url).await?;
        let db = DbPool::Sqlite(pool);
        db.init_schema().await?;
        Ok(db)
    }

    pub async fn connect_mariadb(url: &str) -> Result<Self, DbError> {
        let pool = MySqlPool::connect(url).await?;
        let db = DbPool::MariaDb(pool);
        db.init_schema().await?;
        Ok(db)
    }

    pub async fn init_schema(&self) -> Result<(), DbError> {
        match self {
            DbPool::Sqlite(pool) => {
                sqlx::query("PRAGMA journal_mode = WAL;").execute(pool).await?;
                sqlx::query("PRAGMA foreign_keys = ON;").execute(pool).await?;
                sqlx::query(
                    r#"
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
                    "#,
                )
                .execute(pool)
                .await?;

                sqlx::query(
                    r#"
                    CREATE TABLE IF NOT EXISTS user_groups (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL UNIQUE,
                        description TEXT NOT NULL DEFAULT '',
                        sso_group_claim_value TEXT NOT NULL DEFAULT '',
                        can_share INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL
                    );
                    "#,
                )
                .execute(pool)
                .await?;

                sqlx::query(
                    r#"
                    CREATE TABLE IF NOT EXISTS user_group_members (
                        user_id TEXT NOT NULL,
                        group_id TEXT NOT NULL,
                        PRIMARY KEY (user_id, group_id),
                        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                        FOREIGN KEY (group_id) REFERENCES user_groups(id) ON DELETE CASCADE
                    );
                    "#,
                )
                .execute(pool)
                .await?;

                sqlx::query(
                    r#"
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
                    "#,
                )
                .execute(pool)
                .await?;

                sqlx::query(
                    r#"
                    CREATE TABLE IF NOT EXISTS app_settings (
                        key_name TEXT PRIMARY KEY,
                        value_json TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    "#,
                )
                .execute(pool)
                .await?;
            }
            DbPool::MariaDb(pool) => {
                sqlx::query(
                    r#"
                    CREATE TABLE IF NOT EXISTS users (
                        id VARCHAR(64) PRIMARY KEY,
                        username VARCHAR(128) NOT NULL UNIQUE,
                        email VARCHAR(255) NOT NULL UNIQUE,
                        display_name VARCHAR(255) NOT NULL,
                        role VARCHAR(32) NOT NULL,
                        auth_source VARCHAR(32) NOT NULL,
                        sso_subject VARCHAR(255) NULL,
                        active TINYINT(1) NOT NULL DEFAULT 1,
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
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
                    "#,
                )
                .execute(pool)
                .await?;

                sqlx::query(
                    r#"
                    CREATE TABLE IF NOT EXISTS user_groups (
                        id VARCHAR(64) PRIMARY KEY,
                        name VARCHAR(128) NOT NULL UNIQUE,
                        description TEXT NOT NULL,
                        sso_group_claim_value VARCHAR(255) NOT NULL DEFAULT '',
                        created_at VARCHAR(64) NOT NULL
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
                    "#,
                )
                .execute(pool)
                .await?;

                sqlx::query(
                    r#"
                    CREATE TABLE IF NOT EXISTS user_group_members (
                        user_id VARCHAR(64) NOT NULL,
                        group_id VARCHAR(64) NOT NULL,
                        PRIMARY KEY (user_id, group_id),
                        CONSTRAINT fk_ugm_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                        CONSTRAINT fk_ugm_group FOREIGN KEY (group_id) REFERENCES user_groups(id) ON DELETE CASCADE
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
                    "#,
                )
                .execute(pool)
                .await?;

                sqlx::query(
                    r#"
                    CREATE TABLE IF NOT EXISTS app_settings (
                        key_name VARCHAR(128) PRIMARY KEY,
                        value_json LONGTEXT NOT NULL,
                        updated_at VARCHAR(64) NOT NULL
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
                    "#,
                )
                .execute(pool)
                .await?;
            }
        }
        Ok(())
    }

    pub async fn read_all(
        &self,
    ) -> Result<(Vec<UserRow>, Vec<GroupRow>, Vec<MembershipRow>, Vec<SettingRow>), DbError> {
        match self {
            DbPool::Sqlite(pool) => {
                let users = sqlx::query_as::<_, UserRow>("SELECT * FROM users ORDER BY created_at ASC")
                    .fetch_all(pool)
                    .await?;
                let groups = sqlx::query_as::<_, GroupRow>("SELECT * FROM user_groups ORDER BY name ASC")
                    .fetch_all(pool)
                    .await?;
                let members = sqlx::query_as::<_, MembershipRow>("SELECT user_id, group_id FROM user_group_members")
                    .fetch_all(pool)
                    .await?;
                let settings = sqlx::query_as::<_, SettingRow>("SELECT key_name, value_json, updated_at FROM app_settings")
                    .fetch_all(pool)
                    .await?;
                Ok((users, groups, members, settings))
            }
            DbPool::MariaDb(pool) => {
                let users = sqlx::query_as::<_, UserRow>("SELECT * FROM users ORDER BY created_at ASC")
                    .fetch_all(pool)
                    .await?;
                let groups = sqlx::query_as::<_, GroupRow>("SELECT * FROM user_groups ORDER BY name ASC")
                    .fetch_all(pool)
                    .await?;
                let members = sqlx::query_as::<_, MembershipRow>("SELECT user_id, group_id FROM user_group_members")
                    .fetch_all(pool)
                    .await?;
                let settings = sqlx::query_as::<_, SettingRow>("SELECT key_name, value_json, updated_at FROM app_settings")
                    .fetch_all(pool)
                    .await?;
                Ok((users, groups, members, settings))
            }
        }
    }
}

/// Führt eine transaktionale Live-Migration zwischen SQLite und MariaDB durch.
pub async fn migrate_database(source: &DbPool, target: &DbPool) -> Result<MigrationReport, DbError> {
    target.init_schema().await?;
    let (users, groups, members, settings) = source.read_all().await?;

    match target {
        DbPool::Sqlite(pool) => {
            let mut tx = pool.begin().await?;
            sqlx::query("DELETE FROM user_group_members").execute(&mut *tx).await?;
            sqlx::query("DELETE FROM users").execute(&mut *tx).await?;
            sqlx::query("DELETE FROM user_groups").execute(&mut *tx).await?;

            for u in &users {
                sqlx::query(
                    "INSERT INTO users (id, username, email, display_name, role, auth_source, sso_subject, active, password_hash, webdav_token_hash, webdav_token_enc, kdbx_password_enc, kdbx_password_rotated_at, webdav_token_rotated_at, vault_size_bytes, vault_etag, vault_updated_at, last_webdav_sync_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                )
                .bind(&u.id).bind(&u.username).bind(&u.email).bind(&u.display_name)
                .bind(&u.role).bind(&u.auth_source).bind(&u.sso_subject).bind(u.active)
                .bind(&u.password_hash).bind(&u.webdav_token_hash).bind(&u.webdav_token_enc)
                .bind(&u.kdbx_password_enc).bind(&u.kdbx_password_rotated_at).bind(&u.webdav_token_rotated_at)
                .bind(u.vault_size_bytes).bind(&u.vault_etag).bind(&u.vault_updated_at)
                .bind(&u.last_webdav_sync_at).bind(&u.created_at)
                .execute(&mut *tx)
                .await?;
            }
            for g in &groups {
                sqlx::query("INSERT INTO user_groups (id, name, description, sso_group_claim_value, created_at) VALUES (?, ?, ?, ?, ?)")
                    .bind(&g.id).bind(&g.name).bind(&g.description).bind(&g.sso_group_claim_value).bind(&g.created_at)
                    .execute(&mut *tx)
                    .await?;
            }
            for m in &members {
                sqlx::query("INSERT OR IGNORE INTO user_group_members (user_id, group_id) VALUES (?, ?)")
                    .bind(&m.user_id).bind(&m.group_id)
                    .execute(&mut *tx)
                    .await?;
            }
            for s in &settings {
                sqlx::query("INSERT OR REPLACE INTO app_settings (key_name, value_json, updated_at) VALUES (?, ?, ?)")
                    .bind(&s.key_name).bind(&s.value_json).bind(&s.updated_at)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
        DbPool::MariaDb(pool) => {
            let mut tx = pool.begin().await?;
            sqlx::query("DELETE FROM user_group_members").execute(&mut *tx).await?;
            sqlx::query("DELETE FROM users").execute(&mut *tx).await?;
            sqlx::query("DELETE FROM user_groups").execute(&mut *tx).await?;

            for u in &users {
                sqlx::query(
                    "INSERT INTO users (id, username, email, display_name, role, auth_source, sso_subject, active, password_hash, webdav_token_hash, webdav_token_enc, kdbx_password_enc, kdbx_password_rotated_at, webdav_token_rotated_at, vault_size_bytes, vault_etag, vault_updated_at, last_webdav_sync_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                )
                .bind(&u.id).bind(&u.username).bind(&u.email).bind(&u.display_name)
                .bind(&u.role).bind(&u.auth_source).bind(&u.sso_subject).bind(u.active)
                .bind(&u.password_hash).bind(&u.webdav_token_hash).bind(&u.webdav_token_enc)
                .bind(&u.kdbx_password_enc).bind(&u.kdbx_password_rotated_at).bind(&u.webdav_token_rotated_at)
                .bind(u.vault_size_bytes).bind(&u.vault_etag).bind(&u.vault_updated_at)
                .bind(&u.last_webdav_sync_at).bind(&u.created_at)
                .execute(&mut *tx)
                .await?;
            }
            for g in &groups {
                sqlx::query("INSERT INTO user_groups (id, name, description, sso_group_claim_value, created_at) VALUES (?, ?, ?, ?, ?)")
                    .bind(&g.id).bind(&g.name).bind(&g.description).bind(&g.sso_group_claim_value).bind(&g.created_at)
                    .execute(&mut *tx)
                    .await?;
            }
            for m in &members {
                sqlx::query("INSERT IGNORE INTO user_group_members (user_id, group_id) VALUES (?, ?)")
                    .bind(&m.user_id).bind(&m.group_id)
                    .execute(&mut *tx)
                    .await?;
            }
            for s in &settings {
                sqlx::query("INSERT INTO app_settings (key_name, value_json, updated_at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE value_json = VALUES(value_json), updated_at = VALUES(updated_at)")
                    .bind(&s.key_name).bind(&s.value_json).bind(&s.updated_at)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
        }
    }

    let (t_users, t_groups, t_members, _) = target.read_all().await?;
    if t_users.len() != users.len() || t_groups.len() != groups.len() || t_members.len() != members.len() {
        return Err(DbError::IntegrityMismatch(format!(
            "Erwartet: {} Benutzer / {} Gruppen, gefunden: {} / {}",
            users.len(),
            groups.len(),
            t_users.len(),
            t_groups.len()
        )));
    }

    Ok(MigrationReport {
        source_engine: source.engine(),
        target_engine: target.engine(),
        users_migrated: users.len(),
        groups_migrated: groups.len(),
        memberships_migrated: members.len(),
        settings_migrated: settings.len(),
        verified: true,
    })
}
