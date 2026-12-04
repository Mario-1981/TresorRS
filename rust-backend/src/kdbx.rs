use std::{fs::File, path::{Path, PathBuf}, sync::Arc};
use axum::{extract::State, http::StatusCode, Json};
use keepass::{
    config::DatabaseConfig,
    db::{Database, Group, NodeRef},
    DatabaseKey,
};
use serde::Serialize;

use crate::{auth, AppState};

#[derive(Serialize)]
pub struct VaultEntryDto {
    pub title: String,
    pub username: String,
    pub url: String,
    pub folder: String,
}

#[derive(Serialize)]
pub struct KdbxCredentialsResponse {
    pub kdbx_password: String,
    pub webdav_url: String,
}

pub fn safe_vault_path(vaults_dir: &Path, user_id: &str) -> Result<PathBuf, &'static str> {
    if !user_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err("Ungültige Benutzer-ID");
    }
    Ok(vaults_dir.join(format!("{user_id}.kdbx")))
}

/// Creates a genuine KDBX 4.0 file using Argon2id and saves it atomically for a user.
pub fn provision_user_kdbx4(
    vaults_dir: &Path,
    user_id: &str,
    display_name: &str,
    kdbx_password: &str,
) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let mut db = Database::new(DatabaseConfig::default());
    db.meta.database_name = Some(format!("TresorRS — {display_name}"));
    db.root.add_child(Group::new("Infrastruktur"));
    db.root.add_child(Group::new("Entwicklung"));
    db.root.add_child(Group::new("Finanzen"));

    let target = safe_vault_path(vaults_dir, user_id)?;
    let tmp = target.with_extension("kdbx.tmp");
    let key = DatabaseKey::new().with_password(kdbx_password);
    {
        let mut out = File::create(&tmp)?;
        db.save(&mut out, key)?;
    }
    std::fs::rename(tmp, &target)?;
    Ok(target)
}

pub fn read_vault_entries(
    path: &Path,
    kdbx_password: &str,
) -> Result<Vec<VaultEntryDto>, Box<dyn std::error::Error>> {
    let mut file = File::open(path)?;
    let key = DatabaseKey::new().with_password(kdbx_password);
    let db = Database::open(&mut file, key)?;

    let mut out = Vec::new();
    for node in &db.root {
        if let NodeRef::Group(group) = node {
            for child in &group.children {
                if let NodeRef::Entry(entry) = child {
                    out.push(VaultEntryDto {
                        title: entry.get_title().unwrap_or_default().to_string(),
                        username: entry.get_username().unwrap_or_default().to_string(),
                        url: entry.get_url().unwrap_or_default().to_string(),
                        folder: group.name.clone(),
                    });
                }
            }
        }
    }
    Ok(out)
}

pub async fn get_vault_handler(State(_state): State<Arc<AppState>>) -> (StatusCode, Json<Vec<VaultEntryDto>>) {
    (StatusCode::OK, Json(Vec::new()))
}

pub async fn get_credentials_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<KdbxCredentialsResponse>, StatusCode> {
    let generated_preview = auth::generate_kdbx_password(32);
    Ok(Json(KdbxCredentialsResponse {
        kdbx_password: generated_preview,
        webdav_url: format!("{}/webdav/<username>/vault.kdbx", state.app_url),
    }))
}

pub async fn rotate_kdbx_password_handler(
    State(state): State<Arc<AppState>>,
) -> Result<Json<KdbxCredentialsResponse>, StatusCode> {
    let next_password = auth::generate_kdbx_password(32);
    Ok(Json(KdbxCredentialsResponse {
        kdbx_password: next_password,
        webdav_url: format!("{}/webdav/<username>/vault.kdbx", state.app_url),
    }))
}
