use std::sync::Arc;
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::IntoResponse,
    routing::any,
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};

use crate::{auth, kdbx, AppState};

pub fn router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/:username", any(handle_webdav_root))
        .route("/:username/", any(handle_webdav_root))
        .route("/:username/:filename", any(handle_webdav_file))
        .with_state(state)
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = raw.strip_prefix("Basic ")?;
    let decoded = String::from_utf8(STANDARD.decode(b64).ok()?).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

async fn authenticate_webdav_user(
    state: &AppState,
    headers: &HeaderMap,
    route_username: &str,
) -> Result<(String, String), StatusCode> {
    let (username, secret) = parse_basic_auth(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !username.eq_ignore_ascii_case(route_username) {
        return Err(StatusCode::FORBIDDEN);
    }

    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, webdav_token_hash, password_hash FROM users WHERE lower(username) = lower(?) AND active = 1",
    )
    .bind(&username)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let (user_id, token_hash, pw_hash) = row.ok_or(StatusCode::UNAUTHORIZED)?;
    let token_ok = auth::verify_password(&secret, &token_hash);
    let pw_ok = pw_hash
        .as_deref()
        .map(|h| auth::verify_password(&secret, h))
        .unwrap_or(false);

    if !token_ok && !pw_ok {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok((user_id, username))
}

async fn handle_webdav_root(
    State(state): State<Arc<AppState>>,
    Path(username): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> impl IntoResponse {
    if method == Method::OPTIONS {
        return (
            StatusCode::NO_CONTENT,
            [
                ("DAV", "1, 2"),
                ("Allow", "OPTIONS, PROPFIND, GET, HEAD, PUT, LOCK, UNLOCK"),
            ],
            String::new(),
        );
    }

    let Ok((user_id, verified_user)) = authenticate_webdav_user(&state, &headers, &username).await else {
        return (
            StatusCode::UNAUTHORIZED,
            [("WWW-Authenticate", "Basic realm=\"TresorRS WebDAV\""), ("DAV", "1, 2")],
            "Authentifizierung erforderlich".into(),
        );
    };

    let Ok(vault_path) = kdbx::safe_vault_path(&state.vaults_dir, &user_id) else {
        return (StatusCode::BAD_REQUEST, [("DAV", "1, 2"), ("Allow", "OPTIONS")], "Ungültiger Pfad".into());
    };
    let size = tokio::fs::metadata(&vault_path).await.map(|m| m.len()).unwrap_or(0);

    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/webdav/{verified_user}/</D:href>
    <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
  </D:response>
  <D:response>
    <D:href>/webdav/{verified_user}/vault.kdbx</D:href>
    <D:propstat><D:prop><D:displayname>vault.kdbx</D:displayname><D:getcontentlength>{size}</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>
  </D:response>
</D:multistatus>"#
    );

    (
        StatusCode::MULTI_STATUS,
        [("Content-Type", "application/xml; charset=utf-8"), ("DAV", "1, 2")],
        xml,
    )
}

async fn handle_webdav_file(
    State(state): State<Arc<AppState>>,
    Path((username, filename)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    if filename != "vault.kdbx" {
        return StatusCode::NOT_FOUND.into_response();
    }

    let Ok((user_id, _)) = authenticate_webdav_user(&state, &headers, &username).await else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"TresorRS WebDAV\"")],
        )
            .into_response();
    };

    let Ok(vault_path) = kdbx::safe_vault_path(&state.vaults_dir, &user_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    match method {
        Method::GET | Method::HEAD => match tokio::fs::read(&vault_path).await {
            Ok(bytes) => {
                let etag = format!("\"{}\"", &hex::encode(Sha256::digest(&bytes))[..24]);
                (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "application/x-keepass2".to_string()),
                        (header::ETAG, etag),
                    ],
                    if method == Method::HEAD { Bytes::new() } else { Bytes::from(bytes) },
                )
                    .into_response()
            }
            Err(_) => StatusCode::NOT_FOUND.into_response(),
        },
        Method::PUT => {
            // Verify KDBX4 magic bytes (0x03D9A29A 0x67FB4BB5) before atomic write
            if body.len() < 12 || body[0..8] != [0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5] {
                return StatusCode::UNPROCESSABLE_ENTITY.into_response();
            }
            let tmp = vault_path.with_extension("kdbx.put.tmp");
            if tokio::fs::write(&tmp, &body).await.is_err() {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            if tokio::fs::rename(&tmp, &vault_path).await.is_err() {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            StatusCode::NO_CONTENT.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}
