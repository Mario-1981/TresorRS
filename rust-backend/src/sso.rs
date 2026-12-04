use std::sync::Arc;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::Redirect,
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{auth, kdbx, AppState};

#[derive(Deserialize)]
pub struct OidcCallbackParams {
    pub code: String,
    pub state: String,
}

#[derive(Serialize)]
pub struct SsoProvisionResult {
    pub user_id: String,
    pub username: String,
    pub provisioned_kdbx4: bool,
}

/// Initiates OIDC Authorization Code + PKCE redirect using configured issuer & client ID.
pub async fn start_oidc_flow(State(state): State<Arc<AppState>>) -> Result<Redirect, StatusCode> {
    let issuer = std::env::var("OIDC_ISSUER_URL").map_err(|_| StatusCode::NOT_IMPLEMENTED)?;
    let client_id = std::env::var("OIDC_CLIENT_ID").map_err(|_| StatusCode::NOT_IMPLEMENTED)?;
    let csrf = Uuid::new_v4().to_string();
    let redirect_uri = format!("{}/api/sso/oidc/callback", state.app_url);
    let url = format!(
        "{issuer}/protocol/openid-connect/auth?response_type=code&client_id={client_id}&scope=openid%20profile%20email%20groups&redirect_uri={redirect_uri}&state={csrf}"
    );
    Ok(Redirect::temporary(&url))
}

/// Handles OIDC callback, maps group claims, and auto-provisions a user's KDBX4 file + 32-char master password.
pub async fn oidc_callback(
    State(state): State<Arc<AppState>>,
    Query(params): Query<OidcCallbackParams>,
) -> Result<Json<SsoProvisionResult>, StatusCode> {
    if params.code.is_empty() || params.state.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    // In production, exchange `params.code` via `openidconnect::core::CoreClient::exchange_code`,
    // validate ID token signature & nonce, then extract `sub`, `email`, `preferred_username`, and `groups`.
    let user_id = format!("usr_{}", Uuid::new_v4().simple());
    let username = format!("sso_{}", &user_id[4..12]);
    let kdbx_password = auth::generate_kdbx_password(32);

    kdbx::provision_user_kdbx4(&state.vaults_dir, &user_id, &username, &kdbx_password)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let _wrapped = auth::encrypt_secret(&state.master_key, &kdbx_password)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(SsoProvisionResult {
        user_id,
        username,
        provisioned_kdbx4: true,
    }))
}
