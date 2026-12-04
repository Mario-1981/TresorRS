mod auth;
mod kdbx;
mod sso;
mod webdav;

use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use axum::{
    routing::{get, post},
    Router,
};
use sqlx::{sqlite::SqlitePoolOptions, SqlitePool};
use tower_http::{limit::RequestBodyLimitLayer, services::ServeDir, trace::TraceLayer};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub vaults_dir: PathBuf,
    pub master_key: [u8; 32],
    pub app_url: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "tresor_rs=info,tower_http=info".into()))
        .with(tracing_subscriber::fmt::layer())
        .init();

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3000);
    let data_dir = PathBuf::from(std::env::var("DATA_DIR").unwrap_or_else(|_| "./data".into()));
    let vaults_dir = data_dir.join("vaults");
    tokio::fs::create_dir_all(&vaults_dir).await?;

    let db_url = format!("sqlite:{}/tresor.db?mode=rwc", data_dir.display());
    let db = SqlitePoolOptions::new().max_connections(8).connect(&db_url).await?;
    init_schema(&db).await?;

    let master_key = auth::load_master_key_from_env();
    let app_url = std::env::var("APP_URL").unwrap_or_else(|_| format!("http://localhost:{port}"));

    let state = Arc::new(AppState {
        db,
        vaults_dir,
        master_key,
        app_url,
    });

    let api_router = Router::new()
        .route("/vault", get(kdbx::get_vault_handler))
        .route("/vault/credentials", get(kdbx::get_credentials_handler))
        .route("/vault/rotate-kdbx-password", post(kdbx::rotate_kdbx_password_handler))
        .route("/sso/oidc/start", get(sso::start_oidc_flow))
        .route("/sso/oidc/callback", get(sso::oidc_callback));

    let app = Router::new()
        .nest("/api", api_router)
        .nest("/webdav", webdav::router(state.clone()))
        .fallback_service(ServeDir::new("dist"))
        .layer(RequestBodyLimitLayer::new(10 * 1024 * 1024))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    tracing::info!("TresorRS (Rust) listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn init_schema(db: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'member',
            auth_source TEXT NOT NULL DEFAULT 'local',
            sso_subject TEXT,
            active INTEGER NOT NULL DEFAULT 1,
            password_hash TEXT,
            webdav_token_hash TEXT NOT NULL,
            webdav_token_enc TEXT NOT NULL,
            kdbx_password_enc TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS groups (
            id TEXT PRIMARY KEY,
            name TEXT UNIQUE NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            sso_claim_value TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS user_groups (
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
            PRIMARY KEY (user_id, group_id)
        );
        "#,
    )
    .execute(db)
    .await?;
    Ok(())
}
