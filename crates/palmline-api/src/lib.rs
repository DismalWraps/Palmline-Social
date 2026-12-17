// SPDX-License-Identifier: GPL-3.0-or-later
//! `palmline-api`: Palmline's social API (accounts, login, profiles,
//! sessions and the tickets for the hub).
//!
//! - [`config`]: settings and secrets from the environment.
//! - [`error`]: the error model (`{ error, message }`).
//! - [`limits`]: rate limits (the layer and per-endpoint buckets).
//! - [`auth`]: own accounts (sign-up with proof of work and recovery
//!   codes, login, refresh rotation, logout, devices, recovery).
//! - [`discord`]: login with Discord (begin, callback, poll, finish), link
//!   and unlink; outgoing HTTPS through the system's `curl`.
//! - [`profile`]: the own account, profiles, search, avatars.
//! - [`privacy`]: export, deletion with 14 days' grace, retention jobs.
//! - [`sessions`]: sessions, invites, joinable sessions and the hub
//!   tickets (bundles) for them.
//! - [`friends`]: friends, blocks, reports.
//! - [`stream`] and [`presence`]: the event stream (long-poll and
//!   WebSocket) and who is online, away, playing the story or in a session.
//! - [`crews`]: crews, roles, the active crew, crew chat.
//! - [`sync`]: settings and save sync, achievements (opt-in each).
//! - [`words`]: the word filter for chat and names.
//! - [`hubs`]: the internal channel the hubs report on.
//! - [`logreports`]: log reports the launchers send by the player's choice,
//!   their checks, retention and the project's admin view.
//! - [`web`]: sessions of the website's account area (the refresh token
//!   as a cookie, the `X-Palmline-Web` header).
//! - [`admin`]: the admin command line (`palmline-admin`).
//! - [`fake_discord`]: a stand-in for Discord's OAuth endpoints, for
//!   development and tests only.

pub mod admin;
pub mod auth;
pub mod config;
pub mod crews;
pub mod discord;
pub mod error;
pub mod fake_discord;
pub mod friends;
pub mod hubs;
pub mod ids;
pub mod limits;
pub mod logreports;
pub mod names;
pub mod passwords;
pub mod pow;
pub mod presence;
pub mod privacy;
pub mod profile;
pub mod sessions;
pub mod stream;
pub mod sync;
pub mod tokens;
pub mod web;
pub mod words;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde_json::json;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;

pub use config::Config;
use error::ApiError;

/// The API version `/meta` reports.
pub const API_VERSION: u32 = 1;
/// The largest request body.
pub const MAX_BODY: usize = 16 * 1024;

/// The migrations, built into the binary.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// What every handler shares.
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<Config>,
    pub limits: Arc<limits::Limits>,
    pub hasher: passwords::Hasher,
    pub pow: Arc<pow::Pow>,
    pub hubs: Arc<hubs::Hubs>,
    pub avatars: Arc<profile::AvatarCache>,
    pub streams: Arc<stream::Streams>,
    pub presence: Arc<presence::Presence>,
    pub words: Arc<words::WordFilter>,
}

impl AppState {
    pub fn new(config: Config, pool: PgPool) -> AppState {
        AppState {
            limits: Arc::new(limits::Limits::new(config.rate_limits)),
            hasher: passwords::Hasher::new(config.pepper, config.hash_cost),
            pow: Arc::new(pow::Pow::new(&config.access_key, config.register_pow_bits)),
            hubs: Arc::new(hubs::Hubs::default()),
            avatars: Arc::new(profile::AvatarCache::default()),
            streams: Arc::new(stream::Streams::default()),
            presence: Arc::new(presence::Presence::default()),
            words: Arc::new(config.words.clone()),
            config: Arc::new(config),
            pool,
        }
    }
}

/// Seconds since 1970.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// A signed-in caller (from `Authorization: Bearer <access token>`).
#[derive(Debug, Clone, Copy)]
pub struct Auth {
    /// The account's row id (never shown).
    pub account: i64,
    pub device: i64,
}

fn bearer(parts: &Parts) -> Option<&str> {
    parts.headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ").map(str::trim)
}

impl FromRequestParts<AppState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let t = bearer(parts).ok_or_else(ApiError::unauthorized)?;
        let c = tokens::verify_access(&state.config.access_key, t, now_unix()).ok_or_else(ApiError::unauthorized)?;
        // A web session changes nothing without the website's header (see `web`).
        if c.web && !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) && !web::is_web(&parts.headers) {
            return Err(ApiError::forbidden("web_header_needed", "a change from the website needs the header X-Palmline-Web: 1"));
        }
        Ok(Auth { account: c.account, device: c.device })
    }
}

/// A caller who may or may not be signed in.
pub struct MaybeAuth(pub Option<Auth>);

impl FromRequestParts<AppState> for MaybeAuth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        match bearer(parts) {
            None => Ok(MaybeAuth(None)),
            Some(_) => Auth::from_request_parts(parts, state).await.map(|a| MaybeAuth(Some(a))),
        }
    }
}

async fn meta(State(s): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "api_version": API_VERSION,
        "min_launcher": s.config.min_launcher,
        "min_protocol": palmline_net::wire::PROTOCOL_VERSION,
        "hub_protocol": palmline_social_proto::HUB_PROTOCOL,
        "discord_enabled": s.config.discord.is_some(),
        "email_recovery_enabled": false,
        "register_pow_bits": s.pow.bits,
        "max_players": palmline_social_proto::MAX_HUB_PLAYERS,
        "avatar_presets": profile::AVATAR_PRESETS,
        "log_reports": s.config.log_reports.dir.is_some(),
        "terms_url": null,
        "privacy_url": null,
    }))
}

async fn healthz(State(s): State<AppState>) -> impl IntoResponse {
    match sqlx::query("SELECT 1").execute(&s.pool).await {
        Ok(_) => (StatusCode::OK, "ok"),
        Err(e) => {
            tracing::warn!("healthz: database: {e}");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
        }
    }
}

async fn not_found() -> ApiError {
    ApiError::not_found("no such endpoint")
}

/// The public router.
pub fn router(state: AppState) -> Router {
    let v1 = Router::new()
        .route("/meta", get(meta))
        .route("/auth/register/challenge", get(auth::register_challenge))
        .route("/auth/register", post(auth::register))
        .route("/auth/register/confirm", post(auth::register_confirm))
        .route("/auth/login", post(auth::login))
        .route("/auth/refresh", post(auth::refresh))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/recover", post(auth::recover))
        .route("/auth/discord/begin", post(discord::begin))
        .route("/auth/discord/callback", get(discord::callback))
        .route("/auth/discord/poll", post(discord::poll))
        .route("/auth/discord/finish", post(discord::finish))
        .route("/me", get(profile::me).patch(profile::patch_me).delete(privacy::delete_me))
        .route("/me/password", post(auth::change_password))
        .route("/me/password-login", post(auth::add_password_login))
        .route("/me/recovery-codes", post(auth::new_recovery_codes))
        .route("/me/discord/begin", post(discord::begin_link))
        .route("/me/discord", delete(discord::unlink))
        .route("/me/devices", get(auth::devices))
        .route("/me/devices/{id}", delete(auth::revoke_device))
        .route("/me/security", get(auth::security))
        .route("/me/export", get(privacy::export))
        .route("/players", get(profile::search))
        .route("/players/{id}", get(profile::player))
        .route("/players/{id}/avatar", get(profile::avatar))
        .route("/sessions", post(sessions::create))
        .route("/sessions/{id}", get(sessions::get).delete(sessions::end))
        .route("/sessions/{id}/join", post(sessions::join))
        .route("/sessions/{id}/kick", post(sessions::kick))
        .route("/sessions/{id}/invite", post(sessions::invite))
        .route("/sessions/{id}/invites", post(sessions::invite))
        .route("/sessions/joinable", get(sessions::joinable))
        .route("/invites", get(sessions::invites))
        .route("/invites/{id}/accept", post(sessions::accept_invite))
        .route("/invites/{id}/decline", post(sessions::decline_invite))
        .route("/events", get(stream::websocket))
        .route("/events/poll", get(stream::poll))
        .route("/presence", post(stream::post_presence))
        .route("/friends", get(friends::list))
        .route("/friends/requests", post(friends::request))
        .route("/friends/requests/{id}", delete(friends::withdraw))
        .route("/friends/requests/{id}/accept", post(friends::accept))
        .route("/friends/requests/{id}/decline", post(friends::decline))
        .route("/friends/{id}", delete(friends::remove))
        .route("/blocks", get(friends::blocks))
        .route("/blocks/{id}", put(friends::block).delete(friends::unblock))
        .route("/reports", post(friends::report))
        // (A zip of up to logreports::MAX_ZIP; a larger body is refused as too_large by the handler.)
        .route("/log-reports", post(logreports::upload).layer(DefaultBodyLimit::max(logreports::MAX_ZIP + 1)))
        .route("/log-reports/{id}", delete(logreports::delete_own))
        .route("/crews", post(crews::create).get(crews::search))
        .route("/crews/{id}", get(crews::get).patch(crews::patch).delete(crews::delete))
        .route("/crews/{id}/invites", post(crews::invite))
        .route("/crews/{id}/requests", post(crews::request))
        .route("/crews/invites/{id}/accept", post(crews::accept))
        .route("/crews/invites/{id}/decline", post(crews::decline))
        .route("/crews/{id}/members/{acc}", put(crews::set_role).delete(crews::remove_member))
        .route("/crews/{id}/members/{acc}/mute", post(crews::mute))
        .route("/crews/{id}/messages", get(crews::messages).post(crews::post_message))
        .route("/crews/{id}/messages/{mid}", delete(crews::delete_message))
        .route("/me/crews", get(crews::mine))
        .route("/me/active-crew", put(crews::set_active))
        .route("/me/sync", get(sync::get_flags).put(sync::put_flags))
        .route("/sync/settings", get(sync::get_settings).put(sync::put_settings).layer(DefaultBodyLimit::max(sync::MAX_SETTINGS_BYTES as usize + 64 * 1024)).delete(sync::delete_settings))
        .route("/sync/settings/history/{scope}/{key}", get(sync::settings_history))
        .route("/sync/saves", get(sync::list_saves).delete(sync::delete_saves))
        .route("/sync/saves/{profile}/{slot}", put(sync::upload_save).layer(DefaultBodyLimit::max(sync::MAX_SAVE)).delete(sync::delete_slot))
        .route("/sync/saves/{profile}/{slot}/{version}", get(sync::download_save))
        .route("/sync/achievements", get(sync::get_achievements))
        .route("/sync/achievements/story", put(sync::put_story).delete(sync::delete_story))
        .fallback(not_found);
    Router::new()
        .route("/healthz", get(healthz))
        .nest("/v1", v1)
        .route("/admin/log-reports", get(logreports::admin_list))
        .route("/admin/log-reports/{id}", get(logreports::admin_download).delete(logreports::admin_delete))
        .fallback(not_found)
        .layer(axum::middleware::from_fn_with_state(state.clone(), limits::layer))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::map_response(|mut r: axum::response::Response| async move {
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r.headers_mut().insert("x-content-type-options", HeaderValue::from_static("nosniff"));
            r
        }))
        .with_state(state)
}

/// Connects to the database, waiting up to `wait` for it to come up.
pub async fn connect(database_url: &str, wait: Duration) -> Result<PgPool, String> {
    let end = tokio::time::Instant::now() + wait;
    loop {
        match PgPoolOptions::new().max_connections(20).acquire_timeout(Duration::from_secs(5)).connect(database_url).await {
            Ok(p) => return Ok(p),
            Err(e) if tokio::time::Instant::now() < end => {
                tracing::info!("waiting for the database: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => return Err(format!("database: {e}")),
        }
    }
}

/// A running API: its two listeners and its background tasks.
pub struct Running {
    pub public: SocketAddr,
    pub internal: SocketAddr,
    pub state: AppState,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Running {
    pub fn base_url(&self) -> String {
        format!("http://{}", self.public)
    }

    pub fn hub_url(&self) -> String {
        format!("ws://{}{}", self.internal, palmline_social_proto::internal::INTERNAL_PATH)
    }

    pub fn stop(self) {
        for t in self.tasks {
            t.abort();
        }
    }
}

/// Starts the API on the configured listeners (port 0: any free port):
/// the public router, the hubs' internal channel, the jobs and the admin
/// notifications.
pub async fn start(mut config: Config, pool: PgPool) -> Result<Running, String> {
    let public = TcpListener::bind(config.bind).await.map_err(|e| format!("bind {}: {e}", config.bind))?;
    let internal = TcpListener::bind(config.internal_bind).await.map_err(|e| format!("bind {}: {e}", config.internal_bind))?;
    let (public_addr, internal_addr) = (public.local_addr().map_err(|e| e.to_string())?, internal.local_addr().map_err(|e| e.to_string())?);
    if config.public_base_url.ends_with(":0") {
        config.public_base_url = format!("http://{public_addr}");
    }
    if let Some(dir) = &config.log_reports.dir {
        std::fs::create_dir_all(dir).map_err(|e| format!("LOG_REPORTS_DIR {}: {e}", dir.display()))?;
    }
    let state = AppState::new(config, pool);
    let app = router(state.clone());
    let mut tasks = Vec::new();
    tasks.push(tokio::spawn(async move {
        if let Err(e) = axum::serve(public, app.into_make_service_with_connect_info::<SocketAddr>()).await {
            tracing::error!("public listener: {e}");
        }
    }));
    let hub_app = hubs::router(state.clone());
    tasks.push(tokio::spawn(async move {
        if let Err(e) = axum::serve(internal, hub_app).await {
            tracing::error!("internal listener: {e}");
        }
    }));
    let s = state.clone();
    tasks.push(tokio::spawn(async move { privacy::jobs_loop(s).await }));
    let s = state.clone();
    tasks.push(tokio::spawn(async move { hubs::admin_listener(s).await }));
    let s = state.clone();
    tasks.push(tokio::spawn(async move { presence::expire_loop(s).await }));
    let s = state.clone();
    tasks.push(tokio::spawn(async move { logreports::retention_loop(s).await }));
    Ok(Running { public: public_addr, internal: internal_addr, state, tasks })
}
