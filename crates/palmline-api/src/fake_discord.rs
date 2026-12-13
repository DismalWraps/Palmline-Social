// SPDX-License-Identifier: GPL-3.0-or-later
//! A stand-in for Discord's OAuth endpoints, for development and tests
//! only (never deployed): plain HTTP, no real accounts.
//!
//! - `GET /oauth2/authorize?client_id&redirect_uri&state&…[&fake_user=<id>][&fake_avatar=<hash>]`:
//!   without `fake_user` a small form asks for one; with it the browser is
//!   sent straight back to `redirect_uri` with a one-time `code`.
//! - `POST /api/oauth2/token`: checks client id, secret, code and redirect
//!   address like Discord does, and answers an access token.
//! - `GET /api/users/@me`: the fake user for that token.
//! - `GET /avatars/{id}/{hash}.png`: a tiny PNG.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

/// The fake's settings.
#[derive(Debug, Clone)]
pub struct FakeConfig {
    pub client_id: String,
    pub client_secret: String,
    /// The only redirect address accepted (as Discord: registered exactly).
    pub redirect_uri: String,
}

/// (Discord user id, avatar hash) by code or token.
type Users = Arc<Mutex<HashMap<String, (String, Option<String>)>>>;

#[derive(Clone)]
struct Fake {
    config: FakeConfig,
    codes: Users,
    tokens: Users,
}

/// A 1×1 PNG.
pub const PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06,
    0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0xF0, 0x1F, 0x00, 0x05, 0x00,
    0x01, 0xFF, 0x89, 0x99, 0x3D, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

#[derive(Deserialize)]
struct AuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    state: String,
    #[serde(default)]
    fake_user: Option<String>,
    #[serde(default)]
    fake_avatar: Option<String>,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

async fn authorize(State(f): State<Fake>, Query(q): Query<AuthorizeQuery>) -> Response {
    if q.client_id != f.config.client_id || q.redirect_uri != f.config.redirect_uri {
        return (StatusCode::BAD_REQUEST, "fake Discord: unknown client or redirect address").into_response();
    }
    let Some(user) = q.fake_user.filter(|u| !u.is_empty() && u.len() <= 20 && u.bytes().all(|b| b.is_ascii_digit())) else {
        return Html(format!(
            "<!DOCTYPE html><html><body><h1>Fake Discord (development)</h1><form method=\"get\">\
             <input type=\"hidden\" name=\"client_id\" value=\"{}\"><input type=\"hidden\" name=\"redirect_uri\" value=\"{}\">\
             <input type=\"hidden\" name=\"state\" value=\"{}\"><input type=\"hidden\" name=\"response_type\" value=\"code\">\
             <label>Fake Discord user ID (digits): <input name=\"fake_user\" value=\"100000000000000001\"></label>\
             <button>Authorize</button></form></body></html>",
            esc(&q.client_id),
            esc(&q.redirect_uri),
            esc(&q.state)
        ))
        .into_response();
    };
    let avatar = q.fake_avatar.filter(|a| !a.is_empty() && a.len() <= 32 && a.bytes().all(|b| b.is_ascii_alphanumeric()));
    let code = crate::ids::new_secret();
    f.codes.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(code.clone(), (user, avatar));
    let sep = if f.config.redirect_uri.contains('?') { '&' } else { '?' };
    Redirect::to(&format!("{}{sep}code={}&state={}", f.config.redirect_uri, crate::discord::form_encode(&code), crate::discord::form_encode(&q.state))).into_response()
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    code: String,
    redirect_uri: String,
    client_id: String,
    client_secret: String,
}

async fn token(State(f): State<Fake>, Form(t): Form<TokenForm>) -> Response {
    if t.client_id != f.config.client_id || t.client_secret != f.config.client_secret {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
    }
    if t.grant_type != "authorization_code" || t.redirect_uri != f.config.redirect_uri {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_request" }))).into_response();
    }
    let Some(user) = f.codes.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&t.code) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
    };
    let access = crate::ids::new_secret();
    f.tokens.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(access.clone(), user);
    Json(json!({ "access_token": access, "token_type": "Bearer", "expires_in": 604800, "refresh_token": "unused", "scope": "identify" })).into_response()
}

async fn me(State(f): State<Fake>, headers: HeaderMap) -> Response {
    let t = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    let found = f.tokens.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(t).cloned();
    match found {
        Some((id, avatar)) => Json(json!({ "id": id, "username": format!("fake_{id}"), "global_name": "Fake User", "avatar": avatar, "discriminator": "0" })).into_response(),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "message": "401: Unauthorized", "code": 0 }))).into_response(),
    }
}

async fn avatar() -> Response {
    ([(header::CONTENT_TYPE, "image/png")], PNG).into_response()
}

/// The fake's router.
pub fn router(config: FakeConfig) -> Router {
    let f = Fake { config, codes: Arc::default(), tokens: Arc::default() };
    Router::new()
        .route("/oauth2/authorize", get(authorize))
        .route("/api/oauth2/token", post(token))
        .route("/api/users/@me", get(me))
        .route("/avatars/{id}/{file}", get(avatar))
        .with_state(f)
}

/// Serves the fake on `bind`; returns its address.
pub async fn start(bind: SocketAddr, config: FakeConfig) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let l = tokio::net::TcpListener::bind(bind).await?;
    let addr = l.local_addr()?;
    let app = router(config);
    let h = tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    Ok((addr, h))
}
