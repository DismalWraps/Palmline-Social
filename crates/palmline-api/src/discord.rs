// SPDX-License-Identifier: GPL-3.0-or-later
//! Login with Discord (design §6.2), and linking it to an account.
//!
//! 1. The launcher calls `begin` and gets a browser address, a poll secret
//!    and a confirm code (`K7Q-2MX`) it shows the player.
//! 2. The browser goes through Discord and comes back to `callback`. The
//!    API exchanges the code with the client secret, reads `/users/@me`
//!    and keeps only the Discord user ID (and the avatar hash, for the
//!    Discord avatar); Discord's token is thrown away at once. The page
//!    shows the same confirm code.
//! 3. The launcher polls: `waiting`, tokens, `needs_name` (a new player
//!    picks a name with `finish`), `linked` or `failed`.
//!
//! The website runs the same steps (with `X-Palmline-Web: 1`, see
//! [`crate::web`]): its tokens come from `poll` and `finish` with the
//! refresh token as a cookie.
//!
//! Nothing listens on the player's PC. Outgoing HTTPS goes through the
//! system's `curl` program (Windows 10+ and every Linux have it): the API
//! links no TLS library, so no `ring`, no `aws-lc` and no young crypto
//! provider; certificates come from the system's store. The client secret
//! and tokens go to curl on its standard input, never on its command line.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::io::AsyncWriteExt;

use crate::auth::{cancel_deletion, device_label, make_recovery_codes, refuse_full_ban, security_event, sign_in, taken};
use crate::config::DiscordConfig;
use crate::error::{ApiError, ApiResult, Body};
use crate::limits::{ClientIp, per_hour, per_sec};
use crate::tokens::{same, sha256};
use crate::{AppState, Auth, MaybeAuth, ids, names, web};

/// How long a browser login may take.
pub const PENDING_SECS: i64 = 600;

/// What we keep of a Discord user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscordUser {
    pub id: String,
    pub avatar: Option<String>,
}

fn discord(s: &AppState) -> ApiResult<&DiscordConfig> {
    s.config.discord.as_ref().ok_or_else(|| ApiError::unavailable("discord_disabled", "Discord login is not set up on this server"))
}

/// Percent-encodes everything but the unreserved characters.
pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn quoted(v: &str) -> Result<String, String> {
    if v.chars().any(char::is_control) {
        return Err("a control character in a curl option".into());
    }
    Ok(format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// Runs curl with its whole configuration on standard input. Returns the
/// HTTP status and the body (at most 256 KiB).
pub async fn curl(cfg: &DiscordConfig, options: &[(&str, &str)]) -> Result<(u16, Vec<u8>), String> {
    let mut text = String::from("silent\nshow-error\nmax-time = \"10\"\nmax-filesize = \"262144\"\nwrite-out = \"\\n%{http_code}\"\n");
    text.push_str(if cfg.allow_http { "proto = \"=http,https\"\n" } else { "proto = \"=https\"\n" });
    for (k, v) in options {
        text.push_str(&format!("{k} = {}\n", quoted(v)?));
    }
    let mut child = tokio::process::Command::new(&cfg.curl)
        .arg("--config")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("curl could not start ({}): {e}", cfg.curl.display()))?;
    let mut stdin = child.stdin.take().ok_or("curl has no input")?;
    stdin.write_all(text.as_bytes()).await.map_err(|e| e.to_string())?;
    drop(stdin);
    let out = tokio::time::timeout(std::time::Duration::from_secs(15), child.wait_with_output()).await.map_err(|_| "curl took too long".to_owned())?.map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("curl failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let body = out.stdout;
    let cut = body.iter().rposition(|b| *b == b'\n').ok_or("curl gave no status")?;
    let status: u16 = std::str::from_utf8(&body[cut + 1..]).ok().and_then(|s| s.trim().parse().ok()).ok_or("curl gave no status")?;
    Ok((status, body[..cut].to_vec()))
}

fn redirect_uri(s: &AppState) -> String {
    format!("{}/v1/auth/discord/callback", s.config.public_base_url)
}

fn token_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= 512 && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Exchanges the browser's code for the Discord user (the token is dropped).
pub async fn exchange(s: &AppState, code: &str) -> Result<DiscordUser, String> {
    let cfg = discord(s).map_err(|e| e.message)?;
    let data = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}",
        form_encode(code),
        form_encode(&redirect_uri(s)),
        form_encode(&cfg.client_id),
        form_encode(&cfg.client_secret)
    );
    let url = format!("{}/oauth2/token", cfg.api_base);
    let (status, body) = curl(
        cfg,
        &[("url", &url), ("header", "Content-Type: application/x-www-form-urlencoded"), ("header", "Accept: application/json"), ("data-raw", &data)],
    )
    .await?;
    if status != 200 {
        return Err(format!("Discord refused the code (HTTP {status})"));
    }
    let v: Value = serde_json::from_slice(&body).map_err(|_| "Discord's answer was not JSON".to_owned())?;
    let token = v["access_token"].as_str().filter(|t| token_ok(t)).ok_or("Discord gave no usable token")?.to_owned();
    let url = format!("{}/users/@me", cfg.api_base);
    let auth = format!("Authorization: Bearer {token}");
    let (status, body) = curl(cfg, &[("url", &url), ("header", &auth), ("header", "Accept: application/json")]).await?;
    drop(token);
    if status != 200 {
        return Err(format!("Discord did not tell who signed in (HTTP {status})"));
    }
    let me: Value = serde_json::from_slice(&body).map_err(|_| "Discord's answer was not JSON".to_owned())?;
    let id = me["id"].as_str().filter(|i| !i.is_empty() && i.len() <= 24 && i.bytes().all(|b| b.is_ascii_digit())).ok_or("Discord gave no user ID")?;
    let avatar = me["avatar"].as_str().filter(|a| a.len() <= 64 && a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')).map(str::to_owned);
    Ok(DiscordUser { id: id.to_owned(), avatar })
}

// ------------------------------------------------------------------ begin

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct BeginIn {
    #[serde(default)]
    pub device_label: Option<String>,
    #[serde(default)]
    pub link: bool,
}

async fn start(s: &AppState, ip: &ClientIp, label: &str, link: Option<i64>) -> ApiResult<Json<Value>> {
    let cfg = discord(s)?;
    s.limits.check(&format!("discord-begin:{}", ip.key()), per_hour(10))?;
    let id = crate::config::hex(&ids::random::<16>());
    let poll = ids::new_secret();
    let secret = ids::new_secret();
    let confirm = ids::new_confirm_code();
    sqlx::query(
        "INSERT INTO pending_logins (id, poll_hash, state_secret, confirm_code, device_label, link_account_id, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, now() + make_interval(secs => $7))",
    )
    .bind(&id)
    .bind(&sha256(poll.as_bytes())[..])
    .bind(&secret)
    .bind(&confirm)
    .bind(label)
    .bind(link)
    .bind(PENDING_SECS as f64)
    .execute(&s.pool)
    .await?;
    let url = format!(
        "{}/oauth2/authorize?client_id={}&response_type=code&scope=identify&redirect_uri={}&state={}&prompt=consent",
        cfg.web_base,
        form_encode(&cfg.client_id),
        form_encode(&redirect_uri(s)),
        form_encode(&format!("{id}.{secret}"))
    );
    Ok(Json(json!({
        "pending_id": id,
        "poll_secret": poll,
        "browser_url": url,
        "confirm_code": confirm,
        "expires_in": PENDING_SECS,
        "poll_every": 2,
    })))
}

/// `POST /auth/discord/begin`: sign in, or (with `link` and a bearer token) link.
pub async fn begin(State(s): State<AppState>, ip: axum::Extension<ClientIp>, auth: MaybeAuth, body: axum::body::Bytes) -> ApiResult<Json<Value>> {
    let b: BeginIn = if body.iter().all(u8::is_ascii_whitespace) { BeginIn::default() } else { serde_json::from_slice(&body).map_err(|e| ApiError::bad("bad_request", e.to_string()))? };
    let link = match (b.link, auth.0) {
        (true, Some(a)) => Some(a.account),
        (true, None) => return Err(ApiError::unauthorized()),
        (false, _) => None,
    };
    start(&s, &ip, &device_label(b.device_label.as_deref()), link).await
}

/// `POST /me/discord/begin`: link Discord to the signed-in account.
pub async fn begin_link(State(s): State<AppState>, ip: axum::Extension<ClientIp>, auth: Auth) -> ApiResult<Json<Value>> {
    let has: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM discord_logins WHERE account_id = $1)").bind(auth.account).fetch_one(&s.pool).await?;
    if has {
        return Err(ApiError::conflict("discord_linked", "a Discord account is linked already; unlink it first"));
    }
    start(&s, &ip, "link", Some(auth.account)).await
}

// ------------------------------------------------------------------ callback

#[derive(Deserialize)]
pub struct CallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn page(status: StatusCode, title: &str, text: &str) -> Response {
    let body = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <title>Palmline</title><style>body{{font-family:system-ui,sans-serif;max-width:36em;margin:4em auto;padding:0 1em;color:#222}}\
         .code{{font-size:2em;font-weight:bold;letter-spacing:.1em}}</style></head><body><h1>{}</h1><p>{}</p></body></html>",
        escape_html(title),
        text
    );
    let mut r = (status, Html(body)).into_response();
    r.headers_mut().insert("content-security-policy", axum::http::HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"));
    r.headers_mut().insert("referrer-policy", axum::http::HeaderValue::from_static("no-referrer"));
    r
}

async fn fail_pending(s: &AppState, id: &str, why: &str) {
    if let Err(e) = sqlx::query("UPDATE pending_logins SET state = 'failed', fail_reason = $2 WHERE id = $1 AND state = 'waiting'").bind(id).bind(why).execute(&s.pool).await {
        tracing::warn!("discord: a failed login was not recorded: {e}");
    }
}

/// `GET /auth/discord/callback`: where Discord sends the browser back.
pub async fn callback(State(s): State<AppState>, Query(q): Query<CallbackQuery>) -> Response {
    let gone = || page(StatusCode::BAD_REQUEST, "This login has expired", "Start the Discord login in the launcher again.");
    let Some((id, secret)) = q.state.as_deref().and_then(|st| st.split_once('.')) else { return gone() };
    let row = match sqlx::query("SELECT state_secret, confirm_code, link_account_id FROM pending_logins WHERE id = $1 AND state = 'waiting' AND expires_at > now()")
        .bind(id)
        .fetch_optional(&s.pool)
        .await
    {
        Ok(Some(r)) => r,
        Ok(None) => return gone(),
        Err(e) => {
            tracing::error!("discord callback: {e}");
            return page(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong", "Please try again later.");
        }
    };
    if !same(row.get::<String, _>("state_secret").as_bytes(), secret.as_bytes()) {
        return gone();
    }
    let confirm: String = row.get("confirm_code");
    if q.error.is_some() {
        fail_pending(&s, id, "cancelled").await;
        return page(StatusCode::OK, "Login cancelled", "You can close this tab.");
    }
    let Some(code) = q.code.as_deref().filter(|c| !c.is_empty() && c.len() <= 512) else { return gone() };
    let user = match exchange(&s, code).await {
        Ok(u) => u,
        Err(e) => {
            tracing::warn!("discord: {e}");
            fail_pending(&s, id, "discord_error").await;
            return page(StatusCode::BAD_GATEWAY, "Discord did not answer as expected", "Start the login in the launcher again.");
        }
    };
    let link: Option<i64> = row.get("link_account_id");
    let result = match link {
        Some(account) => link_account(&s, id, account, &user).await,
        None => resolve_login(&s, id, &user).await,
    };
    match result {
        Ok(()) => page(
            StatusCode::OK,
            if link.is_some() { "Discord linked" } else { "Signed in" },
            &format!(
                "Check that your launcher or the website shows the same code:</p><p class=\"code\">{}</p><p>You can close this tab now.",
                escape_html(&confirm)
            ),
        ),
        Err(e) => {
            fail_pending(&s, id, e.code).await;
            page(StatusCode::OK, "Not signed in", &escape_html(&e.message))
        }
    }
}

async fn link_account(s: &AppState, pending: &str, account: i64, user: &DiscordUser) -> ApiResult<()> {
    let mut tx = s.pool.begin().await?;
    sqlx::query("INSERT INTO discord_logins (account_id, discord_id) VALUES ($1, $2)").bind(account).bind(&user.id).execute(&mut *tx).await.map_err(taken)?;
    sqlx::query("UPDATE accounts SET discord_avatar = $2 WHERE id = $1").bind(account).bind(&user.avatar).execute(&mut *tx).await?;
    sqlx::query("UPDATE pending_logins SET state = 'linked', discord_id = $2 WHERE id = $1").bind(pending).bind(&user.id).execute(&mut *tx).await?;
    security_event(&mut tx, account, "discord_linked", json!({})).await?;
    tx.commit().await?;
    Ok(())
}

async fn resolve_login(s: &AppState, pending: &str, user: &DiscordUser) -> ApiResult<()> {
    let account: Option<i64> = sqlx::query_scalar("SELECT account_id FROM discord_logins WHERE discord_id = $1").bind(&user.id).fetch_optional(&s.pool).await?;
    match account {
        Some(a) => {
            sqlx::query("UPDATE accounts SET discord_avatar = $2 WHERE id = $1").bind(a).bind(&user.avatar).execute(&s.pool).await?;
            sqlx::query("UPDATE pending_logins SET state = 'done', account_id = $2, discord_id = $3 WHERE id = $1").bind(pending).bind(a).bind(&user.id).execute(&s.pool).await?;
        }
        None => {
            sqlx::query("UPDATE pending_logins SET state = 'needs_name', discord_id = $2, discord_avatar = $3 WHERE id = $1")
                .bind(pending)
                .bind(&user.id)
                .bind(&user.avatar)
                .execute(&s.pool)
                .await?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ poll and finish

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollIn {
    pub pending_id: String,
    pub poll_secret: String,
}

/// `POST /auth/discord/poll`
pub async fn poll(State(s): State<AppState>, headers: HeaderMap, Body(b): Body<PollIn>) -> ApiResult<Response> {
    if b.pending_id.len() > 64 {
        return Err(ApiError::not_found("no such login"));
    }
    s.limits.check_always(&format!("discord-poll:{}", b.pending_id), per_sec(1))?;
    let mut tx = s.pool.begin().await?;
    let row = sqlx::query(
        "SELECT poll_hash, state, fail_reason, account_id, device_label, expires_at > now() AS live FROM pending_logins WHERE id = $1 FOR UPDATE",
    )
    .bind(&b.pending_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("no such login (it may have finished or expired)"))?;
    if !same(&row.get::<Vec<u8>, _>("poll_hash"), &sha256(b.poll_secret.as_bytes())) {
        return Err(ApiError::not_found("no such login (it may have finished or expired)"));
    }
    let state: String = row.get("state");
    if !row.get::<bool, _>("live") {
        sqlx::query("DELETE FROM pending_logins WHERE id = $1").bind(&b.pending_id).execute(&mut *tx).await?;
        tx.commit().await?;
        return Ok(Json(json!({ "state": "failed", "reason": "expired" })).into_response());
    }
    let out = match state.as_str() {
        "waiting" => json!({ "state": "waiting" }),
        "failed" => {
            sqlx::query("DELETE FROM pending_logins WHERE id = $1").bind(&b.pending_id).execute(&mut *tx).await?;
            json!({ "state": "failed", "reason": row.get::<Option<String>, _>("fail_reason") })
        }
        "linked" => {
            sqlx::query("DELETE FROM pending_logins WHERE id = $1").bind(&b.pending_id).execute(&mut *tx).await?;
            json!({ "state": "linked" })
        }
        "done" => {
            let account: i64 = row.get("account_id");
            sqlx::query("DELETE FROM pending_logins WHERE id = $1").bind(&b.pending_id).execute(&mut *tx).await?;
            let status: String = sqlx::query_scalar("SELECT status FROM accounts WHERE id = $1").bind(account).fetch_one(&mut *tx).await?;
            if status == "pending" {
                sqlx::query("UPDATE accounts SET status = 'active' WHERE id = $1").bind(account).execute(&mut *tx).await?;
            }
            refuse_full_ban(&mut tx, account).await?;
            cancel_deletion(&mut tx, account).await?;
            let mut t = sign_in(&mut tx, &s, account, &row.get::<String, _>("device_label"), "discord").await?;
            t["state"] = json!("done");
            t
        }
        "needs_name" => {
            let token = ids::new_secret();
            sqlx::query("UPDATE pending_logins SET signup_hash = $2 WHERE id = $1").bind(&b.pending_id).bind(&sha256(token.as_bytes())[..]).execute(&mut *tx).await?;
            json!({ "state": "needs_name", "signup_token": token })
        }
        _ => json!({ "state": "failed", "reason": "finished" }),
    };
    tx.commit().await?;
    web::deliver(&s, web::is_web(&headers), out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinishIn {
    pub signup_token: String,
    pub display_name: String,
}

/// `POST /auth/discord/finish`: a new player picks a name.
pub async fn finish(State(s): State<AppState>, headers: HeaderMap, Body(b): Body<FinishIn>) -> ApiResult<Response> {
    let (name, key) = names::display_name(&b.display_name)?;
    s.words.check_name(&name)?;
    let mut tx = s.pool.begin().await?;
    let row = sqlx::query(
        "SELECT id, discord_id, discord_avatar, device_label FROM pending_logins WHERE signup_hash = $1 AND state = 'needs_name' AND expires_at > now() FOR UPDATE",
    )
    .bind(&sha256(b.signup_token.as_bytes())[..])
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::bad("invalid_signup_token", "this sign-up has expired; start the Discord login again"))?;
    if !crate::auth::name_free(&mut tx, &key, None).await? {
        return Err(ApiError::conflict("name_taken", "this name is taken"));
    }
    let account: i64 = sqlx::query_scalar(
        "INSERT INTO accounts (public_id, display_name, name_key, name_changed_at, status, discord_avatar) VALUES ($1, $2, $3, NULL, 'active', $4) RETURNING id",
    )
    .bind(ids::new_public_id())
    .bind(&name)
    .bind(&key)
    .bind(row.get::<Option<String>, _>("discord_avatar"))
    .fetch_one(&mut *tx)
    .await
    .map_err(taken)?;
    sqlx::query("INSERT INTO discord_logins (account_id, discord_id) VALUES ($1, $2)")
        .bind(account)
        .bind(row.get::<String, _>("discord_id"))
        .execute(&mut *tx)
        .await
        .map_err(taken)?;
    sqlx::query("DELETE FROM pending_logins WHERE id = $1").bind(row.get::<String, _>("id")).execute(&mut *tx).await?;
    security_event(&mut tx, account, "signup", json!({ "method": "discord" })).await?;
    let codes = make_recovery_codes(&mut tx, &s, account).await?;
    let mut t = sign_in(&mut tx, &s, account, &row.get::<String, _>("device_label"), "discord").await?;
    tx.commit().await?;
    t["recovery_codes"] = json!(codes);
    t["recovery_codes_optional"] = json!(true);
    web::deliver(&s, web::is_web(&headers), t)
}

/// `DELETE /me/discord`: refused when it is the only way in.
pub async fn unlink(State(s): State<AppState>, auth: Auth) -> ApiResult<StatusCode> {
    let mut tx = s.pool.begin().await?;
    let has_password: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM password_logins WHERE account_id = $1)").bind(auth.account).fetch_one(&mut *tx).await?;
    if !has_password {
        return Err(ApiError::conflict("last_login_method", "Discord is the only way into this account; add a login ID and password first"));
    }
    let r = sqlx::query("DELETE FROM discord_logins WHERE account_id = $1").bind(auth.account).execute(&mut *tx).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::not_found("no Discord account is linked"));
    }
    sqlx::query("UPDATE accounts SET discord_avatar = NULL, avatar = CASE WHEN avatar = 'discord' THEN 'p:0' ELSE avatar END WHERE id = $1")
        .bind(auth.account)
        .execute(&mut *tx)
        .await?;
    security_event(&mut tx, auth.account, "discord_unlinked", json!({})).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_values_are_quoted_and_controls_refused() {
        assert_eq!(quoted("a\"b\\c").unwrap(), "\"a\\\"b\\\\c\"");
        assert!(quoted("a\nurl = \"http://evil\"").is_err());
        assert_eq!(form_encode("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    }

    #[test]
    fn tokens_are_plain() {
        assert!(token_ok("abc.DEF_123-x"));
        assert!(!token_ok("abc\"def"));
        assert!(!token_ok(""));
    }
}
