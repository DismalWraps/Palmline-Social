// SPDX-License-Identifier: GPL-3.0-or-later
//! Own accounts: sign-up, login, tokens, devices, recovery.
//!
//! - **Sign-up** needs no email: a login ID, a password, a display name
//!   and a solved proof of work. The answer holds 10 one-time recovery
//!   codes, shown once; the account becomes active only when the player
//!   types one of them back (`/auth/register/confirm`, the server picks
//!   which). Unconfirmed sign-ups are dropped after an hour.
//! - **Login** answers the same for an unknown login ID and a wrong
//!   password, and takes the same time. Five failures within 15 minutes
//!   start a growing delay (not a hard lock, so nobody can lock a victim
//!   out for long).
//! - **Tokens:** see [`crate::tokens`]. Each sign-in is a device; logout
//!   and "revoke" end a device; reusing a replaced refresh token ends it
//!   too (theft detection).
//! - **Recovery** with a code signs every device out.
//! - Every step leaves a security event the player can read (no address).
//! - The website signs in through the same endpoints with the header
//!   `X-Palmline-Web: 1`; its refresh token is a cookie ([`crate::web`]).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};

use crate::error::{ApiError, ApiResult, Body};
use crate::limits::{ClientIp, per_day, per_hour, per_min};
use crate::passwords::{Kind, check_new_password};
use crate::tokens::{ACCESS_SECS, REFRESH_SECS, issue_access, new_refresh, refresh_hash, sha256};
use crate::{AppState, Auth, ids, names, now_unix, web};

/// Recovery codes in a set.
pub const RECOVERY_CODES: usize = 10;
/// How long a sign-up waits for its confirmation.
pub const SIGNUP_CONFIRM_SECS: i64 = 3600;
/// How recent an interactive sign-in must be for sensitive steps without a password.
pub const RECENT_SIGN_IN_SECS: i64 = 600;

/// Writes a security event (never an address).
pub async fn security_event(conn: &mut PgConnection, account: i64, kind: &str, detail: Value) -> ApiResult<()> {
    sqlx::query("INSERT INTO security_events (account_id, kind, detail) VALUES ($1, $2, $3)").bind(account).bind(kind).bind(detail).execute(conn).await?;
    Ok(())
}

/// A device label as typed: trimmed, no control characters, at most 40 characters.
pub fn device_label(label: Option<&str>) -> String {
    let l: String = label.unwrap_or("").chars().filter(|c| !c.is_control()).take(40).collect();
    let l = l.trim();
    if l.is_empty() { "Launcher".to_owned() } else { l.to_owned() }
}

/// The active ban of one of `kinds`, if any: (kind, reason, until).
pub async fn active_ban(conn: &mut PgConnection, account: i64, kinds: &[&str]) -> ApiResult<Option<(String, String, Option<DateTime<Utc>>)>> {
    let kinds: Vec<String> = kinds.iter().map(|k| (*k).to_owned()).collect();
    let row = sqlx::query(
        "SELECT kind, reason, until FROM bans WHERE account_id = $1 AND state = 'active' AND (until IS NULL OR until > now())
         AND kind = ANY($2) ORDER BY (kind = 'full') DESC, until DESC NULLS FIRST LIMIT 1",
    )
    .bind(account)
    .bind(&kinds)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|r| (r.get("kind"), r.get("reason"), r.get("until"))))
}

pub fn banned_error(kind: &str, reason: &str, until: Option<DateTime<Utc>>) -> ApiError {
    let when = until.map_or_else(|| "permanently".to_owned(), |u| format!("until {}", u.format("%Y-%m-%d %H:%M UTC")));
    let what = if kind == "full" { "this account is banned" } else { "this account is banned from public lobbies" };
    ApiError::forbidden("banned", format!("{what} {when}: {reason}"))
}

/// Refuses an account with a full ban.
pub async fn refuse_full_ban(conn: &mut PgConnection, account: i64) -> ApiResult<()> {
    match active_ban(conn, account, &["full"]).await? {
        Some((k, r, u)) => Err(banned_error(&k, &r, u)),
        None => Ok(()),
    }
}

/// The small card of an account (what others may always see).
pub async fn card(conn: &mut PgConnection, account: i64) -> ApiResult<Value> {
    let r = sqlx::query("SELECT public_id, display_name, avatar FROM accounts WHERE id = $1").bind(account).fetch_one(conn).await?;
    let public_id: i64 = r.get("public_id");
    Ok(json!({ "id": ids::public_id_text(public_id), "name": r.get::<String, _>("display_name"), "avatar": r.get::<String, _>("avatar") }))
}

/// Signs an account in on a new device: tokens for the launcher.
pub async fn sign_in(conn: &mut PgConnection, state: &AppState, account: i64, label: &str, method: &str) -> ApiResult<Value> {
    let device: i64 = sqlx::query_scalar(
        "INSERT INTO devices (account_id, label, method, expires_at) VALUES ($1, $2, $3, now() + make_interval(secs => $4)) RETURNING id",
    )
    .bind(account)
    .bind(label)
    .bind(method)
    .bind(REFRESH_SECS as f64)
    .fetch_one(&mut *conn)
    .await?;
    let (refresh, hash) = new_refresh();
    sqlx::query("INSERT INTO refresh_tokens (device_id, token_hash, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))")
        .bind(device)
        .bind(&hash[..])
        .bind(REFRESH_SECS as f64)
        .execute(&mut *conn)
        .await?;
    let kind = if method == "signup" { "signup_confirmed" } else { "login" };
    security_event(conn, account, kind, json!({ "device": label, "method": method })).await?;
    tokens_json(conn, state, account, device, &refresh).await
}

async fn tokens_json(conn: &mut PgConnection, state: &AppState, account: i64, device: i64, refresh: &str) -> ApiResult<Value> {
    Ok(json!({
        "access_token": issue_access(&state.config.access_key, account, device, now_unix()),
        "access_expires_in": ACCESS_SECS,
        "refresh_token": refresh,
        "refresh_expires_in": REFRESH_SECS,
        "account": card(conn, account).await?,
    }))
}

/// Whether this device's interactive sign-in is recent (for steps that
/// have no password to ask for).
pub async fn recently_signed_in(conn: &mut PgConnection, auth: &Auth) -> ApiResult<bool> {
    let recent: Option<bool> = sqlx::query_scalar(
        "SELECT signed_in_at > now() - make_interval(secs => $3) FROM devices WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL",
    )
    .bind(auth.device)
    .bind(auth.account)
    .bind(RECENT_SIGN_IN_SECS as f64)
    .fetch_optional(conn)
    .await?;
    Ok(recent.unwrap_or(false))
}

/// Ends every device of an account except `keep`.
pub async fn revoke_devices(conn: &mut PgConnection, account: i64, keep: Option<i64>) -> ApiResult<u64> {
    let r = sqlx::query("UPDATE devices SET revoked_at = now() WHERE account_id = $1 AND revoked_at IS NULL AND id IS DISTINCT FROM $2")
        .bind(account)
        .bind(keep)
        .execute(conn)
        .await?;
    Ok(r.rows_affected())
}

/// Makes a new set of recovery codes (the old set is void).
pub async fn make_recovery_codes(conn: &mut PgConnection, state: &AppState, account: i64) -> ApiResult<Vec<String>> {
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| ids::new_recovery_code()).collect();
    let mut hashes = Vec::with_capacity(codes.len());
    for c in &codes {
        hashes.push(state.hasher.hash(Kind::RecoveryCode, c).await?);
    }
    sqlx::query("DELETE FROM recovery_codes WHERE account_id = $1").bind(account).execute(&mut *conn).await?;
    for (i, h) in hashes.iter().enumerate() {
        sqlx::query("INSERT INTO recovery_codes (account_id, idx, code_hash) VALUES ($1, $2, $3)")
            .bind(account)
            .bind(i as i16)
            .bind(h)
            .execute(&mut *conn)
            .await?;
    }
    Ok(codes)
}

fn unique_violation(e: &sqlx::Error) -> Option<String> {
    match e {
        sqlx::Error::Database(d) if d.is_unique_violation() => Some(d.constraint().unwrap_or("").to_owned()),
        _ => None,
    }
}

/// Maps a unique violation on names or login IDs to its answer.
pub fn taken(e: sqlx::Error) -> ApiError {
    match unique_violation(&e).as_deref() {
        Some("accounts_name_key") => ApiError::conflict("name_taken", "this name is taken"),
        Some("password_logins_login_key_key") => ApiError::conflict("login_id_taken", "this login ID is taken"),
        Some("discord_logins_discord_id_key") => ApiError::conflict("discord_taken", "this Discord account is linked to another account"),
        Some("discord_logins_pkey") => ApiError::conflict("discord_linked", "a Discord account is linked to this account already"),
        _ => e.into(),
    }
}

pub async fn name_free(conn: &mut PgConnection, key: &str, except: Option<i64>) -> ApiResult<bool> {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts WHERE name_key = $1 AND id IS DISTINCT FROM $2").bind(key).bind(except).fetch_one(conn).await?;
    Ok(n == 0)
}

/// Drops sign-ups whose confirmation time has passed.
pub async fn drop_stale_signups(conn: &mut PgConnection) -> ApiResult<u64> {
    let r = sqlx::query("DELETE FROM accounts WHERE status = 'pending' AND id IN (SELECT account_id FROM pending_signups WHERE expires_at < now())")
        .execute(&mut *conn)
        .await?;
    // A pending account without its sign-up row (should not happen) older than the confirmation time.
    let r2 = sqlx::query(
        "DELETE FROM accounts a WHERE a.status = 'pending' AND a.created_at < now() - make_interval(secs => $1)
         AND NOT EXISTS (SELECT 1 FROM pending_signups p WHERE p.account_id = a.id)
         AND NOT EXISTS (SELECT 1 FROM pending_logins l WHERE l.account_id = a.id)",
    )
    .bind(SIGNUP_CONFIRM_SECS as f64)
    .execute(conn)
    .await?;
    Ok(r.rows_affected() + r2.rows_affected())
}

// ------------------------------------------------------------------ sign-up

pub async fn register_challenge(State(s): State<AppState>, ip: axum::Extension<ClientIp>) -> ApiResult<Json<Value>> {
    s.limits.check(&format!("pow:{}", ip.key()), per_min(20))?;
    Ok(Json(json!({ "challenge": s.pow.challenge(now_unix()), "bits": s.pow.bits, "expires_in": crate::pow::CHALLENGE_SECS })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PowIn {
    pub challenge: String,
    pub nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterIn {
    pub login_id: String,
    pub password: String,
    pub display_name: String,
    pub pow: PowIn,
    #[serde(default)]
    pub device_label: Option<String>,
}

pub async fn register(State(s): State<AppState>, ip: axum::Extension<ClientIp>, Body(b): Body<RegisterIn>) -> ApiResult<impl IntoResponse> {
    s.limits.check(&format!("register-h:{}", ip.key()), per_hour(3))?;
    s.limits.check(&format!("register-d:{}", ip.key()), per_day(20))?;
    let login_key = names::login_key(&b.login_id)?;
    let (name, name_key) = names::display_name(&b.display_name)?;
    s.words.check_name(&name)?;
    check_new_password(&b.password, Some(&login_key), Some(&name))?;
    s.pow.check(&b.pow.challenge, &login_key, &b.pow.nonce, now_unix()).map_err(|why| ApiError::bad("pow_failed", format!("the proof of work is not valid ({why}); fetch a new challenge")))?;
    let mut conn = s.pool.acquire().await?;
    drop_stale_signups(&mut conn).await?;
    let login_taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM password_logins WHERE login_key = $1)").bind(&login_key).fetch_one(&mut *conn).await?;
    if login_taken {
        return Err(ApiError::conflict("login_id_taken", "this login ID is taken"));
    }
    if !name_free(&mut conn, &name_key, None).await? {
        return Err(ApiError::conflict("name_taken", "this name is taken"));
    }
    drop(conn);
    let hash = s.hasher.hash(Kind::Password, &b.password).await?;
    let mut tx = s.pool.begin().await?;
    let account: i64 = sqlx::query_scalar("INSERT INTO accounts (public_id, display_name, name_key, name_changed_at) VALUES ($1, $2, $3, NULL) RETURNING id")
        .bind(ids::new_public_id())
        .bind(&name)
        .bind(&name_key)
        .fetch_one(&mut *tx)
        .await
        .map_err(taken)?;
    sqlx::query("INSERT INTO password_logins (account_id, login_key, hash) VALUES ($1, $2, $3)")
        .bind(account)
        .bind(&login_key)
        .bind(&hash)
        .execute(&mut *tx)
        .await
        .map_err(taken)?;
    let codes = make_recovery_codes(&mut tx, &s, account).await?;
    let confirm = ids::new_secret();
    let index = (ids::random_u64() % RECOVERY_CODES as u64) as i16;
    sqlx::query(
        "INSERT INTO pending_signups (account_id, confirm_hash, confirm_index, device_label, expires_at) VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))",
    )
    .bind(account)
    .bind(&sha256(confirm.as_bytes())[..])
    .bind(index)
    .bind(device_label(b.device_label.as_deref()))
    .bind(SIGNUP_CONFIRM_SECS as f64)
    .execute(&mut *tx)
    .await?;
    security_event(&mut tx, account, "signup", json!({ "method": "password" })).await?;
    let account_card = card(&mut tx, account).await?;
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "account": account_card,
            "recovery_codes": codes,
            "confirm_token": confirm,
            "confirm_index": index,
            "confirm_number": index + 1,
            "confirm_expires_in": SIGNUP_CONFIRM_SECS,
        })),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmIn {
    pub confirm_token: String,
    #[serde(default)]
    pub code_index: Option<i16>,
    pub code: String,
}

pub async fn register_confirm(State(s): State<AppState>, headers: HeaderMap, Body(b): Body<ConfirmIn>) -> ApiResult<Response> {
    let mut tx = s.pool.begin().await?;
    let row = sqlx::query(
        "SELECT p.account_id, p.confirm_index, p.device_label, c.code_hash FROM pending_signups p
         JOIN recovery_codes c ON c.account_id = p.account_id AND c.idx = p.confirm_index
         WHERE p.confirm_hash = $1 AND p.expires_at > now() FOR UPDATE OF p",
    )
    .bind(&sha256(b.confirm_token.as_bytes())[..])
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::bad("invalid_confirm_token", "this sign-up has expired or is finished; sign up again"))?;
    let account: i64 = row.get("account_id");
    let index: i16 = row.get("confirm_index");
    s.limits.check_always(&format!("confirm:{account}"), per_min(5))?;
    if b.code_index.is_some_and(|i| i != index) {
        return Err(ApiError::bad("wrong_code", format!("type code number {}", index + 1)));
    }
    let code = ids::normalize_recovery_code(&b.code).ok_or_else(|| ApiError::bad("wrong_code", "this is not the right code"))?;
    let (ok, _) = s.hasher.verify(Kind::RecoveryCode, &code, &row.get::<String, _>("code_hash")).await?;
    if !ok {
        return Err(ApiError::bad("wrong_code", format!("this is not code number {}", index + 1)));
    }
    sqlx::query("UPDATE accounts SET status = 'active' WHERE id = $1 AND status = 'pending'").bind(account).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM pending_signups WHERE account_id = $1").bind(account).execute(&mut *tx).await?;
    let label: String = row.get("device_label");
    let tokens = sign_in(&mut tx, &s, account, &label, "signup").await?;
    tx.commit().await?;
    web::deliver(&s, web::is_web(&headers), tokens)
}

// ------------------------------------------------------------------ login

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginIn {
    pub login_id: String,
    pub password: String,
    #[serde(default)]
    pub device_label: Option<String>,
}

fn invalid_credentials() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "invalid_credentials", "the login ID or the password is wrong")
}

/// The login row of a login ID: (account, hash, status, locked_until).
async fn login_row(conn: &mut PgConnection, login_key: &str) -> ApiResult<Option<(i64, String, String, Option<DateTime<Utc>>)>> {
    let r = sqlx::query(
        "SELECT p.account_id, p.hash, a.status, p.locked_until FROM password_logins p JOIN accounts a ON a.id = p.account_id WHERE p.login_key = $1",
    )
    .bind(login_key)
    .fetch_optional(conn)
    .await?;
    Ok(r.map(|r| (r.get("account_id"), r.get("hash"), r.get("status"), r.get("locked_until"))))
}

/// Counts a failed attempt; five within 15 minutes start a growing delay.
async fn count_failure(conn: &mut PgConnection, account: i64, what: &str) -> ApiResult<()> {
    let n: i32 = sqlx::query_scalar(
        "UPDATE password_logins SET
            failed_count = CASE WHEN failed_since IS NULL OR failed_since < now() - interval '15 minutes' THEN 1 ELSE failed_count + 1 END,
            failed_since = CASE WHEN failed_since IS NULL OR failed_since < now() - interval '15 minutes' THEN now() ELSE failed_since END
         WHERE account_id = $1 RETURNING failed_count",
    )
    .bind(account)
    .fetch_one(&mut *conn)
    .await?;
    if n >= 5 {
        let delay = (5i64 << (n - 5).min(8)).min(900);
        sqlx::query("UPDATE password_logins SET locked_until = now() + make_interval(secs => $2) WHERE account_id = $1")
            .bind(account)
            .bind(delay as f64)
            .execute(&mut *conn)
            .await?;
    }
    security_event(conn, account, what, json!({ "failures": n })).await
}

async fn clear_failures(conn: &mut PgConnection, account: i64) -> ApiResult<()> {
    sqlx::query("UPDATE password_logins SET failed_count = 0, failed_since = NULL, locked_until = NULL WHERE account_id = $1").bind(account).execute(conn).await?;
    Ok(())
}

fn locked(until: Option<DateTime<Utc>>) -> Option<ApiError> {
    let wait = (until? - Utc::now()).num_seconds();
    (wait > 0).then(|| {
        let mut e = ApiError::too_many(wait as u64);
        e.code = "too_many_attempts";
        e.message = format!("too many failed attempts; try again in {wait} s");
        e
    })
}

/// An interactive sign-in during the deletion grace period cancels the deletion.
pub async fn cancel_deletion(conn: &mut PgConnection, account: i64) -> ApiResult<bool> {
    let r = sqlx::query("UPDATE accounts SET status = 'active', delete_after = NULL WHERE id = $1 AND status = 'deleting'").bind(account).execute(&mut *conn).await?;
    if r.rows_affected() > 0 {
        security_event(conn, account, "delete_cancelled", json!({})).await?;
    }
    Ok(r.rows_affected() > 0)
}

pub async fn login(State(s): State<AppState>, ip: axum::Extension<ClientIp>, headers: HeaderMap, Body(b): Body<LoginIn>) -> ApiResult<Response> {
    s.limits.check(&format!("login:{}", ip.key()), per_min(10))?;
    let Ok(login_key) = names::login_key(&b.login_id) else {
        s.hasher.verify_nothing(&b.password).await?;
        return Err(invalid_credentials());
    };
    let mut conn = s.pool.acquire().await?;
    let Some((account, hash, status, locked_until)) = login_row(&mut conn, &login_key).await? else {
        s.hasher.verify_nothing(&b.password).await?;
        return Err(invalid_credentials());
    };
    if let Some(e) = locked(locked_until) {
        return Err(e);
    }
    let (ok, stale) = s.hasher.verify(Kind::Password, &b.password, &hash).await?;
    if !ok {
        count_failure(&mut conn, account, "login_failed").await?;
        return Err(invalid_credentials());
    }
    clear_failures(&mut conn, account).await?;
    if status == "pending" {
        return Err(ApiError::forbidden("signup_unconfirmed", "the sign-up is not finished: type a recovery code back, or sign up again after an hour"));
    }
    refuse_full_ban(&mut conn, account).await?;
    if stale {
        let new = s.hasher.hash(Kind::Password, &b.password).await?;
        sqlx::query("UPDATE password_logins SET hash = $2 WHERE account_id = $1").bind(account).bind(new).execute(&mut *conn).await?;
    }
    let mut tx = s.pool.begin().await?;
    cancel_deletion(&mut tx, account).await?;
    let tokens = sign_in(&mut tx, &s, account, &device_label(b.device_label.as_deref()), "password").await?;
    tx.commit().await?;
    web::deliver(&s, web::is_web(&headers), tokens)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshIn {
    pub refresh_token: String,
}

fn invalid_token() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "invalid_token", "this sign-in has ended; sign in again")
}

/// `POST /auth/refresh`: the launcher sends `{ refresh_token }`; the website
/// sends only its header, and the token comes from the cookie (an ended
/// one is cleared).
pub async fn refresh(State(s): State<AppState>, headers: HeaderMap, body: Result<Body<RefreshIn>, ApiError>) -> ApiResult<Response> {
    if web::is_web(&headers) {
        let Some(token) = web::cookie_token(&headers) else { return Ok(web::clearing(invalid_token().into_response())) };
        return match rotate(&s, &token).await {
            Ok(tokens) => web::deliver(&s, true, tokens),
            Err(e) if e.status == StatusCode::UNAUTHORIZED => Ok(web::clearing(e.into_response())),
            Err(e) => Err(e),
        };
    }
    let Body(b) = body?;
    Ok(Json(rotate(&s, &b.refresh_token).await?).into_response())
}

/// Replaces a refresh token by a new one (and a new access token).
async fn rotate(s: &AppState, token: &str) -> ApiResult<Value> {
    let invalid = invalid_token;
    let hash = refresh_hash(token).ok_or_else(invalid)?;
    let mut tx = s.pool.begin().await?;
    let row = sqlx::query(
        "SELECT t.id, t.replaced_at, t.expires_at > now() AS live, d.id AS device, d.account_id, d.revoked_at, d.label
         FROM refresh_tokens t JOIN devices d ON d.id = t.device_id WHERE t.token_hash = $1 FOR UPDATE OF t, d",
    )
    .bind(&hash[..])
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid)?;
    let (device, account): (i64, i64) = (row.get("device"), row.get("account_id"));
    s.limits.check(&format!("refresh:{device}"), per_hour(30))?;
    if row.get::<Option<DateTime<Utc>>, _>("revoked_at").is_some() || !row.get::<bool, _>("live") {
        return Err(invalid());
    }
    if row.get::<Option<DateTime<Utc>>, _>("replaced_at").is_some() {
        // A replaced token came back: someone else has a copy. End the device.
        sqlx::query("UPDATE devices SET revoked_at = now() WHERE id = $1").bind(device).execute(&mut *tx).await?;
        security_event(&mut tx, account, "token_reuse", json!({ "device": row.get::<String, _>("label") })).await?;
        tx.commit().await?;
        return Err(ApiError::new(StatusCode::UNAUTHORIZED, "token_reused", "this sign-in was used from elsewhere and has been ended; sign in again"));
    }
    refuse_full_ban(&mut tx, account).await?;
    let status: String = sqlx::query_scalar("SELECT status FROM accounts WHERE id = $1").bind(account).fetch_one(&mut *tx).await?;
    if status == "deleting" || status == "pending" {
        return Err(invalid());
    }
    let (new, new_hash) = new_refresh();
    sqlx::query("UPDATE refresh_tokens SET replaced_at = now() WHERE id = $1").bind(row.get::<i64, _>("id")).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO refresh_tokens (device_id, token_hash, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3))")
        .bind(device)
        .bind(&new_hash[..])
        .bind(REFRESH_SECS as f64)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE devices SET last_used_at = now(), expires_at = now() + make_interval(secs => $2) WHERE id = $1")
        .bind(device)
        .bind(REFRESH_SECS as f64)
        .execute(&mut *tx)
        .await?;
    let tokens = tokens_json(&mut tx, s, account, device, &new).await?;
    tx.commit().await?;
    Ok(tokens)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LogoutIn {
    #[serde(default)]
    pub refresh_token: Option<String>,
}

pub async fn logout(State(s): State<AppState>, auth: Auth, headers: HeaderMap, body: axum::body::Bytes) -> ApiResult<Response> {
    // The body is optional: `{ "refresh_token": … }` also ends that token's device.
    let mut b: LogoutIn = if body.iter().all(u8::is_ascii_whitespace) {
        LogoutIn::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| ApiError::bad("bad_request", e.to_string()))?
    };
    // The website's cookie ends its device too, and is cleared.
    let web = web::is_web(&headers);
    if web && b.refresh_token.is_none() {
        b.refresh_token = web::cookie_token(&headers);
    }
    let mut tx = s.pool.begin().await?;
    let mut devices = vec![auth.device];
    if let Some(h) = b.refresh_token.as_deref().and_then(refresh_hash) {
        let d: Option<i64> = sqlx::query_scalar("SELECT d.id FROM refresh_tokens t JOIN devices d ON d.id = t.device_id WHERE t.token_hash = $1 AND d.account_id = $2")
            .bind(&h[..])
            .bind(auth.account)
            .fetch_optional(&mut *tx)
            .await?;
        devices.extend(d);
    }
    sqlx::query("UPDATE devices SET revoked_at = now() WHERE id = ANY($1) AND account_id = $2 AND revoked_at IS NULL")
        .bind(&devices)
        .bind(auth.account)
        .execute(&mut *tx)
        .await?;
    security_event(&mut tx, auth.account, "logout", json!({})).await?;
    tx.commit().await?;
    let done = StatusCode::NO_CONTENT.into_response();
    Ok(if web { web::clearing(done) } else { done })
}

// ------------------------------------------------------------------ recovery

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverIn {
    pub login_id: String,
    pub recovery_code: String,
    pub new_password: String,
    #[serde(default)]
    pub device_label: Option<String>,
}

pub async fn recover(State(s): State<AppState>, ip: axum::Extension<ClientIp>, headers: HeaderMap, Body(b): Body<RecoverIn>) -> ApiResult<Response> {
    s.limits.check(&format!("login:{}", ip.key()), per_min(10))?;
    let invalid = || ApiError::new(StatusCode::UNAUTHORIZED, "invalid_recovery", "the login ID or the recovery code is wrong");
    let login_key = names::login_key(&b.login_id).map_err(|_| invalid())?;
    let code = ids::normalize_recovery_code(&b.recovery_code);
    let mut conn = s.pool.acquire().await?;
    let Some((account, _, status, locked_until)) = login_row(&mut conn, &login_key).await? else {
        s.hasher.verify_nothing(&b.recovery_code).await?;
        return Err(invalid());
    };
    if let Some(e) = locked(locked_until) {
        return Err(e);
    }
    let name: String = sqlx::query_scalar("SELECT display_name FROM accounts WHERE id = $1").bind(account).fetch_one(&mut *conn).await?;
    check_new_password(&b.new_password, Some(&login_key), Some(&name))?;
    let rows = sqlx::query("SELECT id, code_hash FROM recovery_codes WHERE account_id = $1 AND used_at IS NULL ORDER BY idx").bind(account).fetch_all(&mut *conn).await?;
    let mut used = None;
    if let Some(code) = &code {
        for r in &rows {
            if s.hasher.verify(Kind::RecoveryCode, code, &r.get::<String, _>("code_hash")).await?.0 {
                used = Some(r.get::<i64, _>("id"));
                break;
            }
        }
    }
    let Some(code_id) = used else {
        count_failure(&mut conn, account, "recovery_failed").await?;
        return Err(invalid());
    };
    if status == "pending" {
        return Err(ApiError::forbidden("signup_unconfirmed", "the sign-up is not finished"));
    }
    refuse_full_ban(&mut conn, account).await?;
    drop(conn);
    let hash = s.hasher.hash(Kind::Password, &b.new_password).await?;
    let mut tx = s.pool.begin().await?;
    let marked = sqlx::query("UPDATE recovery_codes SET used_at = now() WHERE id = $1 AND used_at IS NULL").bind(code_id).execute(&mut *tx).await?;
    if marked.rows_affected() == 0 {
        return Err(invalid());
    }
    sqlx::query("UPDATE password_logins SET hash = $2, changed_at = now(), failed_count = 0, failed_since = NULL, locked_until = NULL WHERE account_id = $1")
        .bind(account)
        .bind(&hash)
        .execute(&mut *tx)
        .await?;
    revoke_devices(&mut tx, account, None).await?;
    cancel_deletion(&mut tx, account).await?;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE account_id = $1 AND used_at IS NULL").bind(account).fetch_one(&mut *tx).await?;
    security_event(&mut tx, account, "recovery_used", json!({ "codes_left": left })).await?;
    let mut tokens = sign_in(&mut tx, &s, account, &device_label(b.device_label.as_deref()), "recovery").await?;
    tx.commit().await?;
    tokens["codes_left"] = json!(left);
    web::deliver(&s, web::is_web(&headers), tokens)
}

// ------------------------------------------------------------------ account security

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordIn {
    #[serde(default)]
    pub old_password: Option<String>,
    pub new_password: String,
}

async fn password_of(conn: &mut PgConnection, account: i64) -> ApiResult<Option<(String, String)>> {
    let r = sqlx::query("SELECT login_key, hash FROM password_logins WHERE account_id = $1").bind(account).fetch_optional(conn).await?;
    Ok(r.map(|r| (r.get("login_key"), r.get("hash"))))
}

/// Checks the password of an account that has one; one without needs a
/// recent interactive sign-in on this device.
pub async fn reauthenticate(conn: &mut PgConnection, s: &AppState, auth: &Auth, password: Option<&str>) -> ApiResult<()> {
    match password_of(conn, auth.account).await? {
        Some((_, hash)) => {
            s.limits.check_always(&format!("reauth:{}", auth.account), per_min(5))?;
            let pw = password.ok_or_else(|| ApiError::bad("password_needed", "type your password"))?;
            if !s.hasher.verify(Kind::Password, pw, &hash).await?.0 {
                count_failure(conn, auth.account, "password_check_failed").await?;
                return Err(ApiError::forbidden("wrong_password", "the password is wrong"));
            }
            Ok(())
        }
        None if recently_signed_in(conn, auth).await? => Ok(()),
        None => Err(ApiError::forbidden("sign_in_again", "sign in with Discord again first (within 10 minutes)")),
    }
}

pub async fn change_password(State(s): State<AppState>, auth: Auth, Body(b): Body<PasswordIn>) -> ApiResult<StatusCode> {
    let mut conn = s.pool.acquire().await?;
    let (login_key, _) = password_of(&mut conn, auth.account).await?.ok_or_else(|| ApiError::bad("no_password_login", "this account has no password yet; add a login ID first"))?;
    reauthenticate(&mut conn, &s, &auth, b.old_password.as_deref()).await?;
    let name: String = sqlx::query_scalar("SELECT display_name FROM accounts WHERE id = $1").bind(auth.account).fetch_one(&mut *conn).await?;
    check_new_password(&b.new_password, Some(&login_key), Some(&name))?;
    drop(conn);
    let hash = s.hasher.hash(Kind::Password, &b.new_password).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("UPDATE password_logins SET hash = $2, changed_at = now() WHERE account_id = $1").bind(auth.account).bind(&hash).execute(&mut *tx).await?;
    revoke_devices(&mut tx, auth.account, Some(auth.device)).await?;
    security_event(&mut tx, auth.account, "password_changed", json!({})).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddLoginIn {
    pub login_id: String,
    pub password: String,
}

pub async fn add_password_login(State(s): State<AppState>, auth: Auth, Body(b): Body<AddLoginIn>) -> ApiResult<StatusCode> {
    let login_key = names::login_key(&b.login_id)?;
    let mut conn = s.pool.acquire().await?;
    if password_of(&mut conn, auth.account).await?.is_some() {
        return Err(ApiError::conflict("has_password_login", "this account already has a login ID; change the password instead"));
    }
    if !recently_signed_in(&mut conn, &auth).await? {
        return Err(ApiError::forbidden("sign_in_again", "sign in with Discord again first (within 10 minutes)"));
    }
    let name: String = sqlx::query_scalar("SELECT display_name FROM accounts WHERE id = $1").bind(auth.account).fetch_one(&mut *conn).await?;
    check_new_password(&b.password, Some(&login_key), Some(&name))?;
    drop(conn);
    let hash = s.hasher.hash(Kind::Password, &b.password).await?;
    let mut tx = s.pool.begin().await?;
    sqlx::query("INSERT INTO password_logins (account_id, login_key, hash) VALUES ($1, $2, $3)")
        .bind(auth.account)
        .bind(&login_key)
        .bind(&hash)
        .execute(&mut *tx)
        .await
        .map_err(taken)?;
    security_event(&mut tx, auth.account, "password_login_added", json!({})).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CodesIn {
    #[serde(default)]
    pub password: Option<String>,
}

pub async fn new_recovery_codes(State(s): State<AppState>, auth: Auth, Body(b): Body<CodesIn>) -> ApiResult<Json<Value>> {
    let mut tx = s.pool.begin().await?;
    reauthenticate(&mut tx, &s, &auth, b.password.as_deref()).await?;
    let codes = make_recovery_codes(&mut tx, &s, auth.account).await?;
    security_event(&mut tx, auth.account, "recovery_codes_new", json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({ "recovery_codes": codes })))
}

pub async fn devices(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let rows = sqlx::query(
        "SELECT id, label, method, signed_in_at, last_used_at FROM devices
         WHERE account_id = $1 AND revoked_at IS NULL AND expires_at > now() ORDER BY last_used_at DESC",
    )
    .bind(auth.account)
    .fetch_all(&s.pool)
    .await?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let id: i64 = r.get("id");
            json!({
                "id": id,
                "label": r.get::<String, _>("label"),
                "method": r.get::<String, _>("method"),
                "signed_in_at": r.get::<DateTime<Utc>, _>("signed_in_at"),
                "last_used_at": r.get::<DateTime<Utc>, _>("last_used_at"),
                "current": id == auth.device,
            })
        })
        .collect();
    Ok(Json(json!({ "devices": list })))
}

pub async fn revoke_device(State(s): State<AppState>, auth: Auth, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    let mut tx = s.pool.begin().await?;
    let label: Option<String> = sqlx::query_scalar("UPDATE devices SET revoked_at = now() WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL RETURNING label")
        .bind(id)
        .bind(auth.account)
        .fetch_optional(&mut *tx)
        .await?;
    let label = label.ok_or_else(|| ApiError::not_found("no such device"))?;
    security_event(&mut tx, auth.account, "device_revoked", json!({ "device": label })).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn security(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let rows = sqlx::query("SELECT kind, at, detail FROM security_events WHERE account_id = $1 AND at > now() - interval '90 days' ORDER BY at DESC, id DESC LIMIT 500")
        .bind(auth.account)
        .fetch_all(&s.pool)
        .await?;
    let list: Vec<Value> =
        rows.iter().map(|r| json!({ "kind": r.get::<String, _>("kind"), "at": r.get::<DateTime<Utc>, _>("at"), "detail": r.get::<Value, _>("detail") })).collect();
    Ok(Json(json!({ "events": list })))
}
