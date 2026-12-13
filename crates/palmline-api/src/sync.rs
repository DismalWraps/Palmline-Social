// SPDX-License-Identifier: GPL-3.0-or-later
//! Sync and achievements (design §13, §14): the server side only; the
//! launchers come later. Each feature is **opt-in per account**
//! (`PUT /v1/me/sync`), off by default; while it is off its endpoints
//! refuse (`sync_off`), and the stored data can be deleted at any time.
//!
//! - **Settings:** per key, last writer wins (by the time the change was
//!   made on the PC; times from the future are clamped to the server's
//!   clock). The last 10 values of each key are kept as history. Limits:
//!   2 000 keys and 256 KiB per account, 4 KiB a value. `?since=<rev>`
//!   returns only what changed.
//! - **Saves:** one container per slot, uploaded as the launcher stores it
//!   (compressed, optionally encrypted by the launcher with a sync
//!   passphrase). Each upload names the version it started from (`base`);
//!   if the server has a newer one, the upload is refused with
//!   `save_conflict` and both stay: **nothing is ever overwritten
//!   silently**. Versions: the last 10 of a manual slot, 5 of an autosave;
//!   a quota of 100 MB per account (the oldest versions go first, never a
//!   slot's newest). Every blob is **encrypted at rest** with
//!   XChaCha20-Poly1305 under a per-account key derived from `SAVE_KEY`.
//! - **Achievements:** story ones are reported by the game (through the
//!   launcher) and merged per id: the union, the highest percent, the
//!   earliest unlock time. They are shown as "reported by the game" and
//!   are worth nothing. Multiplayer ones are granted **only by the
//!   server**, from public lobbies' events ([`grant`]); no client writes
//!   them.
//!
//! Story saves and the multiplayer data stay apart: no path here reads a
//! save for anything of the online game.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::{DateTime, TimeZone, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};

use crate::error::{ApiError, ApiResult, Body};
use crate::limits::per_min;
use crate::tokens::hmac256;
use crate::{AppState, Auth, ids};

/// Settings keys per account.
pub const MAX_KEYS: i64 = 2000;
/// Settings bytes per account (keys and values).
pub const MAX_SETTINGS_BYTES: i64 = 256 * 1024;
/// The longest settings value.
pub const MAX_VALUE: usize = 4096;
/// History kept per key.
pub const HISTORY: i64 = 10;
/// The largest save upload.
pub const MAX_SAVE: usize = 4 * 1024 * 1024;
/// Versions kept per manual slot and per autosave slot.
pub const VERSIONS_MANUAL: i64 = 10;
pub const VERSIONS_AUTO: i64 = 5;
/// Achievement entries in one upload.
pub const MAX_ACHIEVEMENTS: usize = 500;

/// Multiplayer achievements: (id, name, description). Granted only by the
/// server, from public lobbies.
pub const MP_ACHIEVEMENTS: &[(&str, &str, &str)] = &[
    ("mp_first_public_session", "First steps online", "Play in a public session"),
    ("mp_one_hour", "Regular", "Play one hour in public sessions"),
    ("mp_road_trip", "Road trip", "Travel 100 km in public sessions"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feature {
    Settings,
    Saves,
    Achievements,
}

impl Feature {
    fn column(self) -> &'static str {
        match self {
            Feature::Settings => "sync_settings",
            Feature::Saves => "sync_saves",
            Feature::Achievements => "sync_achievements",
        }
    }
}

/// Refuses when the player has not switched the feature on.
async fn need(conn: &mut PgConnection, account: i64, f: Feature) -> ApiResult<()> {
    let on: bool = sqlx::query_scalar(&format!("SELECT {} FROM accounts WHERE id = $1", f.column())).bind(account).fetch_optional(conn).await?.ok_or_else(ApiError::unauthorized)?;
    if !on {
        return Err(ApiError::forbidden("sync_off", "this sync feature is off; switch it on first (PUT /v1/me/sync)"));
    }
    Ok(())
}

// ------------------------------------------------------------------ opt-in

async fn flags(conn: &mut PgConnection, account: i64) -> ApiResult<Value> {
    let r = sqlx::query("SELECT sync_settings, sync_saves, sync_achievements FROM accounts WHERE id = $1").bind(account).fetch_one(conn).await?;
    Ok(json!({ "settings": r.get::<bool, _>("sync_settings"), "saves": r.get::<bool, _>("sync_saves"), "achievements": r.get::<bool, _>("sync_achievements") }))
}

/// `GET /me/sync`
pub async fn get_flags(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    Ok(Json(flags(&mut conn, auth.account).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlagsIn {
    #[serde(default)]
    pub settings: Option<bool>,
    #[serde(default)]
    pub saves: Option<bool>,
    #[serde(default)]
    pub achievements: Option<bool>,
}

/// `PUT /me/sync { settings?, saves?, achievements? }`: turning one off keeps
/// what is stored; `DELETE` on the feature removes it.
pub async fn put_flags(State(s): State<AppState>, auth: Auth, Body(b): Body<FlagsIn>) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    sqlx::query(
        "UPDATE accounts SET sync_settings = coalesce($2, sync_settings), sync_saves = coalesce($3, sync_saves), sync_achievements = coalesce($4, sync_achievements) WHERE id = $1",
    )
    .bind(auth.account)
    .bind(b.settings)
    .bind(b.saves)
    .bind(b.achievements)
    .execute(&mut *conn)
    .await?;
    Ok(Json(flags(&mut conn, auth.account).await?))
}

// ------------------------------------------------------------------ settings

fn name_ok(t: &str, max: usize) -> bool {
    !t.is_empty() && t.len() <= max && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b':'))
}

#[derive(Deserialize)]
pub struct SinceQuery {
    #[serde(default)]
    pub since: i64,
}

fn entry_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "scope": r.get::<String, _>("scope"),
        "key": r.get::<String, _>("key"),
        "value": r.get::<String, _>("value"),
        "changed_at": r.get::<DateTime<Utc>, _>("changed_at"),
        "device": r.get::<String, _>("device"),
        "rev": r.get::<i64, _>("rev"),
    })
}

/// `GET /sync/settings?since=<rev>`
pub async fn get_settings(State(s): State<AppState>, auth: Auth, Query(q): Query<SinceQuery>) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    need(&mut conn, auth.account, Feature::Settings).await?;
    let rows = sqlx::query("SELECT scope, key, value, changed_at, device, rev FROM settings_kv WHERE account_id = $1 AND rev > $2 ORDER BY rev").bind(auth.account).bind(q.since).fetch_all(&mut *conn).await?;
    let rev: i64 = sqlx::query_scalar("SELECT coalesce(max(rev), 0) FROM settings_kv WHERE account_id = $1").bind(auth.account).fetch_one(&mut *conn).await?;
    Ok(Json(json!({ "rev": rev.max(q.since), "entries": rows.iter().map(entry_json).collect::<Vec<_>>() })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub scope: String,
    pub key: String,
    pub value: String,
    pub changed_at: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsIn {
    #[serde(default)]
    pub device: Option<String>,
    pub changes: Vec<Change>,
}

/// `PUT /sync/settings { device, changes: [{scope, key, value, changed_at}] }`
pub async fn put_settings(State(s): State<AppState>, auth: Auth, Body(b): Body<SettingsIn>) -> ApiResult<Json<Value>> {
    s.limits.check(&format!("sync-settings:{}", auth.account), per_min(30))?;
    if b.changes.len() > MAX_KEYS as usize {
        return Err(ApiError::bad("too_many_changes", format!("at most {MAX_KEYS} changes at once")));
    }
    for c in &b.changes {
        if !name_ok(&c.scope, 32) || !name_ok(&c.key, 128) {
            return Err(ApiError::bad("bad_key", "scope (1-32) and key (1-128) use letters, digits and _ . - :"));
        }
        if c.value.len() > MAX_VALUE {
            return Err(ApiError::bad("value_too_large", format!("a value may have at most {MAX_VALUE} bytes")));
        }
    }
    let device = crate::auth::device_label(b.device.as_deref());
    let mut tx = s.pool.begin().await?;
    need(&mut tx, auth.account, Feature::Settings).await?;
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE").bind(auth.account).execute(&mut *tx).await?;
    let now = Utc::now();
    let (mut applied, mut older) = (0u32, Vec::new());
    for c in &b.changes {
        let at = c.changed_at.min(now);
        let current: Option<DateTime<Utc>> = sqlx::query_scalar("SELECT changed_at FROM settings_kv WHERE account_id = $1 AND scope = $2 AND key = $3")
            .bind(auth.account)
            .bind(&c.scope)
            .bind(&c.key)
            .fetch_optional(&mut *tx)
            .await?;
        if current.is_some_and(|cur| cur >= at) {
            older.push(json!({ "scope": c.scope, "key": c.key }));
            continue;
        }
        sqlx::query(
            "INSERT INTO settings_kv (account_id, scope, key, value, changed_at, device) VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (account_id, scope, key) DO UPDATE SET value = EXCLUDED.value, changed_at = EXCLUDED.changed_at, device = EXCLUDED.device, rev = nextval('settings_rev')",
        )
        .bind(auth.account)
        .bind(&c.scope)
        .bind(&c.key)
        .bind(&c.value)
        .bind(at)
        .bind(&device)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO settings_history (account_id, scope, key, value, changed_at, device) VALUES ($1, $2, $3, $4, $5, $6)")
            .bind(auth.account)
            .bind(&c.scope)
            .bind(&c.key)
            .bind(&c.value)
            .bind(at)
            .bind(&device)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM settings_history WHERE account_id = $1 AND scope = $2 AND key = $3 AND id NOT IN
               (SELECT id FROM settings_history WHERE account_id = $1 AND scope = $2 AND key = $3 ORDER BY changed_at DESC, id DESC LIMIT $4)",
        )
        .bind(auth.account)
        .bind(&c.scope)
        .bind(&c.key)
        .bind(HISTORY)
        .execute(&mut *tx)
        .await?;
        applied += 1;
    }
    let (keys, bytes): (i64, i64) = sqlx::query_as("SELECT count(*), coalesce(sum(length(scope) + length(key) + octet_length(value)), 0)::bigint FROM settings_kv WHERE account_id = $1")
        .bind(auth.account)
        .fetch_one(&mut *tx)
        .await?;
    if keys > MAX_KEYS || bytes > MAX_SETTINGS_BYTES {
        return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "settings_full", format!("synced settings may have at most {MAX_KEYS} keys and {} KiB", MAX_SETTINGS_BYTES / 1024)));
    }
    let rev: i64 = sqlx::query_scalar("SELECT coalesce(max(rev), 0) FROM settings_kv WHERE account_id = $1").bind(auth.account).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(Json(json!({ "applied": applied, "older": older, "rev": rev })))
}

/// `GET /sync/settings/history/{scope}/{key}`
pub async fn settings_history(State(s): State<AppState>, auth: Auth, Path((scope, key)): Path<(String, String)>) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    need(&mut conn, auth.account, Feature::Settings).await?;
    let rows = sqlx::query("SELECT value, changed_at, device FROM settings_history WHERE account_id = $1 AND scope = $2 AND key = $3 ORDER BY changed_at DESC, id DESC LIMIT $4")
        .bind(auth.account)
        .bind(&scope)
        .bind(&key)
        .bind(HISTORY)
        .fetch_all(&mut *conn)
        .await?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| json!({ "value": r.get::<String, _>("value"), "changed_at": r.get::<DateTime<Utc>, _>("changed_at"), "device": r.get::<String, _>("device") }))
        .collect();
    Ok(Json(json!({ "scope": scope, "key": key, "history": list })))
}

/// `DELETE /sync/settings`: removes every synced setting and its history.
pub async fn delete_settings(State(s): State<AppState>, auth: Auth) -> ApiResult<StatusCode> {
    let mut tx = s.pool.begin().await?;
    sqlx::query("DELETE FROM settings_kv WHERE account_id = $1").bind(auth.account).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM settings_history WHERE account_id = $1").bind(auth.account).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ saves

/// The per-account key of the at-rest encryption.
fn save_cipher(s: &AppState, account: i64) -> XChaCha20Poly1305 {
    let mut label = b"palmline-save-v1:".to_vec();
    label.extend_from_slice(&account.to_le_bytes());
    XChaCha20Poly1305::new(&hmac256(&s.config.save_key, &label).into())
}

fn aad(account: i64, profile: &str, slot: &str) -> Vec<u8> {
    format!("{account}/{profile}/{slot}").into_bytes()
}

/// Encrypts a save blob: (nonce, ciphertext).
pub fn seal(s: &AppState, account: i64, profile: &str, slot: &str, data: &[u8]) -> ApiResult<(Vec<u8>, Vec<u8>)> {
    let nonce = ids::random::<24>();
    let ct = save_cipher(s, account).encrypt(XNonce::from_slice(&nonce), Payload { msg: data, aad: &aad(account, profile, slot) }).map_err(|_| ApiError::internal("save encryption failed"))?;
    Ok((nonce.to_vec(), ct))
}

/// Decrypts a stored save blob.
pub fn open(s: &AppState, account: i64, profile: &str, slot: &str, nonce: Option<&[u8]>, blob: &[u8]) -> ApiResult<Vec<u8>> {
    match nonce {
        None => Ok(blob.to_vec()),
        Some(n) if n.len() == 24 => save_cipher(s, account).decrypt(XNonce::from_slice(n), Payload { msg: blob, aad: &aad(account, profile, slot) }).map_err(|_| ApiError::internal("a stored save does not decrypt")),
        Some(_) => Err(ApiError::internal("a stored save has a bad nonce")),
    }
}

fn slot_name_ok(t: &str) -> bool {
    !t.is_empty() && t.len() <= 128 && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'~' | b' ')) && t != "." && t != ".."
}

fn version_json(r: &sqlx::postgres::PgRow) -> Value {
    json!({
        "version": r.get::<i64, _>("id").to_string(),
        "profile": r.get::<String, _>("profile"),
        "slot": r.get::<String, _>("slot"),
        "blake3": r.get::<String, _>("blake3"),
        "size": r.get::<i64, _>("size_bytes"),
        "title": r.get::<Option<String>, _>("title"),
        "saved_at": r.get::<Option<DateTime<Utc>>, _>("saved_at"),
        "progress": r.get::<Option<f32>, _>("progress"),
        "autosave": r.get::<bool, _>("autosave"),
        "client_encrypted": r.get::<bool, _>("client_encrypted"),
        "device": r.get::<String, _>("device"),
        "uploaded_at": r.get::<DateTime<Utc>, _>("uploaded_at"),
        "base": r.get::<Option<i64>, _>("base_id").map(|b| b.to_string()),
    })
}

const VERSION_COLS: &str = "id, profile, slot, blake3, size_bytes, title, saved_at, progress, autosave, client_encrypted, device, uploaded_at, base_id";

/// `GET /sync/saves`: every slot with its versions (newest first), and the quota.
pub async fn list_saves(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    need(&mut conn, auth.account, Feature::Saves).await?;
    let rows = sqlx::query(&format!("SELECT {VERSION_COLS} FROM save_versions WHERE account_id = $1 ORDER BY profile, slot, id DESC")).bind(auth.account).fetch_all(&mut *conn).await?;
    let mut slots: Vec<Value> = Vec::new();
    for r in &rows {
        let v = version_json(r);
        match slots.last_mut() {
            Some(last) if last["profile"] == v["profile"] && last["slot"] == v["slot"] => last["versions"].as_array_mut().expect("an array").push(v),
            _ => slots.push(json!({ "profile": v["profile"], "slot": v["slot"], "latest": v.clone(), "versions": [v] })),
        }
    }
    let used: i64 = sqlx::query_scalar("SELECT coalesce(sum(size_bytes), 0)::bigint FROM save_versions WHERE account_id = $1").bind(auth.account).fetch_one(&mut *conn).await?;
    Ok(Json(json!({ "quota_bytes": s.config.save_quota_bytes, "used_bytes": used, "slots": slots })))
}

#[derive(Deserialize)]
pub struct UploadQuery {
    /// BLAKE3 (64 hex) of the slot's content as the PC has it.
    pub blake3: String,
    /// The version this PC last synced for the slot (none: first upload).
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    /// The save's own time (unix seconds, from its header).
    #[serde(default)]
    pub saved_at: Option<i64>,
    #[serde(default)]
    pub progress: Option<f32>,
    #[serde(default)]
    pub autosave: Option<bool>,
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub client_encrypted: Option<bool>,
}

/// `PUT /sync/saves/{profile}/{slot}?blake3=…&base=…` with the container as the body.
pub async fn upload_save(State(s): State<AppState>, auth: Auth, Path((profile, slot)): Path<(String, String)>, Query(q): Query<UploadQuery>, body: Bytes) -> ApiResult<Response> {
    s.limits.check(&format!("sync-saves:{}", auth.account), per_min(60))?;
    if !slot_name_ok(&profile) || !slot_name_ok(&slot) {
        return Err(ApiError::bad("bad_slot", "profile and slot are 1-128 of letters, digits and _ . - ~ space"));
    }
    if q.blake3.len() != 64 || !q.blake3.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::bad("bad_request", "blake3 must be 64 hex digits"));
    }
    if body.is_empty() {
        return Err(ApiError::bad("bad_request", "the save is empty"));
    }
    let title: Option<String> = q.title.as_deref().map(|t| t.chars().filter(|c| !c.is_control()).take(128).collect());
    let progress = q.progress.filter(|p| p.is_finite()).map(|p| p.clamp(0.0, 100.0));
    let saved_at = q.saved_at.and_then(|t| Utc.timestamp_opt(t, 0).single());
    let base: Option<i64> = match q.base.as_deref() {
        None | Some("" | "0") => None,
        Some(b) => Some(b.parse().map_err(|_| ApiError::bad("bad_request", "base must be a version id"))?),
    };
    let blake3 = q.blake3.to_ascii_lowercase();
    let autosave = q.autosave.unwrap_or(false);
    let device = crate::auth::device_label(q.device.as_deref());
    let mut tx = s.pool.begin().await?;
    need(&mut tx, auth.account, Feature::Saves).await?;
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE").bind(auth.account).execute(&mut *tx).await?;
    let latest = sqlx::query(&format!("SELECT {VERSION_COLS} FROM save_versions WHERE account_id = $1 AND profile = $2 AND slot = $3 ORDER BY id DESC LIMIT 1"))
        .bind(auth.account)
        .bind(&profile)
        .bind(&slot)
        .fetch_optional(&mut *tx)
        .await?;
    if let Some(l) = &latest {
        if l.get::<String, _>("blake3") == blake3 {
            return Ok((StatusCode::OK, Json(json!({ "state": "unchanged", "version": version_json(l) }))).into_response());
        }
        if base != Some(l.get::<i64, _>("id")) {
            // Another PC uploaded since: never overwrite silently.
            return Ok((
                StatusCode::CONFLICT,
                Json(json!({ "error": "save_conflict", "message": "the server has a newer version of this slot; choose which to keep", "server": version_json(l), "your_base": base.map(|b| b.to_string()) })),
            )
                .into_response());
        }
    }
    let (nonce, sealed) = seal(&s, auth.account, &profile, &slot, &body)?;
    let r = sqlx::query(&format!(
        "INSERT INTO save_versions (account_id, profile, slot, blake3, size_bytes, title, saved_at, progress, autosave, device, blob, nonce, base_id, client_encrypted)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING {VERSION_COLS}"
    ))
    .bind(auth.account)
    .bind(&profile)
    .bind(&slot)
    .bind(&blake3)
    .bind(body.len() as i64)
    .bind(&title)
    .bind(saved_at)
    .bind(progress)
    .bind(autosave)
    .bind(&device)
    .bind(&sealed)
    .bind(&nonce)
    .bind(base)
    .bind(q.client_encrypted.unwrap_or(false))
    .fetch_one(&mut *tx)
    .await?;
    let keep = if autosave { VERSIONS_AUTO } else { VERSIONS_MANUAL };
    sqlx::query(
        "DELETE FROM save_versions WHERE account_id = $1 AND profile = $2 AND slot = $3 AND id NOT IN
           (SELECT id FROM save_versions WHERE account_id = $1 AND profile = $2 AND slot = $3 ORDER BY id DESC LIMIT $4)",
    )
    .bind(auth.account)
    .bind(&profile)
    .bind(&slot)
    .bind(keep)
    .execute(&mut *tx)
    .await?;
    // The quota: the oldest versions go first, never a slot's newest.
    loop {
        let used: i64 = sqlx::query_scalar("SELECT coalesce(sum(size_bytes), 0)::bigint FROM save_versions WHERE account_id = $1").bind(auth.account).fetch_one(&mut *tx).await?;
        if used <= s.config.save_quota_bytes {
            break;
        }
        let oldest: Option<i64> = sqlx::query_scalar(
            "SELECT v.id FROM save_versions v WHERE v.account_id = $1
               AND v.id <> (SELECT max(w.id) FROM save_versions w WHERE w.account_id = v.account_id AND w.profile = v.profile AND w.slot = v.slot)
             ORDER BY v.id LIMIT 1",
        )
        .bind(auth.account)
        .fetch_optional(&mut *tx)
        .await?;
        match oldest {
            Some(id) => {
                sqlx::query("DELETE FROM save_versions WHERE id = $1").bind(id).execute(&mut *tx).await?;
            }
            None => {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "quota_full",
                    format!("the cloud saves are full ({} MB); delete slots you no longer need", s.config.save_quota_bytes / 1_000_000),
                ));
            }
        }
    }
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "state": "stored", "version": version_json(&r) }))).into_response())
}

/// `GET /sync/saves/{profile}/{slot}/{version}`: the container as uploaded.
pub async fn download_save(State(s): State<AppState>, auth: Auth, Path((profile, slot, version)): Path<(String, String, String)>) -> ApiResult<Response> {
    s.limits.check(&format!("sync-saves-get:{}", auth.account), per_min(120))?;
    let version: i64 = version.parse().map_err(|_| ApiError::not_found("no such version"))?;
    let mut conn = s.pool.acquire().await?;
    need(&mut conn, auth.account, Feature::Saves).await?;
    let r = sqlx::query("SELECT blob, nonce, blake3 FROM save_versions WHERE id = $1 AND account_id = $2 AND profile = $3 AND slot = $4")
        .bind(version)
        .bind(auth.account)
        .bind(&profile)
        .bind(&slot)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| ApiError::not_found("no such version"))?;
    let data = open(&s, auth.account, &profile, &slot, r.get::<Option<Vec<u8>>, _>("nonce").as_deref(), &r.get::<Vec<u8>, _>("blob"))?;
    let mut resp = data.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    if let Ok(v) = HeaderValue::from_str(&r.get::<String, _>("blake3")) {
        resp.headers_mut().insert("x-save-blake3", v);
    }
    Ok(resp)
}

/// `DELETE /sync/saves/{profile}/{slot}`: every version of a slot.
pub async fn delete_slot(State(s): State<AppState>, auth: Auth, Path((profile, slot)): Path<(String, String)>) -> ApiResult<StatusCode> {
    let r = sqlx::query("DELETE FROM save_versions WHERE account_id = $1 AND profile = $2 AND slot = $3").bind(auth.account).bind(&profile).bind(&slot).execute(&s.pool).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::not_found("no such slot"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /sync/saves`: every cloud save of the account.
pub async fn delete_saves(State(s): State<AppState>, auth: Auth) -> ApiResult<StatusCode> {
    sqlx::query("DELETE FROM save_versions WHERE account_id = $1").bind(auth.account).execute(&s.pool).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ achievements

async fn achievements_json(conn: &mut PgConnection, account: i64) -> ApiResult<Value> {
    let story = sqlx::query("SELECT id, percent, unlocked_at FROM story_achievements WHERE account_id = $1 ORDER BY id").bind(account).fetch_all(&mut *conn).await?;
    let mp = sqlx::query("SELECT id, progress, unlocked_at FROM mp_achievements WHERE account_id = $1 ORDER BY id").bind(account).fetch_all(&mut *conn).await?;
    let story: Vec<Value> = story
        .iter()
        .map(|r| json!({ "id": r.get::<String, _>("id"), "percent": r.get::<f32, _>("percent"), "unlocked_at": r.get::<Option<DateTime<Utc>>, _>("unlocked_at"), "source": "reported_by_game" }))
        .collect();
    let mp: Vec<Value> = mp
        .iter()
        .map(|r| {
            let id: String = r.get("id");
            let def = MP_ACHIEVEMENTS.iter().find(|(i, _, _)| *i == id);
            json!({
                "id": id,
                "name": def.map(|d| d.1),
                "description": def.map(|d| d.2),
                "progress": r.get::<f32, _>("progress"),
                "unlocked_at": r.get::<Option<DateTime<Utc>>, _>("unlocked_at"),
                "source": "server",
            })
        })
        .collect();
    Ok(json!({ "story": story, "mp": mp }))
}

/// `GET /sync/achievements`: story (reported by the game) and multiplayer (server) achievements.
pub async fn get_achievements(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    need(&mut conn, auth.account, Feature::Achievements).await?;
    Ok(Json(achievements_json(&mut conn, auth.account).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoryEntry {
    pub id: String,
    pub percent: f32,
    #[serde(default)]
    pub unlocked_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoryIn {
    pub entries: Vec<StoryEntry>,
}

/// `PUT /sync/achievements/story { entries }`: merged per id (the union,
/// the highest percent, the earliest unlock).
pub async fn put_story(State(s): State<AppState>, auth: Auth, Body(b): Body<StoryIn>) -> ApiResult<Json<Value>> {
    s.limits.check(&format!("sync-ach:{}", auth.account), per_min(30))?;
    if b.entries.len() > MAX_ACHIEVEMENTS {
        return Err(ApiError::bad("too_many", format!("at most {MAX_ACHIEVEMENTS} entries at once")));
    }
    for e in &b.entries {
        if e.id.is_empty() || e.id.len() > 64 || !e.id.bytes().all(|c| c.is_ascii_graphic()) || !e.percent.is_finite() {
            return Err(ApiError::bad("bad_entry", "an id is 1-64 printable characters, percent a number"));
        }
    }
    let now = Utc::now();
    let mut tx = s.pool.begin().await?;
    need(&mut tx, auth.account, Feature::Achievements).await?;
    for e in &b.entries {
        sqlx::query(
            "INSERT INTO story_achievements (account_id, id, percent, unlocked_at, source) VALUES ($1, $2, $3, $4, 'game')
             ON CONFLICT (account_id, id) DO UPDATE SET percent = greatest(story_achievements.percent, EXCLUDED.percent),
               unlocked_at = CASE WHEN story_achievements.unlocked_at IS NULL THEN EXCLUDED.unlocked_at
                                  WHEN EXCLUDED.unlocked_at IS NULL THEN story_achievements.unlocked_at
                                  ELSE least(story_achievements.unlocked_at, EXCLUDED.unlocked_at) END",
        )
        .bind(auth.account)
        .bind(&e.id)
        .bind(e.percent.clamp(0.0, 100.0))
        .bind(e.unlocked_at.map(|t| t.min(now)))
        .execute(&mut *tx)
        .await?;
    }
    let out = achievements_json(&mut tx, auth.account).await?;
    tx.commit().await?;
    Ok(Json(out))
}

/// `DELETE /sync/achievements/story`
pub async fn delete_story(State(s): State<AppState>, auth: Auth) -> ApiResult<StatusCode> {
    sqlx::query("DELETE FROM story_achievements WHERE account_id = $1").bind(auth.account).execute(&s.pool).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Grants a multiplayer achievement (server code paths only, public lobbies
/// only). `progress` is 0 … 1; 1 unlocks it. Whether it was newly unlocked.
pub async fn grant(conn: &mut PgConnection, account: i64, id: &str, progress: f32) -> sqlx::Result<bool> {
    debug_assert!(MP_ACHIEVEMENTS.iter().any(|(i, _, _)| *i == id), "an unknown achievement {id}");
    let p = progress.clamp(0.0, 1.0);
    let newly: Option<bool> = sqlx::query_scalar(
        "INSERT INTO mp_achievements (account_id, id, progress, unlocked_at) VALUES ($1, $2, $3, CASE WHEN $3 >= 1 THEN now() END)
         ON CONFLICT (account_id, id) DO UPDATE SET progress = greatest(mp_achievements.progress, EXCLUDED.progress),
           unlocked_at = coalesce(mp_achievements.unlocked_at, EXCLUDED.unlocked_at)
         RETURNING (unlocked_at IS NOT NULL AND unlocked_at >= now() - interval '1 second' AND $3 >= 1)",
    )
    .bind(account)
    .bind(id)
    .bind(p)
    .fetch_optional(conn)
    .await?;
    Ok(newly.unwrap_or(false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_and_key_names() {
        assert!(slot_name_ok("SARC0015~ab12"));
        assert!(!slot_name_ok("../x"));
        assert!(!slot_name_ok(".."));
        assert!(!slot_name_ok(""));
        assert!(name_ok("launcher", 32));
        assert!(name_ok("keyboard:jump", 128));
        assert!(!name_ok("a/b", 128), "keys go into paths");
        assert!(!name_ok("with space", 128));
    }
}
