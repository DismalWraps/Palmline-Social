// SPDX-License-Identifier: GPL-3.0-or-later
//! Log reports: the zip of logs a player's launcher sends after a session,
//! only where the player said yes to it in the launcher. No account is
//! needed, and nothing ties a report to a player but the report number
//! the launcher shows them.
//!
//! - `POST /v1/log-reports`: the zip as the raw body
//!   (`Content-Type: application/zip`), at most [`MAX_ZIP`] bytes, with
//!   optional headers `X-Report-Number`, `X-Launcher-Version`,
//!   `X-Runtime-Build`, `X-Card`, `X-Exit-Code`, `X-Session-Secs` (printable
//!   ASCII; trimmed and cut to their caps). The zip is read whole before it
//!   is kept: a valid zip of at most [`MAX_FILES`] entries, each a text file
//!   by its name ([`EXTENSIONS`], or `MANIFEST`), stored or deflated, not
//!   encrypted, every entry unpacked and checked against its size and CRC,
//!   all of them together at most [`MAX_UNPACKED`] bytes (unpacking stops
//!   there: a zip bomb ends as `zip_too_big`). Answers 201 with the report's
//!   `id`, a random `delete_token` and `expires_at`.
//! - `DELETE /v1/log-reports/{id}` with `Authorization: Bearer <delete
//!   token>`: removes it (204); an unknown id or a wrong token is 404.
//! - Each source address may send `LOG_REPORTS_PER_HOUR` reports an hour.
//!   The address is held in memory for that only (the limits' buckets); it
//!   is not stored with the report and not logged.
//! - The zip is kept encrypted (XChaCha20-Poly1305 under `LOG_REPORTS_KEY`)
//!   as `<LOG_REPORTS_DIR>/<id>.bin`; its row in `log_reports` holds what the
//!   admin list shows and the SHA-256 of the delete token.
//! - Reports older than `LOG_REPORTS_RETENTION_DAYS` (30) are deleted by a
//!   background task.
//! - The project's view: `GET /admin/log-reports` (the list, newest first),
//!   `GET /admin/log-reports/{id}` (the zip) and `DELETE
//!   /admin/log-reports/{id}`, with `Authorization: Bearer
//!   <LOG_REPORTS_ADMIN_TOKEN>`. Without that token set they do not exist
//!   (404).
//!
//! Without `LOG_REPORTS_DIR` the feature is off: uploads are answered with
//! 503 `log_reports_off` and `/v1/meta` says `"log_reports": false`.

use std::collections::HashSet;
use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde_json::{Value, json};
use sqlx::Row;

use crate::error::{ApiError, ApiResult};
use crate::limits::{ClientIp, Rate, per_min};
use crate::tokens::{same, sha256};
use crate::{AppState, config, ids};

/// The largest zip taken.
pub const MAX_ZIP: usize = 1024 * 1024;
/// The most entries (files and folders) in one zip.
pub const MAX_FILES: usize = 64;
/// All entries of one zip unpacked, together.
pub const MAX_UNPACKED: u64 = 32 * 1024 * 1024;
/// The endings of the files a report may hold (text, all of them).
pub const EXTENSIONS: &[&str] = &["log", "txt", "json", "ini", "out", "err"];
/// The longest entry name.
pub const MAX_NAME: usize = 200;
/// The metadata headers and their caps.
pub const META: &[(&str, &str, usize)] = &[
    ("x-report-number", "number", 16),
    ("x-launcher-version", "launcher_version", 32),
    ("x-runtime-build", "runtime_build", 64),
    ("x-card", "card", 96),
    ("x-exit-code", "exit_code", 16),
    ("x-session-secs", "session_secs", 16),
];

/// The feature's settings (see `config`).
#[derive(Clone)]
pub struct LogReportsConfig {
    /// Where the encrypted zips lie; `None`: log reports are off.
    pub dir: Option<PathBuf>,
    /// The admin view's token; `None`: no admin view.
    pub admin_token: Option<String>,
    pub retention_days: i64,
    /// Uploads per source address an hour (0: no limit).
    pub per_hour: u32,
    /// The at-rest key.
    pub key: [u8; 32],
}

// ---- The zip check ----

/// What a zip that passed holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipFacts {
    pub files: usize,
    pub unpacked: u64,
}

fn too_large() -> ApiError {
    ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large", format!("a report is at most {MAX_ZIP} bytes"))
}

fn bad_zip(why: &str) -> ApiError {
    ApiError::bad("bad_zip", format!("not a zip this server takes: {why}"))
}

fn bad_entry(why: &str) -> ApiError {
    ApiError::bad("bad_entry", format!("a file in the zip is not one a report may hold: {why}"))
}

fn zip_too_big() -> ApiError {
    ApiError::bad("zip_too_big", format!("the files in the zip come to more than {MAX_UNPACKED} bytes unpacked"))
}

fn u16_at(b: &[u8], at: usize) -> Result<usize, ApiError> {
    b.get(at..at + 2).map(|s| usize::from(u16::from_le_bytes([s[0], s[1]]))).ok_or_else(|| bad_zip("cut short"))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, ApiError> {
    b.get(at..at + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).ok_or_else(|| bad_zip("cut short"))
}

const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// The zip's CRC-32.
pub fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |c, &b| CRC_TABLE[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8))
}

/// Whether an entry's name is one a report may hold: a relative path of
/// plain signs (letters, digits, `.`, `_`, `-`, space, `/` between parts),
/// no `..`, ending in one of [`EXTENSIONS`] or named `MANIFEST`. A folder
/// (a name ending in `/`) needs only the plain signs.
pub fn name_ok(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_NAME || name.starts_with('/') {
        return false;
    }
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' ' | '/')) {
        return false;
    }
    let (body, folder) = match name.strip_suffix('/') {
        Some(b) => (b, true),
        None => (name, false),
    };
    if body.split('/').any(|p| p.is_empty() || p == "." || p == ".." || p.trim() != p) {
        return false;
    }
    if folder {
        return true;
    }
    let last = body.rsplit('/').next().unwrap_or(body);
    if last == "MANIFEST" {
        return true;
    }
    match last.rsplit_once('.') {
        Some((stem, ext)) => !stem.is_empty() && EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()),
        None => false,
    }
}

/// Reads a zip whole and says whether a report may be it (see the module).
pub fn check_zip(data: &[u8]) -> Result<ZipFacts, ApiError> {
    if data.len() > MAX_ZIP {
        return Err(too_large());
    }
    if data.len() < 22 {
        return Err(bad_zip("too short"));
    }
    // The end of the central directory: its signature in the last 22 + 65535 bytes.
    let low = data.len().saturating_sub(22 + 65_535);
    let eocd = (low..=data.len() - 22).rev().find(|&i| data[i..i + 4] == [0x50, 0x4b, 0x05, 0x06]).ok_or_else(|| bad_zip("no end of the central directory"))?;
    let (disk, cd_disk, here, count) = (u16_at(data, eocd + 4)?, u16_at(data, eocd + 6)?, u16_at(data, eocd + 8)?, u16_at(data, eocd + 10)?);
    let (cd_size, cd_at, comment) = (u32_at(data, eocd + 12)? as usize, u32_at(data, eocd + 16)?, u16_at(data, eocd + 20)?);
    if disk != 0 || cd_disk != 0 || here != count {
        return Err(bad_zip("a zip in parts"));
    }
    if count == 0xFFFF || cd_at == u32::MAX {
        return Err(bad_zip("zip64 is not taken"));
    }
    if eocd + 22 + comment != data.len() {
        return Err(bad_zip("bytes after its end"));
    }
    if count > MAX_FILES {
        return Err(ApiError::bad("too_many_files", format!("a report holds at most {MAX_FILES} files")));
    }
    let cd_at = cd_at as usize;
    let cd_end = cd_at.checked_add(cd_size).filter(|&e| e <= eocd).ok_or_else(|| bad_zip("the central directory lies outside"))?;
    let mut at = cd_at;
    let mut total: u64 = 0;
    let mut files = 0;
    let mut names = HashSet::new();
    for _ in 0..count {
        if u32_at(data, at)? != 0x0201_4b50 {
            return Err(bad_zip("a broken central directory"));
        }
        let (flags, method, crc) = (u16_at(data, at + 8)?, u16_at(data, at + 10)?, u32_at(data, at + 16)?);
        let (packed, size) = (u32_at(data, at + 20)? as usize, u64::from(u32_at(data, at + 24)?));
        let (name_len, extra_len, note_len) = (u16_at(data, at + 28)?, u16_at(data, at + 30)?, u16_at(data, at + 32)?);
        let local = u32_at(data, at + 42)? as usize;
        let name_bytes = data.get(at + 46..at + 46 + name_len).ok_or_else(|| bad_zip("cut short"))?;
        at += 46 + name_len + extra_len + note_len;
        if at > cd_end {
            return Err(bad_zip("a broken central directory"));
        }
        let name = std::str::from_utf8(name_bytes).map_err(|_| bad_entry("a name that is not text"))?;
        if !name_ok(name) {
            return Err(bad_entry(&format!("{:?}", name.chars().take(80).collect::<String>())));
        }
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(bad_entry("a name twice"));
        }
        if flags & 1 != 0 {
            return Err(bad_zip("an encrypted entry"));
        }
        if packed as u64 == u64::from(u32::MAX) || size == u64::from(u32::MAX) {
            return Err(bad_zip("zip64 is not taken"));
        }
        if size > MAX_UNPACKED - total {
            return Err(zip_too_big());
        }
        // The entry's own header, and its data behind it.
        if u32_at(data, local)? != 0x0403_4b50 {
            return Err(bad_zip("an entry's header is missing"));
        }
        let start = local + 30 + u16_at(data, local + 26)? + u16_at(data, local + 28)?;
        let stored = data.get(start..start.checked_add(packed).ok_or_else(|| bad_zip("cut short"))?).filter(|_| start + packed <= cd_at).ok_or_else(|| bad_zip("an entry's data lies outside"))?;
        let out = match method {
            0 => stored.to_vec(),
            8 => miniz_oxide::inflate::decompress_to_vec_with_limit(stored, (MAX_UNPACKED - total) as usize).map_err(|e| match e.status {
                miniz_oxide::inflate::TINFLStatus::HasMoreOutput => zip_too_big(),
                _ => bad_zip("an entry does not unpack"),
            })?,
            _ => return Err(bad_zip("an entry packed in a way not taken")),
        };
        if out.len() as u64 != size || crc32(&out) != crc {
            return Err(bad_zip("an entry is not what its header says"));
        }
        if name.ends_with('/') {
            if size != 0 {
                return Err(bad_zip("a folder with data"));
            }
        } else {
            files += 1;
        }
        total += size;
    }
    Ok(ZipFacts { files, unpacked: total })
}

// ---- Keeping them ----

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

/// Encrypts a zip under the at-rest key, bound to its id: (nonce, sealed).
pub fn seal(key: &[u8; 32], id: &str, zip: &[u8]) -> Result<([u8; 24], Vec<u8>), ApiError> {
    let nonce = ids::random::<24>();
    let sealed = cipher(key).encrypt(XNonce::from_slice(&nonce), Payload { msg: zip, aad: id.as_bytes() }).map_err(|_| ApiError::internal("log report encryption failed"))?;
    Ok((nonce, sealed))
}

/// The zip again.
pub fn open(key: &[u8; 32], id: &str, nonce: &[u8], sealed: &[u8]) -> Result<Vec<u8>, ApiError> {
    if nonce.len() != 24 {
        return Err(ApiError::internal("a stored log report has a bad nonce"));
    }
    cipher(key).decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad: id.as_bytes() }).map_err(|_| ApiError::internal("a stored log report does not decrypt"))
}

/// A new report id: `LR-` and 12 signs of Crockford base32 (60 random bits).
pub fn new_id() -> String {
    format!("LR-{}", ids::crockford(ids::random_u64(), 12))
}

/// Whether `id` looks like one of ours (so it is safe as a file name).
pub fn id_ok(id: &str) -> bool {
    id.len() == 15 && id.starts_with("LR-") && id[3..].bytes().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
}

fn file_of(dir: &FsPath, id: &str) -> PathBuf {
    dir.join(format!("{id}.bin"))
}

fn header_text(h: &HeaderMap, name: &str, cap: usize) -> String {
    let raw = h.get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).unwrap_or_default();
    let clean: String = raw.chars().filter(|c| (' '..='~').contains(c)).collect();
    clean.trim().chars().take(cap).collect::<String>().trim().to_owned()
}

fn off() -> ApiError {
    ApiError::unavailable("log_reports_off", "this server takes no log reports")
}

/// `POST /v1/log-reports`.
pub async fn upload(State(s): State<AppState>, Extension(ip): Extension<ClientIp>, headers: HeaderMap, body: Result<Bytes, BytesRejection>) -> ApiResult<Response> {
    let cfg = &s.config.log_reports;
    let Some(dir) = cfg.dir.clone() else { return Err(off()) };
    if cfg.per_hour > 0 {
        s.limits.check_always(&format!("logrep:{}", ip.key()), Rate { count: cfg.per_hour, per: Duration::from_secs(3600) })?;
    }
    let body = body.map_err(|_| too_large())?;
    if body.len() > MAX_ZIP {
        return Err(too_large());
    }
    let size = body.len();
    let meta: Vec<String> = META.iter().map(|(h, _, cap)| header_text(&headers, h, *cap)).collect();
    let id = new_id();
    let token = config::hex(&ids::random::<32>());
    let key = cfg.key;
    let (id2, file) = (id.clone(), file_of(&dir, &id));
    // The check unpacks up to MAX_UNPACKED bytes: beside the async workers.
    let (facts, nonce) = tokio::task::spawn_blocking(move || -> Result<(ZipFacts, [u8; 24]), ApiError> {
        let facts = check_zip(&body)?;
        let (nonce, sealed) = seal(&key, &id2, &body)?;
        let part = file.with_extension("part");
        std::fs::write(&part, &sealed).and_then(|_| std::fs::rename(&part, &file)).map_err(|e| {
            let _ = std::fs::remove_file(&part);
            ApiError::internal(format!("log report file: {e}"))
        })?;
        Ok((facts, nonce))
    })
    .await
    .map_err(|e| ApiError::internal(format!("log report check: {e}")))??;
    let stored = sqlx::query(
        "INSERT INTO log_reports (id, number, launcher_version, runtime_build, card, exit_code, session_secs, size_bytes, files, unpacked_bytes, delete_hash, nonce)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING created_at",
    )
    .bind(&id)
    .bind(&meta[0])
    .bind(&meta[1])
    .bind(&meta[2])
    .bind(&meta[3])
    .bind(&meta[4])
    .bind(&meta[5])
    .bind(size as i32)
    .bind(facts.files as i32)
    .bind(facts.unpacked as i64)
    .bind(sha256(token.as_bytes()).to_vec())
    .bind(nonce.to_vec())
    .fetch_one(&s.pool)
    .await;
    let created: chrono::DateTime<chrono::Utc> = match stored {
        Ok(r) => r.get("created_at"),
        Err(e) => {
            let _ = std::fs::remove_file(file_of(&dir, &id));
            return Err(e.into());
        }
    };
    tracing::info!("log report {id}: {} files, {} bytes unpacked", facts.files, facts.unpacked);
    let expires = created + chrono::Duration::days(cfg.retention_days);
    Ok((StatusCode::CREATED, Json(json!({ "id": id, "delete_token": token, "expires_at": expires }))).into_response())
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    h.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ").map(str::trim)
}

/// Removes a report: its file, then its row. Whether there was one.
async fn remove(s: &AppState, id: &str) -> ApiResult<bool> {
    if let Some(dir) = &s.config.log_reports.dir {
        match std::fs::remove_file(file_of(dir, id)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(ApiError::internal(format!("log report file: {e}"))),
        }
    }
    Ok(sqlx::query("DELETE FROM log_reports WHERE id = $1").bind(id).execute(&s.pool).await?.rows_affected() > 0)
}

/// `DELETE /v1/log-reports/{id}` with the delete token.
pub async fn delete_own(State(s): State<AppState>, Extension(ip): Extension<ClientIp>, Path(id): Path<String>, headers: HeaderMap) -> ApiResult<StatusCode> {
    if s.config.log_reports.dir.is_none() {
        return Err(off());
    }
    s.limits.check_always(&format!("logdel:{}", ip.key()), per_min(30))?;
    let gone = || ApiError::not_found("no such report, or not with this token");
    let token = bearer(&headers).ok_or_else(gone)?;
    if !id_ok(&id) {
        return Err(gone());
    }
    let hash: Option<Vec<u8>> = sqlx::query_scalar("SELECT delete_hash FROM log_reports WHERE id = $1").bind(&id).fetch_optional(&s.pool).await?;
    match hash {
        Some(h) if same(&h, &sha256(token.as_bytes())) => {
            remove(&s, &id).await?;
            Ok(StatusCode::NO_CONTENT)
        }
        _ => Err(gone()),
    }
}

// ---- The project's view ----

fn admin(s: &AppState, ip: &ClientIp, headers: &HeaderMap) -> ApiResult<()> {
    let Some(want) = &s.config.log_reports.admin_token else { return Err(ApiError::not_found("no such endpoint")) };
    s.limits.check_always(&format!("logadm:{}", ip.key()), per_min(60))?;
    match bearer(headers) {
        Some(t) if same(t.as_bytes(), want.as_bytes()) => Ok(()),
        _ => Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "the admin token is needed")),
    }
}

/// `GET /admin/log-reports`: the newest 500.
pub async fn admin_list(State(s): State<AppState>, Extension(ip): Extension<ClientIp>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    admin(&s, &ip, &headers)?;
    let rows = sqlx::query(
        "SELECT id, number, created_at, launcher_version, runtime_build, card, exit_code, session_secs, size_bytes, files, unpacked_bytes
         FROM log_reports ORDER BY created_at DESC, id LIMIT 500",
    )
    .fetch_all(&s.pool)
    .await?;
    let days = s.config.log_reports.retention_days;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let created: chrono::DateTime<chrono::Utc> = r.get("created_at");
            json!({
                "id": r.get::<String, _>("id"),
                "number": r.get::<String, _>("number"),
                "created_at": created,
                "expires_at": created + chrono::Duration::days(days),
                "launcher_version": r.get::<String, _>("launcher_version"),
                "runtime_build": r.get::<String, _>("runtime_build"),
                "card": r.get::<String, _>("card"),
                "exit_code": r.get::<String, _>("exit_code"),
                "session_secs": r.get::<String, _>("session_secs"),
                "size_bytes": r.get::<i32, _>("size_bytes"),
                "files": r.get::<i32, _>("files"),
                "unpacked_bytes": r.get::<i64, _>("unpacked_bytes"),
            })
        })
        .collect();
    Ok(Json(json!({ "reports": list })))
}

/// `GET /admin/log-reports/{id}`: the zip.
pub async fn admin_download(State(s): State<AppState>, Extension(ip): Extension<ClientIp>, Path(id): Path<String>, headers: HeaderMap) -> ApiResult<Response> {
    admin(&s, &ip, &headers)?;
    let dir = s.config.log_reports.dir.clone().ok_or_else(off)?;
    if !id_ok(&id) {
        return Err(ApiError::not_found("no such report"));
    }
    let nonce: Option<Vec<u8>> = sqlx::query_scalar("SELECT nonce FROM log_reports WHERE id = $1").bind(&id).fetch_optional(&s.pool).await?;
    let nonce = nonce.ok_or_else(|| ApiError::not_found("no such report"))?;
    let sealed = std::fs::read(file_of(&dir, &id)).map_err(|e| ApiError::internal(format!("log report file: {e}")))?;
    let zip = open(&s.config.log_reports.key, &id, &nonce, &sealed)?;
    let mut r = (StatusCode::OK, zip).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{id}.zip\"")) {
        r.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(r)
}

/// `DELETE /admin/log-reports/{id}`.
pub async fn admin_delete(State(s): State<AppState>, Extension(ip): Extension<ClientIp>, Path(id): Path<String>, headers: HeaderMap) -> ApiResult<StatusCode> {
    admin(&s, &ip, &headers)?;
    if !id_ok(&id) || !remove(&s, &id).await? {
        return Err(ApiError::not_found("no such report"));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- Retention ----

/// Deletes the reports older than the retention time, and files in the
/// folder no row knows (an upload cut off between file and row). How many
/// reports went.
pub async fn sweep(s: &AppState) -> Result<u64, String> {
    let Some(dir) = s.config.log_reports.dir.clone() else { return Ok(0) };
    let old: Vec<String> = sqlx::query_scalar("SELECT id FROM log_reports WHERE created_at < now() - make_interval(days => $1)")
        .bind(i32::try_from(s.config.log_reports.retention_days).unwrap_or(i32::MAX))
        .fetch_all(&s.pool)
        .await
        .map_err(|e| e.to_string())?;
    let mut n = 0;
    for id in old {
        if remove(s, &id).await.map_err(|e| e.message)? {
            n += 1;
        }
    }
    // Files without a row, older than an hour.
    let known: HashSet<String> = sqlx::query_scalar::<_, String>("SELECT id FROM log_reports").fetch_all(&s.pool).await.map_err(|e| e.to_string())?.into_iter().collect();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(id) = name.strip_suffix(".bin").or_else(|| name.strip_suffix(".part")) else { continue };
            let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|a| a > Duration::from_secs(3600));
            if id_ok(id) && !known.contains(id) && old {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    Ok(n)
}

/// Runs [`sweep`] every `JOBS_EVERY_SECS`.
pub async fn retention_loop(s: AppState) {
    if s.config.log_reports.dir.is_none() {
        return;
    }
    let mut every = tokio::time::interval(s.config.jobs_every);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        match sweep(&s).await {
            Ok(n) => tracing::info!("log reports: {n} past their time deleted"),
            Err(e) => tracing::warn!("log reports: {e}"),
        }
    }
}

/// A zip made here, each entry (name, data, deflated?): for the tests
/// and for trying a server by hand.
pub fn make_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data, deflate) in entries {
        let packed = if *deflate { miniz_oxide::deflate::compress_to_vec(data, 6) } else { data.to_vec() };
        let at = out.len() as u32;
        let (method, crc) = (if *deflate { 8u16 } else { 0 }, crc32(data));
        let mut local = vec![0x50, 0x4b, 0x03, 0x04, 20, 0, 0, 0];
        local.extend_from_slice(&method.to_le_bytes());
        local.extend_from_slice(&[0, 0, 0, 0]);
        local.extend_from_slice(&crc.to_le_bytes());
        local.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        local.extend_from_slice(&(data.len() as u32).to_le_bytes());
        local.extend_from_slice(&(name.len() as u16).to_le_bytes());
        local.extend_from_slice(&[0, 0]);
        local.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&local);
        out.extend_from_slice(&packed);
        let mut c = vec![0x50, 0x4b, 0x01, 0x02, 20, 0, 20, 0, 0, 0];
        c.extend_from_slice(&method.to_le_bytes());
        c.extend_from_slice(&[0, 0, 0, 0]);
        c.extend_from_slice(&crc.to_le_bytes());
        c.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        c.extend_from_slice(&(data.len() as u32).to_le_bytes());
        c.extend_from_slice(&(name.len() as u16).to_le_bytes());
        c.extend_from_slice(&[0; 12]);
        c.extend_from_slice(&at.to_le_bytes());
        c.extend_from_slice(name.as_bytes());
        central.extend_from_slice(&c);
    }
    let cd_at = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_at.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(r: Result<ZipFacts, ApiError>) -> &'static str {
        r.err().map_or("ok", |e| e.code)
    }

    #[test]
    fn crc_of_the_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn a_plain_report_passes() {
        let z = make_zip(&[("launcher/", b"", false), ("launcher/history.json", b"{}", true), ("runtime/session.out.err", b"line\r\n", false), ("system.txt", b"Windows", true), ("MANIFEST.txt", b"list", true)]);
        assert_eq!(check_zip(&z).unwrap(), ZipFacts { files: 4, unpacked: 2 + 6 + 7 + 4 });
        assert_eq!(code(check_zip(&make_zip(&[("MANIFEST", b"x", false)]))), "ok");
    }

    #[test]
    fn names_are_checked() {
        for bad in ["../x.log", "/abs.log", "a/../b.log", "game.exe", "save.dat", "x.log.exe", "a\\b.log", "a//b.log", "C:x.log", ".log", "über.log", "a/./b.log"] {
            assert!(!name_ok(bad), "{bad}");
            assert_eq!(code(check_zip(&make_zip(&[(bad, b"x", false)]))), "bad_entry", "{bad}");
        }
        for good in ["a.LOG", "runtime/data/x y.txt", "launcher/launcher-build.out", "s.ini", "MANIFEST", "dir/"] {
            assert!(name_ok(good), "{good}");
        }
        assert_eq!(code(check_zip(&make_zip(&[("a.log", b"x", false), ("A.LOG", b"y", false)]))), "bad_entry");
    }

    #[test]
    fn broken_zips_are_refused() {
        assert_eq!(code(check_zip(b"")), "bad_zip");
        assert_eq!(code(check_zip(b"PK\x03\x04 this is not a zip at all, only some bytes")), "bad_zip");
        let good = make_zip(&[("a.log", b"hello hello hello", true)]);
        // A wrong CRC (the central directory's, which is the one read).
        let mut z = good.clone();
        let crc_at = good.len() - 22 - (46 + "a.log".len()) + 16;
        z[crc_at] ^= 1;
        assert_eq!(code(check_zip(&z)), "bad_zip");
        // Cut short, and bytes behind the end.
        assert_eq!(code(check_zip(&good[..good.len() - 3])), "bad_zip");
        let mut z = good.clone();
        z.extend_from_slice(b"tail");
        assert_eq!(code(check_zip(&z)), "bad_zip");
        // Data that does not inflate.
        let mut z = make_zip(&[("a.log", b"hello hello hello hello", true)]);
        let data_at = 30 + "a.log".len();
        for b in &mut z[data_at..data_at + 4] {
            *b = 0xFF;
        }
        assert_eq!(code(check_zip(&z)), "bad_zip");
    }

    #[test]
    fn too_many_files_and_too_big_are_refused() {
        let names: Vec<String> = (0..=MAX_FILES).map(|i| format!("f{i}.log")).collect();
        let entries: Vec<(&str, &[u8], bool)> = names.iter().map(|n| (n.as_str(), &b"x"[..], false)).collect();
        assert_eq!(code(check_zip(&make_zip(&entries))), "too_many_files");
        assert_eq!(code(check_zip(&vec![0u8; MAX_ZIP + 1])), "too_large");
    }

    #[test]
    fn a_zip_bomb_stops_at_the_cap() {
        // 40 MiB of zeros deflate to some 40 KB.
        let zeros = vec![0u8; 40 * 1024 * 1024];
        let z = make_zip(&[("bomb.log", &zeros, true)]);
        assert!(z.len() < MAX_ZIP);
        assert_eq!(code(check_zip(&z)), "zip_too_big");
        // The same with a header that lies about the size: unpacking still stops.
        let mut z = z;
        let size_at = 22;
        z[size_at..size_at + 4].copy_from_slice(&100u32.to_le_bytes());
        let cd = z.len() - 22 - (46 + "bomb.log".len());
        z[cd + 24..cd + 28].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(code(check_zip(&z)), "zip_too_big");
        // Several entries together over the cap.
        let part = vec![0u8; 12 * 1024 * 1024];
        let z = make_zip(&[("a.log", &part, true), ("b.log", &part, true), ("c.log", &part, true)]);
        assert_eq!(code(check_zip(&z)), "zip_too_big");
    }

    #[test]
    fn sealed_zips_open_only_with_their_key_and_id() {
        let key = ids::random::<32>();
        let (nonce, sealed) = seal(&key, "LR-000000000001", b"zip bytes").unwrap();
        assert_eq!(open(&key, "LR-000000000001", &nonce, &sealed).unwrap(), b"zip bytes");
        assert!(open(&key, "LR-000000000002", &nonce, &sealed).is_err());
        assert!(open(&ids::random::<32>(), "LR-000000000001", &nonce, &sealed).is_err());
    }

    #[test]
    fn ids_and_headers() {
        let id = new_id();
        assert!(id_ok(&id), "{id}");
        assert!(!id_ok("LR-../../etc/pa") && !id_ok("LR-abc"));
        let mut h = HeaderMap::new();
        h.insert("x-card", HeaderValue::from_static("  NVIDIA GeForce RTX 4080 SUPER, and a very long tail that goes on and on and on and on and on and on and on  "));
        h.insert("x-exit-code", HeaderValue::from_bytes(b"0xC0000005\xff\xfe").unwrap());
        assert_eq!(header_text(&h, "x-card", 96).len(), 96);
        assert!(header_text(&h, "x-card", 96).starts_with("NVIDIA GeForce RTX 4080 SUPER"));
        assert_eq!(header_text(&h, "x-exit-code", 16), "0xC0000005");
        assert_eq!(header_text(&h, "x-report-number", 16), "");
    }
}
