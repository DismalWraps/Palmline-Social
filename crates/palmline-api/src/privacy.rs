// SPDX-License-Identifier: GPL-3.0-or-later
//! Export, deletion and retention (design §9.5).
//!
//! - `GET /me/export`: one JSON document with every row about the account,
//!   from every table that holds a player's data (also those of later
//!   phases: friends, crews, sync, achievements, anti-cheat). Secrets
//!   (password and code hashes, token hashes) are left out; others'
//!   private data too. A test checks that every column pointing at an
//!   account is covered here or listed in [`NOT_EXPORTED`] with a reason.
//! - `DELETE /me`: the account goes into `deleting` for 14 days; every
//!   device is signed out and its seats in running sessions end. Signing
//!   in again during the grace period cancels it. Then a job deletes the
//!   account and, through the schema's cascades, every row of it; reports
//!   *about* the player stay pseudonymised (no account) for abuse handling.
//! - Retention jobs: crew chat 90 days, ended sessions 30 days, security
//!   events 90 days, violations 90 days, and the other limits below.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use palmline_social_proto::internal::ApiToHub;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::PgConnection;

use crate::auth::{reauthenticate, revoke_devices, security_event};
use crate::error::ApiResult;
use crate::limits::per_hour;
use crate::{AppState, Auth, ids};

/// Days between a deletion request and the deletion.
pub const DELETE_GRACE_DAYS: i64 = 14;

/// One part of the export: its name, the (table, column) pairs it covers,
/// and the query (`$1` is the account's row id).
pub type ExportPart = (&'static str, &'static [(&'static str, &'static str)], &'static str);

/// A stored save version: id, profile, slot, nonce, sealed bytes.
type SaveBlob = (i64, String, String, Option<Vec<u8>>, Vec<u8>);

/// The parts of the export.
pub const EXPORT: &[ExportPart] = &[
    (
        "account",
        &[("accounts", "id")],
        "SELECT public_id, display_name, name_changed_at, created_at, status, suspended_until, delete_after, level, xp, avatar, discord_avatar, privacy, active_crew_id,
                chat_muted_until, sync_settings, sync_saves, sync_achievements FROM accounts WHERE id = $1",
    ),
    ("password_login", &[("password_logins", "account_id")], "SELECT login_key AS login_id, changed_at, failed_count, failed_since, locked_until FROM password_logins WHERE account_id = $1"),
    ("discord_login", &[("discord_logins", "account_id")], "SELECT discord_id, linked_at FROM discord_logins WHERE account_id = $1"),
    ("recovery_codes", &[("recovery_codes", "account_id")], "SELECT idx, created_at, used_at FROM recovery_codes WHERE account_id = $1 ORDER BY idx"),
    ("pending_signup", &[("pending_signups", "account_id")], "SELECT confirm_index, device_label, expires_at FROM pending_signups WHERE account_id = $1"),
    ("email", &[("emails", "account_id")], "SELECT address, verified_at, added_at FROM emails WHERE account_id = $1"),
    ("devices", &[("devices", "account_id")], "SELECT id, label, method, signed_in_at, last_used_at, expires_at, revoked_at FROM devices WHERE account_id = $1 ORDER BY id"),
    (
        "refresh_tokens",
        &[],
        "SELECT t.device_id, t.created_at, t.expires_at, t.replaced_at FROM refresh_tokens t JOIN devices d ON d.id = t.device_id WHERE d.account_id = $1 ORDER BY t.id",
    ),
    (
        "pending_logins",
        &[("pending_logins", "account_id"), ("pending_logins", "link_account_id")],
        "SELECT id, state, device_label, created_at, expires_at FROM pending_logins WHERE account_id = $1 OR link_account_id = $1",
    ),
    ("security_events", &[("security_events", "account_id")], "SELECT kind, at, detail FROM security_events WHERE account_id = $1 ORDER BY at"),
    (
        "friends",
        &[("friendships", "a"), ("friendships", "b")],
        "SELECT o.public_id AS friend, f.since FROM friendships f JOIN accounts o ON o.id = CASE WHEN f.a = $1 THEN f.b ELSE f.a END WHERE f.a = $1 OR f.b = $1",
    ),
    (
        "friend_requests",
        &[("friend_requests", "from_id"), ("friend_requests", "to_id")],
        "SELECT (r.from_id = $1) AS sent, o.public_id AS other, r.created_at FROM friend_requests r JOIN accounts o ON o.id = CASE WHEN r.from_id = $1 THEN r.to_id ELSE r.from_id END WHERE r.from_id = $1 OR r.to_id = $1",
    ),
    ("blocks", &[("blocks", "blocker_id")], "SELECT o.public_id AS blocked, b.created_at FROM blocks b JOIN accounts o ON o.id = b.blocked_id WHERE b.blocker_id = $1"),
    ("crews_created", &[("crews", "created_by")], "SELECT public_id, name, tag, created_at FROM crews WHERE created_by = $1"),
    ("crew_memberships", &[("crew_members", "account_id")], "SELECT c.public_id AS crew, c.name, c.tag, m.role, m.joined_at, m.chat_muted_until FROM crew_members m JOIN crews c ON c.id = m.crew_id WHERE m.account_id = $1"),
    (
        "crew_invites",
        &[("crew_invites", "to_id"), ("crew_invites", "by_id")],
        "SELECT c.public_id AS crew, (i.to_id = $1) AS received, i.created_at, i.expires_at FROM crew_invites i JOIN crews c ON c.id = i.crew_id WHERE i.to_id = $1 OR i.by_id = $1",
    ),
    ("crew_messages", &[("crew_messages", "author_id")], "SELECT c.public_id AS crew, m.body, m.created_at, m.deleted_at FROM crew_messages m JOIN crews c ON c.id = m.crew_id WHERE m.author_id = $1 ORDER BY m.created_at"),
    (
        "reports_made",
        &[("reports", "reporter_id")],
        "SELECT o.public_id AS target, r.context, r.reason, r.note, r.created_at, r.status, r.handled_at FROM reports r LEFT JOIN accounts o ON o.id = r.target_id WHERE r.reporter_id = $1",
    ),
    ("moderation", &[("moderation_actions", "target_id")], "SELECT kind, reason, until, at FROM moderation_actions WHERE target_id = $1 ORDER BY at"),
    (
        "sessions_hosted",
        &[("sessions", "host_id")],
        "SELECT id::text AS session, name, lobby_type, state, created_at, live_at, ended_at FROM sessions WHERE host_id = $1 ORDER BY created_at",
    ),
    ("session_seats", &[("session_seats", "account_id")], "SELECT session_id::text AS session, peer, issued_at, bound, freed_at FROM session_seats WHERE account_id = $1"),
    (
        "session_members",
        &[("session_members", "account_id")],
        "SELECT session_id::text AS session, peer, joined_at, in_game_at, left_at, why FROM session_members WHERE account_id = $1 ORDER BY joined_at",
    ),
    ("session_bans", &[("session_bans", "account_id")], "SELECT session_id::text AS session FROM session_bans WHERE account_id = $1"),
    (
        "invites",
        &[("invites", "from_id"), ("invites", "to_id")],
        "SELECT session_id::text AS session, (from_id = $1) AS sent, created_at, expires_at, state FROM invites WHERE from_id = $1 OR to_id = $1",
    ),
    ("play_time", &[("play_time", "account_id")], "SELECT day, mp_seconds FROM play_time WHERE account_id = $1 ORDER BY day"),
    ("mp_stats", &[("mp_stats", "account_id")], "SELECT sessions_joined, sessions_hosted, distance_m, kills FROM mp_stats WHERE account_id = $1"),
    ("violations", &[("violations", "account_id")], "SELECT session_id::text AS session, kind, weight, detail, at FROM violations WHERE account_id = $1 ORDER BY at"),
    ("attest_results", &[("attest_results", "account_id")], "SELECT session_id::text AS session, at, result, findings FROM attest_results WHERE account_id = $1 ORDER BY at"),
    ("device_hashes", &[("device_hashes", "account_id")], "SELECT s1, s2, s3, s4, s5, seen_at FROM device_hashes WHERE account_id = $1 ORDER BY seen_at"),
    ("bans", &[("bans", "account_id")], "SELECT id, kind, reason, until, source, state, created_at FROM bans WHERE account_id = $1 ORDER BY created_at"),
    (
        "appeals",
        &[],
        "SELECT a.ban_id, a.text, a.created_at, a.state, a.answer, a.answered_at FROM appeals a JOIN bans b ON b.id = a.ban_id WHERE b.account_id = $1",
    ),
    ("settings", &[("settings_kv", "account_id")], "SELECT scope, key, value, changed_at, device FROM settings_kv WHERE account_id = $1 ORDER BY scope, key"),
    ("settings_history", &[("settings_history", "account_id")], "SELECT scope, key, value, changed_at, device FROM settings_history WHERE account_id = $1 ORDER BY id"),
    (
        "saves",
        &[("save_versions", "account_id")],
        "SELECT id::text AS version, profile, slot, blake3, size_bytes, title, saved_at, progress, autosave, client_encrypted, device, uploaded_at FROM save_versions WHERE account_id = $1 ORDER BY id",
    ),
    ("story_achievements", &[("story_achievements", "account_id")], "SELECT id, percent, unlocked_at, source FROM story_achievements WHERE account_id = $1 ORDER BY id"),
    ("mp_achievements", &[("mp_achievements", "account_id")], "SELECT id, progress, unlocked_at FROM mp_achievements WHERE account_id = $1 ORDER BY id"),
];

/// Columns pointing at an account that the export leaves out, and why.
pub const NOT_EXPORTED: &[(&str, &str, &str)] = &[
    ("reports", "target_id", "reports about a player are other players' reports; kept pseudonymised for abuse handling"),
    ("blocks", "blocked_id", "who blocked a player is the blocker's private data"),
    ("crew_messages", "deleted_by", "moderation metadata of the crew"),
];

/// The whole export of an account.
pub async fn export_account(conn: &mut PgConnection, account: i64) -> sqlx::Result<Value> {
    let mut out = Map::new();
    out.insert("format".into(), json!("palmline-social-export-1"));
    out.insert("exported_at".into(), json!(chrono::Utc::now()));
    for (name, _, sql) in EXPORT {
        let v: Value = sqlx::query_scalar(&format!("SELECT coalesce(jsonb_agg(to_jsonb(x)), '[]'::jsonb) FROM ({sql}) x")).bind(account).fetch_one(&mut *conn).await?;
        out.insert((*name).to_owned(), v);
    }
    // Public ids in the readable form.
    if let Some(Value::Array(a)) = out.get_mut("account")
        && let Some(Value::Object(o)) = a.first_mut()
        && let Some(id) = o.get("public_id").and_then(Value::as_i64)
    {
        o.insert("public_id".into(), json!(ids::public_id_text(id)));
    }
    Ok(Value::Object(out))
}

/// `GET /me/export`
pub async fn export(State(s): State<AppState>, auth: Auth) -> ApiResult<Response> {
    s.limits.check(&format!("export:{}", auth.account), per_hour(5))?;
    let mut conn = s.pool.acquire().await?;
    let mut v = export_account(&mut conn, auth.account).await?;
    // The cloud saves themselves, decrypted (as the launcher uploaded them).
    let blobs: Vec<SaveBlob> =
        sqlx::query_as("SELECT id, profile, slot, nonce, blob FROM save_versions WHERE account_id = $1 ORDER BY id").bind(auth.account).fetch_all(&mut *conn).await?;
    if let Some(Value::Array(saves)) = v.get_mut("saves") {
        for (save, (_, profile, slot, nonce, blob)) in saves.iter_mut().zip(blobs) {
            let data = crate::sync::open(&s, auth.account, &profile, &slot, nonce.as_deref(), &blob)?;
            save["data_base64url"] = json!(palmline_social_proto::base64url(&data));
        }
    }
    let mut r = Json(v).into_response();
    r.headers_mut().insert(header::CONTENT_DISPOSITION, HeaderValue::from_static("attachment; filename=\"palmline-export.json\""));
    Ok(r)
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct DeleteIn {
    #[serde(default)]
    pub password: Option<String>,
}

/// `DELETE /me`: needs the password, or a Discord sign-in within 10 minutes.
pub async fn delete_me(State(s): State<AppState>, auth: Auth, body: axum::body::Bytes) -> ApiResult<(StatusCode, Json<Value>)> {
    let b: DeleteIn = if body.iter().all(u8::is_ascii_whitespace) { DeleteIn::default() } else { serde_json::from_slice(&body).map_err(|e| crate::error::ApiError::bad("bad_request", e.to_string()))? };
    let mut tx = s.pool.begin().await?;
    reauthenticate(&mut tx, &s, &auth, b.password.as_deref()).await?;
    let after: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "UPDATE accounts SET status = 'deleting', delete_after = now() + make_interval(days => $2) WHERE id = $1 RETURNING delete_after",
    )
    .bind(auth.account)
    .bind(DELETE_GRACE_DAYS as i32)
    .fetch_one(&mut *tx)
    .await?;
    revoke_devices(&mut tx, auth.account, None).await?;
    security_event(&mut tx, auth.account, "delete_requested", json!({ "delete_after": after })).await?;
    let public: i64 = sqlx::query_scalar("SELECT public_id FROM accounts WHERE id = $1").bind(auth.account).fetch_one(&mut *tx).await?;
    let seated: Vec<i64> = sqlx::query_scalar("SELECT s.id FROM session_seats t JOIN sessions s ON s.id = t.session_id WHERE t.account_id = $1 AND s.state <> 'ended' AND t.freed_at IS NULL")
        .bind(auth.account)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    for sid in seated {
        s.hubs.broadcast(ApiToHub::Kick { session: sid as u64, account: public as u64 });
    }
    Ok((StatusCode::ACCEPTED, Json(json!({ "status": "deleting", "delete_after": after, "cancel": "sign in again before then to keep the account" }))))
}

/// Hands crews led by `account` to their longest-serving officer (else
/// member), or deletes crews left empty.
async fn hand_over_crews(conn: &mut PgConnection, account: i64) -> sqlx::Result<()> {
    let led: Vec<i64> = sqlx::query_scalar("SELECT crew_id FROM crew_members WHERE account_id = $1 AND role = 'leader'").bind(account).fetch_all(&mut *conn).await?;
    for crew in led {
        let heir: Option<i64> = sqlx::query_scalar(
            "SELECT account_id FROM crew_members WHERE crew_id = $1 AND account_id <> $2 ORDER BY (role = 'officer') DESC, joined_at LIMIT 1",
        )
        .bind(crew)
        .bind(account)
        .fetch_optional(&mut *conn)
        .await?;
        match heir {
            Some(h) => {
                sqlx::query("UPDATE crew_members SET role = 'leader' WHERE crew_id = $1 AND account_id = $2").bind(crew).bind(h).execute(&mut *conn).await?;
            }
            None => {
                sqlx::query("DELETE FROM crews WHERE id = $1").bind(crew).execute(&mut *conn).await?;
            }
        }
    }
    sqlx::query("UPDATE crews c SET member_count = (SELECT count(*) FROM crew_members m WHERE m.crew_id = c.id) - 1 WHERE id IN (SELECT crew_id FROM crew_members WHERE account_id = $1)")
        .bind(account)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Deletes the accounts whose grace period is over. Returns how many.
pub async fn purge_deleted(conn: &mut PgConnection) -> sqlx::Result<u64> {
    let due: Vec<i64> = sqlx::query_scalar("SELECT id FROM accounts WHERE status = 'deleting' AND delete_after <= now()").fetch_all(&mut *conn).await?;
    for id in &due {
        hand_over_crews(conn, *id).await?;
        sqlx::query("DELETE FROM accounts WHERE id = $1 AND status = 'deleting'").bind(id).execute(&mut *conn).await?;
    }
    Ok(due.len() as u64)
}

/// The retention rules: (name, statement).
pub const RETENTION: &[(&str, &str)] = &[
    ("crew_messages_90d", "DELETE FROM crew_messages WHERE created_at < now() - interval '90 days'"),
    ("crew_messages_deleted_body", "UPDATE crew_messages SET body = NULL WHERE deleted_at IS NOT NULL AND body IS NOT NULL"),
    ("sessions_ended_30d", "DELETE FROM sessions WHERE state = 'ended' AND ended_at < now() - interval '30 days'"),
    ("sessions_stale_open", "UPDATE sessions SET state = 'ended', ended_at = now(), end_reason = 'never started' WHERE state = 'open' AND created_at < now() - interval '1 day'"),
    ("session_members_30d", "DELETE FROM session_members WHERE left_at < now() - interval '30 days'"),
    ("security_events_90d", "DELETE FROM security_events WHERE at < now() - interval '90 days'"),
    ("violations_90d", "DELETE FROM violations WHERE at < now() - interval '90 days'"),
    ("attest_results_30d", "DELETE FROM attest_results WHERE at < now() - interval '30 days'"),
    ("device_hashes_30d", "DELETE FROM device_hashes WHERE seen_at < now() - interval '30 days'"),
    ("pending_logins_expired", "DELETE FROM pending_logins WHERE expires_at < now() - interval '1 hour'"),
    ("refresh_tokens_old", "DELETE FROM refresh_tokens WHERE expires_at < now() OR replaced_at < now() - interval '1 day'"),
    ("devices_ended_30d", "DELETE FROM devices WHERE (revoked_at < now() - interval '30 days') OR (expires_at < now() - interval '30 days')"),
    ("friend_requests_30d", "DELETE FROM friend_requests WHERE created_at < now() - interval '30 days'"),
    ("invites_expired", "DELETE FROM invites WHERE expires_at < now() - interval '1 day'"),
    ("crew_invites_expired", "DELETE FROM crew_invites WHERE expires_at < now() - interval '1 day'"),
    ("reports_handled_180d", "DELETE FROM reports WHERE status = 'closed' AND handled_at < now() - interval '180 days'"),
    ("reports_orphaned_180d", "DELETE FROM reports WHERE target_id IS NULL AND created_at < now() - interval '180 days'"),
    ("hub_cursors_30d", "DELETE FROM hub_cursors WHERE seen_at < now() - interval '30 days'"),
    ("suspensions_over", "UPDATE accounts SET status = 'active', suspended_until = NULL WHERE status = 'suspended' AND suspended_until < now()"),
    ("pending_signups_expired", "DELETE FROM accounts WHERE status = 'pending' AND id IN (SELECT account_id FROM pending_signups WHERE expires_at < now())"),
];

/// Runs the deletion and retention jobs once; how many rows each touched.
pub async fn run_jobs(conn: &mut PgConnection) -> sqlx::Result<Value> {
    let mut out = Map::new();
    out.insert("accounts_deleted".into(), json!(purge_deleted(conn).await?));
    for (name, sql) in RETENTION {
        let n = sqlx::query(sql).execute(&mut *conn).await?.rows_affected();
        out.insert((*name).to_owned(), json!(n));
    }
    Ok(Value::Object(out))
}

/// Runs the jobs every `JOBS_EVERY_SECS`.
pub async fn jobs_loop(s: AppState) {
    let mut every = tokio::time::interval(s.config.jobs_every);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        let result = match s.pool.acquire().await {
            Ok(mut c) => run_jobs(&mut c).await,
            Err(e) => Err(e),
        };
        match result {
            Ok(v) => tracing::info!("jobs: {v}"),
            Err(e) => tracing::warn!("jobs: {e}"),
        }
    }
}
