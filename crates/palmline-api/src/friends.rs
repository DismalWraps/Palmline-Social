// SPDX-License-Identifier: GPL-3.0-or-later
//! Friends, blocks and reports (design §3.2, §4.3, §9.2, §9.3).
//!
//! - **Requests** go to a player id (`P-XXXX-XXXX`) or an exact name (only
//!   for players who let search find them). Refused when the target takes
//!   no requests (privacy `friend_requests: nobody`), over the limits (250
//!   friends, 100 pending requests, 30 a day), or across a block; a
//!   request to someone who asked first makes the two friends at once.
//!   Requests expire after 30 days.
//! - **Blocks** are silent: the other side sees "not available", never
//!   "blocked". A block ends the friendship and every pending request and
//!   invite between the two, hides presence and sessions both ways,
//!   refuses invites and tickets both ways, and leaves the blocked
//!   player's crew messages out for the blocker.
//! - **Reports** take their snapshot on the server (the name, the message,
//!   the crew); the client sends only what it reports and why. They wait
//!   in the moderation queue for a person (`palmline-admin reports …`).
//! - A suspended account keeps its login and its lists, but makes no new
//!   requests, invites, crew steps or messages ([`social_ok`]).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};

use crate::auth::{card, refuse_full_ban};
use crate::error::{ApiError, ApiResult, Body};
use crate::limits::{per_day, per_min};
use crate::profile::{Audience, Privacy, blocked_either, friends};
use crate::{AppState, Auth, ids, names, presence};

/// Friends a player may have.
pub const MAX_FRIENDS: i64 = 250;
/// Pending outgoing requests a player may have.
pub const MAX_PENDING: i64 = 100;
/// The reasons a report may give.
pub const REPORT_REASONS: &[&str] = &["cheating", "harassment", "hate", "sexual", "spam", "name", "impersonation", "other"];

/// Refuses accounts that may not act socially: suspended, deleting, fully banned.
pub async fn social_ok(conn: &mut PgConnection, account: i64) -> ApiResult<()> {
    let r = sqlx::query("SELECT status, suspended_until FROM accounts WHERE id = $1").bind(account).fetch_optional(&mut *conn).await?.ok_or_else(ApiError::unauthorized)?;
    let status: String = r.get("status");
    if status == "suspended" && r.get::<Option<DateTime<Utc>>, _>("suspended_until").is_none_or(|u| u > Utc::now()) {
        return Err(ApiError::forbidden("suspended", "the account is suspended: friends, invites, crews and chat are paused"));
    }
    if status != "active" && status != "suspended" {
        return Err(ApiError::forbidden("account_inactive", "the account is not active"));
    }
    refuse_full_ban(conn, account).await
}

/// The account a request names: a player id, or an exact name of a searchable player.
async fn find_player(conn: &mut PgConnection, text: &str) -> ApiResult<Option<i64>> {
    if let Some(public) = ids::parse_public_id(text) {
        return Ok(sqlx::query_scalar("SELECT id FROM accounts WHERE public_id = $1 AND status IN ('active', 'suspended')").bind(public).fetch_optional(conn).await?);
    }
    let key = names::skeleton(text.trim());
    if key.len() < 2 {
        return Ok(None);
    }
    Ok(sqlx::query_scalar(
        "SELECT id FROM accounts WHERE name_key = $1 AND status IN ('active', 'suspended') AND coalesce((privacy ->> 'searchable')::boolean, true)",
    )
    .bind(key)
    .fetch_optional(conn)
    .await?)
}

async fn count_friends(conn: &mut PgConnection, account: i64) -> ApiResult<i64> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM friendships WHERE a = $1 OR b = $1").bind(account).fetch_one(conn).await?)
}

/// `GET /friends`: friends with presence, incoming and outgoing requests.
pub async fn list(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    let rows: Vec<(i64, DateTime<Utc>)> = sqlx::query_as("SELECT CASE WHEN a = $1 THEN b ELSE a END, since FROM friendships WHERE a = $1 OR b = $1").bind(auth.account).fetch_all(&mut *conn).await?;
    let mut list = Vec::new();
    for (f, since) in rows {
        let mut c = card(&mut conn, f).await?;
        c["since"] = json!(since);
        c["presence"] = presence::view(&s, &mut conn, auth.account, f).await?;
        list.push(c);
    }
    list.sort_by_key(|c| c["name"].as_str().unwrap_or("").to_lowercase());
    let mut incoming = Vec::new();
    for (id, from, at) in sqlx::query_as::<_, (i64, i64, DateTime<Utc>)>(
        "SELECT id, from_id, created_at FROM friend_requests WHERE to_id = $1 AND created_at > now() - interval '30 days' ORDER BY created_at DESC",
    )
    .bind(auth.account)
    .fetch_all(&mut *conn)
    .await?
    {
        incoming.push(json!({ "id": id.to_string(), "from": card(&mut conn, from).await?, "created_at": at }));
    }
    let mut outgoing = Vec::new();
    for (id, to, at) in sqlx::query_as::<_, (i64, i64, DateTime<Utc>)>(
        "SELECT id, to_id, created_at FROM friend_requests WHERE from_id = $1 AND created_at > now() - interval '30 days' ORDER BY created_at DESC",
    )
    .bind(auth.account)
    .fetch_all(&mut *conn)
    .await?
    {
        outgoing.push(json!({ "id": id.to_string(), "to": card(&mut conn, to).await?, "created_at": at }));
    }
    Ok(Json(json!({ "friends": list, "incoming": incoming, "outgoing": outgoing })))
}

/// Makes two accounts friends and removes their requests (inside a transaction).
async fn befriend(conn: &mut PgConnection, a: i64, b: i64) -> ApiResult<()> {
    if count_friends(conn, a).await? >= MAX_FRIENDS || count_friends(conn, b).await? >= MAX_FRIENDS {
        return Err(ApiError::conflict("friend_limit", format!("a player may have at most {MAX_FRIENDS} friends")));
    }
    sqlx::query("INSERT INTO friendships (a, b) VALUES (least($1, $2::bigint), greatest($1, $2::bigint)) ON CONFLICT DO NOTHING").bind(a).bind(b).execute(&mut *conn).await?;
    sqlx::query("DELETE FROM friend_requests WHERE (from_id = $1 AND to_id = $2) OR (from_id = $2 AND to_id = $1)").bind(a).bind(b).execute(&mut *conn).await?;
    Ok(())
}

/// After two accounts became friends: tell both, show each other's presence.
async fn befriended(s: &AppState, a: i64, b: i64) -> ApiResult<()> {
    let mut conn = s.pool.acquire().await?;
    for (me, other) in [(a, b), (b, a)] {
        let mut c = card(&mut conn, other).await?;
        c["presence"] = presence::view(s, &mut conn, me, other).await?;
        s.streams.push(me, "friend_added", c);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestIn {
    pub to: String,
}

/// `POST /friends/requests { to }`
pub async fn request(State(s): State<AppState>, auth: Auth, Body(b): Body<RequestIn>) -> ApiResult<(StatusCode, Json<Value>)> {
    s.limits.check(&format!("friend-req:{}", auth.account), per_day(30))?;
    let not_available = || ApiError::not_found("this player is not available");
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let target = find_player(&mut tx, &b.to).await?.ok_or_else(not_available)?;
    if target == auth.account {
        return Err(ApiError::bad("bad_request", "you cannot befriend yourself"));
    }
    if blocked_either(&mut tx, auth.account, target).await? {
        return Err(not_available());
    }
    if friends(&mut tx, auth.account, target).await? {
        return Err(ApiError::conflict("already_friends", "you are friends already"));
    }
    let theirs: Option<i64> = sqlx::query_scalar("SELECT id FROM friend_requests WHERE from_id = $1 AND to_id = $2").bind(target).bind(auth.account).fetch_optional(&mut *tx).await?;
    if theirs.is_some() {
        befriend(&mut tx, auth.account, target).await?;
        let friend = card(&mut tx, target).await?;
        tx.commit().await?;
        befriended(&s, auth.account, target).await?;
        return Ok((StatusCode::OK, Json(json!({ "state": "friends", "friend": friend }))));
    }
    let privacy: Value = sqlx::query_scalar("SELECT privacy FROM accounts WHERE id = $1").bind(target).fetch_one(&mut *tx).await?;
    if Privacy::from_db(&privacy).friend_requests == Audience::Nobody {
        return Err(ApiError::forbidden("not_accepting_requests", "this player takes no friend requests"));
    }
    if count_friends(&mut tx, auth.account).await? >= MAX_FRIENDS {
        return Err(ApiError::conflict("friend_limit", format!("you have {MAX_FRIENDS} friends, the most there may be")));
    }
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM friend_requests WHERE from_id = $1").bind(auth.account).fetch_one(&mut *tx).await?;
    if pending >= MAX_PENDING {
        return Err(ApiError::conflict("too_many_requests", format!("you have {MAX_PENDING} open requests; wait for answers or withdraw some")));
    }
    let id: Option<i64> = sqlx::query_scalar("INSERT INTO friend_requests (from_id, to_id) VALUES ($1, $2) ON CONFLICT (from_id, to_id) DO NOTHING RETURNING id")
        .bind(auth.account)
        .bind(target)
        .fetch_optional(&mut *tx)
        .await?;
    let id = id.ok_or_else(|| ApiError::conflict("request_sent", "you asked this player already"))?;
    let from = card(&mut tx, auth.account).await?;
    let to = card(&mut tx, target).await?;
    tx.commit().await?;
    s.streams.push(target, "friend_request", json!({ "id": id.to_string(), "from": from }));
    Ok((StatusCode::CREATED, Json(json!({ "state": "request_sent", "id": id.to_string(), "to": to }))))
}

fn request_id(text: &str) -> ApiResult<i64> {
    text.parse::<i64>().ok().filter(|v| *v > 0).ok_or_else(|| ApiError::not_found("no such request"))
}

/// `POST /friends/requests/{id}/accept`
pub async fn accept(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let id = request_id(&id)?;
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let from: i64 = sqlx::query_scalar("SELECT from_id FROM friend_requests WHERE id = $1 AND to_id = $2 FOR UPDATE")
        .bind(id)
        .bind(auth.account)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("no such request"))?;
    befriend(&mut tx, auth.account, from).await?;
    let c = card(&mut tx, from).await?;
    tx.commit().await?;
    befriended(&s, auth.account, from).await?;
    Ok(Json(json!({ "state": "friends", "friend": c })))
}

/// `POST /friends/requests/{id}/decline` (silent: the sender is not told).
pub async fn decline(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let id = request_id(&id)?;
    let r = sqlx::query("DELETE FROM friend_requests WHERE id = $1 AND to_id = $2").bind(id).bind(auth.account).execute(&s.pool).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::not_found("no such request"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /friends/requests/{id}`: withdraws an own request.
pub async fn withdraw(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let id = request_id(&id)?;
    let r = sqlx::query("DELETE FROM friend_requests WHERE id = $1 AND from_id = $2").bind(id).bind(auth.account).execute(&s.pool).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::not_found("no such request"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Ends a friendship; whether there was one. Tells both and hides presence.
async fn unfriend(s: &AppState, a: i64, b: i64) -> ApiResult<bool> {
    let mut conn = s.pool.acquire().await?;
    let r = sqlx::query("DELETE FROM friendships WHERE a = least($1, $2::bigint) AND b = greatest($1, $2::bigint)").bind(a).bind(b).execute(&mut *conn).await?;
    if r.rows_affected() == 0 {
        return Ok(false);
    }
    for (me, other) in [(a, b), (b, a)] {
        let c = card(&mut conn, other).await?;
        s.streams.push(me, "friend_removed", c);
        if !presence::may_see(&mut conn, me, other).await? {
            presence::hide(s, &mut conn, me, other).await?;
        }
    }
    Ok(true)
}

/// `DELETE /friends/{public_id}`
pub async fn remove(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let public = ids::parse_public_id(&id).ok_or_else(|| ApiError::not_found("no such friend"))?;
    let other: i64 = sqlx::query_scalar("SELECT id FROM accounts WHERE public_id = $1").bind(public).fetch_optional(&s.pool).await?.ok_or_else(|| ApiError::not_found("no such friend"))?;
    if !unfriend(&s, auth.account, other).await? {
        return Err(ApiError::not_found("no such friend"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /blocks`
pub async fn blocks(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    let rows: Vec<(i64, DateTime<Utc>)> = sqlx::query_as("SELECT blocked_id, created_at FROM blocks WHERE blocker_id = $1 ORDER BY created_at DESC").bind(auth.account).fetch_all(&mut *conn).await?;
    let mut out = Vec::new();
    for (b, at) in rows {
        let mut c = card(&mut conn, b).await?;
        c["since"] = json!(at);
        out.push(c);
    }
    Ok(Json(json!({ "blocks": out })))
}

/// `PUT /blocks/{public_id}`
pub async fn block(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    s.limits.check(&format!("block:{}", auth.account), per_min(30))?;
    let public = ids::parse_public_id(&id).ok_or_else(|| ApiError::not_found("no such player"))?;
    let other: i64 = sqlx::query_scalar("SELECT id FROM accounts WHERE public_id = $1").bind(public).fetch_optional(&s.pool).await?.ok_or_else(|| ApiError::not_found("no such player"))?;
    if other == auth.account {
        return Err(ApiError::bad("bad_request", "you cannot block yourself"));
    }
    let mut tx = s.pool.begin().await?;
    sqlx::query("INSERT INTO blocks (blocker_id, blocked_id) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(auth.account).bind(other).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM friend_requests WHERE (from_id = $1 AND to_id = $2) OR (from_id = $2 AND to_id = $1)").bind(auth.account).bind(other).execute(&mut *tx).await?;
    sqlx::query("DELETE FROM crew_invites WHERE (by_id = $1 AND to_id = $2) OR (by_id = $2 AND to_id = $1)").bind(auth.account).bind(other).execute(&mut *tx).await?;
    let gone: Vec<(i64, i64)> = sqlx::query_as(
        "UPDATE invites SET state = 'revoked' WHERE state IN ('open', 'accepted') AND ((from_id = $1 AND to_id = $2) OR (from_id = $2 AND to_id = $1)) RETURNING id, to_id",
    )
    .bind(auth.account)
    .bind(other)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    for (i, to) in gone {
        s.streams.push(to, "invite_gone", json!({ "id": i.to_string(), "why": "withdrawn" }));
    }
    unfriend(&s, auth.account, other).await?;
    let mut conn = s.pool.acquire().await?;
    presence::hide(&s, &mut conn, auth.account, other).await?;
    presence::hide(&s, &mut conn, other, auth.account).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /blocks/{public_id}`
pub async fn unblock(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let public = ids::parse_public_id(&id).ok_or_else(|| ApiError::not_found("no such block"))?;
    let r = sqlx::query("DELETE FROM blocks WHERE blocker_id = $1 AND blocked_id = (SELECT id FROM accounts WHERE public_id = $2)").bind(auth.account).bind(public).execute(&s.pool).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::not_found("no such block"));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportIn {
    /// The reported player (optional for a crew report: then its leader).
    #[serde(default)]
    pub target: Option<String>,
    pub context: String,
    #[serde(default)]
    pub crew_message_id: Option<String>,
    #[serde(default)]
    pub crew: Option<String>,
    #[serde(default)]
    pub session: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// `POST /reports`: the server takes the snapshot itself.
pub async fn report(State(s): State<AppState>, auth: Auth, Body(b): Body<ReportIn>) -> ApiResult<(StatusCode, Json<Value>)> {
    s.limits.check(&format!("report:{}", auth.account), per_day(20))?;
    if !REPORT_REASONS.contains(&b.reason.as_str()) {
        return Err(ApiError::bad("bad_reason", format!("reason must be one of {}", REPORT_REASONS.join(", "))));
    }
    let note: String = b.note.as_deref().unwrap_or("").chars().filter(|c| !c.is_control() || *c == '\n').collect();
    if note.chars().count() > 500 {
        return Err(ApiError::bad("note_too_long", "the note may have at most 500 characters"));
    }
    let mut conn = s.pool.acquire().await?;
    let named = match &b.target {
        Some(t) => {
            let p = ids::parse_public_id(t).ok_or_else(|| ApiError::not_found("no such player"))?;
            Some(sqlx::query_scalar::<_, i64>("SELECT id FROM accounts WHERE public_id = $1").bind(p).fetch_optional(&mut *conn).await?.ok_or_else(|| ApiError::not_found("no such player"))?)
        }
        None => None,
    };
    let (target, snapshot, crew_message, crew, session): (i64, String, Option<i64>, Option<i64>, Option<i64>) = match b.context.as_str() {
        "profile" => {
            let t = named.ok_or_else(|| ApiError::bad("bad_request", "a profile report needs the target"))?;
            let name: String = sqlx::query_scalar("SELECT display_name FROM accounts WHERE id = $1").bind(t).fetch_one(&mut *conn).await?;
            (t, format!("name: {name}"), None, None, None)
        }
        "crew_chat" => {
            let mid: i64 = b.crew_message_id.as_deref().and_then(|m| m.parse().ok()).ok_or_else(|| ApiError::bad("bad_request", "a chat report needs crew_message_id"))?;
            let r = sqlx::query(
                "SELECT m.crew_id, m.author_id, m.body, a.display_name FROM crew_messages m JOIN accounts a ON a.id = m.author_id
                 WHERE m.id = $1 AND EXISTS (SELECT 1 FROM crew_members x WHERE x.crew_id = m.crew_id AND x.account_id = $2)",
            )
            .bind(mid)
            .bind(auth.account)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| ApiError::not_found("no such message"))?;
            let author: i64 = r.get("author_id");
            if named.is_some_and(|n| n != author) {
                return Err(ApiError::bad("bad_request", "the target is not the message's author"));
            }
            let body = r.get::<Option<String>, _>("body").unwrap_or_else(|| "[deleted]".into());
            (author, format!("{}: {body}", r.get::<String, _>("display_name")), Some(mid), Some(r.get("crew_id")), None)
        }
        "crew" => {
            let cid = b.crew.as_deref().and_then(crate::crews::parse_crew_id).ok_or_else(|| ApiError::bad("bad_request", "a crew report needs the crew"))?;
            let r = sqlx::query("SELECT id, name, tag, motto, emblem FROM crews WHERE public_id = $1").bind(cid).fetch_optional(&mut *conn).await?.ok_or_else(|| ApiError::not_found("no such crew"))?;
            let crew_row: i64 = r.get("id");
            let leader: Option<i64> = sqlx::query_scalar("SELECT account_id FROM crew_members WHERE crew_id = $1 AND role = 'leader'").bind(crew_row).fetch_optional(&mut *conn).await?;
            let t = named.or(leader).ok_or_else(|| ApiError::not_found("no such crew"))?;
            let snap = format!("crew {} [{}], motto: {}, emblem: {}", r.get::<String, _>("name"), r.get::<String, _>("tag"), r.get::<String, _>("motto"), r.get::<Value, _>("emblem"));
            (t, snap, None, Some(crew_row), None)
        }
        "session" => {
            let t = named.ok_or_else(|| ApiError::bad("bad_request", "a session report needs the target"))?;
            let sid: i64 = b.session.as_deref().and_then(|v| v.parse().ok()).ok_or_else(|| ApiError::bad("bad_request", "a session report needs the session"))?;
            // Only someone who was in the session (or hosted it) reports from it.
            let r = sqlx::query(
                "SELECT s.name FROM sessions s WHERE s.id = $1 AND (s.host_id = $2 OR EXISTS (SELECT 1 FROM session_members m WHERE m.session_id = s.id AND m.account_id = $2)
                   OR EXISTS (SELECT 1 FROM session_seats t WHERE t.session_id = s.id AND t.account_id = $2))",
            )
            .bind(sid)
            .bind(auth.account)
            .fetch_optional(&mut *conn)
            .await?
            .ok_or_else(|| ApiError::not_found("no such session"))?;
            let name: String = sqlx::query_scalar("SELECT display_name FROM accounts WHERE id = $1").bind(t).fetch_one(&mut *conn).await?;
            (t, format!("session {}: player {name}", r.get::<String, _>("name")), None, None, Some(sid))
        }
        _ => return Err(ApiError::bad("bad_context", "context must be profile, crew_chat, crew or session")),
    };
    if target == auth.account {
        return Err(ApiError::bad("bad_request", "you cannot report yourself"));
    }
    let snapshot: String = snapshot.chars().take(1000).collect();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO reports (reporter_id, target_id, context, crew_message_id, crew_id, session_id, snapshot, reason, note) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
    )
    .bind(auth.account)
    .bind(target)
    .bind(&b.context)
    .bind(crew_message)
    .bind(crew)
    .bind(session)
    .bind(&snapshot)
    .bind(&b.reason)
    .bind(&note)
    .fetch_one(&mut *conn)
    .await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id.to_string(), "status": "open" }))))
}
