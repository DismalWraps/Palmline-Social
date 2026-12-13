// SPDX-License-Identifier: GPL-3.0-or-later
//! Sessions and their hub tickets.
//!
//! - `POST /sessions` opens a session and returns the **lead bundle**
//!   (seat 0): the text the launcher hands the game in `PALMLINE_MP_TICKET`.
//!   One open session per host.
//! - `POST /sessions/{id}/join` returns a **member bundle** for a free
//!   seat. The same account always gets the same seat back while it is
//!   held; a freed seat is handed out again after 10 seconds.
//! - Who may join ([`may_join`]): public lobbies anyone; friends lobbies
//!   the host's friends; crew lobbies the session crew's members; and any
//!   lobby whoever holds an invite to it (`POST /sessions/{id}/invite`,
//!   accepted with `POST /invites/{id}/accept`). Knowing a session's id is
//!   not enough. Never across a block (with the host or anyone seated),
//!   never with a session ban (a kick), never with another build.
//! - `GET /sessions/joinable` lists the sessions of friends and crews and
//!   those the player is invited to; no address, ever.
//! - Invites need the invitee's consent by privacy (`invites`: friends or
//!   nobody); a block refuses them silently ("not available"). They expire
//!   after 15 minutes unless accepted; an accepted invite holds for the
//!   session's life.
//! - The lobby type is signed into each ticket; only public sessions have
//!   `rewards` and only they count for anything global.
//!
//! The hub learns everything it needs from the signed ticket; the API
//! learns what happened from the hub's events ([`crate::hubs`]).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use palmline_social_proto::internal::ApiToHub;
use palmline_social_proto::mint::{DEFAULT_LIFETIME_SECS, Seat};
use palmline_social_proto::{HubRole, LobbyType, MAX_HUB_PLAYERS};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};

use crate::auth::{active_ban, banned_error, card};
use crate::error::{ApiError, ApiResult, Body};
use crate::friends::social_ok;
use crate::limits::{per_day, per_hour, per_min};
use crate::profile::{Audience, Privacy, avatar_code, blocked_either, friends};
use crate::{AppState, Auth, ids, now_unix};

/// A freed seat waits this long before it is handed out again.
pub const SEAT_REUSE_SECS: i64 = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateIn {
    pub name: String,
    pub lobby: String,
    #[serde(default = "sixteen")]
    pub max_players: u8,
    #[serde(default)]
    pub mods_allowed: bool,
    pub palmline_version: String,
    pub protocol_version: u16,
    pub game_build: String,
}

fn sixteen() -> u8 {
    MAX_HUB_PLAYERS as u8
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinIn {
    pub palmline_version: String,
    pub protocol_version: u16,
    pub game_build: String,
}

fn session_id(text: &str) -> ApiResult<i64> {
    text.parse::<i64>().ok().filter(|v| *v > 0).ok_or_else(|| ApiError::not_found("no such session"))
}

fn check_build(palmline_version: &str, protocol: u16, game_build: &str) -> ApiResult<()> {
    if protocol < palmline_net::wire::PROTOCOL_VERSION {
        return Err(ApiError::bad("protocol_too_old", format!("this Palmline speaks protocol {protocol}; the server needs {} or newer: update Palmline", palmline_net::wire::PROTOCOL_VERSION)));
    }
    if palmline_version.is_empty() || palmline_version.len() > 32 || palmline_version.chars().any(char::is_control) {
        return Err(ApiError::bad("bad_request", "palmline_version must be 1 to 32 characters"));
    }
    if game_build.len() != 16 || !game_build.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::bad("bad_request", "game_build must be 16 hex digits (the start of the game's BLAKE3)"));
    }
    Ok(())
}

/// Refuses accounts that may not get tickets: suspended, deleting, banned.
async fn may_play(conn: &mut PgConnection, account: i64, lobby: LobbyType) -> ApiResult<()> {
    let r = sqlx::query("SELECT status, suspended_until FROM accounts WHERE id = $1").bind(account).fetch_optional(&mut *conn).await?.ok_or_else(ApiError::unauthorized)?;
    let status: String = r.get("status");
    let suspended = status == "suspended" && r.get::<Option<DateTime<Utc>>, _>("suspended_until").is_none_or(|u| u > Utc::now());
    if suspended {
        return Err(ApiError::forbidden("suspended", "the account is suspended"));
    }
    if status != "active" && status != "suspended" {
        return Err(ApiError::forbidden("account_inactive", "the account is not active"));
    }
    let kinds: &[&str] = if lobby == LobbyType::Public { &["full", "public"] } else { &["full"] };
    if let Some((k, reason, until)) = active_ban(conn, account, kinds).await? {
        return Err(banned_error(&k, &reason, until));
    }
    Ok(())
}

/// What a seat's bundle needs of the account: (public id, name, avatar code, crew tag).
async fn seat_identity(conn: &mut PgConnection, account: i64) -> ApiResult<(i64, String, u16, String)> {
    let r = sqlx::query("SELECT a.public_id, a.display_name, a.avatar, c.tag FROM accounts a LEFT JOIN crews c ON c.id = a.active_crew_id WHERE a.id = $1")
        .bind(account)
        .fetch_one(conn)
        .await?;
    Ok((r.get("public_id"), r.get("display_name"), avatar_code(&r.get::<String, _>("avatar")), r.get::<Option<String>, _>("tag").unwrap_or_default()))
}

/// The session side of a seat's ticket.
struct SessionSeat {
    role: HubRole,
    lobby: LobbyType,
    mods: bool,
    max: u8,
    session: i64,
    peer: u16,
}

fn mint(s: &AppState, at: SessionSeat, who: &(i64, String, u16, String)) -> ApiResult<String> {
    let seat = Seat {
        mods_allowed: at.mods,
        max_players: at.max,
        crew_tag: who.3.clone(),
        avatar: who.2,
        lifetime_secs: DEFAULT_LIFETIME_SECS,
        ..Seat::new(at.role, at.lobby, at.session as u64, at.peer, who.0 as u64, &who.1)
    };
    let bundle = s.config.issuer.bundle(&seat, now_unix() as u64).map_err(ApiError::internal)?;
    Ok(bundle.to_text())
}

fn bundle_json(session: i64, lobby: LobbyType, peer: u16, bundle: String) -> Value {
    json!({
        "session_id": session.to_string(),
        "lobby": lobby.name(),
        "peer": peer,
        "bundle": bundle,
        "bundle_expires_in": DEFAULT_LIFETIME_SECS,
    })
}

/// Takes seat `peer` (or a free one) for `account`; holds the session row lock.
async fn take_seat(conn: &mut PgConnection, session: i64, account: i64, max: u8, lead: bool) -> ApiResult<u16> {
    let mine: Option<i16> = sqlx::query_scalar("SELECT peer FROM session_seats WHERE session_id = $1 AND account_id = $2").bind(session).bind(account).fetch_optional(&mut *conn).await?;
    let peer = match (mine, lead) {
        (_, true) => 0,
        (Some(p), false) => p as u16,
        (None, false) => {
            let held: Vec<i16> = sqlx::query_scalar(
                "SELECT peer FROM session_seats WHERE session_id = $1 AND (
                    (freed_at IS NULL AND (bound OR ticket_expires > now()))
                    OR freed_at > now() - make_interval(secs => $2))",
            )
            .bind(session)
            .bind(SEAT_REUSE_SECS as f64)
            .fetch_all(&mut *conn)
            .await?;
            (1..u16::from(max)).find(|p| !held.contains(&(*p as i16))).ok_or_else(|| ApiError::conflict("session_full", "the session is full"))?
        }
    };
    // A seat someone else held before is handed over.
    sqlx::query("DELETE FROM session_seats WHERE session_id = $1 AND peer = $2 AND account_id <> $3").bind(session).bind(peer as i16).bind(account).execute(&mut *conn).await?;
    sqlx::query(
        "INSERT INTO session_seats (session_id, peer, account_id, ticket_expires) VALUES ($1, $2, $3, now() + make_interval(secs => $4))
         ON CONFLICT (session_id, account_id) DO UPDATE SET peer = EXCLUDED.peer, issued_at = now(), ticket_expires = EXCLUDED.ticket_expires, freed_at = NULL",
    )
    .bind(session)
    .bind(peer as i16)
    .bind(account)
    .bind(DEFAULT_LIFETIME_SECS as f64)
    .execute(&mut *conn)
    .await?;
    Ok(peer)
}

/// `POST /sessions`
pub async fn create(State(s): State<AppState>, auth: Auth, Body(b): Body<CreateIn>) -> ApiResult<(StatusCode, Json<Value>)> {
    s.limits.check(&format!("session-create:{}", auth.account), per_hour(10))?;
    let lobby = LobbyType::parse(&b.lobby).ok_or_else(|| ApiError::bad("bad_lobby", "lobby must be public, crew, friends or private"))?;
    check_build(&b.palmline_version, b.protocol_version, &b.game_build)?;
    if !(2..=MAX_HUB_PLAYERS as u8).contains(&b.max_players) {
        return Err(ApiError::bad("bad_request", format!("max_players must be 2 to {MAX_HUB_PLAYERS}")));
    }
    let name: String = b.name.trim().chars().filter(|c| !c.is_control()).take(32).collect();
    if name.is_empty() {
        return Err(ApiError::bad("bad_request", "the session needs a name"));
    }
    s.words.check_name(&name)?;
    let mods = b.mods_allowed && lobby != LobbyType::Public;
    let mut tx = s.pool.begin().await?;
    may_play(&mut tx, auth.account, lobby).await?;
    let crew: Option<i64> = if lobby == LobbyType::Crew {
        let c: Option<i64> = sqlx::query_scalar("SELECT active_crew_id FROM accounts WHERE id = $1").bind(auth.account).fetch_one(&mut *tx).await?;
        Some(c.ok_or_else(|| ApiError::bad("no_crew", "a crew lobby needs an active crew"))?)
    } else {
        None
    };
    let open: Option<i64> = sqlx::query_scalar("SELECT id FROM sessions WHERE host_id = $1 AND state <> 'ended' LIMIT 1").bind(auth.account).fetch_optional(&mut *tx).await?;
    if let Some(id) = open {
        return Err(ApiError::conflict("session_open", format!("you host session {id} already; end it first or join it again")));
    }
    let id = ids::new_session_id();
    sqlx::query(
        "INSERT INTO sessions (id, host_id, name, lobby_type, mods_allowed, rewards, crew_id, max_players, palmline_version, protocol_version, game_build, hub)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(auth.account)
    .bind(&name)
    .bind(lobby.name())
    .bind(mods)
    .bind(lobby.counts_globally())
    .bind(crew)
    .bind(i16::from(b.max_players))
    .bind(&b.palmline_version)
    .bind(i32::from(b.protocol_version))
    .bind(b.game_build.to_ascii_lowercase())
    .bind(&s.config.issuer.hub)
    .execute(&mut *tx)
    .await?;
    let peer = take_seat(&mut tx, id, auth.account, b.max_players, true).await?;
    let who = seat_identity(&mut tx, auth.account).await?;
    let bundle = mint(&s, SessionSeat { role: HubRole::Lead, lobby, mods, max: b.max_players, session: id, peer }, &who)?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(bundle_json(id, lobby, peer, bundle))))
}

/// How an account may join a session: `host`, `invite`, `public`,
/// `friend` or `crew`; `None` when it may not (or the session has ended).
/// Blocks (with the host or anyone seated) and session bans count here;
/// seats, builds and account bans are checked when the ticket is made.
pub async fn may_join(conn: &mut PgConnection, session: i64, account: i64) -> ApiResult<Option<&'static str>> {
    let Some(r) = sqlx::query("SELECT host_id, lobby_type, crew_id FROM sessions WHERE id = $1 AND state <> 'ended'").bind(session).fetch_optional(&mut *conn).await? else {
        return Ok(None);
    };
    let host: Option<i64> = r.get("host_id");
    if host == Some(account) {
        return Ok(Some("host"));
    }
    let banned: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM session_bans WHERE session_id = $1 AND account_id = $2)").bind(session).bind(account).fetch_one(&mut *conn).await?;
    if banned {
        return Ok(None);
    }
    let others: Vec<i64> = sqlx::query_scalar("SELECT account_id FROM session_seats WHERE session_id = $1 AND freed_at IS NULL").bind(session).fetch_all(&mut *conn).await?;
    for o in host.into_iter().chain(others) {
        if o != account && blocked_either(conn, account, o).await? {
            return Ok(None);
        }
    }
    if valid_invite(conn, session, account).await?.is_some() {
        return Ok(Some("invite"));
    }
    Ok(match LobbyType::parse(&r.get::<String, _>("lobby_type")) {
        Some(LobbyType::Public) => Some("public"),
        Some(LobbyType::Friends) => match host {
            Some(h) if friends(conn, account, h).await? => Some("friend"),
            _ => None,
        },
        Some(LobbyType::Crew) => {
            let crew: Option<i64> = r.get("crew_id");
            let member: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM crew_members WHERE crew_id = $1 AND account_id = $2)").bind(crew).bind(account).fetch_one(&mut *conn).await?;
            member.then_some("crew")
        }
        Some(LobbyType::Private) | None => None,
    })
}

/// An invite that lets `account` in: open and not expired, or accepted.
async fn valid_invite(conn: &mut PgConnection, session: i64, account: i64) -> ApiResult<Option<i64>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM invites WHERE session_id = $1 AND to_id = $2 AND (state = 'accepted' OR (state = 'open' AND expires_at > now())) ORDER BY id DESC LIMIT 1",
    )
    .bind(session)
    .bind(account)
    .fetch_optional(conn)
    .await?)
}

/// Makes a seat's bundle for `account`, if the rules let it in.
async fn join_inner(s: &AppState, account: i64, id: i64, b: &JoinIn) -> ApiResult<Value> {
    let mut tx = s.pool.begin().await?;
    let r = sqlx::query("SELECT host_id, lobby_type, mods_allowed, max_players, protocol_version, game_build, state FROM sessions WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("no such session"))?;
    if r.get::<String, _>("state") == "ended" {
        return Err(ApiError::new(StatusCode::GONE, "session_ended", "the session has ended"));
    }
    let lobby = LobbyType::parse(&r.get::<String, _>("lobby_type")).ok_or_else(|| ApiError::internal("a session with an unknown lobby type"))?;
    let is_host = r.get::<Option<i64>, _>("host_id") == Some(account);
    may_play(&mut tx, account, lobby).await?;
    if !is_host {
        let banned: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM session_bans WHERE session_id = $1 AND account_id = $2)").bind(id).bind(account).fetch_one(&mut *tx).await?;
        if banned {
            return Err(ApiError::forbidden("kicked", "you were removed from this session"));
        }
        // Not allowed (no invite, not a friend or crew member, a block): silently "not available".
        let Some(via) = may_join(&mut tx, id, account).await? else {
            return Err(ApiError::not_found("no such session"));
        };
        if via == "invite" {
            sqlx::query("UPDATE invites SET state = 'accepted' WHERE session_id = $1 AND to_id = $2 AND state = 'open' AND expires_at > now()").bind(id).bind(account).execute(&mut *tx).await?;
        }
    }
    if i32::from(b.protocol_version) != r.get::<i32, _>("protocol_version") || !b.game_build.eq_ignore_ascii_case(&r.get::<String, _>("game_build")) {
        return Err(ApiError::conflict("build_mismatch", "this session runs another Palmline build or game version; both must match the host's"));
    }
    check_build(&b.palmline_version, b.protocol_version, &b.game_build)?;
    let max = r.get::<i16, _>("max_players") as u8;
    let peer = take_seat(&mut tx, id, account, max, is_host).await?;
    let who = seat_identity(&mut tx, account).await?;
    let role = if is_host { HubRole::Lead } else { HubRole::Member };
    let bundle = mint(s, SessionSeat { role, lobby, mods: r.get("mods_allowed"), max, session: id, peer }, &who)?;
    tx.commit().await?;
    Ok(bundle_json(id, lobby, peer, bundle))
}

/// `POST /sessions/{id}/join`
pub async fn join(State(s): State<AppState>, auth: Auth, Path(id): Path<String>, Body(b): Body<JoinIn>) -> ApiResult<Json<Value>> {
    s.limits.check(&format!("session-join:{}", auth.account), per_hour(30))?;
    let id = session_id(&id)?;
    Ok(Json(join_inner(&s, auth.account, id, &b).await?))
}

/// `GET /sessions/{id}`: for the host and those holding a seat.
pub async fn get(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let id = session_id(&id)?;
    let mut conn = s.pool.acquire().await?;
    let r = sqlx::query("SELECT host_id, name, lobby_type, state, max_players, created_at, live_at, ended_at FROM sessions WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| ApiError::not_found("no such session"))?;
    let host: Option<i64> = r.get("host_id");
    let seated: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM session_seats WHERE session_id = $1 AND account_id = $2)").bind(id).bind(auth.account).fetch_one(&mut *conn).await?;
    if host != Some(auth.account) && !seated {
        return Err(ApiError::not_found("no such session"));
    }
    let seats = sqlx::query("SELECT peer, account_id, bound FROM session_seats WHERE session_id = $1 AND freed_at IS NULL ORDER BY peer").bind(id).fetch_all(&mut *conn).await?;
    let mut members = Vec::new();
    for m in &seats {
        let mut c = card(&mut conn, m.get("account_id")).await?;
        c["peer"] = json!(m.get::<i16, _>("peer"));
        c["in_session"] = json!(m.get::<bool, _>("bound"));
        members.push(c);
    }
    let host_card = match host {
        Some(h) => card(&mut conn, h).await?,
        None => Value::Null,
    };
    Ok(Json(json!({
        "session_id": id.to_string(),
        "name": r.get::<String, _>("name"),
        "lobby": r.get::<String, _>("lobby_type"),
        "state": r.get::<String, _>("state"),
        "max_players": r.get::<i16, _>("max_players"),
        "host": host_card,
        "members": members,
        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
        "live_at": r.get::<Option<DateTime<Utc>>, _>("live_at"),
        "ended_at": r.get::<Option<DateTime<Utc>>, _>("ended_at"),
    })))
}

/// `DELETE /sessions/{id}`: the host ends the session; the hub closes it.
pub async fn end(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let id = session_id(&id)?;
    let r = sqlx::query("UPDATE sessions SET state = 'ended', ended_at = now(), end_reason = 'host' WHERE id = $1 AND host_id = $2 AND state <> 'ended'")
        .bind(id)
        .bind(auth.account)
        .execute(&s.pool)
        .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::not_found("no open session of yours with this id"));
    }
    let seated: Vec<i64> = sqlx::query_scalar("SELECT account_id FROM session_seats WHERE session_id = $1 AND freed_at IS NULL").bind(id).fetch_all(&s.pool).await?;
    sqlx::query("UPDATE session_seats SET freed_at = coalesce(freed_at, now()), bound = false WHERE session_id = $1").bind(id).execute(&s.pool).await?;
    s.hubs.broadcast(ApiToHub::Close { session: id as u64 });
    ended(&s, id, &seated).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// After a session ended: its invites go, its players' presence changes.
pub async fn ended(s: &AppState, id: i64, seated: &[i64]) -> ApiResult<()> {
    let gone: Vec<(i64, i64)> = sqlx::query_as("UPDATE invites SET state = 'gone' WHERE session_id = $1 AND state IN ('open', 'accepted') RETURNING id, to_id").bind(id).fetch_all(&s.pool).await?;
    for (invite, to) in gone {
        s.streams.push(to, "invite_gone", json!({ "id": invite.to_string(), "why": "session_ended" }));
    }
    let host: Option<i64> = sqlx::query_scalar("SELECT host_id FROM sessions WHERE id = $1").bind(id).fetch_optional(&s.pool).await?.flatten();
    for a in host.iter().chain(seated) {
        s.streams.push(*a, "session", json!({ "id": id.to_string(), "state": "ended", "members": [] }));
        s.presence.touch(*a);
        crate::presence::changed(s, *a).await?;
    }
    Ok(())
}

/// The `session` event to the host and everyone seated: who is in.
pub async fn session_event(s: &AppState, id: i64) -> ApiResult<()> {
    let mut conn = s.pool.acquire().await?;
    let Some(r) = sqlx::query("SELECT host_id, state FROM sessions WHERE id = $1").bind(id).fetch_optional(&mut *conn).await? else { return Ok(()) };
    let seats: Vec<(i64, i16, bool)> =
        sqlx::query_as("SELECT account_id, peer, bound FROM session_seats WHERE session_id = $1 AND freed_at IS NULL ORDER BY peer").bind(id).fetch_all(&mut *conn).await?;
    let mut members = Vec::new();
    for (a, peer, bound) in &seats {
        let mut c = card(&mut conn, *a).await?;
        c["peer"] = json!(peer);
        c["in_session"] = json!(bound);
        members.push(c);
    }
    let data = json!({ "id": id.to_string(), "state": r.get::<String, _>("state"), "members": members });
    let host: Option<i64> = r.get("host_id");
    let mut to: Vec<i64> = seats.iter().map(|(a, _, _)| *a).collect();
    to.extend(host);
    to.sort_unstable();
    to.dedup();
    for a in to {
        s.streams.push(a, "session", data.clone());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KickIn {
    pub account: String,
}

/// `POST /sessions/{id}/kick`: the host removes a player; no new ticket follows.
pub async fn kick(State(s): State<AppState>, auth: Auth, Path(id): Path<String>, Body(b): Body<KickIn>) -> ApiResult<StatusCode> {
    let id = session_id(&id)?;
    let target_public = ids::parse_public_id(&b.account).ok_or_else(|| ApiError::not_found("no such player"))?;
    let mut tx = s.pool.begin().await?;
    let host: Option<i64> = sqlx::query_scalar("SELECT host_id FROM sessions WHERE id = $1 AND state <> 'ended'").bind(id).fetch_optional(&mut *tx).await?.flatten();
    if host != Some(auth.account) {
        return Err(ApiError::not_found("no open session of yours with this id"));
    }
    let target: i64 = sqlx::query_scalar("SELECT id FROM accounts WHERE public_id = $1").bind(target_public).fetch_optional(&mut *tx).await?.ok_or_else(|| ApiError::not_found("no such player"))?;
    if target == auth.account {
        return Err(ApiError::bad("bad_request", "the host cannot kick themselves; end the session instead"));
    }
    sqlx::query("INSERT INTO session_bans (session_id, account_id) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(id).bind(target).execute(&mut *tx).await?;
    sqlx::query("UPDATE session_seats SET freed_at = coalesce(freed_at, now()) WHERE session_id = $1 AND account_id = $2").bind(id).bind(target).execute(&mut *tx).await?;
    let revoked: Vec<i64> = sqlx::query_scalar("UPDATE invites SET state = 'revoked' WHERE session_id = $1 AND to_id = $2 AND state IN ('open', 'accepted') RETURNING id")
        .bind(id)
        .bind(target)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    s.hubs.broadcast(ApiToHub::Kick { session: id as u64, account: target_public as u64 });
    for i in revoked {
        s.streams.push(target, "invite_gone", json!({ "id": i.to_string(), "why": "kicked" }));
    }
    s.streams.push(target, "kicked", json!({ "session": id.to_string() }));
    session_event(&s, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ invites

/// An open invite lasts this long.
const INVITE_MINUTES: i64 = 15;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteIn {
    pub to: String,
}

/// The JSON of a session as an invitee or a joinable list shows it.
async fn session_card(conn: &mut PgConnection, id: i64) -> ApiResult<Value> {
    let r = sqlx::query(
        "SELECT s.host_id, s.name, s.lobby_type, s.max_players, s.mods_allowed, s.palmline_version, s.protocol_version, s.game_build, s.state,
                (SELECT count(*) FROM session_seats x WHERE x.session_id = s.id AND x.bound AND x.freed_at IS NULL) AS players
         FROM sessions s WHERE s.id = $1",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?;
    let host = match r.get::<Option<i64>, _>("host_id") {
        Some(h) => card(conn, h).await?,
        None => Value::Null,
    };
    Ok(json!({
        "id": id.to_string(),
        "name": r.get::<String, _>("name"),
        "lobby": r.get::<String, _>("lobby_type"),
        "state": r.get::<String, _>("state"),
        "host": host,
        "players": r.get::<i64, _>("players"),
        "max": r.get::<i16, _>("max_players"),
        "mods_allowed": r.get::<bool, _>("mods_allowed"),
        "palmline_version": r.get::<String, _>("palmline_version"),
        "protocol_version": r.get::<i32, _>("protocol_version"),
        "game_build": r.get::<String, _>("game_build"),
    }))
}

async fn invite_json(conn: &mut PgConnection, id: i64) -> ApiResult<Value> {
    let r = sqlx::query("SELECT session_id, from_id, state, expires_at FROM invites WHERE id = $1").bind(id).fetch_one(&mut *conn).await?;
    let from = card(conn, r.get("from_id")).await?;
    Ok(json!({
        "id": id.to_string(),
        "from": from,
        "state": r.get::<String, _>("state"),
        "expires_at": r.get::<DateTime<Utc>, _>("expires_at"),
        "session": session_card(conn, r.get("session_id")).await?,
    }))
}

/// `POST /sessions/{id}/invite { to }`: the host or anyone seated invites a player.
pub async fn invite(State(s): State<AppState>, auth: Auth, Path(id): Path<String>, Body(b): Body<InviteIn>) -> ApiResult<(StatusCode, Json<Value>)> {
    s.limits.check(&format!("invite-m:{}", auth.account), per_min(20))?;
    s.limits.check(&format!("invite-d:{}", auth.account), per_day(200))?;
    let id = session_id(&id)?;
    let not_available = || ApiError::not_found("this player is not available");
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let host: Option<i64> = sqlx::query_scalar("SELECT host_id FROM sessions WHERE id = $1 AND state <> 'ended' FOR UPDATE").bind(id).fetch_optional(&mut *tx).await?.ok_or_else(|| ApiError::not_found("no such session"))?;
    let seated: Vec<i64> = sqlx::query_scalar("SELECT account_id FROM session_seats WHERE session_id = $1 AND freed_at IS NULL").bind(id).fetch_all(&mut *tx).await?;
    if host != Some(auth.account) && !seated.contains(&auth.account) {
        return Err(ApiError::not_found("no such session"));
    }
    let target = player_row(&mut tx, &b.to).await?.ok_or_else(not_available)?;
    if target == auth.account {
        return Err(ApiError::bad("bad_request", "you cannot invite yourself"));
    }
    if seated.contains(&target) {
        return Err(ApiError::conflict("already_in_session", "this player is in the session already"));
    }
    for o in host.into_iter().chain(seated.iter().copied()) {
        if blocked_either(&mut tx, target, o).await? {
            return Err(not_available());
        }
    }
    let banned: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM session_bans WHERE session_id = $1 AND account_id = $2)").bind(id).bind(target).fetch_one(&mut *tx).await?;
    if banned {
        return Err(ApiError::forbidden("kicked", "this player was removed from the session"));
    }
    let privacy: Value = sqlx::query_scalar("SELECT privacy FROM accounts WHERE id = $1").bind(target).fetch_one(&mut *tx).await?;
    let allowed = match Privacy::from_db(&privacy).invites {
        Audience::Nobody => false,
        Audience::Friends => friends(&mut tx, auth.account, target).await?,
        Audience::Everyone => true,
    };
    if !allowed {
        return Err(ApiError::forbidden("not_accepting_invites", "this player takes invites only from friends, or none"));
    }
    let invite: i64 = sqlx::query_scalar(
        "INSERT INTO invites (session_id, from_id, to_id, expires_at) VALUES ($1, $2, $3, now() + make_interval(mins => $4))
         ON CONFLICT (session_id, to_id) WHERE state IN ('open', 'accepted')
         DO UPDATE SET from_id = EXCLUDED.from_id, created_at = now(), expires_at = EXCLUDED.expires_at
         RETURNING id",
    )
    .bind(id)
    .bind(auth.account)
    .bind(target)
    .bind(INVITE_MINUTES as i32)
    .fetch_one(&mut *tx)
    .await?;
    let out = invite_json(&mut tx, invite).await?;
    tx.commit().await?;
    s.streams.push(target, "invite", out.clone());
    Ok((StatusCode::CREATED, Json(out)))
}

/// `GET /invites`: open invites to me.
pub async fn invites(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT i.id FROM invites i JOIN sessions s ON s.id = i.session_id
         WHERE i.to_id = $1 AND s.state <> 'ended' AND (i.state = 'accepted' OR (i.state = 'open' AND i.expires_at > now()))
           AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker_id = $1 AND b.blocked_id = i.from_id) OR (b.blocker_id = i.from_id AND b.blocked_id = $1))
         ORDER BY i.created_at DESC LIMIT 50",
    )
    .bind(auth.account)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::new();
    for i in ids {
        out.push(invite_json(&mut conn, i).await?);
    }
    Ok(Json(json!({ "invites": out })))
}

fn invite_id(text: &str) -> ApiResult<i64> {
    text.parse::<i64>().ok().filter(|v| *v > 0).ok_or_else(|| ApiError::not_found("no such invite"))
}

/// `POST /invites/{id}/accept`: a member bundle for the invited session.
pub async fn accept_invite(State(s): State<AppState>, auth: Auth, Path(id): Path<String>, Body(b): Body<JoinIn>) -> ApiResult<Json<Value>> {
    s.limits.check(&format!("session-join:{}", auth.account), per_hour(30))?;
    let id = invite_id(&id)?;
    let r = sqlx::query("SELECT session_id, state, expires_at > now() AS fresh FROM invites WHERE id = $1 AND to_id = $2")
        .bind(id)
        .bind(auth.account)
        .fetch_optional(&s.pool)
        .await?
        .ok_or_else(|| ApiError::not_found("no such invite"))?;
    let state: String = r.get("state");
    if !(state == "accepted" || (state == "open" && r.get::<bool, _>("fresh"))) {
        return Err(ApiError::new(StatusCode::GONE, "invite_gone", "this invite has expired or was withdrawn"));
    }
    let session: i64 = r.get("session_id");
    let out = join_inner(&s, auth.account, session, &b).await?;
    s.streams.push(auth.account, "invite_gone", json!({ "id": id.to_string(), "why": "accepted" }));
    Ok(Json(out))
}

/// `POST /invites/{id}/decline`
pub async fn decline_invite(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let id = invite_id(&id)?;
    let r = sqlx::query("UPDATE invites SET state = 'declined' WHERE id = $1 AND to_id = $2 AND state IN ('open', 'accepted')").bind(id).bind(auth.account).execute(&s.pool).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::not_found("no such invite"));
    }
    s.streams.push(auth.account, "invite_gone", json!({ "id": id.to_string(), "why": "declined" }));
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct JoinableQuery {
    #[serde(default)]
    pub game_build: Option<String>,
    #[serde(default)]
    pub protocol_version: Option<u16>,
}

/// `GET /sessions/joinable`: friends' and crews' sessions, and those I am invited to.
pub async fn joinable(State(s): State<AppState>, auth: Auth, Query(q): Query<JoinableQuery>) -> ApiResult<Json<Value>> {
    s.limits.check(&format!("joinable:{}", auth.account), per_min(60))?;
    let mut conn = s.pool.acquire().await?;
    let candidates: Vec<i64> = sqlx::query_scalar(
        "SELECT s.id FROM sessions s
         WHERE s.state <> 'ended' AND s.host_id IS DISTINCT FROM $1 AND (
               (s.lobby_type = 'friends' AND EXISTS (SELECT 1 FROM friendships f WHERE f.a = least(s.host_id, $1) AND f.b = greatest(s.host_id, $1)))
            OR (s.lobby_type = 'crew' AND EXISTS (SELECT 1 FROM crew_members m WHERE m.crew_id = s.crew_id AND m.account_id = $1))
            OR EXISTS (SELECT 1 FROM invites i WHERE i.session_id = s.id AND i.to_id = $1 AND (i.state = 'accepted' OR (i.state = 'open' AND i.expires_at > now()))))
         ORDER BY s.created_at DESC LIMIT 100",
    )
    .bind(auth.account)
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::new();
    for sid in candidates {
        let Some(via) = may_join(&mut conn, sid, auth.account).await? else { continue };
        let mut c = session_card(&mut conn, sid).await?;
        c["via"] = json!(via);
        if via == "invite" {
            c["invite_id"] = json!(valid_invite(&mut conn, sid, auth.account).await?.map(|i| i.to_string()));
        }
        if let (Some(b), Some(p)) = (&q.game_build, q.protocol_version) {
            c["build_ok"] = json!(c["game_build"].as_str().is_some_and(|g| g.eq_ignore_ascii_case(b)) && c["protocol_version"].as_i64() == Some(i64::from(p)));
        }
        out.push(c);
    }
    Ok(Json(json!({ "sessions": out })))
}

/// The account behind a shown public id (active or suspended).
pub async fn player_row(conn: &mut PgConnection, text: &str) -> ApiResult<Option<i64>> {
    let Some(public) = ids::parse_public_id(text) else { return Ok(None) };
    Ok(sqlx::query_scalar("SELECT id FROM accounts WHERE public_id = $1 AND status IN ('active', 'suspended')").bind(public).fetch_optional(conn).await?)
}
