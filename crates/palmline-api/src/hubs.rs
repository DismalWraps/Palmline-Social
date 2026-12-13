// SPDX-License-Identifier: GPL-3.0-or-later
//! The hubs' internal channel (design §4.7) and what their events change.
//!
//! - A WebSocket on the internal listener only (`INTERNAL_BIND`; the
//!   docker network or localhost, never the public port). The hub's first
//!   message carries the shared key; a wrong key is refused.
//! - Each event is applied together with the hub's cursor in one
//!   transaction, then acknowledged: an event resent after a reconnect is
//!   applied once.
//! - **Lobby rule:** progress (play time, distance, kills; later XP and
//!   money) is written only for sessions whose stored lobby type counts
//!   globally (`rewards`, i.e. public). The hub already holds back progress
//!   of other lobbies; the API checks again, whatever the hub sends.
//! - Commands to the hubs (kick, close, revoke) go to every linked hub;
//!   the admin command line reaches them through Postgres `NOTIFY`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use axum::routing::get;
use palmline_social_proto::internal::{ApiToHub, HubToApi, INTERNAL_PATH, WireEvent, WireStats, same_secret};
use serde_json::json;
use sqlx::{PgConnection, Row};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

use crate::AppState;

/// The admin notification channel in Postgres.
pub const ADMIN_CHANNEL: &str = "palmline_admin";
/// The channel for events to players' streams from outside the API
/// process (the admin command line's notices).
pub const EVENTS_CHANNEL: &str = "palmline_events";
/// The longest a single progress event may count (the hub sends every 5 minutes).
pub const MAX_PROGRESS_SECS: u64 = 900;

/// The linked hubs.
#[derive(Default)]
pub struct Hubs {
    links: Mutex<HashMap<u64, (String, UnboundedSender<ApiToHub>)>>,
    next: Mutex<u64>,
}

impl Hubs {
    fn add(&self, hub_id: &str, tx: UnboundedSender<ApiToHub>) -> u64 {
        let mut n = self.next.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        *n += 1;
        self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(*n, (hub_id.to_owned(), tx));
        *n
    }

    fn remove(&self, key: u64) {
        self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(&key);
    }

    /// Sends a command to every linked hub.
    pub fn broadcast(&self, cmd: ApiToHub) {
        let links = self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (_, tx) in links.values() {
            let _ = tx.send(cmd.clone());
        }
    }

    /// The ids of the linked hubs.
    pub fn linked(&self) -> Vec<String> {
        self.links.lock().unwrap_or_else(std::sync::PoisonError::into_inner).values().map(|(id, _)| id.clone()).collect()
    }
}

/// The internal router.
pub fn router(state: AppState) -> Router {
    Router::new().route(INTERNAL_PATH, get(upgrade)).with_state(state)
}

async fn upgrade(State(s): State<AppState>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(64 * 1024).on_upgrade(move |socket| serve(s, socket))
}

async fn send(ws: &mut WebSocket, m: &ApiToHub) -> bool {
    match serde_json::to_string(m) {
        Ok(t) => ws.send(Message::Text(t.into())).await.is_ok(),
        Err(_) => false,
    }
}

async fn serve(s: AppState, mut ws: WebSocket) {
    let hello = match tokio::time::timeout(Duration::from_secs(5), ws.recv()).await {
        Ok(Some(Ok(Message::Text(t)))) => serde_json::from_str::<HubToApi>(t.as_str()).ok(),
        _ => None,
    };
    let Some(HubToApi::Hello { key, hub_id, boot }) = hello else { return };
    if !same_secret(&key, &s.config.hub_link_key) || hub_id.len() > 64 || boot.len() > 64 {
        tracing::warn!("hubs: a hub was refused (wrong key)");
        let _ = send(&mut ws, &ApiToHub::Refused { why: "wrong key".into() }).await;
        return;
    }
    let last: i64 = match sqlx::query_scalar("SELECT seq FROM hub_cursors WHERE hub_id = $1 AND boot = $2").bind(&hub_id).bind(&boot).fetch_optional(&s.pool).await {
        Ok(v) => v.unwrap_or(0),
        Err(e) => {
            tracing::error!("hubs: {e}");
            return;
        }
    };
    if !send(&mut ws, &ApiToHub::Welcome { last_seq: last as u64 }).await {
        return;
    }
    tracing::info!(hub = %hub_id, "hubs: a hub linked");
    let (tx, mut rx) = unbounded_channel();
    let key = s.hubs.add(&hub_id, tx);
    let mut last = last as u64;
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(cmd) = cmd else { break };
                if !send(&mut ws, &cmd).await { break; }
            }
            msg = ws.recv() => {
                let text = match msg {
                    Some(Ok(Message::Text(t))) => t,
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                    _ => break,
                };
                match serde_json::from_str::<HubToApi>(text.as_str()) {
                    Ok(HubToApi::Event { seq, event }) => {
                        if seq > last {
                            if let Err(e) = apply(&s, &hub_id, &boot, seq, &event).await {
                                tracing::error!("hubs: an event was not applied ({e}); the hub will send it again");
                                break;
                            }
                            last = seq;
                            if let Err(e) = after_event(&s, &event).await {
                                tracing::warn!("hubs: after an event: {}", e.message);
                            }
                        }
                        if !send(&mut ws, &ApiToHub::Ack { seq }).await { break; }
                    }
                    Ok(HubToApi::Stats { stats }) => {
                        if let Err(e) = store_stats(&s, &hub_id, &boot, &stats).await {
                            tracing::warn!("hubs: stats: {e}");
                        }
                    }
                    Ok(HubToApi::Hello { .. }) | Err(_) => {
                        tracing::warn!("hubs: an unexpected message from hub {hub_id}");
                        break;
                    }
                }
            }
        }
    }
    s.hubs.remove(key);
    tracing::info!(hub = %hub_id, "hubs: a hub left");
}

/// Keeps a hub's newest counters (`palmline-admin hubs list` shows them).
pub async fn store_stats(s: &AppState, hub_id: &str, boot: &str, st: &WireStats) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO hub_stats (hub_id, boot, at, sessions, seats, in_bytes, out_bytes, in_datagrams, out_datagrams, binds_refused, progress_blocked)
         VALUES ($1, $2, now(), $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT (hub_id) DO UPDATE SET boot = EXCLUDED.boot, at = now(), sessions = EXCLUDED.sessions, seats = EXCLUDED.seats, in_bytes = EXCLUDED.in_bytes,
           out_bytes = EXCLUDED.out_bytes, in_datagrams = EXCLUDED.in_datagrams, out_datagrams = EXCLUDED.out_datagrams,
           binds_refused = EXCLUDED.binds_refused, progress_blocked = EXCLUDED.progress_blocked",
    )
    .bind(hub_id)
    .bind(boot)
    .bind(st.sessions as i32)
    .bind(st.seats as i32)
    .bind(st.in_bytes as i64)
    .bind(st.out_bytes as i64)
    .bind(st.in_datagrams as i64)
    .bind(st.out_datagrams as i64)
    .bind(st.binds_refused as i64)
    .bind(st.progress_blocked as i64)
    .execute(&s.pool)
    .await?;
    Ok(())
}

/// What an applied event changes for the players' launchers: presence,
/// the session's member list, invites of an ended session, kicks.
pub async fn after_event(s: &AppState, event: &WireEvent) -> crate::error::ApiResult<()> {
    let sid = event.session() as i64;
    let known: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1)").bind(sid).fetch_one(&s.pool).await?;
    if !known {
        return Ok(());
    }
    match event {
        WireEvent::SessionOpened { .. } => crate::sessions::session_event(s, sid).await?,
        WireEvent::SessionClosed { .. } => {
            let seated: Vec<i64> = sqlx::query_scalar("SELECT DISTINCT account_id FROM session_seats WHERE session_id = $1").bind(sid).fetch_all(&s.pool).await?;
            crate::sessions::ended(s, sid, &seated).await?;
        }
        WireEvent::PeerBound { account, .. } | WireEvent::PeerLeft { account, .. } => {
            let mut conn = s.pool.acquire().await?;
            if let Some(a) = account_of(&mut conn, *account).await? {
                drop(conn);
                s.presence.touch(a);
                crate::presence::changed(s, a).await?;
            }
            crate::sessions::session_event(s, sid).await?;
        }
        WireEvent::Kicked { account, .. } => {
            let mut conn = s.pool.acquire().await?;
            if let Some(a) = account_of(&mut conn, *account).await? {
                s.streams.push(a, "kicked", json!({ "session": sid.to_string() }));
            }
        }
        WireEvent::PlayerJoined { .. } | WireEvent::Violation { .. } | WireEvent::Progress { .. } => {}
    }
    Ok(())
}

async fn account_of(conn: &mut PgConnection, public: u64) -> sqlx::Result<Option<i64>> {
    sqlx::query_scalar("SELECT id FROM accounts WHERE public_id = $1").bind(public as i64).fetch_optional(conn).await
}

/// Applies one hub event and moves the hub's cursor, in one transaction.
pub async fn apply(s: &AppState, hub_id: &str, boot: &str, seq: u64, event: &WireEvent) -> sqlx::Result<()> {
    let mut tx = s.pool.begin().await?;
    apply_event(&mut tx, event).await?;
    sqlx::query(
        "INSERT INTO hub_cursors (hub_id, boot, seq) VALUES ($1, $2, $3)
         ON CONFLICT (hub_id, boot) DO UPDATE SET seq = greatest(hub_cursors.seq, EXCLUDED.seq), seen_at = now()",
    )
    .bind(hub_id)
    .bind(boot)
    .bind(seq as i64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// What one event changes. Sessions the API did not open (development
/// tickets) and unknown accounts are passed over.
pub async fn apply_event(conn: &mut PgConnection, event: &WireEvent) -> sqlx::Result<()> {
    let sid = event.session() as i64;
    let Some(row) = sqlx::query("SELECT host_id, rewards FROM sessions WHERE id = $1").bind(sid).fetch_optional(&mut *conn).await? else {
        tracing::debug!("hubs: an event of a session the API does not know: {event:?}");
        return Ok(());
    };
    let rewards: bool = row.get("rewards");
    let host: Option<i64> = row.get("host_id");
    match event {
        WireEvent::SessionOpened { lobby, .. } => {
            let stored: String = sqlx::query_scalar("SELECT lobby_type FROM sessions WHERE id = $1").bind(sid).fetch_one(&mut *conn).await?;
            if &stored != lobby {
                tracing::warn!("hubs: session {sid} opened as {lobby}, stored as {stored}");
            }
            let r = sqlx::query("UPDATE sessions SET state = 'live', live_at = coalesce(live_at, now()) WHERE id = $1 AND state = 'open'").bind(sid).execute(&mut *conn).await?;
            if r.rows_affected() > 0 && rewards && let Some(h) = host {
                sqlx::query("INSERT INTO mp_stats (account_id, sessions_hosted) VALUES ($1, 1) ON CONFLICT (account_id) DO UPDATE SET sessions_hosted = mp_stats.sessions_hosted + 1")
                    .bind(h)
                    .execute(&mut *conn)
                    .await?;
            }
        }
        WireEvent::SessionClosed { why, .. } => {
            sqlx::query("UPDATE sessions SET state = 'ended', ended_at = coalesce(ended_at, now()), end_reason = coalesce(end_reason, $2) WHERE id = $1")
                .bind(sid)
                .bind(why)
                .execute(&mut *conn)
                .await?;
            sqlx::query("UPDATE session_members SET left_at = now(), why = coalesce(why, 'session_closed') WHERE session_id = $1 AND left_at IS NULL").bind(sid).execute(&mut *conn).await?;
            sqlx::query("UPDATE session_seats SET bound = false, freed_at = coalesce(freed_at, now()) WHERE session_id = $1").bind(sid).execute(&mut *conn).await?;
        }
        WireEvent::PeerBound { account, peer, .. } => {
            let Some(a) = account_of(conn, *account).await? else { return Ok(()) };
            let first: bool = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM session_members WHERE session_id = $1 AND account_id = $2)").bind(sid).bind(a).fetch_one(&mut *conn).await?;
            sqlx::query("UPDATE session_members SET left_at = now(), why = 'replaced' WHERE session_id = $1 AND account_id = $2 AND left_at IS NULL").bind(sid).bind(a).execute(&mut *conn).await?;
            sqlx::query("INSERT INTO session_members (session_id, account_id, peer) VALUES ($1, $2, $3)").bind(sid).bind(a).bind(*peer as i16).execute(&mut *conn).await?;
            sqlx::query("UPDATE session_seats SET bound = true, freed_at = NULL WHERE session_id = $1 AND account_id = $2").bind(sid).bind(a).execute(&mut *conn).await?;
            if first && rewards && Some(a) != host {
                sqlx::query("INSERT INTO mp_stats (account_id, sessions_joined) VALUES ($1, 1) ON CONFLICT (account_id) DO UPDATE SET sessions_joined = mp_stats.sessions_joined + 1")
                    .bind(a)
                    .execute(&mut *conn)
                    .await?;
            }
            if rewards {
                crate::sync::grant(conn, a, "mp_first_public_session", 1.0).await?;
            }
        }
        WireEvent::PlayerJoined { account, .. } => {
            let Some(a) = account_of(conn, *account).await? else { return Ok(()) };
            sqlx::query("UPDATE session_members SET in_game_at = coalesce(in_game_at, now()) WHERE session_id = $1 AND account_id = $2 AND left_at IS NULL").bind(sid).bind(a).execute(&mut *conn).await?;
        }
        WireEvent::PeerLeft { account, why, .. } => {
            let Some(a) = account_of(conn, *account).await? else { return Ok(()) };
            sqlx::query("UPDATE session_members SET left_at = now(), why = $3 WHERE session_id = $1 AND account_id = $2 AND left_at IS NULL").bind(sid).bind(a).bind(why).execute(&mut *conn).await?;
            sqlx::query("UPDATE session_seats SET bound = false, freed_at = now() WHERE session_id = $1 AND account_id = $2").bind(sid).bind(a).execute(&mut *conn).await?;
        }
        WireEvent::Kicked { account, why, .. } => {
            let Some(a) = account_of(conn, *account).await? else { return Ok(()) };
            sqlx::query("UPDATE session_members SET why = 'kicked' WHERE session_id = $1 AND account_id = $2 AND left_at IS NULL").bind(sid).bind(a).execute(&mut *conn).await?;
            tracing::info!(session = sid, "hubs: a player was kicked: {why}");
        }
        WireEvent::Violation { account, kind, weight, detail, .. } => {
            // Evidence for a person to review (bans are never automatic).
            let Some(a) = account_of(conn, *account).await? else { return Ok(()) };
            let detail: String = detail.chars().take(500).collect();
            sqlx::query("INSERT INTO violations (account_id, session_id, kind, weight, detail) VALUES ($1, $2, $3, $4, $5)")
                .bind(a)
                .bind(sid)
                .bind(kind)
                .bind(weight)
                .bind(json!({ "text": detail }))
                .execute(&mut *conn)
                .await?;
        }
        WireEvent::Progress { account, play_secs, distance_m, kills, .. } => {
            if !rewards {
                // A private, friends or crew lobby: its state stays local.
                tracing::warn!(session = sid, "hubs: progress of a lobby that does not count globally was refused");
                return Ok(());
            }
            let Some(a) = account_of(conn, *account).await? else { return Ok(()) };
            let secs = (*play_secs).min(MAX_PROGRESS_SECS) as i64;
            sqlx::query(
                "INSERT INTO play_time (account_id, day, mp_seconds) VALUES ($1, (now() AT TIME ZONE 'utc')::date, $2)
                 ON CONFLICT (account_id, day) DO UPDATE SET mp_seconds = play_time.mp_seconds + EXCLUDED.mp_seconds",
            )
            .bind(a)
            .bind(secs)
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "INSERT INTO mp_stats (account_id, distance_m, kills) VALUES ($1, $2, $3)
                 ON CONFLICT (account_id) DO UPDATE SET distance_m = mp_stats.distance_m + EXCLUDED.distance_m, kills = mp_stats.kills + EXCLUDED.kills",
            )
            .bind(a)
            .bind((*distance_m).min(100_000) as i64)
            .bind(i64::from(*kills).min(1000))
            .execute(&mut *conn)
            .await?;
            // Multiplayer achievements: from public lobbies' facts only.
            let (play, dist): (i64, i64) = sqlx::query_as(
                "SELECT coalesce((SELECT sum(mp_seconds) FROM play_time WHERE account_id = $1), 0)::bigint, coalesce((SELECT distance_m FROM mp_stats WHERE account_id = $1), 0)",
            )
            .bind(a)
            .fetch_one(&mut *conn)
            .await?;
            crate::sync::grant(conn, a, "mp_one_hour", play as f32 / 3600.0).await?;
            crate::sync::grant(conn, a, "mp_road_trip", dist as f32 / 100_000.0).await?;
        }
    }
    Ok(())
}

/// Sends a command to the hubs from anywhere that can reach the database
/// (the admin command line): `NOTIFY palmline_admin, '<json>'`.
pub async fn notify(conn: &mut PgConnection, cmd: &ApiToHub) -> sqlx::Result<()> {
    let text = serde_json::to_string(cmd).map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    sqlx::query("SELECT pg_notify($1, $2)").bind(ADMIN_CHANNEL).bind(text).execute(conn).await?;
    Ok(())
}

/// Sends an event to a player's stream from anywhere that can reach the
/// database: `NOTIFY palmline_events, '{"account": <row id>, "type": …, "data": …}'`.
pub async fn notify_event(conn: &mut PgConnection, account: i64, kind: &str, data: serde_json::Value) -> sqlx::Result<()> {
    let text = json!({ "account": account, "type": kind, "data": data }).to_string();
    sqlx::query("SELECT pg_notify($1, $2)").bind(EVENTS_CHANNEL).bind(text).execute(conn).await?;
    Ok(())
}

/// Listens for the admin command line's notifications and passes them on.
pub async fn admin_listener(s: AppState) {
    loop {
        match sqlx::postgres::PgListener::connect_with(&s.pool).await {
            Ok(mut l) => {
                if let Err(e) = l.listen_all([ADMIN_CHANNEL, EVENTS_CHANNEL]).await {
                    tracing::warn!("hubs: admin notifications: {e}");
                } else {
                    loop {
                        match l.recv().await {
                            Ok(n) if n.channel() == EVENTS_CHANNEL => {
                                let v: serde_json::Value = serde_json::from_str(n.payload()).unwrap_or_default();
                                match (v["account"].as_i64(), v["type"].as_str()) {
                                    (Some(a), Some(k)) => {
                                        s.streams.push(a, k, v["data"].clone());
                                    }
                                    _ => tracing::warn!("hubs: an unreadable event notification"),
                                }
                            }
                            Ok(n) => match serde_json::from_str::<ApiToHub>(n.payload()) {
                                Ok(cmd @ (ApiToHub::Kick { .. } | ApiToHub::Close { .. } | ApiToHub::RevokeAccount { .. } | ApiToHub::RestoreAccount { .. })) => {
                                    s.hubs.broadcast(cmd)
                                }
                                _ => tracing::warn!("hubs: an unreadable admin notification"),
                            },
                            Err(e) => {
                                tracing::warn!("hubs: admin notifications: {e}");
                                break;
                            }
                        }
                    }
                }
            }
            Err(e) => tracing::warn!("hubs: admin notifications: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}
