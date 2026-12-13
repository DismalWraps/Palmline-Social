// SPDX-License-Identifier: GPL-3.0-or-later
//! Presence (design §4.6, §8.4): who is online, away, playing the story
//! or in a session.
//!
//! - **online / away / story** come from the launcher's heartbeat
//!   (`POST /v1/presence` or the WebSocket), every 60 s; no heartbeat for
//!   150 s is **offline**. Kept in memory only, never stored.
//! - **in session** comes from the hub: a seat bound in a running session
//!   (the hub's `peer_bound` / `peer_left` events). The game itself sends
//!   no presence.
//! - **Who sees it:** the player's friends and the members of the
//!   player's active crew, if the privacy setting `online` is `friends`
//!   (the default); nobody with `nobody` or "appear offline". Never across
//!   a block. Everyone else sees `offline`.
//! - A session is shown with its name and player count; its id only when
//!   the viewer may join it.
//! - "Last seen" is coarse (`today`, `this_week`) and from memory only.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};

use crate::error::ApiResult;
use crate::profile::{Audience, Privacy, blocked_either, friends};
use crate::{AppState, ids};

/// No heartbeat for this long: offline.
pub const TIMEOUT: Duration = Duration::from_secs(150);

/// What a launcher reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Beat {
    Online,
    Away,
    Story,
}

impl Beat {
    pub fn name(self) -> &'static str {
        match self {
            Beat::Online => "online",
            Beat::Away => "away",
            Beat::Story => "story",
        }
    }
}

/// The heartbeats in memory.
#[derive(Default)]
pub struct Presence {
    beats: Mutex<HashMap<i64, (Beat, Instant)>>,
    seen: Mutex<HashMap<i64, Instant>>,
}

impl Presence {
    /// Records a heartbeat; whether the shown state changed.
    pub fn record(&self, account: i64, state: Beat) -> bool {
        let now = Instant::now();
        self.seen.lock().unwrap_or_else(PoisonError::into_inner).insert(account, now);
        let mut map = self.beats.lock().unwrap_or_else(PoisonError::into_inner);
        let before = map.insert(account, (state, now)).map(|(b, _)| b);
        before != Some(state)
    }

    /// The launcher's state, if its heartbeat is fresh.
    pub fn current(&self, account: i64) -> Option<Beat> {
        let map = self.beats.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(&account).filter(|(_, at)| at.elapsed() < TIMEOUT).map(|(b, _)| *b)
    }

    /// Marks an account seen now (e.g. leaving a session).
    pub fn touch(&self, account: i64) {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner).insert(account, Instant::now());
    }

    /// Drops an account's heartbeat (sign-out); whether it had one.
    pub fn forget(&self, account: i64) -> bool {
        self.beats.lock().unwrap_or_else(PoisonError::into_inner).remove(&account).is_some()
    }

    /// Takes the heartbeats that have run out.
    pub fn expire(&self) -> Vec<i64> {
        let mut map = self.beats.lock().unwrap_or_else(PoisonError::into_inner);
        let gone: Vec<i64> = map.iter().filter(|(_, (_, at))| at.elapsed() >= TIMEOUT).map(|(a, _)| *a).collect();
        for a in &gone {
            map.remove(a);
        }
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|_, at| at.elapsed() < Duration::from_secs(7 * 86_400));
        gone
    }

    /// `today`, `this_week` or nothing.
    pub fn last_seen(&self, account: i64) -> Option<&'static str> {
        let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.get(&account).map(|at| if at.elapsed() < Duration::from_secs(86_400) { "today" } else { "this_week" })
    }
}

/// Whether `viewer` may see `target`'s presence at all.
pub async fn may_see(conn: &mut PgConnection, viewer: i64, target: i64) -> ApiResult<bool> {
    if viewer == target {
        return Ok(true);
    }
    let Some(r) = sqlx::query("SELECT privacy, active_crew_id, status FROM accounts WHERE id = $1").bind(target).fetch_optional(&mut *conn).await? else {
        return Ok(false);
    };
    if !matches!(r.get::<String, _>("status").as_str(), "active" | "suspended") {
        return Ok(false);
    }
    let p = Privacy::from_db(&r.get::<Value, _>("privacy"));
    if p.appear_offline || p.online == Audience::Nobody {
        return Ok(false);
    }
    if blocked_either(conn, viewer, target).await? {
        return Ok(false);
    }
    if friends(conn, viewer, target).await? {
        return Ok(true);
    }
    let crew: Option<i64> = r.get("active_crew_id");
    Ok(match crew {
        Some(c) => sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM crew_members WHERE crew_id = $1 AND account_id = $2)").bind(c).bind(viewer).fetch_one(&mut *conn).await?,
        None => false,
    })
}

/// The session an account sits in (a bound seat in a running session).
pub async fn session_of(conn: &mut PgConnection, account: i64) -> ApiResult<Option<(i64, String, String, i64, i16)>> {
    let r = sqlx::query(
        "SELECT s.id, s.name, s.lobby_type, s.max_players,
                (SELECT count(*) FROM session_seats x WHERE x.session_id = s.id AND x.bound AND x.freed_at IS NULL) AS players
         FROM session_seats t JOIN sessions s ON s.id = t.session_id
         WHERE t.account_id = $1 AND t.bound AND t.freed_at IS NULL AND s.state <> 'ended'
         ORDER BY t.issued_at DESC LIMIT 1",
    )
    .bind(account)
    .fetch_optional(conn)
    .await?;
    Ok(r.map(|r| (r.get("id"), r.get("name"), r.get("lobby_type"), r.get("players"), r.get("max_players"))))
}

/// `target`'s presence as `viewer` sees it.
pub async fn view(s: &AppState, conn: &mut PgConnection, viewer: i64, target: i64) -> ApiResult<Value> {
    let public: i64 = sqlx::query_scalar("SELECT public_id FROM accounts WHERE id = $1").bind(target).fetch_one(&mut *conn).await?;
    let id = ids::public_id_text(public);
    if !may_see(conn, viewer, target).await? {
        return Ok(json!({ "account": id, "state": "offline" }));
    }
    if let Some((sid, name, lobby, players, max)) = session_of(conn, target).await? {
        let joinable = viewer != target && crate::sessions::may_join(conn, sid, viewer).await?.is_some();
        let mut session = json!({ "name": name, "lobby": lobby, "players": players, "max": max, "joinable": joinable });
        if joinable || viewer == target {
            session["id"] = json!(sid.to_string());
        }
        return Ok(json!({ "account": id, "state": "session", "session": session }));
    }
    Ok(match s.presence.current(target) {
        Some(b) => json!({ "account": id, "state": b.name() }),
        None => json!({ "account": id, "state": "offline", "last_seen": s.presence.last_seen(target) }),
    })
}

/// Who might see an account's presence: friends and active-crew mates.
async fn audience(conn: &mut PgConnection, target: i64) -> ApiResult<Vec<i64>> {
    Ok(sqlx::query_scalar(
        "SELECT CASE WHEN a = $1 THEN b ELSE a END FROM friendships WHERE a = $1 OR b = $1
         UNION
         SELECT m.account_id FROM crew_members m JOIN accounts x ON x.active_crew_id = m.crew_id WHERE x.id = $1 AND m.account_id <> $1",
    )
    .bind(target)
    .fetch_all(conn)
    .await?)
}

/// Tells everyone who reads a stream and may care how `target` looks now.
pub async fn changed(s: &AppState, target: i64) -> ApiResult<()> {
    let mut conn = s.pool.acquire().await?;
    for viewer in audience(&mut conn, target).await? {
        if s.streams.reading(viewer) {
            let v = view(s, &mut conn, viewer, target).await?;
            s.streams.push(viewer, "presence", v);
        }
    }
    if s.streams.reading(target) {
        let v = view(s, &mut conn, target, target).await?;
        s.streams.push(target, "presence", v);
    }
    Ok(())
}

/// Sends `viewer` the plain "offline" of `target` (after a block or unfriending).
pub async fn hide(s: &AppState, conn: &mut PgConnection, viewer: i64, target: i64) -> ApiResult<()> {
    if s.streams.reading(viewer) {
        let public: i64 = sqlx::query_scalar("SELECT public_id FROM accounts WHERE id = $1").bind(target).fetch_one(conn).await?;
        s.streams.push(viewer, "presence", json!({ "account": ids::public_id_text(public), "state": "offline" }));
    }
    Ok(())
}

/// A heartbeat from a launcher.
pub async fn beat(s: &AppState, account: i64, state: Beat) -> ApiResult<()> {
    if s.presence.record(account, state) {
        changed(s, account).await?;
    }
    Ok(())
}

/// Ends heartbeats that ran out (every 15 s).
pub async fn expire_loop(s: AppState) {
    let mut every = tokio::time::interval(Duration::from_secs(15));
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        for a in s.presence.expire() {
            if let Err(e) = changed(&s, a).await {
                tracing::warn!("presence: {}", e.message);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeats_change_and_expire() {
        let p = Presence::default();
        assert!(p.record(1, Beat::Online));
        assert!(!p.record(1, Beat::Online), "the same state again is no change");
        assert!(p.record(1, Beat::Story));
        assert_eq!(p.current(1), Some(Beat::Story));
        assert_eq!(p.current(2), None);
        assert!(p.expire().is_empty());
        assert_eq!(p.last_seen(1), Some("today"));
        assert!(p.forget(1));
        assert_eq!(p.current(1), None);
    }
}
