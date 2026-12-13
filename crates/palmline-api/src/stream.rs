// SPDX-License-Identifier: GPL-3.0-or-later
//! The event stream (design §4.6): one queue of events per account, read
//! by long-poll (`GET /v1/events/poll?after=<seq>&wait=25`) or over a
//! WebSocket (`GET /v1/events`, the token in the first message).
//!
//! - Envelope: `{ "seq": 1042, "type": "…", "at": "…", "data": { … } }`;
//!   `seq` counts per account. The last 200 events, at most 10 minutes
//!   old, are kept for catch-up, in memory (one API process).
//! - A reader that asks for events older than what is kept, or for a
//!   `seq` this process has not reached (the API restarted), gets
//!   `reset: true`: it reloads friends, invites and crews, then reads on.
//! - Queues are made when a launcher first reads; events for accounts
//!   that are not reading are not kept (their launcher loads the state
//!   when it starts).
//! - The client sends its presence (`online`, `away`, `story`) over the
//!   WebSocket or with `POST /v1/presence`; see [`crate::presence`].
//! - At most 5 open WebSocket streams per account, one per device; a
//!   revoked device's stream gets `signed_out` and ends.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::error::{ApiResult, Body};
use crate::limits::per_min;
use crate::presence::Beat;
use crate::{AppState, Auth, now_unix, tokens};

/// Events kept per account.
pub const KEEP_EVENTS: usize = 200;
/// How long events are kept.
pub const KEEP_FOR: Duration = Duration::from_secs(600);
/// The longest a long-poll waits.
pub const MAX_WAIT_SECS: u64 = 30;
/// Open WebSocket streams per account.
pub const MAX_STREAMS: usize = 5;

/// One event as a launcher reads it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Envelope {
    pub seq: u64,
    #[serde(rename = "type")]
    pub kind: String,
    pub at: DateTime<Utc>,
    pub data: Value,
}

struct Queue {
    /// The last seq handed out.
    last: u64,
    events: VecDeque<(Instant, Envelope)>,
    notify: Arc<Notify>,
    /// Open WebSocket streams by device.
    streams: HashMap<i64, usize>,
    touched: Instant,
}

impl Queue {
    fn new() -> Queue {
        Queue { last: 0, events: VecDeque::new(), notify: Arc::new(Notify::new()), streams: HashMap::new(), touched: Instant::now() }
    }

    fn trim(&mut self, now: Instant) {
        while self.events.len() > KEEP_EVENTS || self.events.front().is_some_and(|(at, _)| now.saturating_duration_since(*at) > KEEP_FOR) {
            self.events.pop_front();
        }
    }
}

/// What a reader gets.
#[derive(Debug, Clone, Serialize)]
pub struct Batch {
    pub events: Vec<Envelope>,
    /// The seq to ask after next time.
    pub next: u64,
    /// Events were lost (too old, or the API restarted): reload the state.
    pub reset: bool,
}

/// All queues.
#[derive(Default)]
pub struct Streams {
    queues: Mutex<HashMap<i64, Queue>>,
    last_sweep: Mutex<Option<Instant>>,
}

impl Streams {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<i64, Queue>> {
        self.queues.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether an account reads its stream (has a queue).
    pub fn reading(&self, account: i64) -> bool {
        self.lock().contains_key(&account)
    }

    /// Adds an event for an account that reads its stream; returns its seq.
    pub fn push(&self, account: i64, kind: &str, data: Value) -> Option<u64> {
        self.sweep();
        let now = Instant::now();
        let mut map = self.lock();
        let q = map.get_mut(&account)?;
        q.last += 1;
        let e = Envelope { seq: q.last, kind: kind.to_owned(), at: Utc::now(), data };
        q.events.push_back((now, e));
        q.trim(now);
        q.notify.notify_waiters();
        Some(q.last)
    }

    /// The events after `after` (and makes the queue if there is none).
    pub fn since(&self, account: i64, after: u64) -> Batch {
        let now = Instant::now();
        let mut map = self.lock();
        let q = map.entry(account).or_insert_with(Queue::new);
        q.touched = now;
        q.trim(now);
        if after > q.last {
            // This process never handed out that seq: the API restarted.
            return Batch { events: q.events.iter().map(|(_, e)| e.clone()).collect(), next: q.last, reset: true };
        }
        let oldest = q.events.front().map_or(q.last + 1, |(_, e)| e.seq);
        let reset = after + 1 < oldest && after < q.last;
        let events: Vec<Envelope> = q.events.iter().filter(|(_, e)| e.seq > after).map(|(_, e)| e.clone()).collect();
        Batch { events, next: q.last, reset }
    }

    fn notifier(&self, account: i64) -> Arc<Notify> {
        self.lock().entry(account).or_insert_with(Queue::new).notify.clone()
    }

    /// Waits up to `wait` for events after `after`.
    pub async fn wait(&self, account: i64, after: u64, wait: Duration) -> Batch {
        let end = tokio::time::Instant::now() + wait;
        loop {
            let n = self.notifier(account);
            let notified = n.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let b = self.since(account, after);
            if !b.events.is_empty() || b.reset || tokio::time::Instant::now() >= end {
                return b;
            }
            if tokio::time::timeout_at(end, notified).await.is_err() {
                return self.since(account, after);
            }
        }
    }

    /// Registers an open WebSocket stream, if the limits allow it.
    fn open(self: &Arc<Self>, account: i64, device: i64) -> Option<StreamGuard> {
        let mut map = self.lock();
        let q = map.entry(account).or_insert_with(Queue::new);
        if q.streams.values().sum::<usize>() >= MAX_STREAMS || q.streams.get(&device).copied().unwrap_or(0) >= 1 {
            return None;
        }
        *q.streams.entry(device).or_default() += 1;
        Some(StreamGuard { streams: self.clone(), account, device })
    }

    /// Drops queues nobody has read for 10 minutes.
    fn sweep(&self) {
        let now = Instant::now();
        {
            let mut last = self.last_sweep.lock().unwrap_or_else(PoisonError::into_inner);
            if last.is_some_and(|l| now.saturating_duration_since(l) < Duration::from_secs(60)) {
                return;
            }
            *last = Some(now);
        }
        self.lock().retain(|_, q| !q.streams.is_empty() || now.saturating_duration_since(q.touched) < KEEP_FOR);
    }
}

/// Removes a stream from the count when dropped.
pub struct StreamGuard {
    streams: Arc<Streams>,
    account: i64,
    device: i64,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut map = self.streams.lock();
        if let Some(q) = map.get_mut(&self.account) {
            if let Some(n) = q.streams.get_mut(&self.device) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    q.streams.remove(&self.device);
                }
            }
            q.touched = Instant::now();
        }
    }
}

/// Whether a device is still signed in.
async fn device_alive(s: &AppState, auth: &Auth) -> ApiResult<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1 AND account_id = $2 AND revoked_at IS NULL AND expires_at > now())")
        .bind(auth.device)
        .bind(auth.account)
        .fetch_one(&s.pool)
        .await?)
}

#[derive(Deserialize)]
pub struct PollQuery {
    #[serde(default)]
    pub after: u64,
    #[serde(default)]
    pub wait: Option<u64>,
}

/// `GET /v1/events/poll?after=<seq>&wait=<secs>`
pub async fn poll(State(s): State<AppState>, auth: Auth, Query(q): Query<PollQuery>) -> ApiResult<Response> {
    s.limits.check(&format!("poll:{}", auth.device), per_min(120))?;
    if !device_alive(&s, &auth).await? {
        return Ok((StatusCode::UNAUTHORIZED, Json(json!({ "error": "signed_out", "message": "this device was signed out" }))).into_response());
    }
    let wait = Duration::from_secs(q.wait.unwrap_or(25).min(MAX_WAIT_SECS));
    let b = s.streams.wait(auth.account, q.after, wait).await;
    Ok(Json(b).into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresenceIn {
    pub state: Beat,
}

/// `POST /v1/presence { state: online|away|story }`: the launcher's heartbeat (every 60 s).
pub async fn post_presence(State(s): State<AppState>, auth: Auth, Body(b): Body<PresenceIn>) -> ApiResult<StatusCode> {
    s.limits.check(&format!("presence:{}", auth.device), per_min(30))?;
    crate::presence::beat(&s, auth.account, b.state).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/events` (WebSocket).
pub async fn websocket(State(s): State<AppState>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(4096).on_upgrade(move |socket| serve_ws(s, socket))
}

#[derive(Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
enum ClientMsg {
    Hello { access_token: String, #[serde(default)] after_seq: u64 },
    Presence { state: Beat },
}

async fn send_json(ws: &mut WebSocket, v: &impl Serialize) -> bool {
    match serde_json::to_string(v) {
        Ok(t) => ws.send(Message::Text(t.into())).await.is_ok(),
        Err(_) => false,
    }
}

async fn serve_ws(s: AppState, mut ws: WebSocket) {
    let hello = match tokio::time::timeout(Duration::from_secs(10), ws.recv()).await {
        Ok(Some(Ok(Message::Text(t)))) => serde_json::from_str::<ClientMsg>(t.as_str()).ok(),
        _ => None,
    };
    let Some(ClientMsg::Hello { access_token, after_seq }) = hello else {
        let _ = send_json(&mut ws, &json!({ "type": "error", "data": { "error": "bad_hello", "message": "the first message is hello with the access token" } })).await;
        return;
    };
    let Some(c) = tokens::verify_access(&s.config.access_key, &access_token, now_unix()) else {
        let _ = send_json(&mut ws, &json!({ "type": "error", "data": { "error": "unauthorized", "message": "the access token is invalid or expired" } })).await;
        return;
    };
    let auth = Auth { account: c.account, device: c.device };
    if !device_alive(&s, &auth).await.unwrap_or(false) {
        let _ = send_json(&mut ws, &json!({ "type": "signed_out", "data": {} })).await;
        return;
    }
    let Some(_guard) = s.streams.open(auth.account, auth.device) else {
        let _ = send_json(&mut ws, &json!({ "type": "error", "data": { "error": "too_many_streams", "message": "one stream per device, five per account" } })).await;
        return;
    };
    let mut after = after_seq;
    let mut last_check = Instant::now();
    let mut last_ping = Instant::now();
    loop {
        let b = s.streams.since(auth.account, after);
        if b.reset {
            // Lost events: the launcher reloads its state, then reads on.
            if !send_json(&mut ws, &json!({ "type": "reset", "data": { "next": b.next } })).await {
                return;
            }
        }
        for e in &b.events {
            if !send_json(&mut ws, e).await {
                return;
            }
        }
        after = b.events.last().map_or(b.next.min(after), |e| e.seq);
        if b.reset {
            after = b.next;
        }
        if last_check.elapsed() >= Duration::from_secs(60) {
            last_check = Instant::now();
            if !device_alive(&s, &auth).await.unwrap_or(true) {
                let _ = send_json(&mut ws, &json!({ "type": "signed_out", "data": {} })).await;
                return;
            }
        }
        if last_ping.elapsed() >= Duration::from_secs(25) {
            last_ping = Instant::now();
            if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                return;
            }
        }
        let n = s.streams.notifier(auth.account);
        let notified = n.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if s.streams.since(auth.account, after).events.is_empty() {
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                msg = ws.recv() => match msg {
                    Some(Ok(Message::Text(t))) => match serde_json::from_str::<ClientMsg>(t.as_str()) {
                        Ok(ClientMsg::Presence { state }) => {
                            if s.limits.check(&format!("presence:{}", auth.device), per_min(30)).is_ok() {
                                let _ = crate::presence::beat(&s, auth.account, state).await;
                            }
                        }
                        _ => {
                            let _ = send_json(&mut ws, &json!({ "type": "error", "data": { "error": "bad_message", "message": "expected a presence message" } })).await;
                        }
                    },
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => return,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queues_keep_order_and_report_lost_events() {
        let s = Streams::default();
        assert_eq!(s.push(1, "x", json!({})), None, "no queue: not kept");
        let b = s.since(1, 0);
        assert!(b.events.is_empty() && !b.reset && b.next == 0);
        for i in 0..(KEEP_EVENTS + 5) {
            s.push(1, "n", json!({ "i": i }));
        }
        let b = s.since(1, 0);
        assert!(b.reset, "the first five are gone");
        assert_eq!(b.events.len(), KEEP_EVENTS);
        assert_eq!(b.next, (KEEP_EVENTS + 5) as u64);
        let b = s.since(1, 200);
        assert!(!b.reset);
        assert_eq!(b.events.iter().map(|e| e.seq).collect::<Vec<_>>(), (201..=205).collect::<Vec<u64>>());
        assert!(s.since(1, 999).reset, "a seq from a former run");
    }

    #[test]
    fn streams_per_device_and_account_are_limited() {
        let s = Arc::new(Streams::default());
        let a = s.open(7, 1).unwrap();
        assert!(s.open(7, 1).is_none(), "one per device");
        let more: Vec<_> = (2..=5).map(|d| s.open(7, d).unwrap()).collect();
        assert!(s.open(7, 6).is_none(), "five per account");
        drop(a);
        assert!(s.open(7, 1).is_some());
        drop(more);
    }

    #[tokio::test]
    async fn waiting_wakes_on_a_push() {
        let s = Arc::new(Streams::default());
        s.since(3, 0);
        let s2 = s.clone();
        let t = tokio::spawn(async move { s2.wait(3, 0, Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        s.push(3, "hello", json!({ "x": 1 }));
        let b = t.await.unwrap();
        assert_eq!(b.events.len(), 1);
        assert_eq!(b.events[0].kind, "hello");
    }
}
