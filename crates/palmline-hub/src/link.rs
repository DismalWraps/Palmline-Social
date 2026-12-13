// SPDX-License-Identifier: GPL-3.0-or-later
//! The hub's link to the API: [`LinkApi`] is the [`Api`] the hub reports
//! to, and a thread of its own keeps the internal WebSocket (design §4.7)
//! open, sends the events in order and hands the API's commands back.
//!
//! - Events wait in memory while the API is away (at most
//!   [`MAX_QUEUED`]; the oldest go first when it is full) and are resent
//!   after a reconnect from where the API's `Welcome` says it stands, so
//!   none is applied twice.
//! - Running sessions never wait for the API: the hub keeps playing when
//!   it is down; only new tickets stop (they come from the API).
//! - The link carries account numbers and session ids, never an address.

use std::collections::VecDeque;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use palmline_social_proto::internal::{ApiToHub, HubToApi, WireEvent, WireStats};
use tungstenite::protocol::WebSocket;
use tungstenite::{Message, Utf8Bytes};

use crate::events::{Api, HubEvent, LeaveReason};

/// Events kept while the API cannot be reached.
pub const MAX_QUEUED: usize = 50_000;

/// What the API asks of the hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubCommand {
    Kick { session: u64, account: u64 },
    Close { session: u64 },
    RevokeAccount { account: u64 },
    RestoreAccount { account: u64 },
}

/// Where and how to reach the API.
#[derive(Debug, Clone)]
pub struct LinkConfig {
    /// `ws://host:port/internal/hub`
    pub url: String,
    /// The shared key (a secret).
    pub key: String,
    /// This hub's name, e.g. `local-1`.
    pub hub_id: String,
}

/// The hub's [`Api`]: numbers each event and hands it to the link thread.
pub struct LinkApi {
    tx: Sender<(u64, WireEvent)>,
    seq: u64,
}

impl Api for LinkApi {
    fn event(&mut self, event: HubEvent) {
        self.seq += 1;
        // The thread is gone only at shutdown.
        let _ = self.tx.send((self.seq, wire(&event)));
    }
}

/// The running link: the API's commands, and a way to stop it.
pub struct Link {
    pub commands: Receiver<HubCommand>,
    stats: Sender<WireStats>,
    stop: Arc<AtomicBool>,
    force: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    connected: Arc<AtomicBool>,
}

impl Link {
    /// Starts the link thread; the hub gets the returned [`LinkApi`].
    pub fn start(config: LinkConfig) -> (LinkApi, Link) {
        let (tx, rx) = channel();
        let (ctx, crx) = channel();
        let (stx, srx) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        let force = Arc::new(AtomicBool::new(false));
        let connected = Arc::new(AtomicBool::new(false));
        let boot = hex(&palmline_social_proto::random16());
        let flags = Flags { stop: stop.clone(), force: force.clone(), connected: connected.clone() };
        let thread = std::thread::Builder::new()
            .name("hub-api-link".into())
            .spawn(move || run(config, boot, Inputs { events: rx, stats: srx }, ctx, flags))
            .expect("the link thread starts");
        (LinkApi { tx, seq: 0 }, Link { commands: crx, stats: stx, stop, force, thread: Some(thread), connected })
    }

    /// Whether the API has welcomed this hub and the link is up.
    pub fn connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    /// Reports the hub's counters to the API (dropped while it is away).
    pub fn send_stats(&self, stats: &crate::HubStats) {
        let _ = self.stats.send(wire_stats(stats));
    }

    /// The commands that came since the last call.
    pub fn take_commands(&self) -> Vec<HubCommand> {
        let mut out = Vec::new();
        loop {
            match self.commands.try_recv() {
                Ok(c) => out.push(c),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return out,
            }
        }
    }

    /// Stops the thread after it has tried to send what is queued (up to `wait`).
    pub fn stop(mut self, wait: Duration) {
        self.stop.store(true, Ordering::Relaxed);
        let end = Instant::now() + wait;
        if let Some(t) = self.thread.take() {
            while !t.is_finished() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(10));
            }
            self.force.store(true, Ordering::Relaxed);
            let _ = t.join();
        }
    }
}

/// Applies the API's commands to a hub.
pub fn apply(hub: &mut crate::Hub, command: HubCommand) {
    match command {
        HubCommand::Kick { session, account } => {
            hub.kick(session, account);
        }
        HubCommand::Close { session } => hub.close_session(session),
        HubCommand::RevokeAccount { account } => hub.ban(account),
        HubCommand::RestoreAccount { account } => hub.unban(account),
    }
}

fn wire(e: &HubEvent) -> WireEvent {
    match e.clone() {
        HubEvent::SessionOpened { session, lobby, max_players, counts_globally } => {
            WireEvent::SessionOpened { session, lobby: lobby.name().to_owned(), max_players, counts_globally }
        }
        HubEvent::SessionClosed { session, why } => WireEvent::SessionClosed { session, why: why.to_owned() },
        HubEvent::PeerBound { session, account, peer } => WireEvent::PeerBound { session, account, peer },
        HubEvent::PlayerJoined { session, account, player, name } => WireEvent::PlayerJoined { session, account, player, name },
        HubEvent::PeerLeft { session, account, peer, why } => WireEvent::PeerLeft { session, account, peer, why: leave_name(why).to_owned() },
        HubEvent::Violation { session, account, kind, detail } => {
            WireEvent::Violation { session, account, kind: format!("{kind:?}"), weight: kind.weight(), detail }
        }
        HubEvent::Kicked { session, account, why } => WireEvent::Kicked { session, account, why },
        HubEvent::Progress { session, account, play_secs, distance_m, kills } => WireEvent::Progress { session, account, play_secs, distance_m, kills },
    }
}

/// The counters as the API reads them.
pub fn wire_stats(s: &crate::HubStats) -> WireStats {
    WireStats {
        sessions: s.sessions_open as u32,
        seats: s.seats_bound as u32,
        in_bytes: s.traffic.in_bytes,
        out_bytes: s.traffic.out_bytes,
        in_datagrams: s.traffic.in_datagrams,
        out_datagrams: s.traffic.out_datagrams,
        binds_refused: s.binds_refused,
        progress_blocked: s.progress_blocked,
    }
}

fn leave_name(why: LeaveReason) -> &'static str {
    match why {
        LeaveReason::Left => "left",
        LeaveReason::Timeout => "timeout",
        LeaveReason::Kicked => "kicked",
        LeaveReason::Replaced => "replaced",
        LeaveReason::SessionClosed => "session_closed",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

type Socket = WebSocket<TcpStream>;

/// Splits `ws://host:port/path` into the address part.
fn host_port(url: &str) -> Result<String, String> {
    let rest = url.strip_prefix("ws://").ok_or("the API link must be a ws:// address (TLS ends at the reverse proxy)")?;
    let host = rest.split('/').next().unwrap_or_default();
    if host.is_empty() {
        return Err("the API link has no host".into());
    }
    Ok(if host.contains(':') && !host.ends_with(']') { host.to_owned() } else { format!("{host}:80") })
}

fn connect(config: &LinkConfig, boot: &str) -> Result<(Socket, u64), String> {
    let addr = host_port(&config.url)?;
    let target = addr.to_socket_addrs().map_err(|e| format!("{addr}: {e}"))?.next().ok_or_else(|| format!("{addr}: no address"))?;
    let stream = TcpStream::connect_timeout(&target, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
    let (mut ws, _) = tungstenite::client::client(config.url.as_str(), stream).map_err(|e| e.to_string())?;
    let hello = HubToApi::Hello { key: config.key.clone(), hub_id: config.hub_id.clone(), boot: boot.to_owned() };
    send(&mut ws, &hello)?;
    let last = loop {
        match ws.read().map_err(|e| e.to_string())? {
            Message::Text(t) => match serde_json::from_str::<ApiToHub>(t.as_str()) {
                Ok(ApiToHub::Welcome { last_seq }) => break last_seq,
                Ok(ApiToHub::Refused { why }) => return Err(format!("the API refused the hub: {why}")),
                _ => return Err("the API did not welcome the hub".into()),
            },
            Message::Ping(_) | Message::Pong(_) => {}
            _ => return Err("the API did not welcome the hub".into()),
        }
    };
    ws.get_mut().set_read_timeout(Some(Duration::from_millis(50))).map_err(|e| e.to_string())?;
    Ok((ws, last))
}

fn send(ws: &mut Socket, m: &HubToApi) -> Result<(), String> {
    let text = serde_json::to_string(m).map_err(|e| e.to_string())?;
    ws.send(Message::Text(Utf8Bytes::from(text))).map_err(|e| e.to_string())
}

fn timed_out(e: &tungstenite::Error) -> bool {
    matches!(e, tungstenite::Error::Io(io) if matches!(io.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut))
}

struct Flags {
    /// Flush what is queued, then stop.
    stop: Arc<AtomicBool>,
    /// Stop now.
    force: Arc<AtomicBool>,
    connected: Arc<AtomicBool>,
}

/// What the hub hands the link thread.
struct Inputs {
    events: Receiver<(u64, WireEvent)>,
    stats: Receiver<WireStats>,
}

fn run(config: LinkConfig, boot: String, inputs: Inputs, commands: Sender<HubCommand>, flags: Flags) {
    let Flags { stop, force, connected } = flags;
    let Inputs { events, stats } = inputs;
    let mut queue: VecDeque<(u64, WireEvent)> = VecDeque::new();
    let mut dropped = 0u64;
    let mut backoff = Duration::from_millis(250);
    let take = |queue: &mut VecDeque<(u64, WireEvent)>, dropped: &mut u64| {
        while let Ok(e) = events.try_recv() {
            if queue.len() >= MAX_QUEUED {
                queue.pop_front();
                *dropped += 1;
            }
            queue.push_back(e);
        }
    };
    while !stop.load(Ordering::Relaxed) {
        take(&mut queue, &mut dropped);
        while stats.try_recv().is_ok() {}
        let (mut ws, last) = match connect(&config, &boot) {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!("hub: the API link is down ({e}); retrying in {} ms", backoff.as_millis());
                let end = Instant::now() + backoff;
                while Instant::now() < end && !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(25));
                }
                backoff = (backoff * 2).min(Duration::from_secs(10));
                continue;
            }
        };
        backoff = Duration::from_millis(250);
        connected.store(true, Ordering::Relaxed);
        tracing::info!("hub: linked to the API");
        if dropped > 0 {
            tracing::warn!("hub: {dropped} events were dropped while the API was away");
            dropped = 0;
        }
        while queue.front().is_some_and(|(s, _)| *s <= last) {
            queue.pop_front();
        }
        let mut sent_upto = last;
        let mut last_ping = Instant::now();
        let failed = loop {
            take(&mut queue, &mut dropped);
            if stop.load(Ordering::Relaxed) && (queue.is_empty() || force.load(Ordering::Relaxed)) {
                let _ = ws.close(None);
                let _ = ws.flush();
                break None;
            }
            let mut error = None;
            let from = sent_upto;
            for (seq, ev) in queue.iter().filter(|(s, _)| *s > from) {
                if let Err(e) = send(&mut ws, &HubToApi::Event { seq: *seq, event: ev.clone() }) {
                    error = Some(e);
                    break;
                }
                sent_upto = *seq;
            }
            if let Some(e) = error {
                break Some(e);
            }
            if let Some(st) = std::iter::from_fn(|| stats.try_recv().ok()).last()
                && let Err(e) = send(&mut ws, &HubToApi::Stats { stats: st })
            {
                break Some(e);
            }
            if last_ping.elapsed() >= Duration::from_secs(15) {
                last_ping = Instant::now();
                if let Err(e) = ws.send(Message::Ping(Vec::new().into())) {
                    break Some(e.to_string());
                }
            }
            match ws.read() {
                Ok(Message::Text(t)) => match serde_json::from_str::<ApiToHub>(t.as_str()) {
                    Ok(ApiToHub::Ack { seq }) => {
                        while queue.front().is_some_and(|(s, _)| *s <= seq) {
                            queue.pop_front();
                        }
                    }
                    Ok(ApiToHub::Kick { session, account }) => {
                        let _ = commands.send(HubCommand::Kick { session, account });
                    }
                    Ok(ApiToHub::Close { session }) => {
                        let _ = commands.send(HubCommand::Close { session });
                    }
                    Ok(ApiToHub::RevokeAccount { account }) => {
                        let _ = commands.send(HubCommand::RevokeAccount { account });
                    }
                    Ok(ApiToHub::RestoreAccount { account }) => {
                        let _ = commands.send(HubCommand::RestoreAccount { account });
                    }
                    Ok(other) => tracing::debug!("hub: unexpected message from the API: {other:?}"),
                    Err(e) => tracing::warn!("hub: unreadable message from the API: {e}"),
                },
                Ok(Message::Close(_)) => break Some("the API closed the link".into()),
                Ok(_) => {}
                Err(e) if timed_out(&e) => {}
                Err(e) => break Some(e.to_string()),
            }
        };
        connected.store(false, Ordering::Relaxed);
        match failed {
            None => return,
            Some(e) => tracing::warn!("hub: the API link broke ({e}); reconnecting"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_addresses_need_ws_and_a_host() {
        assert_eq!(host_port("ws://api:8081/internal/hub").unwrap(), "api:8081");
        assert_eq!(host_port("ws://localhost/internal/hub").unwrap(), "localhost:80");
        assert!(host_port("wss://api/internal/hub").is_err());
        assert!(host_port("ws:///x").is_err());
    }

    #[test]
    fn events_keep_their_meaning_on_the_wire() {
        let w = wire(&HubEvent::PeerLeft { session: 1, account: 2, peer: 3, why: LeaveReason::Kicked });
        assert_eq!(w, WireEvent::PeerLeft { session: 1, account: 2, peer: 3, why: "kicked".into() });
        let v = wire(&HubEvent::Violation { session: 1, account: 2, kind: crate::ViolationKind::Teleport, detail: "x".into() });
        assert!(matches!(v, WireEvent::Violation { weight, .. } if weight == 4.0));
    }
}
