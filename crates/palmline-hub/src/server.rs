// SPDX-License-Identifier: GPL-3.0-or-later
//! The hub: one UDP port for every session it runs.
//!
//! - **Bind by ticket.** A game's first datagram is a `BIND` with its ticket.
//!   The hub checks the signature with the issuer's public key (no
//!   database), the expiry, the nonce (single use), the lobby type and the
//!   seat, then binds the address to (session, seat) and answers `BIND_OK`
//!   with a rebind key. A lead's ticket opens its session; a member's waits
//!   for it (`BIND_ERR(no session)`, the game tries again).
//! - **The session runs here.** Each session is `palmline-net`'s host logic
//!   in its hub seat: the hub hands it the netcode packets of its seats by
//!   virtual address and sends what it answers. Relaying, vehicle claims,
//!   hit ranges and rate limits are the host logic's; the plausibility
//!   checks (`checks`) are asked before anything is relayed.
//! - **No address goes anywhere.** Players see account numbers, names and
//!   crew tags; the session logic sees `fd50:6c6d::/96`. The hub keeps
//!   addresses in memory only and never logs them.
//! - **No amplification.** An unbound sender gets nothing but answers to a
//!   `BIND` (padded to 300 bytes; answers are at most 37) or a `PING` (the
//!   same size), and at most one refusal every 5 seconds.
//! - **Limits.** Datagrams and bytes per seat per second, signature checks
//!   per second, sessions and bound addresses in all.
//! - **Timeouts.** A seat silent for 10 s is dropped; a session with no
//!   seat for 30 s is closed. The lead leaving does not end the session.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use ed25519_dalek::VerifyingKey;
use palmline_net::wire::{PlayerId, SessionRules};
use palmline_net::{Host, HubHostConfig, SessionEvent};
use palmline_social_proto::mint::HubKeys;
use palmline_social_proto::ticket::Ticket;
use palmline_social_proto::{
    BindError, CloseReason, Frame, HUB_PROTOCOL, HubRole, LobbyType, MAX_HUB_PLAYERS, mac_eq, rebind_mac, session_netcode_key, unix_now,
};

use crate::checks::{CheckConfig, Finding, SharedChecks};
use crate::events::{Api, HubEvent, LeaveReason};

/// The hub's settings.
#[derive(Debug, Clone)]
pub struct HubConfig {
    pub bind: SocketAddr,
    /// The issuers' public keys, by key id.
    pub keys: Vec<(u8, VerifyingKey)>,
    /// Shared with the issuer: each session's netcode key derives from it.
    pub netcode_master: [u8; 32],
    pub max_sessions: usize,
    pub max_bound: usize,
    /// A seat silent this long is dropped.
    pub peer_timeout: Duration,
    /// A session with no seat this long is closed.
    pub empty_session_timeout: Duration,
    /// How long a kicked seat keeps getting packets (its `Reject` gets through).
    pub kick_grace: Duration,
    /// How often every session is stepped (a game frame at 60 Hz): what
    /// came in between waits for the step, and each seat gets one
    /// acknowledgement per step rather than one per datagram.
    pub tick: Duration,
    pub peer_datagrams_per_sec: f32,
    pub peer_bytes_per_sec: f32,
    /// Ticket signature checks per second, in all.
    pub binds_per_sec: f32,
    /// At most one refusal per address this often.
    pub refusal_gap: Duration,
    pub rules: SessionRules,
    pub checks: CheckConfig,
}

impl HubConfig {
    pub fn new(bind: SocketAddr, keys: &HubKeys) -> HubConfig {
        HubConfig {
            bind,
            keys: vec![(keys.key_id, keys.public)],
            netcode_master: keys.netcode_master,
            max_sessions: 1000,
            max_bound: 16_000,
            peer_timeout: Duration::from_secs(10),
            empty_session_timeout: Duration::from_secs(30),
            kick_grace: Duration::from_millis(600),
            tick: Duration::from_micros(16_667),
            peer_datagrams_per_sec: 300.0,
            peer_bytes_per_sec: 128.0 * 1024.0,
            binds_per_sec: 500.0,
            refusal_gap: Duration::from_secs(5),
            rules: SessionRules { trainer_allowed: false, pvp: true },
            checks: CheckConfig::default(),
        }
    }
}

/// Datagrams and bytes (UDP payload; add 28 bytes a datagram for IPv4 + UDP).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    pub in_datagrams: u64,
    pub in_bytes: u64,
    pub out_datagrams: u64,
    pub out_bytes: u64,
}

impl Traffic {
    fn got(&mut self, n: usize) {
        self.in_datagrams += 1;
        self.in_bytes += n as u64;
    }

    fn sent(&mut self, n: usize) {
        self.out_datagrams += 1;
        self.out_bytes += n as u64;
    }

    /// `self - earlier`.
    pub fn since(&self, earlier: &Traffic) -> Traffic {
        Traffic {
            in_datagrams: self.in_datagrams - earlier.in_datagrams,
            in_bytes: self.in_bytes - earlier.in_bytes,
            out_datagrams: self.out_datagrams - earlier.out_datagrams,
            out_bytes: self.out_bytes - earlier.out_bytes,
        }
    }
}

/// The hub's counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HubStats {
    pub traffic: Traffic,
    pub dropped_unbound: u64,
    pub dropped_rate: u64,
    pub binds_ok: u64,
    pub binds_refused: u64,
    pub refusals_sent: u64,
    pub rebinds: u64,
    pub sessions_opened: u64,
    pub sessions_open: usize,
    pub seats_bound: usize,
    /// Progress events held back because their lobby does not count globally.
    pub progress_blocked: u64,
}

/// A token bucket.
#[derive(Debug, Clone)]
struct Bucket {
    tokens: f32,
    rate: f32,
    at: Instant,
}

impl Bucket {
    fn new(rate: f32, now: Instant) -> Bucket {
        Bucket { tokens: rate, rate, at: now }
    }

    fn take(&mut self, n: f32, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f32();
        self.at = now;
        self.tokens = (self.tokens + dt * self.rate).min(self.rate);
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }
}

/// One bound seat.
struct Slot {
    addr: SocketAddr,
    account: u64,
    key: [u8; 32],
    counter: u64,
    last_heard: Instant,
    datagrams: Bucket,
    bytes: Bucket,
    traffic: Traffic,
    player: Option<PlayerId>,
    /// Ends at the instant, with the frame to tell the game (if any).
    closing: Option<(Instant, Option<CloseReason>, LeaveReason)>,
}

struct HubSession {
    lobby: LobbyType,
    mods_allowed: bool,
    max: u8,
    host: Host,
    checks: SharedChecks,
    slots: HashMap<u16, Slot>,
    players: HashMap<PlayerId, u16>,
    empty_since: Option<Instant>,
    last_update: Instant,
    traffic: Traffic,
}

struct NonceUse {
    expires: u64,
    addr: SocketAddr,
    session: u64,
    peer: u16,
}

/// The hub.
pub struct Hub {
    socket: UdpSocket,
    config: HubConfig,
    sessions: HashMap<u64, HubSession>,
    addrs: HashMap<SocketAddr, (u64, u16)>,
    nonces: HashMap<[u8; 16], NonceUse>,
    refused: HashMap<SocketAddr, Instant>,
    binds: Bucket,
    banned: HashSet<u64>,
    api: Box<dyn Api>,
    stats: HubStats,
    buf: Vec<u8>,
    out: Vec<u8>,
    last_house: Instant,
}

/// Sends one frame (no error stops the hub).
fn send_frame(socket: &UdpSocket, out: &mut Vec<u8>, to: SocketAddr, frame: &Frame<'_>, traffic: &mut [&mut Traffic]) {
    frame.encode_into(out);
    match socket.send_to(out, to) {
        Ok(n) => {
            for t in traffic.iter_mut() {
                t.sent(n);
            }
        }
        Err(e) => tracing::debug!("hub: a datagram was not sent: {e}"),
    }
}

impl Hub {
    /// Binds the hub's port.
    pub fn bind(config: HubConfig, api: Box<dyn Api>) -> io::Result<Hub> {
        let socket = UdpSocket::bind(config.bind)?;
        socket.set_nonblocking(true)?;
        let now = Instant::now();
        Ok(Hub {
            socket,
            binds: Bucket::new(config.binds_per_sec, now),
            config,
            sessions: HashMap::new(),
            addrs: HashMap::new(),
            nonces: HashMap::new(),
            refused: HashMap::new(),
            banned: HashSet::new(),
            api,
            stats: HubStats::default(),
            buf: vec![0; 2048],
            out: Vec::with_capacity(2048),
            last_house: now,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn stats(&self) -> HubStats {
        HubStats { sessions_open: self.sessions.len(), seats_bound: self.addrs.len(), ..self.stats }
    }

    pub fn session_ids(&self) -> Vec<u64> {
        self.sessions.keys().copied().collect()
    }

    /// A session's traffic so far.
    pub fn session_traffic(&self, session: u64) -> Option<Traffic> {
        self.sessions.get(&session).map(|s| s.traffic)
    }

    /// A session's seats: (seat, account, traffic).
    pub fn session_seats(&self, session: u64) -> Vec<(u16, u64, Traffic)> {
        self.sessions.get(&session).map_or_else(Vec::new, |s| s.slots.iter().map(|(p, sl)| (*p, sl.account, sl.traffic)).collect())
    }

    /// The players in a session.
    pub fn session_players(&self, session: u64) -> usize {
        self.sessions.get(&session).map_or(0, |s| s.host.players().len())
    }

    /// The addresses a session's logic knows its players by (all virtual).
    pub fn session_logic_addrs(&self, session: u64) -> Vec<SocketAddr> {
        self.sessions.get(&session).map_or_else(Vec::new, |s| s.host.client_addrs())
    }

    fn key(&self, id: u8) -> Option<VerifyingKey> {
        self.config.keys.iter().find(|(k, _)| *k == id).map(|(_, v)| *v)
    }

    /// Hands an event to the API, holding back progress of lobbies that do
    /// not count globally (private, friends, crew): their state stays local.
    fn emit(&mut self, lobby: LobbyType, event: HubEvent) {
        if event.is_progress() && !lobby.counts_globally() {
            self.stats.progress_blocked += 1;
            return;
        }
        self.api.event(event);
    }

    /// One round: takes what came (waiting up to `wait` for the first
    /// datagram), steps the sessions, sends, and keeps house. Returns the
    /// datagrams taken.
    pub fn poll(&mut self, wait: Duration) -> io::Result<usize> {
        let mut n = self.drain()?;
        if n == 0 && !wait.is_zero() {
            self.socket.set_nonblocking(false)?;
            self.socket.set_read_timeout(Some(wait))?;
            let got = self.socket.recv_from(&mut self.buf);
            self.socket.set_nonblocking(true)?;
            match got {
                Ok((len, from)) => {
                    self.take_datagram(from, len);
                    n += 1 + self.drain()?;
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(e) => return Err(e),
            }
        }
        let now = Instant::now();
        self.update_sessions(now);
        if now.saturating_duration_since(self.last_house) >= Duration::from_millis(100) {
            self.last_house = now;
            self.housekeeping(now);
        }
        Ok(n)
    }

    /// Runs until `stop` is set.
    pub fn run(&mut self, stop: &std::sync::atomic::AtomicBool) -> io::Result<()> {
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            self.poll(Duration::from_millis(2))?;
        }
        self.shutdown();
        Ok(())
    }

    fn drain(&mut self) -> io::Result<usize> {
        let mut n = 0;
        loop {
            match self.socket.recv_from(&mut self.buf) {
                Ok((len, from)) => {
                    self.take_datagram(from, len);
                    n += 1;
                }
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => return Ok(n),
                // Windows: an ICMP "port unreachable" of an earlier send.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn take_datagram(&mut self, from: SocketAddr, len: usize) {
        let buf = std::mem::take(&mut self.buf);
        self.on_datagram(from, &buf[..len], Instant::now());
        self.buf = buf;
    }

    fn on_datagram(&mut self, from: SocketAddr, data: &[u8], now: Instant) {
        self.stats.traffic.got(data.len());
        let frame = Frame::decode(data);
        if let Some(&(sid, peer)) = self.addrs.get(&from) {
            let Some(s) = self.sessions.get_mut(&sid) else {
                self.addrs.remove(&from);
                return;
            };
            let Some(slot) = s.slots.get_mut(&peer) else {
                self.addrs.remove(&from);
                return;
            };
            if !slot.datagrams.take(1.0, now) || !slot.bytes.take(data.len() as f32, now) {
                self.stats.dropped_rate += 1;
                return;
            }
            slot.last_heard = now;
            slot.traffic.got(data.len());
            s.traffic.got(data.len());
            match frame {
                Ok(Frame::Data(packet)) => {
                    if slot.closing.is_none() || matches!(slot.closing, Some((_, _, LeaveReason::Kicked))) {
                        s.host.hub_deliver(peer, packet);
                    }
                }
                Ok(Frame::Ping(n)) => {
                    let (slot_t, sess_t) = (&mut slot.traffic, &mut s.traffic);
                    send_frame(&self.socket, &mut self.out, from, &Frame::Pong(n), &mut [slot_t, sess_t, &mut self.stats.traffic]);
                }
                Ok(Frame::Bind { version, ticket }) => self.on_bind(from, version, ticket, now),
                Ok(Frame::Rebind { session, peer, counter, mac }) => self.rebind(from, session, peer, counter, mac, now),
                _ => self.stats.dropped_unbound += 1,
            }
            return;
        }
        match frame {
            Ok(Frame::Bind { version, ticket }) => self.on_bind(from, version, ticket, now),
            Ok(Frame::Rebind { session, peer, counter, mac }) => self.rebind(from, session, peer, counter, mac, now),
            Ok(Frame::Ping(n)) if self.may_answer(from, now) => {
                send_frame(&self.socket, &mut self.out, from, &Frame::Pong(n), &mut [&mut self.stats.traffic]);
            }
            _ => self.stats.dropped_unbound += 1,
        }
    }

    /// Whether `addr` may get an answer now (one refusal per gap).
    fn may_answer(&mut self, addr: SocketAddr, now: Instant) -> bool {
        if let Some(at) = self.refused.get(&addr)
            && now.saturating_duration_since(*at) < self.config.refusal_gap
        {
            return false;
        }
        if self.refused.len() >= 65_536 {
            return false;
        }
        self.refused.insert(addr, now);
        true
    }

    fn refuse(&mut self, to: SocketAddr, why: BindError, now: Instant) {
        self.stats.binds_refused += 1;
        if self.may_answer(to, now) {
            self.stats.refusals_sent += 1;
            send_frame(&self.socket, &mut self.out, to, &Frame::BindErr(why), &mut [&mut self.stats.traffic]);
        }
    }

    fn on_bind(&mut self, from: SocketAddr, version: u8, ticket: &[u8], now: Instant) {
        if version != HUB_PROTOCOL {
            return self.refuse(from, BindError::Version, now);
        }
        if !self.binds.take(1.0, now) {
            return self.refuse(from, BindError::Busy, now);
        }
        let t = match Ticket::verify(ticket, |id| self.key(id), unix_now()) {
            Ok(t) => t,
            Err(e) => return self.refuse(from, e.bind_error(), now),
        };
        if let Some(used) = self.nonces.get(&t.nonce) {
            // The same game asking again (its BIND_OK was lost): answer again.
            if used.addr == from
                && self.addrs.get(&from) == Some(&(used.session, used.peer))
                && let Some(slot) = self.sessions.get(&used.session).and_then(|s| s.slots.get(&used.peer))
            {
                let ok = Frame::BindOk { peer: used.peer, rebind_key: slot.key, keepalive_ms: 250 };
                send_frame(&self.socket, &mut self.out, from, &ok, &mut [&mut self.stats.traffic]);
                return;
            }
            return self.refuse(from, BindError::Used, now);
        }
        if self.banned.contains(&t.account) {
            return self.refuse(from, BindError::Banned, now);
        }
        if !self.sessions.contains_key(&t.session) {
            if t.role != HubRole::Lead {
                return self.refuse(from, BindError::NoSession, now);
            }
            if self.sessions.len() >= self.config.max_sessions {
                return self.refuse(from, BindError::Busy, now);
            }
            if let Err(e) = self.open(&t, now) {
                tracing::warn!("hub: session {} did not open: {e}", t.session);
                return self.refuse(from, BindError::Busy, now);
            }
        }
        let s = self.sessions.get(&t.session).expect("opened");
        if s.lobby != t.lobby || s.mods_allowed != t.mods_allowed {
            return self.refuse(from, BindError::LobbyMismatch, now);
        }
        if t.peer >= u16::from(s.max) || s.slots.contains_key(&t.peer) {
            return self.refuse(from, BindError::Full, now);
        }
        if self.addrs.len() >= self.config.max_bound && !self.addrs.contains_key(&from) {
            return self.refuse(from, BindError::Busy, now);
        }
        // This address bound elsewhere: that seat ends.
        if let Some((osid, opeer)) = self.addrs.get(&from).copied() {
            self.unbind(osid, opeer, LeaveReason::Replaced, None);
        }
        let key = palmline_social_proto::random32();
        let slot = Slot {
            addr: from,
            account: t.account,
            key,
            counter: 0,
            last_heard: now,
            datagrams: Bucket::new(self.config.peer_datagrams_per_sec, now),
            bytes: Bucket::new(self.config.peer_bytes_per_sec, now),
            traffic: Traffic::default(),
            player: None,
            closing: None,
        };
        let lobby = t.lobby;
        let s = self.sessions.get_mut(&t.session).expect("opened");
        s.slots.insert(t.peer, slot);
        s.empty_since = None;
        self.addrs.insert(from, (t.session, t.peer));
        self.nonces.insert(t.nonce, NonceUse { expires: t.expires, addr: from, session: t.session, peer: t.peer });
        let ok = Frame::BindOk { peer: t.peer, rebind_key: key, keepalive_ms: 250 };
        send_frame(&self.socket, &mut self.out, from, &ok, &mut [&mut self.stats.traffic]);
        self.stats.binds_ok += 1;
        self.emit(lobby, HubEvent::PeerBound { session: t.session, account: t.account, peer: t.peer });
    }

    fn open(&mut self, t: &Ticket, now: Instant) -> Result<(), String> {
        let max = usize::from(t.max_players).min(MAX_HUB_PLAYERS);
        let mut host = Host::start_hub(HubHostConfig {
            session: t.session,
            netcode_key: session_netcode_key(&self.config.netcode_master, t.session),
            max_players: max,
            rules: self.config.rules,
        })
        .map_err(|e| e.to_string())?;
        let checks = SharedChecks::new(t.lobby, self.config.checks.clone());
        host.set_inspector(Box::new(checks.clone()));
        self.sessions.insert(
            t.session,
            HubSession {
                lobby: t.lobby,
                mods_allowed: t.mods_allowed,
                max: max as u8,
                host,
                checks,
                slots: HashMap::new(),
                players: HashMap::new(),
                empty_since: Some(now),
                last_update: now,
                traffic: Traffic::default(),
            },
        );
        self.stats.sessions_opened += 1;
        tracing::info!(session = t.session, lobby = t.lobby.name(), max, "hub: session opened");
        self.emit(
            t.lobby,
            HubEvent::SessionOpened { session: t.session, lobby: t.lobby, max_players: max as u8, counts_globally: t.lobby.counts_globally() },
        );
        Ok(())
    }

    fn rebind(&mut self, from: SocketAddr, sid: u64, peer: u16, counter: u64, mac: [u8; 16], now: Instant) {
        let Some(slot) = self.sessions.get_mut(&sid).and_then(|s| s.slots.get_mut(&peer)) else {
            self.stats.dropped_unbound += 1;
            return;
        };
        if counter <= slot.counter || !mac_eq(&mac, &rebind_mac(&slot.key, sid, peer, counter)) {
            self.stats.dropped_unbound += 1;
            return;
        }
        slot.counter = counter;
        slot.last_heard = now;
        if slot.addr == from {
            return;
        }
        let old = std::mem::replace(&mut slot.addr, from);
        self.addrs.remove(&old);
        if let Some(prev) = self.addrs.insert(from, (sid, peer))
            && prev != (sid, peer)
        {
            // The new address held another seat: that one ends.
            self.addrs.insert(from, (sid, peer));
            if let Some(s) = self.sessions.get_mut(&prev.0)
                && let Some(sl) = s.slots.get_mut(&prev.1)
            {
                sl.closing = Some((now, None, LeaveReason::Replaced));
            }
        }
        self.stats.rebinds += 1;
    }

    fn update_sessions(&mut self, now: Instant) {
        let mut events: Vec<(LobbyType, HubEvent)> = Vec::new();
        let tick = self.config.tick;
        let kick_grace = self.config.kick_grace;
        for (sid, s) in &mut self.sessions {
            if now.saturating_duration_since(s.last_update) < tick {
                continue;
            }
            let dt = now.saturating_duration_since(s.last_update);
            s.last_update = now;
            for e in s.host.update(dt) {
                match e {
                    SessionEvent::PlayerJoined(info) => {
                        if let Some(peer) = s.host.client_of(info.id).and_then(|c| u16::try_from(c).ok()) {
                            s.players.insert(info.id, peer);
                            if let Some(slot) = s.slots.get_mut(&peer) {
                                slot.player = Some(info.id);
                            }
                            events.push((
                                s.lobby,
                                HubEvent::PlayerJoined { session: *sid, account: info.account, player: info.id.0, name: info.nickname.clone() },
                            ));
                        }
                    }
                    SessionEvent::PlayerLeft(id) => {
                        if let Some(peer) = s.players.remove(&id)
                            && let Some(slot) = s.slots.get_mut(&peer)
                            && slot.closing.is_none()
                        {
                            slot.closing = Some((now, None, LeaveReason::Left));
                        }
                    }
                    SessionEvent::Dropped { player: Some(id), why } => {
                        // `PlayerLeft` came first and took the player off
                        // `players`; the seat still knows it.
                        if let Some(slot) = s.slots.values_mut().find(|slot| slot.player == Some(id)) {
                            slot.closing = Some((now + kick_grace, Some(CloseReason::Kicked), LeaveReason::Kicked));
                            events.push((s.lobby, HubEvent::Kicked { session: *sid, account: slot.account, why }));
                        }
                    }
                    _ => {}
                }
            }
            for f in s.checks.lock().take() {
                match f {
                    Finding::Violation { account, kind, detail } => {
                        events.push((s.lobby, HubEvent::Violation { session: *sid, account, kind, detail }));
                    }
                    Finding::Progress { account, play_secs, distance_m, kills } => {
                        events.push((s.lobby, HubEvent::Progress { session: *sid, account, play_secs, distance_m, kills }));
                    }
                    // The kick itself comes as the session's `Dropped`.
                    Finding::Kick { .. } => {}
                }
            }
            for (peer, packet) in s.host.hub_outgoing() {
                if let Some(slot) = s.slots.get_mut(&peer) {
                    send_frame(&self.socket, &mut self.out, slot.addr, &Frame::Data(&packet), &mut [
                        &mut slot.traffic,
                        &mut s.traffic,
                        &mut self.stats.traffic,
                    ]);
                }
            }
        }
        for (lobby, e) in events {
            self.emit(lobby, e);
        }
    }

    /// Ends a seat: tells the game (when `closed` says so), forgets the
    /// address, ends the connection in the session logic.
    fn unbind(&mut self, sid: u64, peer: u16, why: LeaveReason, closed: Option<CloseReason>) {
        let Some(s) = self.sessions.get_mut(&sid) else { return };
        let Some(slot) = s.slots.remove(&peer) else { return };
        if let Some(reason) = closed {
            send_frame(&self.socket, &mut self.out, slot.addr, &Frame::Closed(reason), &mut [&mut s.traffic, &mut self.stats.traffic]);
        }
        if self.addrs.get(&slot.addr) == Some(&(sid, peer)) {
            self.addrs.remove(&slot.addr);
        }
        s.host.hub_drop(peer);
        if let Some(p) = slot.player {
            s.players.remove(&p);
        }
        let lobby = s.lobby;
        self.emit(lobby, HubEvent::PeerLeft { session: sid, account: slot.account, peer, why });
    }

    fn housekeeping(&mut self, now: Instant) {
        let mut ends: Vec<(u64, u16, LeaveReason, Option<CloseReason>)> = Vec::new();
        let mut closes = Vec::new();
        for (sid, s) in &mut self.sessions {
            for (peer, slot) in &s.slots {
                match slot.closing {
                    Some((at, frame, why)) if now >= at => ends.push((*sid, *peer, why, frame)),
                    Some(_) => {}
                    None if now.saturating_duration_since(slot.last_heard) > self.config.peer_timeout => {
                        ends.push((*sid, *peer, LeaveReason::Timeout, Some(CloseReason::Timeout)));
                    }
                    None => {}
                }
            }
            s.checks.lock().tick(now);
            if s.slots.is_empty() {
                let since = *s.empty_since.get_or_insert(now);
                if now.saturating_duration_since(since) > self.config.empty_session_timeout {
                    closes.push(*sid);
                }
            } else {
                s.empty_since = None;
            }
        }
        for (sid, peer, why, frame) in ends {
            self.unbind(sid, peer, why, frame);
        }
        for sid in closes {
            self.close_session_with(sid, CloseReason::SessionClosed, "empty");
        }
        let unix = unix_now();
        self.nonces.retain(|_, u| u.expires > unix);
        let gap = self.config.refusal_gap;
        self.refused.retain(|_, at| now.saturating_duration_since(*at) < gap);
    }

    fn close_session_with(&mut self, sid: u64, reason: CloseReason, why: &'static str) {
        let Some(s) = self.sessions.get(&sid) else { return };
        let peers: Vec<u16> = s.slots.keys().copied().collect();
        for peer in peers {
            self.unbind(sid, peer, LeaveReason::SessionClosed, Some(reason));
        }
        let Some(mut s) = self.sessions.remove(&sid) else { return };
        // The logic's last step: players left, their progress counted.
        s.host.update(Duration::ZERO);
        s.host.shutdown();
        let lobby = s.lobby;
        for f in s.checks.lock().take() {
            if let Finding::Progress { account, play_secs, distance_m, kills } = f {
                self.emit(lobby, HubEvent::Progress { session: sid, account, play_secs, distance_m, kills });
            }
        }
        tracing::info!(session = sid, why, "hub: session closed");
        self.emit(lobby, HubEvent::SessionClosed { session: sid, why });
    }

    /// Closes a session (the API's command).
    pub fn close_session(&mut self, sid: u64) {
        self.close_session_with(sid, CloseReason::SessionClosed, "closed by the server");
    }

    /// Removes an account from a session (the API's command).
    pub fn kick(&mut self, sid: u64, account: u64) -> bool {
        let grace = self.config.kick_grace;
        let Some(s) = self.sessions.get_mut(&sid) else { return false };
        let Some((_, slot)) = s.slots.iter_mut().find(|(_, sl)| sl.account == account) else { return false };
        if let Some(p) = slot.player {
            s.host.kick(p);
        }
        slot.closing = Some((Instant::now() + grace, Some(CloseReason::Kicked), LeaveReason::Kicked));
        let lobby = s.lobby;
        self.emit(lobby, HubEvent::Kicked { session: sid, account, why: "removed by the server".to_owned() });
        true
    }

    /// Keeps an account out of every session from now on and removes it
    /// where it plays (the API's command; bans are decided by a person).
    pub fn ban(&mut self, account: u64) {
        self.banned.insert(account);
        let sids: Vec<u64> = self.sessions.iter().filter(|(_, s)| s.slots.values().any(|sl| sl.account == account)).map(|(id, _)| *id).collect();
        for sid in sids {
            self.kick(sid, account);
        }
    }

    /// Lets a banned account bind again (the API's command).
    pub fn unban(&mut self, account: u64) {
        self.banned.remove(&account);
    }

    /// The server allows an account one jump (e.g. a fast travel it ran).
    pub fn grant_teleport(&mut self, sid: u64, account: u64) {
        if let Some(s) = self.sessions.get(&sid) {
            s.checks.lock().grant_teleport(account, Instant::now());
        }
    }

    /// Ends every session, telling every game.
    pub fn shutdown(&mut self) {
        let sids: Vec<u64> = self.sessions.keys().copied().collect();
        for sid in sids {
            self.close_session_with(sid, CloseReason::HubShutdown, "hub shutting down");
        }
    }
}
