// SPDX-License-Identifier: GPL-3.0-or-later
//! What the hub reports to the API. Phase 1 has no API: [`Api`] is the
//! seam, [`LogApi`] writes the events to the log and [`MemoryApi`] keeps
//! them for tests and the bots.
//!
//! Rule: progress (play time, distance, kills, later XP and money) is
//! reported only for lobbies whose type counts globally (public). The hub
//! enforces it at one place, `Hub::emit`, whatever produced the event.

use std::sync::{Arc, Mutex, PoisonError};

use palmline_social_proto::LobbyType;

/// Why a player's seat ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaveReason {
    Left,
    Timeout,
    Kicked,
    /// The address was bound to another session.
    Replaced,
    SessionClosed,
}

/// What a plausibility check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViolationKind {
    /// On foot, faster than its motion allows.
    Speed,
    /// A jump with no reason the hub knows.
    Teleport,
    VehicleSpeed,
    VehicleTeleport,
}

impl ViolationKind {
    /// Strike weight: teleports weigh more.
    pub fn weight(self) -> f32 {
        match self {
            ViolationKind::Speed | ViolationKind::VehicleSpeed => 1.0,
            ViolationKind::Teleport | ViolationKind::VehicleTeleport => 4.0,
        }
    }
}

/// An event for the API.
#[derive(Debug, Clone, PartialEq)]
pub enum HubEvent {
    SessionOpened { session: u64, lobby: LobbyType, max_players: u8, counts_globally: bool },
    SessionClosed { session: u64, why: &'static str },
    PeerBound { session: u64, account: u64, peer: u16 },
    PlayerJoined { session: u64, account: u64, player: u8, name: String },
    PeerLeft { session: u64, account: u64, peer: u16, why: LeaveReason },
    Violation { session: u64, account: u64, kind: ViolationKind, detail: String },
    Kicked { session: u64, account: u64, why: String },
    /// A player's progress in a public session (on leaving, and every few minutes).
    Progress { session: u64, account: u64, play_secs: u64, distance_m: u64, kills: u32 },
}

impl HubEvent {
    pub fn session(&self) -> u64 {
        match self {
            HubEvent::SessionOpened { session, .. }
            | HubEvent::SessionClosed { session, .. }
            | HubEvent::PeerBound { session, .. }
            | HubEvent::PlayerJoined { session, .. }
            | HubEvent::PeerLeft { session, .. }
            | HubEvent::Violation { session, .. }
            | HubEvent::Kicked { session, .. }
            | HubEvent::Progress { session, .. } => *session,
        }
    }

    /// Whether the event feeds global data (only allowed from lobbies that count globally).
    pub fn is_progress(&self) -> bool {
        matches!(self, HubEvent::Progress { .. })
    }
}

/// Where the hub's events go.
pub trait Api: Send {
    fn event(&mut self, event: HubEvent);
}

/// Writes events to the log (accounts as numbers, never an address).
pub struct LogApi;

impl Api for LogApi {
    fn event(&mut self, event: HubEvent) {
        tracing::info!("hub event: {event:?}");
    }
}

/// Keeps events in memory.
#[derive(Clone, Default)]
pub struct MemoryApi(pub Arc<Mutex<Vec<HubEvent>>>);

impl MemoryApi {
    pub fn events(&self) -> Vec<HubEvent> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

impl Api for MemoryApi {
    fn event(&mut self, event: HubEvent) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).push(event);
    }
}
