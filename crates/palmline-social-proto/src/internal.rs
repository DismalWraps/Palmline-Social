// SPDX-License-Identifier: GPL-3.0-or-later
//! The internal channel between a hub and the API (design §4.7): JSON
//! messages over a WebSocket that is never exposed to players (the docker
//! network or localhost; later TLS through the reverse proxy).
//!
//! - The hub connects and sends [`HubToApi::Hello`] with the shared key,
//!   its id and a random id of this run (`boot`).
//! - The API answers [`ApiToHub::Welcome`] with the last event it applied
//!   from this run; the hub drops what is older and sends the rest.
//! - Each [`HubToApi::Event`] carries a sequence number counted per run.
//!   The API applies it and its cursor in one transaction, then sends
//!   [`ApiToHub::Ack`]: an event resent after a reconnect is applied once.
//! - [`HubToApi::Stats`] carries the hub's counters now and then.
//! - Commands ([`ApiToHub::Kick`], [`ApiToHub::Close`],
//!   [`ApiToHub::RevokeAccount`]) go the other way at any time.
//!
//! Accounts are the public account numbers the tickets carry; no address
//! of any player is ever part of a message.

use serde::{Deserialize, Serialize};

/// The path of the channel on the API's internal port.
pub const INTERNAL_PATH: &str = "/internal/hub";

/// A hub's message to the API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubToApi {
    Hello { key: String, hub_id: String, boot: String },
    Event { seq: u64, event: WireEvent },
    /// The hub's counters (every `--stats` seconds; not numbered: the
    /// newest counts, one lost on a reconnect is no loss).
    Stats { stats: WireStats },
}

/// A hub's counters as it reports them: totals since its start, no
/// account and no address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireStats {
    pub sessions: u32,
    pub seats: u32,
    pub in_bytes: u64,
    pub out_bytes: u64,
    pub in_datagrams: u64,
    pub out_datagrams: u64,
    pub binds_refused: u64,
    pub progress_blocked: u64,
}

/// The API's message to a hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApiToHub {
    /// The last event of this hub run the API has applied (0: none).
    Welcome { last_seq: u64 },
    /// The hello was refused (wrong key); the hub tries again later.
    Refused { why: String },
    /// Events up to `seq` are applied.
    Ack { seq: u64 },
    /// Remove an account from a session.
    Kick { session: u64, account: u64 },
    /// End a session.
    Close { session: u64 },
    /// Remove an account from every session and keep it out (suspension,
    /// ban, deletion).
    RevokeAccount { account: u64 },
    /// Let a revoked account play again (ban lifted, suspension over).
    RestoreAccount { account: u64 },
}

/// What happened in a hub, as the API reads it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WireEvent {
    SessionOpened { session: u64, lobby: String, max_players: u8, counts_globally: bool },
    SessionClosed { session: u64, why: String },
    PeerBound { session: u64, account: u64, peer: u16 },
    PlayerJoined { session: u64, account: u64, player: u8, name: String },
    PeerLeft { session: u64, account: u64, peer: u16, why: String },
    Violation { session: u64, account: u64, kind: String, weight: f32, detail: String },
    Kicked { session: u64, account: u64, why: String },
    /// Only ever sent for lobbies that count globally (public); the API
    /// checks the session's lobby type again before it writes anything.
    Progress { session: u64, account: u64, play_secs: u64, distance_m: u64, kills: u32 },
}

impl WireEvent {
    pub fn session(&self) -> u64 {
        match self {
            WireEvent::SessionOpened { session, .. }
            | WireEvent::SessionClosed { session, .. }
            | WireEvent::PeerBound { session, .. }
            | WireEvent::PlayerJoined { session, .. }
            | WireEvent::PeerLeft { session, .. }
            | WireEvent::Violation { session, .. }
            | WireEvent::Kicked { session, .. }
            | WireEvent::Progress { session, .. } => *session,
        }
    }
}

/// Compares two secrets in constant time (for the shared key).
pub fn same_secret(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_as_json() {
        let m = HubToApi::Event { seq: 7, event: WireEvent::Progress { session: 1 << 62, account: 9, play_secs: 60, distance_m: 5, kills: 1 } };
        let text = serde_json::to_string(&m).unwrap();
        assert!(text.contains("\"type\":\"event\"") && text.contains("\"event\":\"progress\""), "{text}");
        assert_eq!(serde_json::from_str::<HubToApi>(&text).unwrap(), m);
        let st = HubToApi::Stats { stats: WireStats { sessions: 2, seats: 5, in_bytes: 9, ..WireStats::default() } };
        assert_eq!(serde_json::from_str::<HubToApi>(&serde_json::to_string(&st).unwrap()).unwrap(), st);
        let c = ApiToHub::Kick { session: 3, account: 4 };
        assert_eq!(serde_json::from_str::<ApiToHub>(&serde_json::to_string(&c).unwrap()).unwrap(), c);
        assert!(serde_json::from_str::<ApiToHub>("{\"type\":\"nuke\"}").is_err());
    }

    #[test]
    fn secrets_compare_whole() {
        assert!(same_secret("abc", "abc"));
        assert!(!same_secret("abc", "abd"));
        assert!(!same_secret("abc", "abcd"));
    }
}
