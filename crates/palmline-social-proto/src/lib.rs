// SPDX-License-Identifier: GPL-3.0-or-later
//! The formats Palmline's social backend shares with the game.
//!
//! - The hub's UDP frames, the launcher's bundle, the identity in netcode's
//!   user data and the lobby types come from `palmline_net::hub`, the one
//!   source the game builds from too; they are re-exported here.
//! - [`ticket`]: the hub ticket, signed with Ed25519 by whoever issues
//!   tickets (later the API) and checked by the hub with the public key
//!   alone, without a database.
//! - [`mint`]: making a whole bundle for a seat: ticket, connect token,
//!   identity. The hub's `mint-ticket` development command and later the
//!   API use it.
//! - [`internal`]: the messages between a hub and the API.

pub mod internal;
pub mod mint;
pub mod ticket;

pub use palmline_net::hub::{
    BIND_BYTES, BindError, Bundle, ChallengeRange, CloseReason, DEFAULT_HUB_PORT, Frame, FrameError, HUB_MARKER, HUB_PROTOCOL, HubIdentity,
    HubRole, LobbyType, MAX_HUB_PLAYERS, MAX_TICKET_BYTES, base64url, from_base64url, is_virtual, kind, mac_eq, peer_addr, peer_of,
    rebind_mac, session_netcode_key, unix_now,
};

/// 32 random bytes from the operating system (through renetcode).
pub fn random32() -> [u8; 32] {
    renetcode::generate_random_bytes::<32>()
}

/// 16 random bytes from the operating system.
pub fn random16() -> [u8; 16] {
    renetcode::generate_random_bytes::<16>()
}
