// SPDX-License-Identifier: GPL-3.0-or-later
//! `palmline-hub`: runs Palmline multiplayer sessions on the server.
//!
//! - [`server`]: the UDP port, binds by ticket, the sessions (the host
//!   logic of `palmline-net` in its hub seat), limits, timeouts.
//! - [`checks`]: plausibility (speed, teleports) and progress counting,
//!   for public lobbies only.
//! - [`events`]: what goes to the API.
//! - [`link`]: the internal channel to the API (events out, commands in).
//! - [`cpu`]: the CPU time of the calling thread, for measurements.

pub mod checks;
pub mod cpu;
pub mod events;
pub mod link;
pub mod server;

pub use events::{Api, HubEvent, LeaveReason, LogApi, MemoryApi, ViolationKind};
pub use link::{HubCommand, Link, LinkApi, LinkConfig};
pub use server::{Hub, HubConfig, HubStats, Traffic};
