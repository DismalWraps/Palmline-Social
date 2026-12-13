// SPDX-License-Identifier: GPL-3.0-or-later
//! Headless players for the session hub.
//!
//! - [`bot`]: one player through `palmline-net`'s hub client, honest or
//!   cheating.
//! - [`harness`]: a hub and bots in one thread, for tests.
//! - [`load`]: the load test (the hub on a thread of its own, CPU and
//!   traffic measured).

pub mod bot;
pub mod harness;
pub mod load;

pub use bot::{BOT_CAR_MODEL, Behaviour, Bot};
pub use harness::Harness;
