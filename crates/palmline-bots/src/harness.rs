// SPDX-License-Identifier: GPL-3.0-or-later
//! A hub and bots in one process on 127.0.0.1: the loopback tests and the
//! cheat scenario run on it. The hub is polled in the same thread as the
//! bots (the load test gives it a thread of its own instead).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use palmline_hub::checks::VehicleClass;
use palmline_hub::{Hub, HubConfig, HubEvent, MemoryApi};
use palmline_net::Bundle;
use palmline_social_proto::mint::{Issuer, Seat};
use palmline_social_proto::{HubRole, LobbyType, unix_now};

use crate::bot::{BOT_CAR_MODEL, Behaviour, Bot};

/// The hub's settings for tests: the bots' car is a car.
pub fn test_config(bind: SocketAddr, issuer: &Issuer) -> HubConfig {
    let mut c = HubConfig::new(bind, &issuer.hub_keys());
    c.checks.vehicle_classes.insert(BOT_CAR_MODEL, VehicleClass::Car);
    c
}

/// A hub with its API stub and an issuer for its tickets.
pub struct Harness {
    pub hub: Hub,
    pub api: MemoryApi,
    pub issuer: Issuer,
    pub bots: Vec<Bot>,
}

impl Harness {
    pub fn new() -> Harness {
        Harness::with(|_| {})
    }

    /// A harness whose hub settings `tune` may change.
    pub fn with(tune: impl FnOnce(&mut HubConfig)) -> Harness {
        let mut issuer = Issuer::generate(1, "127.0.0.1:0");
        let mut config = test_config("127.0.0.1:0".parse().expect("an address"), &issuer);
        tune(&mut config);
        let api = MemoryApi::default();
        let hub = Hub::bind(config, Box::new(api.clone())).expect("the hub binds");
        issuer.hub = hub.local_addr().expect("an address").to_string();
        Harness { hub, api, issuer, bots: Vec::new() }
    }

    pub fn addr(&self) -> SocketAddr {
        self.hub.local_addr().expect("an address")
    }

    /// A bundle for seat `peer` of `session`.
    pub fn bundle(&self, lobby: LobbyType, session: u64, peer: u16, name: &str) -> Bundle {
        let role = if peer == 0 { HubRole::Lead } else { HubRole::Member };
        self.issuer.bundle(&Seat::new(role, lobby, session, peer, 1000 + u64::from(peer), name), unix_now()).expect("a bundle")
    }

    /// Adds a bot in seat `peer` of `session`.
    pub fn add(&mut self, lobby: LobbyType, session: u64, peer: u16, behaviour: Behaviour) -> usize {
        let b = self.bundle(lobby, session, peer, &format!("Bot{peer}"));
        let center = [100.0 + 50.0 * f32::from(peer), 200.0, 30.0];
        self.bots.push(Bot::join(b, behaviour, center).expect("the bot starts"));
        self.bots.len() - 1
    }

    /// One round: the hub, then every bot.
    pub fn step(&mut self) {
        self.hub.poll(Duration::ZERO).expect("the hub runs");
        for b in &mut self.bots {
            b.step();
        }
        self.hub.poll(Duration::from_millis(1)).expect("the hub runs");
    }

    /// Steps until `done` or `limit` passes; whether `done` came.
    pub fn run_until(&mut self, limit: Duration, mut done: impl FnMut(&Harness) -> bool) -> bool {
        let end = Instant::now() + limit;
        while Instant::now() < end {
            self.step();
            if done(self) {
                return true;
            }
        }
        false
    }

    /// Steps for `time`.
    pub fn run_for(&mut self, time: Duration) {
        let end = Instant::now() + time;
        while Instant::now() < end {
            self.step();
        }
    }

    pub fn events(&self) -> Vec<HubEvent> {
        self.api.events()
    }
}

impl Default for Harness {
    fn default() -> Harness {
        Harness::new()
    }
}
