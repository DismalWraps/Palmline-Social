// SPDX-License-Identifier: GPL-3.0-or-later
//! The load test: a hub on a thread of its own (its CPU time measured
//! there), N bots in one session on 127.0.0.1, traffic counted at the hub
//! and at each bot. Numbers are UDP payload; "wire" adds 28 bytes a
//! datagram for IPv4 + UDP headers.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use palmline_hub::{Hub, HubStats, LogApi, Traffic, cpu};
use palmline_net::LinkStats;
use palmline_social_proto::mint::{Issuer, Seat};
use palmline_social_proto::{HubRole, LobbyType, unix_now};

use crate::bot::{Behaviour, Bot};
use crate::harness::test_config;

/// What to run.
#[derive(Debug, Clone)]
pub struct LoadConfig {
    pub bots: usize,
    pub secs: f64,
    pub behaviour: Behaviour,
    pub lobby: LobbyType,
}

/// What was measured over the window.
#[derive(Debug, Clone)]
pub struct LoadReport {
    pub config: LoadConfig,
    pub joined: usize,
    pub secs: f64,
    pub hub_cpu: Duration,
    pub hub: Traffic,
    pub session: Traffic,
    pub per_bot: Vec<LinkStats>,
}

#[derive(Clone, Copy, Default)]
struct Snapshot {
    stats: HubStats,
    cpu: Duration,
    session: Traffic,
}

fn diff(a: &LinkStats, b: &LinkStats) -> LinkStats {
    LinkStats {
        sent_datagrams: a.sent_datagrams - b.sent_datagrams,
        sent_bytes: a.sent_bytes - b.sent_bytes,
        received_datagrams: a.received_datagrams - b.received_datagrams,
        received_bytes: a.received_bytes - b.received_bytes,
    }
}

/// Runs the load test.
pub fn run(config: LoadConfig) -> Result<LoadReport, String> {
    let mut issuer = Issuer::generate(1, "127.0.0.1:0");
    let hub_config = test_config("127.0.0.1:0".parse().expect("an address"), &issuer);
    let stop = Arc::new(AtomicBool::new(false));
    let snap = Arc::new(Mutex::new(Snapshot::default()));
    let (tx, rx) = mpsc::channel();
    const SESSION: u64 = 1;
    let thread = {
        let (stop, snap) = (stop.clone(), snap.clone());
        std::thread::spawn(move || -> Result<(), String> {
            let mut hub = Hub::bind(hub_config, Box::new(LogApi)).map_err(|e| e.to_string())?;
            tx.send(hub.local_addr().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            let mut last = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                hub.poll(Duration::from_millis(2)).map_err(|e| e.to_string())?;
                if last.elapsed() >= Duration::from_millis(20) {
                    last = Instant::now();
                    *snap.lock().unwrap_or_else(PoisonError::into_inner) =
                        Snapshot { stats: hub.stats(), cpu: cpu::thread_cpu(), session: hub.session_traffic(SESSION).unwrap_or_default() };
                }
            }
            hub.shutdown();
            Ok(())
        })
    };
    let addr = rx.recv_timeout(Duration::from_secs(5)).map_err(|_| "the hub did not start".to_owned())?;
    issuer.hub = addr.to_string();
    let mut bots = Vec::new();
    for i in 0..config.bots {
        let role = if i == 0 { HubRole::Lead } else { HubRole::Member };
        let seat = Seat::new(role, config.lobby, SESSION, i as u16, 5000 + i as u64, &format!("Load{i}"));
        let bundle = issuer.bundle(&seat, unix_now())?;
        let center = [(i % 4) as f32 * 400.0, (i / 4) as f32 * 400.0, 30.0];
        bots.push(Bot::join(bundle, config.behaviour, center)?);
    }
    let step = |bots: &mut Vec<Bot>| {
        for b in bots.iter_mut() {
            b.step();
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    let start = Instant::now();
    while bots.iter().any(|b| b.me.is_none() && b.closed.is_none()) && start.elapsed() < Duration::from_secs(20) {
        step(&mut bots);
    }
    // Settle: everyone sees everyone.
    let settle = Instant::now();
    while settle.elapsed() < Duration::from_secs(2) {
        step(&mut bots);
    }
    let a = *snap.lock().unwrap_or_else(PoisonError::into_inner);
    let bots_a: Vec<LinkStats> = bots.iter().map(Bot::stats).collect();
    let t0 = Instant::now();
    while t0.elapsed().as_secs_f64() < config.secs {
        step(&mut bots);
    }
    let b = *snap.lock().unwrap_or_else(PoisonError::into_inner);
    let secs = t0.elapsed().as_secs_f64();
    let per_bot: Vec<LinkStats> = bots.iter().zip(&bots_a).map(|(bot, a)| diff(&bot.stats(), a)).collect();
    let joined = bots.iter().filter(|b| b.me.is_some() && b.closed.is_none()).count();
    for bot in &mut bots {
        bot.leave();
    }
    stop.store(true, Ordering::Relaxed);
    thread.join().map_err(|_| "the hub thread failed".to_owned())??;
    Ok(LoadReport {
        config,
        joined,
        secs,
        hub_cpu: b.cpu.saturating_sub(a.cpu),
        hub: b.stats.traffic.since(&a.stats.traffic),
        session: b.session.since(&a.session),
        per_bot,
    })
}

impl LoadReport {
    /// The report as lines of text.
    pub fn lines(&self) -> Vec<String> {
        let s = self.secs;
        let wire = |bytes: u64, datagrams: u64| (bytes + 28 * datagrams) as f64 / s / 1000.0;
        let n = self.per_bot.len().max(1) as f64;
        let up_payload = self.per_bot.iter().map(|b| b.sent_bytes).sum::<u64>() as f64 / n / s / 1000.0;
        let up_wire = self.per_bot.iter().map(|b| wire(b.sent_bytes, b.sent_datagrams)).sum::<f64>() / n;
        let down_payload = self.per_bot.iter().map(|b| b.received_bytes).sum::<u64>() as f64 / n / s / 1000.0;
        let down_wire = self.per_bot.iter().map(|b| wire(b.received_bytes, b.received_datagrams)).sum::<f64>() / n;
        let up_rate = self.per_bot.iter().map(|b| b.sent_datagrams).sum::<u64>() as f64 / n / s;
        let down_rate = self.per_bot.iter().map(|b| b.received_datagrams).sum::<u64>() as f64 / n / s;
        let datagrams = (self.hub.in_datagrams + self.hub.out_datagrams) as f64;
        let cpu_pct = self.hub_cpu.as_secs_f64() / s * 100.0;
        let us_per = if datagrams > 0.0 { self.hub_cpu.as_secs_f64() * 1e6 / datagrams } else { 0.0 };
        let session_in = wire(self.session.in_bytes, self.session.in_datagrams);
        let session_out = wire(self.session.out_bytes, self.session.out_datagrams);
        vec![
            format!(
                "load: {} bots ({:?}, {} lobby), {} joined, measured {:.1} s",
                self.config.bots,
                self.config.behaviour,
                self.config.lobby.name(),
                self.joined,
                s
            ),
            format!(
                "per player: up {up_payload:.2} KB/s payload, {up_wire:.2} KB/s wire ({:.0} kbit/s), {up_rate:.1} datagrams/s",
                up_wire * 8.0
            ),
            format!(
                "per player: down {down_payload:.2} KB/s payload, {down_wire:.2} KB/s wire ({:.0} kbit/s), {down_rate:.1} datagrams/s",
                down_wire * 8.0
            ),
            format!(
                "per session (hub): in {session_in:.1} KB/s, out {session_out:.1} KB/s wire ({:.2} Mbit/s out, {:.2} GB/h out); {:.0} datagrams/s in, {:.0} out",
                session_out * 8.0 / 1000.0,
                session_out * 3600.0 / 1e6,
                self.session.in_datagrams as f64 / s,
                self.session.out_datagrams as f64 / s
            ),
            format!("hub CPU: {cpu_pct:.2} % of one core ({us_per:.1} µs per datagram in or out)"),
        ]
    }
}
