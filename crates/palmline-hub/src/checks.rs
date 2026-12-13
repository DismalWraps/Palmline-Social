// SPDX-License-Identifier: GPL-3.0-or-later
//! Server-side plausibility: what the hub checks before a public session
//! relays a player's movement (design §9A.3), and the progress it counts
//! for the API.
//!
//! - **Speed** per motion (on foot, swimming, falling, ragdoll) and per
//!   vehicle class (from the model, a table the hub is given; unknown
//!   models get the protocol's own limit). Checked twice: against the last
//!   accepted state (with slack for packets that arrive in bursts) and
//!   against an anchor up to two seconds old (sustained speed).
//! - **Teleports**: a jump beyond what the speed allows is refused unless
//!   the hub knows a reason: the spawn at joining, a respawn after the
//!   player's death, entering a vehicle that is where the player lands, a
//!   teleport the server granted (later: fast travel).
//! - A refused state is **not relayed**: the others never see the jump.
//!   Each violation adds strikes (teleports weigh more), strikes decay over
//!   time, and over the threshold the player is kicked from the session.
//!   Bans are never automatic: the API gets the violations, a person decides.
//!
//! Only lobbies that enforce checks run them (public). Private, friends
//! and crew lobbies are relayed as they come, and nothing in them is
//! counted: their state stays local.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use palmline_net::wire::{self, Message, Motion, PlayerId, PlayerInfo, PlayerState, VehicleId, VehicleState};
use palmline_net::{Inspector, Verdict};
use palmline_social_proto::LobbyType;

use crate::events::ViolationKind;

/// A vehicle's class, by which its top speed is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VehicleClass {
    Car,
    Bike,
    Boat,
    Helicopter,
    Plane,
}

impl VehicleClass {
    /// A generous top speed (m/s) before the margin.
    pub fn top_speed(self) -> f32 {
        match self {
            VehicleClass::Car => 80.0,
            VehicleClass::Bike => 75.0,
            VehicleClass::Boat => 40.0,
            VehicleClass::Helicopter => 90.0,
            VehicleClass::Plane => 160.0,
        }
    }
}

/// The checks' limits.
#[derive(Debug, Clone)]
pub struct CheckConfig {
    /// Walking, running, sprinting, jumping (m/s).
    pub on_foot: f32,
    pub swim: f32,
    /// Falling: any direction.
    pub fall: f32,
    /// Thrown about (explosions, hit by a car).
    pub ragdoll: f32,
    /// A vehicle's top speed is multiplied by this.
    pub vehicle_margin: f32,
    /// Vehicle models the hub knows, by the game's hash.
    pub vehicle_classes: HashMap<u32, VehicleClass>,
    /// Extra time allowed between two states (bursts after a hiccup).
    pub slack: Duration,
    /// Extra distance allowed always (m).
    pub margin_m: f32,
    /// The longest window of the sustained-speed check.
    pub anchor_window: Duration,
    /// How far from its owner a vehicle may first appear (m).
    pub spawn_radius_m: f32,
    /// How long after a death the respawn may jump.
    pub respawn_grace: Duration,
    /// Strikes that kick.
    pub kick_strikes: f32,
    /// Strikes that fade per second.
    pub strike_decay_per_sec: f32,
    /// How often progress goes to the API while a player stays.
    pub progress_every: Duration,
}

impl Default for CheckConfig {
    fn default() -> CheckConfig {
        CheckConfig {
            on_foot: 10.0,
            swim: 6.0,
            fall: 72.0,
            ragdoll: 40.0,
            vehicle_margin: 1.2,
            vehicle_classes: HashMap::new(),
            slack: Duration::from_millis(350),
            margin_m: 5.0,
            anchor_window: Duration::from_secs(2),
            spawn_radius_m: 100.0,
            respawn_grace: Duration::from_secs(30),
            kick_strikes: 20.0,
            strike_decay_per_sec: 0.2,
            progress_every: Duration::from_secs(300),
        }
    }
}

impl CheckConfig {
    fn vehicle_cap(&self, model: u32) -> f32 {
        self.vehicle_classes.get(&model).map_or(wire::MAX_VEHICLE_SPEED, |c| (c.top_speed() * self.vehicle_margin).min(wire::MAX_VEHICLE_SPEED))
    }

    fn motion_cap(&self, motion: Motion) -> f32 {
        match motion {
            Motion::Idle | Motion::Walk | Motion::Run | Motion::Sprint | Motion::Jump => self.on_foot,
            Motion::Swim => self.swim,
            Motion::Fall => self.fall,
            Motion::Ragdoll => self.ragdoll,
            Motion::InVehicle => wire::MAX_VEHICLE_SPEED,
        }
    }
}

/// What a check found for the API.
#[derive(Debug, Clone, PartialEq)]
pub enum Finding {
    Violation { account: u64, kind: ViolationKind, detail: String },
    Kick { account: u64, player: PlayerId, why: String },
    Progress { account: u64, play_secs: u64, distance_m: u64, kills: u32 },
}

/// A moving thing's last accepted place and the anchor of the sustained check.
#[derive(Debug, Clone)]
struct Track {
    pos: [f32; 3],
    at: Instant,
    cap: f32,
    anchor: [f32; 3],
    anchor_at: Instant,
    anchor_cap: f32,
}

enum Jump {
    Speed(f32),
    Teleport(f32),
}

impl Track {
    fn new(pos: [f32; 3], cap: f32, now: Instant) -> Track {
        Track { pos, at: now, cap, anchor: pos, anchor_at: now, anchor_cap: cap }
    }

    fn check(&mut self, pos: [f32; 3], cap: f32, now: Instant, cfg: &CheckConfig) -> Result<(), Jump> {
        let slack = cfg.slack.as_secs_f32();
        let step_cap = self.cap.max(cap);
        let dt = now.saturating_duration_since(self.at).as_secs_f32();
        let d = wire::distance(&self.pos, &pos);
        let allowed = step_cap * (dt + slack) + cfg.margin_m;
        if d > allowed {
            return Err(if d > allowed * 3.0 + 50.0 { Jump::Teleport(d) } else { Jump::Speed(d / (dt + slack)) });
        }
        let anchor_cap = self.anchor_cap.max(cap);
        let adt = now.saturating_duration_since(self.anchor_at).as_secs_f32();
        let ad = wire::distance(&self.anchor, &pos);
        if ad > anchor_cap * (adt + slack) + cfg.margin_m {
            return Err(Jump::Speed(ad / (adt + slack)));
        }
        self.pos = pos;
        self.at = now;
        self.cap = cap;
        self.anchor_cap = anchor_cap;
        if now.saturating_duration_since(self.anchor_at) >= cfg.anchor_window {
            self.anchor = pos;
            self.anchor_at = now;
            self.anchor_cap = cap;
        }
        Ok(())
    }

    fn reset(&mut self, pos: [f32; 3], cap: f32, now: Instant) {
        *self = Track::new(pos, cap, now);
    }
}

#[derive(Debug)]
struct PlayerRec {
    account: u64,
    track: Option<Track>,
    /// A jump the hub allows (respawn, granted teleport) until then.
    grace_until: Option<Instant>,
    strikes: f32,
    strikes_at: Instant,
    reported: HashMap<ViolationKind, Instant>,
    distance: f64,
    kills: u32,
    /// What went to the API so far.
    sent_at: Instant,
    sent_distance: f64,
    sent_kills: u32,
    kicked: bool,
}

/// One session's checks and counts.
pub struct Checks {
    lobby: LobbyType,
    config: CheckConfig,
    players: HashMap<PlayerId, PlayerRec>,
    vehicles: HashMap<(PlayerId, VehicleId), (Track, u32)>,
    findings: Vec<Finding>,
}

impl Checks {
    pub fn new(lobby: LobbyType, config: CheckConfig) -> Checks {
        Checks { lobby, config, players: HashMap::new(), vehicles: HashMap::new(), findings: Vec::new() }
    }

    /// The findings since the last call.
    pub fn take(&mut self) -> Vec<Finding> {
        std::mem::take(&mut self.findings)
    }

    /// The server allows `account` one jump (e.g. a fast travel it ran).
    pub fn grant_teleport(&mut self, account: u64, now: Instant) {
        if let Some(p) = self.players.values_mut().find(|p| p.account == account) {
            p.grace_until = Some(now + Duration::from_secs(10));
        }
    }

    /// Periodic progress of the players who stay.
    pub fn tick(&mut self, now: Instant) {
        if !self.lobby.counts_globally() {
            return;
        }
        let every = self.config.progress_every;
        let due: Vec<PlayerId> = self.players.iter().filter(|(_, p)| now.saturating_duration_since(p.sent_at) >= every).map(|(id, _)| *id).collect();
        for id in due {
            self.progress(id, now);
        }
    }

    fn progress(&mut self, id: PlayerId, now: Instant) {
        if !self.lobby.counts_globally() {
            return;
        }
        let Some(p) = self.players.get_mut(&id) else { return };
        let play_secs = now.saturating_duration_since(p.sent_at).as_secs();
        let distance_m = (p.distance - p.sent_distance).max(0.0) as u64;
        let kills = p.kills - p.sent_kills;
        p.sent_at = now;
        p.sent_distance = p.distance;
        p.sent_kills = p.kills;
        if !p.kicked {
            self.findings.push(Finding::Progress { account: p.account, play_secs, distance_m, kills });
        }
    }

    fn violation(&mut self, id: PlayerId, kind: ViolationKind, detail: String, now: Instant) -> Verdict {
        let (decay, kick_at) = (self.config.strike_decay_per_sec, self.config.kick_strikes);
        let Some(p) = self.players.get_mut(&id) else { return Verdict::Drop };
        let faded = now.saturating_duration_since(p.strikes_at).as_secs_f32() * decay;
        p.strikes = (p.strikes - faded).max(0.0) + kind.weight();
        p.strikes_at = now;
        let report = p.reported.get(&kind).is_none_or(|at| now.saturating_duration_since(*at) >= Duration::from_secs(1));
        if report {
            p.reported.insert(kind, now);
            self.findings.push(Finding::Violation { account: p.account, kind, detail: detail.clone() });
        }
        if p.strikes >= kick_at && !p.kicked {
            p.kicked = true;
            let why = format!("implausible movement ({kind:?}: {detail})");
            self.findings.push(Finding::Kick { account: p.account, player: id, why: why.clone() });
            return Verdict::Kick(why);
        }
        Verdict::Drop
    }

    fn in_grace(&mut self, id: PlayerId, now: Instant) -> bool {
        let Some(p) = self.players.get_mut(&id) else { return false };
        match p.grace_until {
            Some(until) if now <= until => {
                p.grace_until = None;
                true
            }
            _ => false,
        }
    }

    fn player_state(&mut self, id: PlayerId, s: &PlayerState, now: Instant) -> Verdict {
        let cap = match s.vehicle {
            Some((vehicle, _)) => self
                .vehicles
                .get(&(id, vehicle))
                .or_else(|| self.vehicles.iter().find(|((_, v), _)| *v == vehicle).map(|(_, t)| t))
                .map_or(wire::MAX_VEHICLE_SPEED, |(_, model)| self.config.vehicle_cap(*model)),
            None => self.config.motion_cap(s.anim.motion),
        };
        let speed = wire::distance(&s.velocity, &[0.0; 3]);
        if speed > cap * 1.5 + 2.0 {
            return self.violation(id, ViolationKind::Speed, format!("reported {speed:.0} m/s, at most {cap:.0}"), now);
        }
        let cfg = self.config.clone();
        let Some(p) = self.players.get_mut(&id) else { return Verdict::Relay };
        let Some(track) = &mut p.track else {
            // The spawn at joining.
            p.track = Some(Track::new(s.position, cap, now));
            return Verdict::Relay;
        };
        let before = track.pos;
        match track.check(s.position, cap, now, &cfg) {
            Ok(()) => {
                p.distance += f64::from(wire::distance(&before, &s.position));
                Verdict::Relay
            }
            Err(jump) => {
                // Entering a vehicle that is where the player lands.
                let into_vehicle = s.vehicle.is_some_and(|(v, _)| {
                    self.vehicles.iter().any(|((_, vid), (t, _))| *vid == v && wire::distance(&t.pos, &s.position) <= 15.0)
                });
                if into_vehicle || self.in_grace(id, now) {
                    if let Some(t) = self.players.get_mut(&id).and_then(|p| p.track.as_mut()) {
                        t.reset(s.position, cap, now);
                    }
                    return Verdict::Relay;
                }
                match jump {
                    Jump::Teleport(d) => self.violation(id, ViolationKind::Teleport, format!("jumped {d:.0} m"), now),
                    Jump::Speed(v) => self.violation(id, ViolationKind::Speed, format!("{v:.0} m/s on {:?}, at most {cap:.0}", s.anim.motion), now),
                }
            }
        }
    }

    fn vehicle_state(&mut self, id: PlayerId, v: &VehicleState, now: Instant) -> Verdict {
        let cap = self.config.vehicle_cap(v.model);
        let speed = wire::distance(&v.velocity, &[0.0; 3]);
        if speed > cap * 1.1 + 2.0 {
            return self.violation(id, ViolationKind::VehicleSpeed, format!("reported {speed:.0} m/s, at most {cap:.0}"), now);
        }
        let cfg = self.config.clone();
        let key = (id, v.vehicle);
        let Some((track, model)) = self.vehicles.get_mut(&key) else {
            // A vehicle's first state: near its owner (spawned or taken over).
            let owner_at = self.players.get(&id).and_then(|p| p.track.as_ref()).map(|t| t.pos);
            if let Some(at) = owner_at
                && wire::distance(&at, &v.position) > cfg.spawn_radius_m
                && !self.in_grace(id, now)
            {
                let d = wire::distance(&at, &v.position);
                return self.violation(id, ViolationKind::VehicleTeleport, format!("appeared {d:.0} m from its driver"), now);
            }
            self.vehicles.insert(key, (Track::new(v.position, cap, now), v.model));
            return Verdict::Relay;
        };
        *model = v.model;
        match track.check(v.position, cap, now, &cfg) {
            Ok(()) => Verdict::Relay,
            Err(_) if self.in_grace(id, now) => {
                if let Some((t, _)) = self.vehicles.get_mut(&key) {
                    t.reset(v.position, cap, now);
                }
                Verdict::Relay
            }
            Err(Jump::Teleport(d)) => self.violation(id, ViolationKind::VehicleTeleport, format!("jumped {d:.0} m"), now),
            Err(Jump::Speed(s)) => self.violation(id, ViolationKind::VehicleSpeed, format!("{s:.0} m/s, at most {cap:.0}"), now),
        }
    }

    fn inspect(&mut self, id: PlayerId, message: &Message, now: Instant) -> Verdict {
        if !self.lobby.enforces_checks() {
            return Verdict::Relay;
        }
        match message {
            Message::Player(s) => self.player_state(id, s, now),
            Message::Vehicle(v) => self.vehicle_state(id, v, now),
            Message::VehicleGone { vehicle, .. } => {
                self.vehicles.remove(&(id, *vehicle));
                Verdict::Relay
            }
            Message::VehicleTransfer { .. } | Message::VehicleClaim { .. } => Verdict::Relay,
            Message::Died { killer, .. } => {
                let grace = self.config.respawn_grace;
                if let Some(p) = self.players.get_mut(&id) {
                    p.grace_until = Some(now + grace);
                }
                if let Some(k) = killer.and_then(|k| self.players.get_mut(&k)) {
                    k.kills += 1;
                }
                Verdict::Relay
            }
            _ => Verdict::Relay,
        }
    }

    fn joined(&mut self, info: &PlayerInfo, now: Instant) {
        if !self.lobby.enforces_checks() && !self.lobby.counts_globally() {
            return;
        }
        self.players.insert(
            info.id,
            PlayerRec {
                account: info.account,
                track: None,
                grace_until: None,
                strikes: 0.0,
                strikes_at: now,
                reported: HashMap::new(),
                distance: 0.0,
                kills: 0,
                sent_at: now,
                sent_distance: 0.0,
                sent_kills: 0,
                kicked: false,
            },
        );
    }

    fn left(&mut self, id: PlayerId, now: Instant) {
        self.progress(id, now);
        self.players.remove(&id);
        self.vehicles.retain(|(owner, _), _| *owner != id);
    }
}

/// The checks as the session's inspector; the hub keeps a second handle
/// to take the findings.
#[derive(Clone)]
pub struct SharedChecks(pub Arc<Mutex<Checks>>);

impl SharedChecks {
    pub fn new(lobby: LobbyType, config: CheckConfig) -> SharedChecks {
        SharedChecks(Arc::new(Mutex::new(Checks::new(lobby, config))))
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, Checks> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Inspector for SharedChecks {
    fn inspect(&mut self, player: PlayerId, message: &Message, now: Instant) -> Verdict {
        self.lock().inspect(player, message, now)
    }

    fn joined(&mut self, info: &PlayerInfo) {
        self.lock().joined(info, Instant::now());
    }

    fn left(&mut self, player: PlayerId) {
        self.lock().left(player, Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palmline_net::wire::{Anim, Character};

    fn state(pos: [f32; 3], motion: Motion) -> PlayerState {
        PlayerState {
            player: PlayerId(0),
            seq: 0,
            time_ms: 0,
            position: pos,
            velocity: [0.0; 3],
            heading: 0.0,
            anim: Anim { motion, ..Anim::default() },
            vehicle: None,
        }
    }

    fn checks(lobby: LobbyType) -> (Checks, Instant) {
        let mut c = Checks::new(lobby, CheckConfig::default());
        let now = Instant::now();
        c.joined(&PlayerInfo { account: 7, ..PlayerInfo::new(PlayerId(1), "A", Character::Jason) }, now);
        (c, now)
    }

    #[test]
    fn walking_passes_and_a_teleport_is_refused() {
        let (mut c, t0) = checks(LobbyType::Public);
        let p = PlayerId(1);
        for i in 0..60 {
            let at = t0 + Duration::from_millis(50 * i);
            let v = c.inspect(p, &Message::Player(state([i as f32 * 0.3, 0.0, 30.0], Motion::Run)), at);
            assert_eq!(v, Verdict::Relay, "step {i}");
        }
        let at = t0 + Duration::from_millis(3050);
        assert_eq!(c.inspect(p, &Message::Player(state([900.0, 0.0, 30.0], Motion::Run)), at), Verdict::Drop);
        assert!(matches!(c.take()[..], [Finding::Violation { kind: ViolationKind::Teleport, account: 7, .. }]));
    }

    #[test]
    fn a_respawn_may_jump_once() {
        let (mut c, t0) = checks(LobbyType::Public);
        let p = PlayerId(1);
        c.inspect(p, &Message::Player(state([0.0, 0.0, 30.0], Motion::Run)), t0);
        c.inspect(p, &Message::Died { player: p, killer: None, weapon: 0 }, t0);
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(c.inspect(p, &Message::Player(state([2000.0, 0.0, 30.0], Motion::Idle)), t1), Verdict::Relay);
        assert_eq!(c.inspect(p, &Message::Player(state([4000.0, 0.0, 30.0], Motion::Idle)), t1 + Duration::from_millis(50)), Verdict::Drop);
    }

    #[test]
    fn sustained_speed_is_caught_and_kicks() {
        let (mut c, t0) = checks(LobbyType::Public);
        let p = PlayerId(1);
        let mut kicked = false;
        for i in 0..200u64 {
            let at = t0 + Duration::from_millis(50 * i);
            // 40 m/s on foot: 2 m a step, small enough for the step check alone.
            if let Verdict::Kick(_) = c.inspect(p, &Message::Player(state([i as f32 * 2.0, 0.0, 30.0], Motion::Sprint)), at) {
                kicked = true;
                break;
            }
        }
        assert!(kicked);
        assert!(c.take().iter().any(|f| matches!(f, Finding::Violation { kind: ViolationKind::Speed, .. })));
    }

    #[test]
    fn private_lobbies_are_not_checked_nor_counted() {
        let (mut c, t0) = checks(LobbyType::Private);
        let p = PlayerId(1);
        c.inspect(p, &Message::Player(state([0.0, 0.0, 30.0], Motion::Run)), t0);
        assert_eq!(c.inspect(p, &Message::Player(state([9000.0, 0.0, 30.0], Motion::Run)), t0 + Duration::from_millis(50)), Verdict::Relay);
        c.left(p, t0 + Duration::from_secs(600));
        c.tick(t0 + Duration::from_secs(900));
        assert!(c.take().is_empty());
    }

    #[test]
    fn public_progress_is_counted() {
        let (mut c, t0) = checks(LobbyType::Public);
        let p = PlayerId(1);
        for i in 0..40u64 {
            c.inspect(p, &Message::Player(state([i as f32 * 0.25, 0.0, 30.0], Motion::Run)), t0 + Duration::from_millis(50 * i));
        }
        c.left(p, t0 + Duration::from_secs(60));
        match &c.take()[..] {
            [Finding::Progress { account: 7, play_secs: 60, distance_m, kills: 0 }] => assert!(*distance_m >= 9),
            other => panic!("{other:?}"),
        }
    }
}
