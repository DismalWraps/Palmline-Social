// SPDX-License-Identifier: GPL-3.0-or-later
//! A headless player: joins a hub session with a bundle, through the same
//! `palmline-net` client the game uses, and moves on a circle, sending at
//! the game's rates (player 20 Hz, vehicle 30 Hz, the lead's world 1 Hz).
//! The cheating kinds move in ways the hub must refuse.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use palmline_net::interp::{PLAYER_HZ, VEHICLE_HZ, WORLD_HZ};
use palmline_net::wire::{Anim, Character, Motion, PlayerId, PlayerState, VehicleId, VehicleState, WorldState};
use palmline_net::{Bundle, Client, HubJoinConfig, Identity, LinkStats, SessionEvent};

/// The model hash the bots' car uses; the hub's tests list it as a car.
pub const BOT_CAR_MODEL: u32 = 0xB07C_A201;

/// A bot's frame: the game steps its session once per frame (60 Hz).
pub const FRAME: Duration = Duration::from_micros(16_667);

/// How a bot moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Behaviour {
    /// On foot, 5 m/s on a 20 m circle.
    Walker,
    /// A car, 25 m/s on a 150 m circle.
    Driver,
    /// Cheat: on foot at 40 m/s, reporting 7 m/s.
    SpeedHack,
    /// Cheat: walks, and jumps 500 m every 3 s.
    Teleporter,
    /// Cheat: a car at 150 m/s, reporting 60 m/s.
    VehicleSpeedHack,
}

impl Behaviour {
    pub fn is_cheat(self) -> bool {
        matches!(self, Behaviour::SpeedHack | Behaviour::Teleporter | Behaviour::VehicleSpeedHack)
    }

    pub fn drives(self) -> bool {
        matches!(self, Behaviour::Driver | Behaviour::VehicleSpeedHack)
    }

    pub fn parse(text: &str) -> Option<Behaviour> {
        Some(match text {
            "walk" => Behaviour::Walker,
            "drive" => Behaviour::Driver,
            "speed" => Behaviour::SpeedHack,
            "teleport" => Behaviour::Teleporter,
            "vehicle-speed" => Behaviour::VehicleSpeedHack,
            _ => return None,
        })
    }

    /// (speed it moves, speed it reports, circle radius).
    fn motion(self) -> (f32, f32, f32) {
        match self {
            Behaviour::Walker | Behaviour::Teleporter => (5.0, 5.0, 20.0),
            Behaviour::Driver => (25.0, 25.0, 150.0),
            Behaviour::SpeedHack => (40.0, 7.0, 400.0),
            Behaviour::VehicleSpeedHack => (150.0, 60.0, 1500.0),
        }
    }
}

/// One headless player.
pub struct Bot {
    pub client: Client,
    pub behaviour: Behaviour,
    center: [f32; 3],
    angle: f32,
    offset: f32,
    last: Instant,
    next_jump: Instant,
    player_clock: palmline_net::SendClock,
    vehicle_clock: palmline_net::SendClock,
    world_clock: palmline_net::SendClock,
    seq: u32,
    started: Instant,
    /// Our player id, once joined.
    pub me: Option<PlayerId>,
    /// Why the session ended for us.
    pub closed: Option<String>,
    /// Other players whose states reached us.
    pub seen: HashSet<u8>,
    pub states_seen: u64,
    pub worlds_seen: u64,
    pub players_named: Vec<(u8, String, u64)>,
}

impl Bot {
    /// Joins with a bundle; `center` is where its circle lies.
    pub fn join(bundle: Bundle, behaviour: Behaviour, center: [f32; 3]) -> Result<Bot, String> {
        let identity = Identity {
            nickname: bundle.name.clone(),
            character: Character::Lucia,
            palmline_version: "0.1.0-bot".to_owned(),
            game_blake3: [0xB0; 32],
            mods: Vec::new(),
        };
        let client = Client::join_hub(HubJoinConfig { bundle, identity }).map_err(|e| e.to_string())?;
        let now = Instant::now();
        Ok(Bot {
            client,
            behaviour,
            center,
            angle: 0.0,
            offset: 0.0,
            last: now,
            next_jump: now + Duration::from_secs(3),
            player_clock: palmline_net::SendClock::new(PLAYER_HZ),
            vehicle_clock: palmline_net::SendClock::new(VEHICLE_HZ),
            world_clock: palmline_net::SendClock::new(WORLD_HZ),
            seq: 0,
            started: now,
            me: None,
            closed: None,
            seen: HashSet::new(),
            states_seen: 0,
            worlds_seen: 0,
            players_named: Vec::new(),
        })
    }

    pub fn stats(&self) -> LinkStats {
        self.client.link_stats().unwrap_or_default()
    }

    fn place(&self) -> ([f32; 3], [f32; 3], f32) {
        let (_, reported, radius) = self.behaviour.motion();
        let (s, c) = self.angle.sin_cos();
        let pos = [self.center[0] + radius * c + self.offset, self.center[1] + radius * s, self.center[2]];
        let vel = [-s * reported, c * reported, 0.0];
        (pos, vel, self.angle + std::f32::consts::FRAC_PI_2)
    }

    /// One step: network, movement, sends that are due. Steps come at most
    /// at the game's frame rate ([`FRAME`]); a call before that does nothing.
    pub fn step(&mut self) {
        let now = Instant::now();
        let dt = now.saturating_duration_since(self.last);
        if dt < FRAME {
            return;
        }
        self.last = now;
        if self.closed.is_some() {
            return;
        }
        for e in self.client.update(dt) {
            match e {
                SessionEvent::Joined { you, players, .. } => {
                    self.me = Some(you);
                    self.players_named.extend(players.into_iter().map(|p| (p.id.0, p.tag(), p.account)));
                }
                SessionEvent::PlayerJoined(p) => self.players_named.push((p.id.0, p.tag(), p.account)),
                SessionEvent::Player(s) => {
                    self.seen.insert(s.player.0);
                    self.states_seen += 1;
                }
                SessionEvent::Vehicle(_) => self.states_seen += 1,
                SessionEvent::World(_) => self.worlds_seen += 1,
                SessionEvent::Rejected(r) => self.closed = Some(format!("rejected: {}", r.reason)),
                SessionEvent::Disconnected(why) => {
                    self.closed.get_or_insert(why);
                }
                _ => {}
            }
        }
        if self.closed.is_some() || self.me.is_none() {
            return;
        }
        let (speed, _, radius) = self.behaviour.motion();
        self.angle = (self.angle + speed / radius * dt.as_secs_f32()) % std::f32::consts::TAU;
        if self.behaviour == Behaviour::Teleporter && now >= self.next_jump {
            self.next_jump = now + Duration::from_secs(3);
            self.offset += 500.0;
        }
        let time_ms = now.saturating_duration_since(self.started).as_millis() as u32;
        let (pos, vel, heading) = self.place();
        let heading = (heading + std::f32::consts::PI).rem_euclid(std::f32::consts::TAU) - std::f32::consts::PI;
        if self.behaviour.drives() && self.vehicle_clock.due(dt) {
            self.seq += 1;
            let half = heading / 2.0;
            self.client.send_vehicle(VehicleState {
                owner: PlayerId(0),
                vehicle: VehicleId(1),
                seq: self.seq,
                time_ms,
                model: BOT_CAR_MODEL,
                position: pos,
                rotation: [0.0, 0.0, half.sin(), half.cos()],
                velocity: vel,
                angular_velocity: [0.0, 0.0, 0.1],
                steer: 0.2,
                throttle: 0.6,
                brake: 0.0,
                engine_on: true,
                lights_on: false,
                siren_on: false,
                horn: false,
                colours: [1, 2],
            });
        }
        if self.player_clock.due(dt) {
            self.seq += 1;
            let drives = self.behaviour.drives();
            let motion = match self.behaviour {
                _ if drives => Motion::InVehicle,
                Behaviour::SpeedHack => Motion::Sprint,
                _ => Motion::Run,
            };
            self.client.send_player(PlayerState {
                player: PlayerId(0),
                seq: self.seq,
                time_ms,
                position: pos,
                velocity: vel,
                heading,
                anim: Anim { motion, move_blend: 2.0, aiming: false, crouching: false, weapon: 0 },
                vehicle: drives.then_some((VehicleId(1), -1)),
            });
        }
        if self.client.is_lead() && self.world_clock.due(dt) {
            self.seq += 1;
            self.client.send_world(WorldState {
                seq: self.seq,
                time_ms,
                hour: 12,
                minute: 0,
                second: 0,
                clock_paused: false,
                weather: 1,
                next_weather: 1,
                transition: 0.0,
            });
        }
    }

    /// Dies, killed by `killer` (for the progress counts).
    pub fn die(&mut self, killer: Option<PlayerId>) {
        self.client.died(killer, 0x1234);
    }

    pub fn leave(&mut self) {
        self.client.disconnect();
        self.closed.get_or_insert_with(|| "left".to_owned());
    }
}
