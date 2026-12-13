// SPDX-License-Identifier: GPL-3.0-or-later
//! The hub end to end on 127.0.0.1, started in this process: bots join with
//! signed tickets through `palmline-net`'s hub client.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use palmline_bots::{Behaviour, Bot, Harness};
use palmline_hub::{HubEvent, ViolationKind};
use palmline_social_proto::mint::Seat;
use palmline_social_proto::{BIND_BYTES, Frame, HubRole, LobbyType, is_virtual, unix_now};

const S: u64 = 7;
const LONG: Duration = Duration::from_secs(10);

fn all_joined(h: &Harness) -> bool {
    h.bots.iter().all(|b| b.me.is_some())
}

#[test]
fn players_see_each_other_and_the_session_knows_no_address() {
    let mut h = Harness::new();
    h.add(LobbyType::Private, S, 0, Behaviour::Walker);
    h.add(LobbyType::Private, S, 1, Behaviour::Driver);
    assert!(h.run_until(LONG, all_joined), "{:?}", h.bots.iter().map(|b| &b.closed).collect::<Vec<_>>());
    assert!(h.run_until(LONG, |h| h.bots[0].seen.len() == 1 && h.bots[1].seen.len() == 1 && h.bots[1].worlds_seen > 0));
    let addrs = h.hub.session_logic_addrs(S);
    assert_eq!(addrs.len(), 2);
    assert!(addrs.iter().all(|a| is_virtual(*a)), "{addrs:?}");
    // What a player learns of another: id, name, account; no address.
    assert!(h.bots[1].players_named.iter().any(|(_, name, account)| name == "Bot0" && *account == 1000));
    assert!(h.events().iter().any(|e| matches!(e, HubEvent::SessionOpened { session: S, counts_globally: false, .. })));
}

#[test]
fn sixteen_players_fit_and_a_taken_seat_is_refused() {
    let mut h = Harness::new();
    for p in 0..16 {
        h.add(LobbyType::Public, S, p, Behaviour::Walker);
    }
    assert!(h.run_until(Duration::from_secs(20), all_joined));
    assert!(h.run_until(LONG, |h| h.bots.iter().all(|b| b.seen.len() == 15)));
    assert_eq!(h.hub.session_players(S), 16);
    // A second ticket for a seat that is taken.
    let b = h.issuer.bundle(&Seat::new(HubRole::Member, LobbyType::Public, S, 5, 77, "Late"), unix_now()).unwrap();
    h.bots.push(Bot::join(b, Behaviour::Walker, [0.0, 0.0, 30.0]).unwrap());
    assert!(h.run_until(LONG, |h| h.bots[16].closed.is_some()));
    assert!(h.bots[16].closed.as_deref().unwrap().contains("full"), "{:?}", h.bots[16].closed);
}

#[test]
fn forged_expired_used_and_mismatched_tickets_are_refused() {
    let mut h = Harness::new();
    h.add(LobbyType::Private, S, 0, Behaviour::Walker);
    assert!(h.run_until(LONG, all_joined));
    // Forged: one byte of the signed part changed.
    let mut forged = h.bundle(LobbyType::Private, S, 1, "Forger");
    forged.ticket[10] ^= 1;
    // Expired: issued an hour ago for 30 minutes.
    let expired = h.issuer.bundle(&Seat::new(HubRole::Member, LobbyType::Private, S, 2, 2, "Late"), unix_now() - 3600).unwrap();
    // Used: the lead's own bundle again, from another address.
    let lead_again = h.bundle(LobbyType::Private, S, 3, "Twice");
    // Another lobby type for the same session.
    let public = h.bundle(LobbyType::Public, S, 4, "Wrong");
    for b in [forged, expired, lead_again.clone(), public] {
        h.bots.push(Bot::join(b, Behaviour::Walker, [0.0, 0.0, 30.0]).unwrap());
    }
    assert!(h.run_until(LONG, |h| h.bots[3].me.is_some()), "the first use of a ticket works");
    h.bots.push(Bot::join(lead_again, Behaviour::Walker, [0.0, 0.0, 30.0]).unwrap());
    assert!(h.run_until(LONG, |h| [1, 2, 4, 5].iter().all(|i| h.bots[*i].closed.is_some())));
    let why = |i: usize| h.bots[i].closed.clone().unwrap();
    assert!(why(1).contains("not valid"), "{}", why(1));
    assert!(why(2).contains("expired"), "{}", why(2));
    assert!(why(4).contains("another kind of lobby"), "{}", why(4));
    assert!(why(5).contains("used already"), "{}", why(5));
    assert!(h.bots[0].closed.is_none());
}

#[test]
fn a_member_waits_for_the_lead_and_the_session_outlives_the_lead() {
    let mut h = Harness::with(|c| c.empty_session_timeout = Duration::from_secs(1));
    h.add(LobbyType::Friends, S, 1, Behaviour::Walker);
    h.run_for(Duration::from_millis(1500));
    assert!(h.bots[0].me.is_none() && h.bots[0].closed.is_none(), "still waiting: {:?}", h.bots[0].closed);
    h.add(LobbyType::Friends, S, 0, Behaviour::Walker);
    assert!(h.run_until(LONG, all_joined));
    h.bots[1].leave();
    h.run_for(Duration::from_secs(2));
    assert!(h.bots[0].closed.is_none());
    assert_eq!(h.hub.session_players(S), 1);
    h.bots[0].leave();
    assert!(h.run_until(LONG, |h| h.hub.session_ids().is_empty()), "an empty session closes");
    assert!(h.events().iter().any(|e| matches!(e, HubEvent::SessionClosed { session: S, .. })));
}

#[test]
fn a_moved_address_rebinds_and_a_kick_reaches_the_game() {
    let mut h = Harness::new();
    h.add(LobbyType::Crew, S, 0, Behaviour::Walker);
    h.add(LobbyType::Crew, S, 1, Behaviour::Walker);
    assert!(h.run_until(LONG, |h| all_joined(h) && h.bots[0].seen.len() == 1));
    h.bots[1].client.hub_move_socket().unwrap();
    let before = h.bots[0].states_seen;
    h.run_for(Duration::from_secs(3));
    assert!(h.hub.stats().rebinds >= 1);
    assert!(h.bots[0].states_seen > before + 20, "states flow after the move");
    assert!(h.bots[1].closed.is_none());
    assert!(h.hub.kick(S, 1001));
    assert!(h.run_until(LONG, |h| h.bots[1].closed.is_some()));
    assert!(h.events().iter().any(|e| matches!(e, HubEvent::Kicked { account: 1001, .. })));
    assert!(h.bots[0].closed.is_none());
}

#[test]
fn strangers_get_no_more_bytes_than_they_send() {
    let mut h = Harness::new();
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let to = h.addr();
    let mut bad_bind = Frame::Bind { version: 1, ticket: &[7; 112] }.encode();
    bad_bind[3] ^= 0;
    let short_bind = Frame::Bind { version: 1, ticket: &[7; 112] }.encode()[..200].to_vec();
    let probes: Vec<Vec<u8>> = vec![
        vec![0xFF],
        vec![0x01; 100],
        short_bind,
        bad_bind.clone(),
        bad_bind.clone(),
        bad_bind,
        Frame::Ping(5).encode(),
        Frame::Rebind { session: S, peer: 0, counter: 1, mac: [0; 16] }.encode(),
    ];
    let sent: usize = probes.iter().map(Vec::len).sum();
    let (mut replies, mut reply_bytes) = (0usize, 0usize);
    let mut buf = [0u8; 2048];
    for p in &probes {
        s.send_to(p, to).unwrap();
        let end = Instant::now() + Duration::from_millis(100);
        while Instant::now() < end {
            h.hub.poll(Duration::from_millis(2)).unwrap();
            if let Ok((n, _)) = s.recv_from(&mut buf) {
                replies += 1;
                reply_bytes += n;
                assert!(n < p.len(), "an answer of {n} bytes to {} bytes", p.len());
            }
        }
    }
    assert!(replies <= 1, "{replies} answers");
    assert!(reply_bytes * 50 < sent, "{reply_bytes} of {sent}");
    assert_eq!(Frame::Bind { version: 1, ticket: &[1] }.encode().len(), BIND_BYTES);
}

/// Two players play, one kills the other, both leave: what reaches the API.
fn play_and_leave(lobby: LobbyType) -> Vec<HubEvent> {
    let mut h = Harness::with(|c| c.empty_session_timeout = Duration::from_millis(500));
    h.add(lobby, S, 0, Behaviour::Walker);
    h.add(lobby, S, 1, Behaviour::Walker);
    assert!(h.run_until(LONG, |h| all_joined(h) && h.bots[0].seen.len() == 1));
    h.run_for(Duration::from_secs(2));
    let killer = h.bots[0].me;
    h.bots[1].die(killer);
    h.run_for(Duration::from_millis(500));
    for b in &mut h.bots {
        b.leave();
    }
    assert!(h.run_until(LONG, |h| h.hub.session_ids().is_empty()));
    h.events()
}

#[test]
fn only_public_sessions_report_progress() {
    let public = play_and_leave(LobbyType::Public);
    let progress: Vec<_> = public.iter().filter(|e| e.is_progress()).collect();
    assert!(progress.iter().any(|e| matches!(e, HubEvent::Progress { account: 1000, kills: 1, distance_m, .. } if *distance_m > 0)), "{public:?}");
    assert!(progress.iter().any(|e| matches!(e, HubEvent::Progress { account: 1001, kills: 0, .. })), "{public:?}");
    for lobby in [LobbyType::Private, LobbyType::Friends, LobbyType::Crew] {
        let events = play_and_leave(lobby);
        assert!(!events.iter().any(HubEvent::is_progress), "{lobby:?}: {events:?}");
        assert!(!events.iter().any(|e| matches!(e, HubEvent::Violation { .. })), "{lobby:?}");
        assert!(events.iter().any(|e| matches!(e, HubEvent::SessionOpened { counts_globally: false, .. })));
    }
}

fn cheat_round(lobby: LobbyType) -> (Harness, Vec<HubEvent>) {
    let mut h = Harness::new();
    let kinds = [Behaviour::Walker, Behaviour::Driver, Behaviour::SpeedHack, Behaviour::Teleporter, Behaviour::VehicleSpeedHack, Behaviour::Walker];
    for (p, k) in kinds.into_iter().enumerate() {
        h.add(lobby, S, p as u16, k);
    }
    assert!(h.run_until(LONG, all_joined));
    h.run_for(Duration::from_secs(12));
    let events = h.events();
    (h, events)
}

#[test]
fn cheaters_are_caught_and_honest_players_never_flagged() {
    let (h, events) = cheat_round(LobbyType::Public);
    let violations = |account: u64| -> Vec<ViolationKind> {
        events.iter().filter_map(|e| if let HubEvent::Violation { account: a, kind, .. } = e { (*a == account).then_some(*kind) } else { None }).collect()
    };
    let kicked = |account: u64| events.iter().any(|e| matches!(e, HubEvent::Kicked { account: a, .. } if *a == account));
    for honest in [1000, 1001, 1005] {
        assert!(violations(honest).is_empty(), "honest {honest} flagged: {:?}", violations(honest));
        assert!(!kicked(honest));
    }
    assert!(violations(1002).contains(&ViolationKind::Speed), "{:?}", violations(1002));
    assert!(violations(1003).contains(&ViolationKind::Teleport), "{:?}", violations(1003));
    assert!(violations(1004).iter().any(|k| matches!(k, ViolationKind::VehicleSpeed | ViolationKind::Speed)), "{:?}", violations(1004));
    for cheater in [1002, 1003, 1004] {
        assert!(kicked(cheater), "{cheater} not kicked");
    }
    for (i, b) in h.bots.iter().enumerate() {
        assert_eq!(b.closed.is_some(), b.behaviour.is_cheat(), "bot {i}: {:?}", b.closed);
    }
    // The teleporter's states reached the others until its first jump.
    let teleporter = h.bots[3].me.expect("the teleporter joined");
    assert!(h.bots[0].seen.contains(&teleporter.0), "the walker saw the teleporter before its jump");
}

#[test]
fn private_lobbies_run_no_checks() {
    let (h, events) = cheat_round(LobbyType::Private);
    assert!(!events.iter().any(|e| matches!(e, HubEvent::Violation { .. } | HubEvent::Kicked { .. })), "{events:?}");
    assert!(h.bots.iter().all(|b| b.closed.is_none()));
}
