// SPDX-License-Identifier: GPL-3.0-or-later
//! End to end on one PC: register → confirm → login → create a session →
//! a join ticket → two bots join a real hub with the API's bundles → the
//! hub reports over the internal channel → the API sees the joins, the
//! play time and the stats. The same with a private lobby writes no
//! progress. Skipped without `DATABASE_URL`.

mod common;

use std::time::{Duration, Instant};

use common::{App, PASSWORD, eventually, token};
use palmline_bots::{Behaviour, Bot};
use palmline_hub::{Hub, Link, LinkConfig, link};
use palmline_social_proto::{Bundle, unix_now};
use serde_json::{Value, json};

const BUILD: &str = "0123456789abcdef";

fn create(lobby: &str) -> Value {
    json!({ "name": "Bots", "lobby": lobby, "max_players": 4, "palmline_version": "0.1.0", "protocol_version": palmline_net::wire::PROTOCOL_VERSION, "game_build": BUILD })
}

fn join_body() -> Value {
    json!({ "palmline_version": "0.1.0", "protocol_version": palmline_net::wire::PROTOCOL_VERSION, "game_build": BUILD })
}

/// Runs a hub and two bots for `play`, then lets the bots leave. Returns
/// whether both joined and what each saw of the other.
fn play_session(hub: &mut Hub, link: &Link, bundles: [String; 2], play: Duration) -> (bool, Vec<Vec<(String, u64)>>) {
    let mut bots: Vec<Bot> = bundles
        .iter()
        .enumerate()
        .map(|(i, b)| Bot::join(Bundle::from_text(b, unix_now()).expect("a bundle"), Behaviour::Walker, [100.0 + 60.0 * i as f32, 200.0, 30.0]).expect("a bot"))
        .collect();
    let step = |hub: &mut Hub, bots: &mut Vec<Bot>| {
        hub.poll(Duration::ZERO).expect("the hub runs");
        for b in bots.iter_mut() {
            b.step();
        }
        hub.poll(Duration::from_millis(1)).expect("the hub runs");
        for c in link.take_commands() {
            link::apply(hub, c);
        }
    };
    let end = Instant::now() + Duration::from_secs(15);
    while Instant::now() < end && !bots.iter().all(|b| b.me.is_some() && b.seen.len() == 1) {
        step(hub, &mut bots);
    }
    let joined = bots.iter().all(|b| b.me.is_some() && b.seen.len() == 1);
    let end = Instant::now() + play;
    while Instant::now() < end {
        step(hub, &mut bots);
    }
    let seen: Vec<Vec<(String, u64)>> = bots.iter().map(|b| b.players_named.iter().map(|(_, n, a)| (n.clone(), *a)).collect()).collect();
    for b in &mut bots {
        b.leave();
    }
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end {
        step(hub, &mut bots);
    }
    (joined, seen)
}

async fn signup_and_login(app: &App, login: &str, name: &str) -> Value {
    app.signup(login, name).await;
    let r = app.login(login, PASSWORD).await;
    assert_eq!(r.status, 200, "{r:?}");
    r.json
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn players_play_through_the_hub_and_the_api_counts_public_lobbies_only() {
    // The hub's port first: the API writes it into every bundle.
    let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let Some(app) = App::start(|c| c.issuer.hub = format!("127.0.0.1:{port}")).await else { return };
    let config = app.running.state.config.clone();
    let (api, hub_link) = Link::start(LinkConfig { url: app.running.hub_url(), key: config.hub_link_key.clone(), hub_id: "test-hub".into() });
    let hub_config = palmline_bots::harness::test_config(format!("127.0.0.1:{port}").parse().unwrap(), &config.issuer);
    let mut hub = Hub::bind(hub_config, Box::new(api)).expect("the hub binds");
    assert!(eventually(Duration::from_secs(10), || async { hub_link.connected() }).await, "the hub links to the API");
    assert_eq!(app.running.state.hubs.linked(), vec!["test-hub".to_owned()]);

    // Register, confirm and log in: two players.
    let host = signup_and_login(&app, "ruth", "Ruth").await;
    let guest = signup_and_login(&app, "sam", "Sam").await;
    let (host_id, guest_id) = (app.account_id(host["account"]["id"].as_str().unwrap()).await, app.account_id(guest["account"]["id"].as_str().unwrap()).await);
    let guest_public = palmline_api::ids::parse_public_id(guest["account"]["id"].as_str().unwrap()).unwrap() as u64;

    // A public session: the lead's bundle, then a join ticket.
    let c = app.post("/v1/sessions", Some(&token(&host)), create("public")).await;
    assert_eq!(c.status, 201, "{c:?}");
    let sid: i64 = c.json["session_id"].as_str().unwrap().parse().unwrap();
    let j = app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&guest)), join_body()).await;
    assert_eq!(j.status, 200, "{j:?}");
    let bundles = [c.json["bundle"].as_str().unwrap().to_owned(), j.json["bundle"].as_str().unwrap().to_owned()];

    // Two bots play for 3 seconds through the hub, then leave.
    let (mut hub, hub_link, joined, seen) = tokio::task::spawn_blocking(move || {
        let (joined, seen) = play_session(&mut hub, &hub_link, bundles, Duration::from_secs(3));
        (hub, hub_link, joined, seen)
    })
    .await
    .unwrap();
    assert!(joined, "both bots joined with the API's tickets");
    // What the host's game learnt of the guest: the name and public account from the ticket.
    assert!(seen[0].contains(&("Sam".to_owned(), guest_public)), "{seen:?}");

    // The API sees it all through the internal channel.
    let pool = app.db.pool.clone();
    let counted = eventually(Duration::from_secs(10), || {
        let pool = pool.clone();
        async move {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM play_time WHERE mp_seconds > 0 AND account_id IN ($1, $2)").bind(host_id).bind(guest_id).fetch_one(&pool).await.unwrap();
            n == 2
        }
    })
    .await;
    assert!(counted, "play time of both players");
    let members: Vec<(i64, i16, bool, bool)> =
        sqlx::query_as("SELECT account_id, peer, in_game_at IS NOT NULL, left_at IS NOT NULL FROM session_members WHERE session_id = $1 ORDER BY peer").bind(sid).fetch_all(&app.db.pool).await.unwrap();
    assert_eq!(members, vec![(host_id, 0, true, true), (guest_id, 1, true, true)]);
    let state: String = sqlx::query_scalar("SELECT state FROM sessions WHERE id = $1").bind(sid).fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(state, "live", "the session waits for its last seat's timeout to close");
    let me = app.get("/v1/me", &token(&guest)).await.json;
    assert!(me["stats"]["mp_play_seconds"].as_i64().unwrap() >= 2, "{me}");
    assert_eq!(me["stats"]["sessions_joined"], 1);
    assert_eq!(app.get("/v1/me", &token(&host)).await.json["stats"]["sessions_hosted"], 1);
    let page = app.get(&format!("/v1/players/{}", guest["account"]["id"].as_str().unwrap()), &token(&host)).await.json;
    assert!(page["stats"]["mp_play_seconds"].as_i64().unwrap() >= 2);

    // The host ends the session: the API tells the hub, the hub closes it and reports back.
    assert_eq!(app.call("DELETE", &format!("/v1/sessions/{sid}"), Some(&token(&host)), None).await.status, 204);
    let (hub_back, link_back) = tokio::task::spawn_blocking(move || {
        let end = Instant::now() + Duration::from_secs(3);
        while Instant::now() < end && hub.session_ids().contains(&(sid as u64)) {
            hub.poll(Duration::from_millis(5)).unwrap();
            for c in hub_link.take_commands() {
                link::apply(&mut hub, c);
            }
        }
        (hub, hub_link)
    })
    .await
    .unwrap();
    hub = hub_back;
    let hub_link = link_back;
    assert!(!hub.session_ids().contains(&(sid as u64)), "the hub closed the session on the API's word");

    // A private session with the same two players: joins are seen, no progress is written.
    let before: i64 = sqlx::query_scalar("SELECT coalesce(sum(mp_seconds), 0)::bigint FROM play_time").fetch_one(&app.db.pool).await.unwrap();
    let stats_before: Vec<(i64, i32, i32, i64)> =
        sqlx::query_as("SELECT account_id, sessions_joined, sessions_hosted, distance_m FROM mp_stats ORDER BY account_id").fetch_all(&app.db.pool).await.unwrap();
    let c = app.post("/v1/sessions", Some(&token(&host)), create("private")).await;
    assert_eq!(c.status, 201, "{c:?}");
    let psid: i64 = c.json["session_id"].as_str().unwrap().parse().unwrap();
    // A private lobby: the id alone is not enough, an invite lets the guest in.
    assert_eq!(app.post(&format!("/v1/sessions/{psid}/join"), Some(&token(&guest)), join_body()).await.status, 404);
    sqlx::query("UPDATE accounts SET privacy = '{\"invites\": \"nobody\"}' WHERE id = $1").bind(guest_id).execute(&app.db.pool).await.unwrap();
    assert_eq!(app.post(&format!("/v1/sessions/{psid}/invite"), Some(&token(&host)), json!({ "to": guest["account"]["id"] })).await.error(), "not_accepting_invites");
    sqlx::query("UPDATE accounts SET privacy = '{}' WHERE id = $1").bind(guest_id).execute(&app.db.pool).await.unwrap();
    sqlx::query("INSERT INTO friendships (a, b) VALUES (least($1, $2::bigint), greatest($1, $2::bigint))").bind(host_id).bind(guest_id).execute(&app.db.pool).await.unwrap();
    let inv = app.post(&format!("/v1/sessions/{psid}/invite"), Some(&token(&host)), json!({ "to": guest["account"]["id"] })).await;
    assert_eq!(inv.status, 201, "{inv:?}");
    let j = app.post(&format!("/v1/invites/{}/accept", inv.json["id"].as_str().unwrap()), Some(&token(&guest)), join_body()).await;
    assert_eq!(j.status, 200, "{j:?}");
    let bundles = [c.json["bundle"].as_str().unwrap().to_owned(), j.json["bundle"].as_str().unwrap().to_owned()];
    let (hub, hub_link, joined) = tokio::task::spawn_blocking(move || {
        let mut hub = hub;
        let (joined, _) = play_session(&mut hub, &hub_link, bundles, Duration::from_secs(3));
        (hub, hub_link, joined)
    })
    .await
    .unwrap();
    assert!(joined);
    let pool = app.db.pool.clone();
    let seen_leaves = eventually(Duration::from_secs(10), || {
        let pool = pool.clone();
        async move {
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM session_members WHERE session_id = $1 AND left_at IS NOT NULL").bind(psid).fetch_one(&pool).await.unwrap();
            n == 2
        }
    })
    .await;
    assert!(seen_leaves, "the API saw the private session's joins and leaves");
    let after: i64 = sqlx::query_scalar("SELECT coalesce(sum(mp_seconds), 0)::bigint FROM play_time").fetch_one(&app.db.pool).await.unwrap();
    let stats_after: Vec<(i64, i32, i32, i64)> =
        sqlx::query_as("SELECT account_id, sessions_joined, sessions_hosted, distance_m FROM mp_stats ORDER BY account_id").fetch_all(&app.db.pool).await.unwrap();
    assert_eq!(after, before, "a private lobby writes no play time");
    assert_eq!(stats_after, stats_before, "nor stats");
    // (The hub's checks count no progress for such lobbies in the first place; `Hub::emit` would hold it back.)

    drop(hub);
    hub_link.stop(Duration::from_secs(2));
    app.stop().await;
}
