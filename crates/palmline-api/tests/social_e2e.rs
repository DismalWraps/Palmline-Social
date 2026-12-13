// SPDX-License-Identifier: GPL-3.0-or-later
//! Friends, invites and presence end to end on one PC, through a real hub:
//! A and B become friends; A hosts a friends lobby; B sees it as joinable,
//! gets an invite and joins through the hub with the invite's ticket; a
//! stranger C is refused; A sees B "in session"; a block stops an invite;
//! the host's kick reaches B. Also: the hub's stats reach the API.
//! Skipped without `DATABASE_URL`.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{App, create_body, join_body, kinds, pid, token};
use palmline_bots::{Behaviour, Bot};
use palmline_hub::{Hub, Link, LinkConfig, link};
use palmline_social_proto::{Bundle, unix_now};
use serde_json::{Value, json};

/// The hub and the bots on a thread of their own until `stop`.
struct Running {
    stop: Arc<AtomicBool>,
    joined: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<(Hub, Link)>,
}

fn run_hub(mut hub: Hub, link: Link, bundles: Vec<String>) -> Running {
    let stop = Arc::new(AtomicBool::new(false));
    let joined = Arc::new(AtomicBool::new(false));
    let (s, j) = (stop.clone(), joined.clone());
    let thread = std::thread::spawn(move || {
        let mut bots: Vec<Bot> = bundles
            .iter()
            .enumerate()
            .map(|(i, b)| Bot::join(Bundle::from_text(b, unix_now()).expect("a bundle"), Behaviour::Walker, [100.0 + 60.0 * i as f32, 200.0, 30.0]).expect("a bot"))
            .collect();
        let n = bots.len();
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
        let mut last_stats = Instant::now();
        while !s.load(Ordering::Relaxed) {
            step(&mut hub, &mut bots);
            if bots.iter().all(|b| b.me.is_some() && b.seen.len() == n - 1) {
                j.store(true, Ordering::Relaxed);
            }
            if last_stats.elapsed() > Duration::from_millis(500) {
                link.send_stats(&hub.stats());
                last_stats = Instant::now();
            }
        }
        for b in &mut bots {
            b.leave();
        }
        let end = Instant::now() + Duration::from_secs(2);
        while Instant::now() < end {
            step(&mut hub, &mut bots);
        }
        (hub, link)
    });
    Running { stop, joined, thread }
}

fn find<'a>(list: &'a Value, key: &str, id: &str) -> Option<&'a Value> {
    list.as_array()?.iter().find(|x| x[key].as_str() == Some(id))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn friends_invite_and_join_through_the_hub_strangers_do_not() {
    let port = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let Some(app) = App::start(|c| c.issuer.hub = format!("127.0.0.1:{port}")).await else { return };
    let config = app.running.state.config.clone();
    let (api, hub_link) = Link::start(LinkConfig { url: app.running.hub_url(), key: config.hub_link_key.clone(), hub_id: "e2e-hub".into() });
    let hub = Hub::bind(palmline_bots::harness::test_config(format!("127.0.0.1:{port}").parse().unwrap(), &config.issuer), Box::new(api)).expect("the hub binds");
    assert!(common::eventually(Duration::from_secs(10), || async { hub_link.connected() }).await, "the hub links to the API");

    let (a, _) = app.signup("alex5", "Alex").await;
    let (b, _) = app.signup("bea5", "Bea").await;
    let (c, _) = app.signup("carl5", "Carl").await;
    let (d, _) = app.signup("dora5", "Dora").await;
    for t in [&a, &b, &c, &d] {
        app.poll(&token(t), 0, 0).await;
    }

    // 1. A and B become friends (request, accept); so do A and D.
    app.befriend(&a, &b).await;
    app.befriend(&a, &d).await;

    // 2. A hosts a friends lobby.
    let host = app.post("/v1/sessions", Some(&token(&a)), create_body("friends", 4)).await;
    assert_eq!(host.status, 201, "{host:?}");
    let sid = host.json["session_id"].as_str().unwrap().to_owned();

    // 3. B sees it in joinable (as A's friend); C does not.
    let jb = app.get(&format!("/v1/sessions/joinable?game_build={}&protocol_version={}", common::BUILD, palmline_net::wire::PROTOCOL_VERSION), &token(&b)).await.json;
    let s = find(&jb["sessions"], "id", &sid).unwrap_or_else(|| panic!("{jb}"));
    assert_eq!((s["via"].as_str(), s["host"]["name"].as_str(), s["build_ok"].as_bool()), (Some("friend"), Some("Alex"), Some(true)));
    assert!(app.get("/v1/sessions/joinable", &token(&c)).await.json["sessions"].as_array().unwrap().is_empty());

    // 4. A invites B; B gets the invite on its stream and accepts: the ticket.
    let inv = app.post(&format!("/v1/sessions/{sid}/invite"), Some(&token(&a)), json!({ "to": pid(&b) })).await;
    assert_eq!(inv.status, 201, "{inv:?}");
    let ev = app.poll(&token(&b), 0, 0).await;
    let invite = ev.json["events"].as_array().unwrap().iter().find(|e| e["type"] == "invite").unwrap_or_else(|| panic!("{:?}", kinds(&ev))).clone();
    assert_eq!((invite["data"]["session"]["id"].as_str(), invite["data"]["from"]["name"].as_str()), (Some(sid.as_str()), Some("Alex")));
    assert_eq!(app.get("/v1/invites", &token(&b)).await.json["invites"].as_array().unwrap().len(), 1);
    let ticket = app.post(&format!("/v1/invites/{}/accept", invite["data"]["id"].as_str().unwrap()), Some(&token(&b)), join_body()).await;
    assert_eq!(ticket.status, 200, "{ticket:?}");
    assert_eq!(Bundle::from_text(ticket.json["bundle"].as_str().unwrap(), unix_now()).unwrap().name, "Bea");

    // 5. A stranger is refused, by id and with no invite (the phase-2 hole is closed).
    let cj = app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&c)), join_body()).await;
    assert_eq!(cj.status, 404, "{cj:?}");
    // C cannot be invited by B either: C takes invites from friends only.
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/invite"), Some(&token(&b)), json!({ "to": pid(&c) })).await.error(), "not_accepting_invites");

    // 6. A block stops the invite: D blocks A, A's invite to D fails, and D no longer sees the session.
    assert_eq!(app.get("/v1/sessions/joinable", &token(&d)).await.json["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(app.put(&format!("/v1/blocks/{}", pid(&a)), &token(&d), json!({})).await.status, 204);
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/invite"), Some(&token(&a)), json!({ "to": pid(&d) })).await.status, 404);
    assert!(app.get("/v1/sessions/joinable", &token(&d)).await.json["sessions"].as_array().unwrap().is_empty());
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&d)), join_body()).await.status, 404);

    // 7. Both play through the hub with the API's tickets.
    let running = run_hub(hub, hub_link, vec![host.json["bundle"].as_str().unwrap().to_owned(), ticket.json["bundle"].as_str().unwrap().to_owned()]);
    assert!(common::eventually(Duration::from_secs(15), || async { running.joined.load(Ordering::Relaxed) }).await, "both bots joined");

    // 8. Presence from the hub: A sees B "in session" (with the id: A may join it), C sees offline.
    let in_session = common::eventually(Duration::from_secs(10), || async {
        let f = app.get("/v1/friends", &token(&a)).await.json;
        find(&f["friends"], "name", "Bea").is_some_and(|x| x["presence"]["state"] == "session")
    })
    .await;
    assert!(in_session, "B shows in session");
    let fa = app.get("/v1/friends", &token(&a)).await.json;
    let pb = &find(&fa["friends"], "name", "Bea").unwrap()["presence"];
    assert_eq!((pb["session"]["id"].as_str(), pb["session"]["players"].as_i64(), pb["session"]["max"].as_i64()), (Some(sid.as_str()), Some(2), Some(4)));
    assert_eq!(app.get(&format!("/v1/players/{}", pid(&b)), &token(&c)).await.json["presence"]["state"], "offline");
    // A's stream got the session's member list.
    let ea = app.poll(&token(&a), 0, 0).await;
    let last_session = ea.json["events"].as_array().unwrap().iter().rfind(|e| e["type"] == "session").cloned().unwrap_or_default();
    assert_eq!(last_session["data"]["members"].as_array().map(Vec::len), Some(2), "{last_session}");
    // The hub's counters reached the API.
    let pool = app.db.pool.clone();
    let stats = common::eventually(Duration::from_secs(10), || {
        let pool = pool.clone();
        async move { sqlx::query_scalar::<_, i32>("SELECT seats FROM hub_stats WHERE hub_id = 'e2e-hub'").fetch_optional(&pool).await.unwrap() == Some(2) }
    })
    .await;
    assert!(stats, "hub stats stored");
    let hubs = palmline_api::admin::run_with(&app.db.pool, &["hubs".to_owned(), "list".to_owned()]).await.unwrap();
    assert!(hubs[0].contains("e2e-hub") && hubs[0].contains("2 seats"), "{hubs:?}");

    // 9. The host kicks B: B hears it and cannot come back, even with the invite.
    let before = app.poll(&token(&b), 0, 0).await.json["next"].as_u64().unwrap();
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/kick"), Some(&token(&a)), json!({ "account": pid(&b) })).await.status, 204);
    let eb = app.poll(&token(&b), before, 2).await;
    assert!(kinds(&eb).contains(&"kicked".to_owned()), "{:?}", kinds(&eb));
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&b)), join_body()).await.error(), "kicked");
    let left = common::eventually(Duration::from_secs(10), || async {
        let f = app.get("/v1/friends", &token(&a)).await.json;
        find(&f["friends"], "name", "Bea").is_some_and(|x| x["presence"]["state"] == "offline")
    })
    .await;
    assert!(left, "B is no longer in session after the kick");

    running.stop.store(true, Ordering::Relaxed);
    let (hub, link) = tokio::task::spawn_blocking(move || running.thread.join().expect("the hub thread")).await.unwrap();
    // 10. The host ends the session: B's invite is gone, nothing is joinable.
    assert_eq!(app.delete(&format!("/v1/sessions/{sid}"), &token(&a)).await.status, 204);
    assert!(app.get("/v1/invites", &token(&b)).await.json["invites"].as_array().unwrap().is_empty());
    assert!(app.get("/v1/sessions/joinable", &token(&b)).await.json["sessions"].as_array().unwrap().is_empty());
    // A friends lobby writes no progress (its state stays local).
    let play: i64 = sqlx::query_scalar("SELECT coalesce(sum(mp_seconds), 0)::bigint FROM play_time").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(play, 0);
    drop(hub);
    link.stop(Duration::from_secs(2));
    app.stop().await;
}
