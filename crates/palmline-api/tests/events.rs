// SPDX-License-Identifier: GPL-3.0-or-later
//! The event stream (long-poll and WebSocket) and presence. Skipped
//! without `DATABASE_URL`.

mod common;

use std::time::{Duration, Instant};

use common::{App, kinds, pid, token};
use serde_json::{Value, json};
use tungstenite::Message;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_poll_wakes_on_an_event_and_catches_up() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("pola", "Pola").await;
    let (b, _) = app.signup("poln", "Polly").await;
    let first = app.poll(&token(&b), 0, 0).await;
    assert_eq!((first.status, first.json["next"].as_u64(), first.json["reset"].as_bool()), (200, Some(0), Some(false)));
    // B waits; A's request wakes it.
    let base = app.base.clone();
    let tb = token(&b);
    let waiter = tokio::spawn(async move {
        let t0 = Instant::now();
        let r = common::http("GET", &format!("{base}/v1/events/poll?after=0&wait=20"), Some(&tb), None, "application/json").await;
        (r, t0.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    app.post("/v1/friends/requests", Some(&token(&a)), json!({ "to": pid(&b) })).await;
    let (r, took) = waiter.await.unwrap();
    assert!(took < Duration::from_secs(5), "woke at once, not after the wait: {took:?}");
    assert_eq!(kinds(&r), vec!["friend_request"]);
    let e = &r.json["events"][0];
    assert_eq!((e["seq"].as_u64(), e["data"]["from"]["name"].as_str()), (Some(1), Some("Pola")));
    // Nothing new: an empty answer after the wait; a seq from a former run resets.
    let empty = app.poll(&token(&b), 1, 1).await;
    assert!(kinds(&empty).is_empty());
    assert_eq!(app.poll(&token(&b), 99, 0).await.json["reset"], true);
    // Without a token: no stream.
    assert_eq!(app.call("GET", "/v1/events/poll", None, None).await.status, 401);
    app.stop().await;
}

/// Reads WebSocket text messages for up to `limit`, until `done` holds.
fn ws_read(ws: &mut tungstenite::WebSocket<std::net::TcpStream>, limit: Duration, done: impl Fn(&[Value]) -> bool) -> Vec<Value> {
    let end = Instant::now() + limit;
    let mut got = Vec::new();
    while Instant::now() < end && !done(&got) {
        match ws.read() {
            Ok(Message::Text(t)) => got.push(serde_json::from_str(t.as_str()).unwrap()),
            Ok(_) => {}
            Err(tungstenite::Error::Io(e)) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(e) => panic!("websocket: {e}"),
        }
    }
    got
}

fn ws_connect(base: &str) -> tungstenite::WebSocket<std::net::TcpStream> {
    let host = base.strip_prefix("http://").unwrap();
    let stream = std::net::TcpStream::connect(host).unwrap();
    stream.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let (ws, _) = tungstenite::client::client(format!("ws://{host}/v1/events"), stream).unwrap();
    ws
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_websocket_carries_events_and_presence_both_ways() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("wsan", "Wsa").await;
    let (b, _) = app.signup("wsbn", "Wsb").await;
    app.befriend(&a, &b).await;
    // A opens a WebSocket: hello with the token, then events.
    let base = app.base.clone();
    let ta = token(&a);
    let mut ws = tokio::task::spawn_blocking(move || {
        let mut ws = ws_connect(&base);
        ws.send(Message::Text(json!({ "type": "hello", "data": { "access_token": ta, "after_seq": 0 } }).to_string().into())).unwrap();
        // A second stream of the same device is refused.
        let mut second = ws_connect(&base);
        second.send(Message::Text(json!({ "type": "hello", "data": { "access_token": ta, "after_seq": 0 } }).to_string().into())).unwrap();
        let got = ws_read(&mut second, Duration::from_secs(5), |g| !g.is_empty());
        assert_eq!(got[0]["data"]["error"], "too_many_streams", "{got:?}");
        ws
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // B comes online: A gets B's presence.
    assert_eq!(app.post("/v1/presence", Some(&token(&b)), json!({ "state": "story" })).await.status, 204);
    let pb = pid(&b).to_owned();
    let (ws2, got) = tokio::task::spawn_blocking(move || {
        let got = ws_read(&mut ws, Duration::from_secs(5), |g| g.iter().any(|e| e["type"] == "presence" && e["data"]["account"] == pb.as_str()));
        (ws, got)
    })
    .await
    .unwrap();
    ws = ws2;
    let p = got.iter().find(|e| e["type"] == "presence").unwrap_or_else(|| panic!("{got:?}"));
    assert_eq!(p["data"]["state"], "story");
    // A sends its own presence over the socket; B sees it in the friends list.
    let ws = tokio::task::spawn_blocking(move || {
        ws.send(Message::Text(json!({ "type": "presence", "data": { "state": "away" } }).to_string().into())).unwrap();
        ws
    })
    .await
    .unwrap();
    let seen = common::eventually(Duration::from_secs(5), || async { app.get("/v1/friends", &token(&b)).await.json["friends"][0]["presence"]["state"] == "away" }).await;
    assert!(seen, "A's presence from the socket");
    // Appear offline hides it; B's privacy "nobody" hides B from A.
    app.patch("/v1/me", &token(&a), json!({ "privacy": { "appear_offline": true } })).await;
    assert_eq!(app.get("/v1/friends", &token(&b)).await.json["friends"][0]["presence"]["state"], "offline");
    app.patch("/v1/me", &token(&b), json!({ "privacy": { "online": "nobody" } })).await;
    assert_eq!(app.get("/v1/friends", &token(&a)).await.json["friends"][0]["presence"]["state"], "offline");
    // A bad hello is refused.
    let base = app.base.clone();
    tokio::task::spawn_blocking(move || {
        let mut bad = ws_connect(&base);
        bad.send(Message::Text(json!({ "type": "hello", "data": { "access_token": "pa1.x.y" } }).to_string().into())).unwrap();
        let got = ws_read(&mut bad, Duration::from_secs(5), |g| !g.is_empty());
        assert_eq!(got[0]["data"]["error"], "unauthorized");
        drop(ws);
    })
    .await
    .unwrap();
    app.stop().await;
}

#[tokio::test]
async fn crew_mates_of_the_active_crew_see_presence_strangers_do_not() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("crewpa", "Crewpa").await;
    let (b, _) = app.signup("crewpb", "Crewpb").await;
    let (c, _) = app.signup("strangr", "Strangr").await;
    let crew = app.post("/v1/crews", Some(&token(&a)), json!({ "name": "Presence Crew", "tag": "PRC", "join_mode": "open" })).await.json;
    app.post(&format!("/v1/crews/{}/requests", crew["id"].as_str().unwrap()), Some(&token(&b)), json!({})).await;
    app.post("/v1/presence", Some(&token(&a)), json!({ "state": "online" })).await;
    let page = app.get(&format!("/v1/players/{}", pid(&a)), &token(&b)).await.json;
    assert_eq!(page["presence"]["state"], "online");
    assert_eq!(page["crew"]["tag"], "PRC");
    assert_eq!(app.get(&format!("/v1/players/{}", pid(&a)), &token(&c)).await.json["presence"]["state"], "offline");
    // No active crew: crew mates no longer see it.
    app.put("/v1/me/active-crew", &token(&a), json!({ "crew": null })).await;
    assert_eq!(app.get(&format!("/v1/players/{}", pid(&a)), &token(&b)).await.json["presence"]["state"], "offline");
    app.stop().await;
}
