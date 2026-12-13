// SPDX-License-Identifier: GPL-3.0-or-later
//! Friends, blocks, reports and the moderation command line. Skipped
//! without `DATABASE_URL`.

mod common;

use common::{App, create_body, kinds, pid, token};
use serde_json::json;

#[tokio::test]
async fn requests_accept_decline_withdraw_and_remove() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("ann1", "Ann").await;
    let (b, _) = app.signup("ben1", "Ben").await;
    let (c, _) = app.signup("cat1", "Cat").await;
    // B reads its stream (so events are kept for it).
    assert_eq!(app.poll(&token(&b), 0, 0).await.status, 200);
    // A asks B by id, C asks B by exact name.
    let r = app.post("/v1/friends/requests", Some(&token(&a)), json!({ "to": pid(&b) })).await;
    assert_eq!((r.status, r.json["state"].as_str()), (201, Some("request_sent")), "{r:?}");
    assert_eq!(app.post("/v1/friends/requests", Some(&token(&a)), json!({ "to": pid(&b) })).await.error(), "request_sent");
    let rc = app.post("/v1/friends/requests", Some(&token(&c)), json!({ "to": "ben" })).await;
    assert_eq!(rc.status, 201, "{rc:?}");
    assert_eq!(app.post("/v1/friends/requests", Some(&token(&a)), json!({ "to": pid(&a) })).await.status, 400);
    assert_eq!(app.post("/v1/friends/requests", Some(&token(&a)), json!({ "to": "P-0000-0001" })).await.status, 404);
    let ev = app.poll(&token(&b), 0, 0).await;
    assert_eq!(kinds(&ev), vec!["friend_request", "friend_request"]);
    assert_eq!(ev.json["events"][0]["data"]["from"]["name"], "Ann");
    // B sees both incoming; A sees one outgoing.
    let lb = app.get("/v1/friends", &token(&b)).await.json;
    assert_eq!(lb["incoming"].as_array().unwrap().len(), 2);
    assert_eq!(app.get("/v1/friends", &token(&a)).await.json["outgoing"].as_array().unwrap().len(), 1);
    // B accepts A, declines C; C's second try is a new request, which C withdraws.
    let acc = app.post(&format!("/v1/friends/requests/{}/accept", r.json["id"].as_str().unwrap()), Some(&token(&b)), json!({})).await;
    assert_eq!((acc.status, acc.json["friend"]["name"].as_str()), (200, Some("Ann")));
    assert_eq!(app.post(&format!("/v1/friends/requests/{}/decline", rc.json["id"].as_str().unwrap()), Some(&token(&b)), json!({})).await.status, 204);
    let rc2 = app.post("/v1/friends/requests", Some(&token(&c)), json!({ "to": pid(&b) })).await;
    assert_eq!(app.delete(&format!("/v1/friends/requests/{}", rc2.json["id"].as_str().unwrap()), &token(&c)).await.status, 204);
    let la = app.get("/v1/friends", &token(&a)).await.json;
    assert_eq!(la["friends"][0]["name"], "Ben");
    assert_eq!(la["friends"][0]["presence"]["state"], "offline");
    assert!(app.get("/v1/friends", &token(&b)).await.json["incoming"].as_array().unwrap().is_empty());
    // A request back the other way makes friends at once (C asks B, B asks C).
    app.post("/v1/friends/requests", Some(&token(&c)), json!({ "to": pid(&b) })).await;
    let back = app.post("/v1/friends/requests", Some(&token(&b)), json!({ "to": pid(&c) })).await;
    assert_eq!((back.status, back.json["state"].as_str()), (200, Some("friends")));
    assert_eq!(app.get("/v1/friends", &token(&b)).await.json["friends"].as_array().unwrap().len(), 2);
    assert_eq!(app.post("/v1/friends/requests", Some(&token(&b)), json!({ "to": pid(&a) })).await.error(), "already_friends");
    // The profile says so; B unfriends A.
    assert_eq!(app.get(&format!("/v1/players/{}", pid(&a)), &token(&b)).await.json["relation"], "friends");
    assert_eq!(app.delete(&format!("/v1/friends/{}", pid(&a)), &token(&b)).await.status, 204);
    assert_eq!(app.delete(&format!("/v1/friends/{}", pid(&a)), &token(&b)).await.status, 404);
    let ev = app.poll(&token(&b), 0, 0).await;
    assert!(kinds(&ev).contains(&"friend_removed".to_owned()), "{:?}", kinds(&ev));
    // Privacy: no requests.
    app.patch("/v1/me", &token(&c), json!({ "privacy": { "friend_requests": "nobody" } })).await;
    assert_eq!(app.post("/v1/friends/requests", Some(&token(&a)), json!({ "to": pid(&c) })).await.error(), "not_accepting_requests");
    app.stop().await;
}

#[tokio::test]
async fn a_block_hides_presence_and_refuses_requests_invites_and_chat_both_ways() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("ann2", "Anna").await;
    let (b, _) = app.signup("ben2", "Benno").await;
    app.befriend(&a, &b).await;
    // Both in a crew, so chat is shared.
    let crew = app.post("/v1/crews", Some(&token(&a)), json!({ "name": "Night Owls", "tag": "OWL", "join_mode": "open" })).await;
    assert_eq!(crew.status, 201, "{crew:?}");
    let cid = crew.json["id"].as_str().unwrap().to_owned();
    assert_eq!(app.post(&format!("/v1/crews/{cid}/requests"), Some(&token(&b)), json!({})).await.json["state"], "joined");
    // B is online and A sees it.
    assert_eq!(app.post("/v1/presence", Some(&token(&b)), json!({ "state": "online" })).await.status, 204);
    let pa = app.get(&format!("/v1/players/{}", pid(&b)), &token(&a)).await.json;
    assert_eq!(pa["presence"]["state"], "online");
    // A blocks B: the friendship ends, presence is hidden both ways.
    app.poll(&token(&b), 0, 0).await;
    assert_eq!(app.put(&format!("/v1/blocks/{}", pid(&b)), &token(&a), json!({})).await.status, 204);
    assert_eq!(app.get("/v1/blocks", &token(&a)).await.json["blocks"][0]["name"], "Benno");
    assert!(app.get("/v1/friends", &token(&a)).await.json["friends"].as_array().unwrap().is_empty());
    assert_eq!(app.get(&format!("/v1/players/{}", pid(&b)), &token(&a)).await.status, 404, "blocked: not available");
    let crew_page = app.get(&format!("/v1/crews/{cid}"), &token(&a)).await.json;
    let benno = crew_page["members"].as_array().unwrap().iter().find(|m| m["name"] == "Benno").unwrap().clone();
    assert_eq!(benno["presence"]["state"], "offline", "a blocked crew mate shows offline");
    // Requests both ways are refused silently.
    assert_eq!(app.post("/v1/friends/requests", Some(&token(&b)), json!({ "to": pid(&a) })).await.status, 404);
    assert_eq!(app.post("/v1/friends/requests", Some(&token(&a)), json!({ "to": pid(&b) })).await.status, 404);
    // Invites both ways are refused: A hosts, B hosts.
    let sa = app.post("/v1/sessions", Some(&token(&a)), create_body("private", 4)).await.json;
    let sb = app.post("/v1/sessions", Some(&token(&b)), create_body("private", 4)).await.json;
    let r = app.post(&format!("/v1/sessions/{}/invite", sa["session_id"].as_str().unwrap()), Some(&token(&a)), json!({ "to": pid(&b) })).await;
    assert_eq!(r.status, 404, "{r:?}");
    let r = app.post(&format!("/v1/sessions/{}/invite", sb["session_id"].as_str().unwrap()), Some(&token(&b)), json!({ "to": pid(&a) })).await;
    assert_eq!(r.status, 404, "{r:?}");
    // Crew chat: B's messages are left out for A, in history and in events.
    app.poll(&token(&a), 0, 0).await;
    let before = app.poll(&token(&a), 0, 0).await.json["next"].as_u64().unwrap();
    let m = app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&b)), json!({ "body": "hello?" })).await;
    assert_eq!(m.status, 201, "{m:?}");
    app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&a)), json!({ "body": "anyone?" })).await;
    let hist_a = app.get(&format!("/v1/crews/{cid}/messages"), &token(&a)).await.json;
    assert_eq!(hist_a["messages"].as_array().unwrap().len(), 1, "{hist_a}");
    assert_eq!(hist_a["messages"][0]["body"], "anyone?");
    let ev = app.poll(&token(&a), before, 0).await;
    assert_eq!(kinds(&ev).iter().filter(|k| *k == "crew_message").count(), 1);
    // B still sees both (B did not block A).
    assert_eq!(app.get(&format!("/v1/crews/{cid}/messages"), &token(&b)).await.json["messages"].as_array().unwrap().len(), 2);
    // Unblocking lets requests through again.
    assert_eq!(app.delete(&format!("/v1/blocks/{}", pid(&b)), &token(&a)).await.status, 204);
    assert_eq!(app.post("/v1/friends/requests", Some(&token(&b)), json!({ "to": pid(&a) })).await.status, 201);
    app.stop().await;
}

#[tokio::test]
async fn reports_go_to_the_queue_and_moderation_acts() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("ann3", "Annika").await;
    let (b, _) = app.signup("rude3", "Rudy").await;
    let ib = app.row(&b).await;
    app.poll(&token(&b), 0, 0).await;
    // A profile report: the server takes the name; reasons are checked.
    assert_eq!(app.post("/v1/reports", Some(&token(&a)), json!({ "target": pid(&b), "context": "profile", "reason": "bored" })).await.error(), "bad_reason");
    assert_eq!(app.post("/v1/reports", Some(&token(&a)), json!({ "target": pid(&a), "context": "profile", "reason": "name" })).await.status, 400);
    let r = app.post("/v1/reports", Some(&token(&a)), json!({ "target": pid(&b), "context": "profile", "reason": "name", "note": "offensive name" })).await;
    assert_eq!(r.status, 201, "{r:?}");
    let rid = r.json["id"].as_str().unwrap().to_owned();
    // A chat report: the message's text is the snapshot.
    let crew = app.post("/v1/crews", Some(&token(&a)), json!({ "name": "Report Club", "tag": "RPC", "join_mode": "open" })).await.json;
    let cid = crew["id"].as_str().unwrap();
    app.post(&format!("/v1/crews/{cid}/requests"), Some(&token(&b)), json!({})).await;
    let m = app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&b)), json!({ "body": "you are all losers" })).await.json;
    let r2 = app.post("/v1/reports", Some(&token(&a)), json!({ "context": "crew_chat", "crew_message_id": m["id"], "reason": "harassment" })).await;
    assert_eq!(r2.status, 201, "{r2:?}");
    let snap: String = sqlx::query_scalar("SELECT snapshot FROM reports WHERE id = $1").bind(r2.json["id"].as_str().unwrap().parse::<i64>().unwrap()).fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(snap, "Rudy: you are all losers");
    let r3 = app.post("/v1/reports", Some(&token(&a)), json!({ "context": "crew", "crew": cid, "target": pid(&b), "reason": "spam" })).await;
    assert_eq!(r3.status, 201);
    // The queue.
    let admin = |args: &[&str]| {
        let pool = app.db.pool.clone();
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        async move { palmline_api::admin::run_with(&pool, &args).await }
    };
    let list = admin(&["reports", "list"]).await.unwrap();
    assert_eq!(list.len(), 3, "{list:?}");
    assert!(list[0].contains("Rudy") && list[0].contains("(3 reports)"), "{list:?}");
    let show = admin(&["reports", "show", &rid]).await.unwrap();
    assert!(show.iter().any(|l| l.contains("offensive name")), "{show:?}");
    // Act: warn on the first, mute on the second, close the third.
    let w = admin(&["reports", "act", &rid, "warn"]).await.unwrap();
    assert!(w[0].contains("warned") && w[0].contains("closed"), "{w:?}");
    let mu = admin(&["reports", "act", r2.json["id"].as_str().unwrap(), "mute", "--minutes", "30"]).await.unwrap();
    assert!(mu[0].contains("muted"), "{mu:?}");
    admin(&["reports", "close", r3.json["id"].as_str().unwrap(), "--note", "not spam"]).await.unwrap();
    assert_eq!(admin(&["reports", "list"]).await.unwrap(), vec!["no open reports"]);
    assert_eq!(admin(&["reports", "list", "--all"]).await.unwrap().len(), 3);
    // The muted player cannot write in any crew.
    assert_eq!(app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&b)), json!({ "body": "hi" })).await.error(), "muted");
    // Suspend: social steps are refused; ban (full): devices are signed out.
    admin(&["suspend", pid(&b), "--days", "3", "--reason", "repeated abuse"]).await.unwrap();
    assert_eq!(app.post("/v1/friends/requests", Some(&token(&b)), json!({ "to": pid(&a) })).await.error(), "suspended");
    let acts: Vec<String> = sqlx::query_scalar("SELECT kind FROM moderation_actions WHERE target_id = $1 ORDER BY id").bind(ib).fetch_all(&app.db.pool).await.unwrap();
    assert_eq!(acts, vec!["warn", "chat_mute", "suspend"]);
    // The notices reached B's stream (through Postgres NOTIFY and the API).
    let ok = common::eventually(std::time::Duration::from_secs(5), || async { kinds(&app.poll(&token(&b), 0, 0).await).iter().filter(|k| *k == "notice").count() >= 3 }).await;
    assert!(ok, "warning, mute and suspension notices arrive: {:?}", kinds(&app.poll(&token(&b), 0, 0).await));
    let ban = admin(&["ban", pid(&b), "--kind", "full", "--reason", "enough"]).await.unwrap();
    assert!(ban[0].starts_with("ban "), "{ban:?}");
    // Signed out: the stream answers signed_out.
    assert_eq!(app.poll(&token(&b), 0, 0).await.error(), "signed_out");
    app.stop().await;
}
