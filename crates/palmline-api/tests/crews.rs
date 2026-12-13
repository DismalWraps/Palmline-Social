// SPDX-License-Identifier: GPL-3.0-or-later
//! Crews: creating, finding, joining, roles, kicks, the active crew, and
//! the crew chat round trip. Skipped without `DATABASE_URL`.

mod common;

use common::{App, create_body, kinds, pid, token};
use serde_json::json;

#[tokio::test]
async fn crews_are_made_found_joined_and_led() {
    let Some(app) = App::start(|c| c.crews_per_week = 2).await else { return };
    let (l, _) = app.signup("lead6", "Leader6").await;
    let (o, _) = app.signup("offi6", "Officer6").await;
    let (m, _) = app.signup("memb6", "Member6").await;
    // Rules for names, tags, emblems.
    assert_eq!(app.post("/v1/crews", Some(&token(&l)), json!({ "name": "ab", "tag": "AB" })).await.error(), "invalid_crew_name");
    assert_eq!(app.post("/v1/crews", Some(&token(&l)), json!({ "name": "Vice Riders", "tag": "TOOLONG" })).await.error(), "invalid_tag");
    assert_eq!(app.post("/v1/crews", Some(&token(&l)), json!({ "name": "Vice Riders", "tag": "VR", "emblem": { "v": 1, "background": { "shape": 99, "color": "#000000" } } })).await.error(), "invalid_emblem");
    let emblem = json!({ "v": 1, "background": { "shape": 2, "color": "#202020" }, "layers": [{ "shape": 5, "color": "#FF8800", "x": 0, "y": -10, "scale": 120, "rotation": 15 }], "text": { "value": "VICE", "color": "#FFFFFF", "font": 2 } });
    let c = app.post("/v1/crews", Some(&token(&l)), json!({ "name": "Vice Riders", "tag": "vice", "motto": "Night drives only", "emblem": emblem, "join_mode": "invite" })).await;
    assert_eq!(c.status, 201, "{c:?}");
    assert_eq!((c.json["tag"].as_str(), c.json["member_count"].as_i64()), (Some("VICE"), Some(1)));
    // Stored normalised: missing fields get their defaults.
    let mut stored = emblem.clone();
    stored["layers"][0]["flip"] = json!(false);
    assert_eq!(c.json["emblem"], stored);
    let cid = c.json["id"].as_str().unwrap().to_owned();
    assert!(cid.starts_with("C-"));
    // Unique by skeleton and tag; one crew per week (two in this test).
    assert_eq!(app.post("/v1/crews", Some(&token(&o)), json!({ "name": "V1CE_RIDERS", "tag": "VR2" })).await.error(), "crew_name_taken");
    assert_eq!(app.post("/v1/crews", Some(&token(&o)), json!({ "name": "Other Crew", "tag": "VICE" })).await.error(), "tag_taken");
    assert_eq!(app.post("/v1/crews", Some(&token(&l)), json!({ "name": "Second Crew", "tag": "SEC" })).await.status, 201);
    assert_eq!(app.post("/v1/crews", Some(&token(&l)), json!({ "name": "Third Crew", "tag": "TRD" })).await.error(), "crew_create_limit");
    // The first crew made is the active one; the profile shows its tag.
    let me = app.get("/v1/me", &token(&l)).await.json;
    assert_eq!((me["active_crew"]["tag"].as_str(), me["active_crew"]["id"].as_str()), (Some("VICE"), Some(cid.as_str())));
    // Find it by name prefix or tag.
    assert_eq!(app.get("/v1/crews?name=vic", &token(&m)).await.json["crews"][0]["id"], cid);
    assert_eq!(app.get("/v1/crews?name=VICE", &token(&m)).await.json["crews"][0]["id"], cid);
    // Invite mode: asking is refused; an invite works.
    assert_eq!(app.post(&format!("/v1/crews/{cid}/requests"), Some(&token(&o)), json!({})).await.error(), "invite_only");
    app.poll(&token(&o), 0, 0).await;
    let inv = app.post(&format!("/v1/crews/{cid}/invites"), Some(&token(&l)), json!({ "to": pid(&o) })).await;
    assert_eq!(inv.status, 201, "{inv:?}");
    assert_eq!(kinds(&app.poll(&token(&o), 0, 0).await), vec!["crew_invite"]);
    let mine = app.get("/v1/me/crews", &token(&o)).await.json;
    assert_eq!(mine["invites"].as_array().unwrap().len(), 1);
    assert_eq!(app.post(&format!("/v1/crews/invites/{}/accept", inv.json["id"].as_str().unwrap()), Some(&token(&m)), json!({})).await.status, 404, "not the invitee");
    let j = app.post(&format!("/v1/crews/invites/{}/accept", inv.json["id"].as_str().unwrap()), Some(&token(&o)), json!({})).await;
    assert_eq!((j.status, j.json["state"].as_str()), (200, Some("joined")), "{j:?}");
    // Request mode: M asks, the officer-to-be cannot yet let them in, the leader can.
    assert_eq!(app.patch(&format!("/v1/crews/{cid}"), &token(&o), json!({ "join_mode": "request" })).await.error(), "not_allowed");
    assert_eq!(app.patch(&format!("/v1/crews/{cid}"), &token(&l), json!({ "join_mode": "request" })).await.status, 200);
    let req = app.post(&format!("/v1/crews/{cid}/requests"), Some(&token(&m)), json!({})).await;
    assert_eq!((req.status, req.json["state"].as_str()), (201, Some("requested")));
    let rid = req.json["request"]["id"].as_str().unwrap().to_owned();
    assert_eq!(app.post(&format!("/v1/crews/invites/{rid}/accept"), Some(&token(&o)), json!({})).await.status, 404, "a member cannot accept requests");
    // Roles: the leader makes O an officer; the officer accepts M.
    assert_eq!(app.put(&format!("/v1/crews/{cid}/members/{}", pid(&o)), &token(&l), json!({ "role": "officer" })).await.status, 200);
    assert_eq!(app.post(&format!("/v1/crews/invites/{rid}/accept"), Some(&token(&o)), json!({})).await.status, 200);
    let page = app.get(&format!("/v1/crews/{cid}"), &token(&m)).await.json;
    let roles: Vec<(String, String)> = page["members"].as_array().unwrap().iter().map(|x| (x["name"].as_str().unwrap().to_owned(), x["role"].as_str().unwrap().to_owned())).collect();
    assert_eq!(roles, vec![("Leader6".into(), "leader".into()), ("Officer6".into(), "officer".into()), ("Member6".into(), "member".into())]);
    assert_eq!((page["member_count"].as_i64(), page["my_role"].as_str()), (Some(3), Some("member")));
    // Officers change the motto only; the leader the rest.
    assert_eq!(app.patch(&format!("/v1/crews/{cid}"), &token(&o), json!({ "motto": "Day drives too" })).await.json["motto"], "Day drives too");
    assert_eq!(app.patch(&format!("/v1/crews/{cid}"), &token(&o), json!({ "tag": "VC" })).await.error(), "not_allowed");
    assert_eq!(app.patch(&format!("/v1/crews/{cid}"), &token(&l), json!({ "motto": "x".repeat(81) })).await.error(), "motto_too_long");
    // Open mode: anyone joins at once (and gets it as active crew if none).
    app.patch(&format!("/v1/crews/{cid}"), &token(&l), json!({ "join_mode": "open" })).await;
    let (x, _) = app.signup("open6", "Opener6").await;
    assert_eq!(app.post(&format!("/v1/crews/{cid}/requests"), Some(&token(&x)), json!({})).await.json["state"], "joined");
    assert_eq!(app.get("/v1/me", &token(&x)).await.json["active_crew"]["tag"], "VICE");
    // Kicks: an officer kicks members, not the leader; a member kicks nobody.
    assert_eq!(app.delete(&format!("/v1/crews/{cid}/members/{}", pid(&l)), &token(&o)).await.error(), "not_allowed");
    assert_eq!(app.delete(&format!("/v1/crews/{cid}/members/{}", pid(&o)), &token(&m)).await.error(), "not_allowed");
    assert_eq!(app.delete(&format!("/v1/crews/{cid}/members/{}", pid(&x)), &token(&o)).await.status, 204);
    assert!(app.get("/v1/me", &token(&x)).await.json["active_crew"].is_null(), "the active crew goes with the membership");
    // Leaving: a member leaves; the leader must hand over first.
    assert_eq!(app.delete(&format!("/v1/crews/{cid}/members/{}", pid(&l)), &token(&l)).await.error(), "leader_must_hand_over");
    assert_eq!(app.put(&format!("/v1/crews/{cid}/members/{}", pid(&o)), &token(&l), json!({ "role": "leader" })).await.error(), "confirm_needed");
    assert_eq!(app.put(&format!("/v1/crews/{cid}/members/{}", pid(&o)), &token(&l), json!({ "role": "leader", "confirm": true })).await.status, 200);
    assert_eq!(app.delete(&format!("/v1/crews/{cid}/members/{}", pid(&l)), &token(&l)).await.status, 204);
    let page = app.get(&format!("/v1/crews/{cid}"), &token(&o)).await.json;
    assert_eq!((page["my_role"].as_str(), page["member_count"].as_i64()), (Some("leader"), Some(2)));
    // The active crew: a member's choice; a crew lobby needs one.
    assert_eq!(app.put("/v1/me/active-crew", &token(&m), json!({ "crew": cid })).await.status, 200);
    let s = app.post("/v1/sessions", Some(&token(&m)), create_body("crew", 4)).await;
    assert_eq!(s.status, 201, "{s:?}");
    let sid = s.json["session_id"].as_str().unwrap();
    // A crew mate sees the crew lobby as joinable; the one who left does not.
    let jo = app.get("/v1/sessions/joinable", &token(&o)).await.json;
    assert_eq!(jo["sessions"][0]["via"], "crew");
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&l)), common::join_body()).await.status, 404);
    // The leader deletes the crew.
    assert_eq!(app.delete(&format!("/v1/crews/{cid}"), &token(&m)).await.error(), "not_allowed");
    assert_eq!(app.delete(&format!("/v1/crews/{cid}"), &token(&o)).await.status, 204);
    assert_eq!(app.get(&format!("/v1/crews/{cid}"), &token(&o)).await.status, 404);
    app.stop().await;
}

#[tokio::test]
async fn crew_chat_round_trip_with_history_delete_mute_and_limits() {
    let Some(app) = App::start(|c| c.words = palmline_api::words::WordFilter::from_text("badword\n")).await else { return };
    let (l, _) = app.signup("chat7", "Chatlead").await;
    let (m, _) = app.signup("chatm7", "Chatter").await;
    let (x, _) = app.signup("outs7", "Outsider").await;
    let c = app.post("/v1/crews", Some(&token(&l)), json!({ "name": "Talkers", "tag": "TLK", "join_mode": "open" })).await.json;
    let cid = c["id"].as_str().unwrap().to_owned();
    app.post(&format!("/v1/crews/{cid}/requests"), Some(&token(&m)), json!({})).await;
    app.poll(&token(&l), 0, 0).await;
    // M writes; L gets it on the stream and in the history.
    let sent = app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&m)), json!({ "body": "  meet at the pier\u{7} 21:00  " })).await;
    assert_eq!(sent.status, 201, "{sent:?}");
    assert_eq!(sent.json["body"], "meet at the pier  21:00");
    let ev = app.poll(&token(&l), 0, 2).await;
    let msg = ev.json["events"].as_array().unwrap().iter().find(|e| e["type"] == "crew_message").unwrap_or_else(|| panic!("{:?}", kinds(&ev))).clone();
    assert_eq!((msg["data"]["author"]["name"].as_str(), msg["data"]["body"].as_str(), msg["data"]["crew"].as_str()), (Some("Chatter"), Some("meet at the pier  21:00"), Some(cid.as_str())));
    app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&l)), json!({ "body": "in!" })).await;
    let h = app.get(&format!("/v1/crews/{cid}/messages?limit=10"), &token(&l)).await.json;
    let bodies: Vec<&str> = h["messages"].as_array().unwrap().iter().map(|x| x["body"].as_str().unwrap()).collect();
    assert_eq!(bodies, vec!["in!", "meet at the pier  21:00"], "newest first");
    let older = app.get(&format!("/v1/crews/{cid}/messages?before={}", h["messages"][0]["id"].as_str().unwrap()), &token(&l)).await.json;
    assert_eq!(older["messages"].as_array().unwrap().len(), 1);
    // Outsiders read and write nothing.
    assert_eq!(app.get(&format!("/v1/crews/{cid}/messages"), &token(&x)).await.status, 404);
    assert_eq!(app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&x)), json!({ "body": "hi" })).await.status, 404);
    // Limits and the word filter.
    assert_eq!(app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&m)), json!({ "body": "   " })).await.error(), "empty_message");
    assert_eq!(app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&m)), json!({ "body": "x".repeat(501) })).await.error(), "message_too_long");
    assert_eq!(app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&m)), json!({ "body": "you B4DW0RD" })).await.json["body"], "you *******");
    assert_eq!(app.post("/v1/crews", Some(&token(&x)), json!({ "name": "Badword Gang", "tag": "BWG" })).await.error(), "name_not_allowed");
    // The rate limit: a burst of 5, then wait (it holds even with limits off for tests).
    let mut refused = false;
    for i in 0..8 {
        let r = app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&l)), json!({ "body": format!("spam {i}") })).await;
        if r.status == 429 {
            refused = true;
            break;
        }
    }
    assert!(refused, "chat is rate limited");
    // Delete: the author or an officer/leader; the body is gone at once.
    let mid = sent.json["id"].as_str().unwrap().to_owned();
    assert_eq!(app.delete(&format!("/v1/crews/{cid}/messages/{mid}"), &token(&l)).await.status, 204);
    let body: Option<String> = sqlx::query_scalar("SELECT body FROM crew_messages WHERE id = $1").bind(mid.parse::<i64>().unwrap()).fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(body, None);
    let h = app.get(&format!("/v1/crews/{cid}/messages"), &token(&m)).await.json;
    let gone = h["messages"].as_array().unwrap().iter().find(|x| x["id"] == mid.as_str()).unwrap();
    assert_eq!((gone["deleted"].as_bool(), gone["body"].is_null()), (Some(true), true));
    // Mute: the leader mutes M; M cannot write; 0 lifts it. M cannot mute the leader.
    assert_eq!(app.post(&format!("/v1/crews/{cid}/members/{}/mute", pid(&l)), Some(&token(&m)), json!({ "minutes": 10 })).await.error(), "not_allowed");
    assert_eq!(app.post(&format!("/v1/crews/{cid}/members/{}/mute", pid(&m)), Some(&token(&l)), json!({ "minutes": 10 })).await.status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&m)), json!({ "body": "let me talk" })).await.error(), "muted");
    app.post(&format!("/v1/crews/{cid}/members/{}/mute", pid(&m)), Some(&token(&l)), json!({ "minutes": 0 })).await;
    assert_eq!(app.post(&format!("/v1/crews/{cid}/messages"), Some(&token(&m)), json!({ "body": "thanks" })).await.status, 201);
    // Report a message: the server's snapshot.
    let last = app.get(&format!("/v1/crews/{cid}/messages?limit=1"), &token(&l)).await.json;
    let r = app.post("/v1/reports", Some(&token(&l)), json!({ "context": "crew_chat", "crew_message_id": last["messages"][0]["id"], "reason": "spam" })).await;
    assert_eq!(r.status, 201);
    app.stop().await;
}

#[tokio::test]
async fn crew_look_is_locked_after_creation_and_each_change() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (l, _) = app.signup("look8", "Looklead").await;
    let (x, _) = app.signup("lookx8", "Lookout").await;
    let c = app.post("/v1/crews", Some(&token(&l)), json!({ "name": "Palm Shades", "tag": "PS", "join_mode": "invite" })).await;
    assert_eq!(c.status, 201, "{c:?}");
    let cid = c.json["id"].as_str().unwrap().to_owned();
    let opens = c.json["look_editable_at"].as_str().expect("locked right after creation").to_owned();
    let at = chrono::DateTime::parse_from_rfc3339(&opens).unwrap().with_timezone(&chrono::Utc);
    let ahead = at - chrono::Utc::now();
    assert!(ahead > chrono::Duration::hours(167) && ahead <= chrono::Duration::hours(168), "{opens}");
    // Every viewer sees when it opens.
    assert_eq!(app.get(&format!("/v1/crews/{cid}"), &token(&x)).await.json["look_editable_at"], opens.as_str());
    // Name, tag and emblem are refused with the time; nothing changes.
    for body in [json!({ "name": "Palm Shadows" }), json!({ "tag": "PSH" }), json!({ "emblem": { "v": 1, "background": { "shape": 1, "color": "#000000" } } })] {
        let r = app.patch(&format!("/v1/crews/{cid}"), &token(&l), body).await;
        assert_eq!((r.status, r.error(), r.json["retry_at"].as_str()), (429, "crew_look_locked", Some(opens.as_str())), "{r:?}");
        assert!(r.header("retry-after").and_then(|v| v.parse::<u64>().ok()).is_some_and(|s| s > 3600), "{r:?}");
    }
    let page = app.get(&format!("/v1/crews/{cid}"), &token(&l)).await.json;
    assert_eq!((page["name"].as_str(), page["tag"].as_str()), (Some("Palm Shades"), Some("PS")));
    // Motto and join mode stay free; the look sent unchanged is no change.
    let r = app.patch(&format!("/v1/crews/{cid}"), &token(&l), json!({ "motto": "Shade first", "join_mode": "open", "name": "Palm Shades", "tag": "ps", "emblem": page["emblem"] })).await;
    assert_eq!((r.status, r.json["motto"].as_str(), r.json["join_mode"].as_str()), (200, Some("Shade first"), Some("open")), "{r:?}");
    assert_eq!(r.json["look_editable_at"], opens.as_str(), "the lock did not move");
    // After the lock: one request with name and emblem is one change.
    sqlx::query("UPDATE crews SET created_at = now() - interval '169 hours'").execute(&app.db.pool).await.unwrap();
    assert!(app.get(&format!("/v1/crews/{cid}"), &token(&l)).await.json["look_editable_at"].is_null(), "open after the time");
    let emblem = json!({ "v": 1, "background": { "shape": 4, "color": "#204060" }, "layers": [], "text": { "value": "PS", "color": "#FFFFFF", "font": 1 } });
    let r = app.patch(&format!("/v1/crews/{cid}"), &token(&l), json!({ "name": "Palm Shadows", "emblem": emblem })).await;
    assert_eq!((r.status, r.json["name"].as_str(), r.json["emblem"]["background"]["shape"].as_i64()), (200, Some("Palm Shadows"), Some(4)), "{r:?}");
    let next = r.json["look_editable_at"].as_str().expect("locked again").to_owned();
    let changed: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT look_changed_at FROM crews").fetch_one(&app.db.pool).await.unwrap();
    assert!((chrono::Utc::now() - changed) < chrono::Duration::minutes(1));
    let r = app.patch(&format!("/v1/crews/{cid}"), &token(&l), json!({ "tag": "PSH" })).await;
    assert_eq!((r.error(), r.json["retry_at"].as_str()), ("crew_look_locked", Some(next.as_str())));
    // The time of the last change counts, not the creation.
    sqlx::query("UPDATE crews SET look_changed_at = now() - interval '169 hours'").execute(&app.db.pool).await.unwrap();
    assert_eq!(app.patch(&format!("/v1/crews/{cid}"), &token(&l), json!({ "tag": "PSH" })).await.json["tag"], "PSH");
    app.stop().await;
}

#[tokio::test]
async fn crew_look_lock_can_be_off() {
    let Some(app) = App::start(|c| c.crew_look_cooldown_hours = 0).await else { return };
    let (l, _) = app.signup("look9", "Looklead9").await;
    let c = app.post("/v1/crews", Some(&token(&l)), json!({ "name": "Free Looks", "tag": "FL" })).await;
    assert_eq!(c.status, 201, "{c:?}");
    assert!(c.json["look_editable_at"].is_null());
    let cid = c.json["id"].as_str().unwrap().to_owned();
    assert_eq!(app.patch(&format!("/v1/crews/{cid}"), &token(&l), json!({ "name": "Freer Looks" })).await.status, 200);
    let r = app.patch(&format!("/v1/crews/{cid}"), &token(&l), json!({ "tag": "FRL" })).await;
    assert_eq!((r.status, r.json["tag"].as_str()), (200, Some("FRL")));
    assert!(r.json["look_editable_at"].is_null());
    app.stop().await;
}
