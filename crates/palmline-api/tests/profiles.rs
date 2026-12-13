// SPDX-License-Identifier: GPL-3.0-or-later
//! Profiles: name rules, avatars, privacy, search, other players' pages.
//! Skipped without `DATABASE_URL`.

mod common;

use common::{App, token};
use serde_json::json;

#[tokio::test]
async fn names_change_once_in_30_days() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (t, _) = app.signup("ivan", "Ivan").await;
    let (_, _) = app.signup("jill", "Jill").await;
    let tok = token(&t);
    assert_eq!(app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "display_name": "J1LL" }))).await.error(), "name_taken");
    assert_eq!(app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "display_name": "x" }))).await.error(), "invalid_name");
    // The first change is free.
    let r = app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "display_name": "Iwan" }))).await;
    assert_eq!((r.status, r.json["name"].as_str()), (200, Some("Iwan")));
    assert!(r.json["name_changeable_at"].is_string());
    let again = app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "display_name": "Ivo" }))).await;
    assert_eq!((again.status, again.error()), (409, "name_change_too_soon"));
    // The same name again is no change.
    assert_eq!(app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "display_name": "Iwan" }))).await.status, 200);
    // 31 days later it works; the old name is free for others.
    sqlx::query("UPDATE accounts SET name_changed_at = now() - interval '31 days'").execute(&app.db.pool).await.unwrap();
    assert_eq!(app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "display_name": "Ivo" }))).await.status, 200);
    let (_, _) = app.signup("iwan2", "Iwan").await;
    app.stop().await;
}

#[tokio::test]
async fn server_values_are_read_only_and_avatars_checked() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (t, _) = app.signup("kate", "Kate").await;
    let tok = token(&t);
    for body in [json!({ "level": 99 }), json!({ "xp": 1 }), json!({ "stats": {} }), json!({ "mp_play_seconds": 5 })] {
        let r = app.call("PATCH", "/v1/me", Some(&tok), Some(body)).await;
        assert_eq!((r.status, r.error()), (400, "bad_request"));
    }
    assert_eq!(app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "avatar": "p:24" }))).await.error(), "invalid_avatar");
    assert_eq!(app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "avatar": "p:07" }))).await.error(), "invalid_avatar");
    assert_eq!(app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "avatar": "discord" }))).await.error(), "invalid_avatar", "no Discord linked");
    let r = app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "avatar": "p:7" }))).await;
    assert_eq!((r.json["avatar"].as_str(), r.json["avatar_info"]["preset"].as_u64()), (Some("p:7"), Some(7)));
    // Privacy: merged, checked.
    let p = app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "privacy": { "profile": "nobody" } }))).await;
    assert_eq!(p.json["privacy"]["profile"], "nobody");
    assert_eq!(p.json["privacy"]["searchable"], true);
    assert_eq!(app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "privacy": { "online": "everyone" } }))).await.error(), "invalid_privacy");
    assert_eq!(app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "privacy": { "colour": "red" } }))).await.error(), "invalid_privacy");
    let me = app.get("/v1/me", &tok).await.json;
    assert_eq!((me["level"].as_i64(), me["stats"]["mp_play_seconds"].as_i64()), (Some(1), Some(0)));
    app.stop().await;
}

#[tokio::test]
async fn players_pages_and_search_follow_privacy_and_blocks() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("liam", "Liam").await;
    let (b, _) = app.signup("lina", "Lina").await;
    let (c, _) = app.signup("linus", "Linus").await;
    let (ta, tb, tc) = (token(&a), token(&b), token(&c));
    let (pb, pc) = (b["account"]["id"].as_str().unwrap().to_owned(), c["account"]["id"].as_str().unwrap().to_owned());
    // Search by prefix (skeleton: "LIN" finds Lina and Linus).
    let s = app.get("/v1/players?name=LIN", &ta).await;
    let names: Vec<&str> = s.json["players"].as_array().unwrap().iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["Lina", "Linus"]);
    assert_eq!(app.get("/v1/players?name=Li", &ta).await.error(), "short_query");
    // Not searchable: gone from search, the page still opens by id.
    app.call("PATCH", "/v1/me", Some(&tc), Some(json!({ "privacy": { "searchable": false, "profile": "nobody" } }))).await;
    let s = app.get("/v1/players?name=lin", &ta).await;
    assert_eq!(s.json["players"].as_array().unwrap().len(), 1);
    let page = app.get(&format!("/v1/players/{pc}"), &ta).await;
    assert_eq!((page.status, page.json["hidden"].as_bool(), page.json.get("level").is_none()), (200, Some(true), true));
    let own = app.get(&format!("/v1/players/{pc}"), &tc).await;
    assert_eq!((own.json["relation"].as_str(), own.json["level"].as_i64()), (Some("self"), Some(1)));
    let open = app.get(&format!("/v1/players/{pb}"), &ta).await;
    assert_eq!((open.json["hidden"].as_bool(), open.json["stats"]["mp_play_seconds"].as_i64(), open.json["relation"].as_str()), (Some(false), Some(0), Some("none")));
    // A block either way: the page is "not found" and search leaves it out.
    let (ia, ib) = (app.account_id(a["account"]["id"].as_str().unwrap()).await, app.account_id(&pb).await);
    sqlx::query("INSERT INTO blocks (blocker_id, blocked_id) VALUES ($1, $2)").bind(ib).bind(ia).execute(&app.db.pool).await.unwrap();
    assert_eq!(app.get(&format!("/v1/players/{pb}"), &ta).await.status, 404);
    assert_eq!(app.get(&format!("/v1/players/{}", a["account"]["id"].as_str().unwrap()), &tb).await.status, 404);
    assert_eq!(app.get("/v1/players?name=lin", &ta).await.json["players"].as_array().unwrap().len(), 0);
    assert_eq!(app.get("/v1/players/P-0000-0001", &ta).await.status, 404);
    assert_eq!(app.get("/v1/players/garbage", &ta).await.status, 404);
    app.stop().await;
}
