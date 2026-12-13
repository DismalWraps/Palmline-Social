// SPDX-License-Identifier: GPL-3.0-or-later
//! Settings sync, save sync, achievements; the export and the deletion of
//! everything phase 3 stores. Skipped without `DATABASE_URL`.

mod common;

use common::{App, Resp, http, pid, token};
use palmline_social_proto::internal::WireEvent;
use serde_json::json;

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HASH_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

async fn upload(app: &App, tok: &str, slot: &str, query: &str, data: &[u8]) -> Resp {
    http("PUT", &format!("{}/v1/sync/saves/main/{slot}?{query}", app.base), Some(tok), Some(data.to_vec()), "application/octet-stream").await
}

#[tokio::test]
async fn settings_sync_is_opt_in_last_writer_wins_with_history() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("sync8", "Syncer").await;
    let t = token(&a);
    // Off by default: refused.
    assert_eq!(app.get("/v1/sync/settings", &t).await.error(), "sync_off");
    assert_eq!(app.get("/v1/me/sync", &t).await.json, json!({ "settings": false, "saves": false, "achievements": false }));
    assert_eq!(app.put("/v1/me/sync", &t, json!({ "settings": true })).await.json["settings"], true);
    // Two PCs write; the later change of a key wins, older ones are reported.
    let r = app.put("/v1/sync/settings", &t, json!({ "device": "PC 1", "changes": [
        { "scope": "f1", "key": "language", "value": "de", "changed_at": "2026-12-01T10:00:00Z" },
        { "scope": "radio", "key": "volume", "value": "70", "changed_at": "2026-12-01T10:00:00Z" },
    ] })).await;
    assert_eq!((r.status, r.json["applied"].as_u64()), (200, Some(2)), "{r:?}");
    let rev1 = r.json["rev"].as_i64().unwrap();
    let r = app.put("/v1/sync/settings", &t, json!({ "device": "PC 2", "changes": [
        { "scope": "f1", "key": "language", "value": "en", "changed_at": "2026-12-02T10:00:00Z" },
        { "scope": "radio", "key": "volume", "value": "30", "changed_at": "2026-11-30T10:00:00Z" },
    ] })).await;
    assert_eq!(r.json["applied"], 1);
    assert_eq!(r.json["older"][0]["key"], "volume");
    let all = app.get("/v1/sync/settings", &t).await.json;
    let vals: Vec<(String, String)> = all["entries"].as_array().unwrap().iter().map(|e| (e["key"].as_str().unwrap().to_owned(), e["value"].as_str().unwrap().to_owned())).collect();
    assert!(vals.contains(&("language".into(), "en".into())) && vals.contains(&("volume".into(), "70".into())), "{vals:?}");
    // Only what changed since a revision.
    let since = app.get(&format!("/v1/sync/settings?since={rev1}"), &t).await.json;
    assert_eq!(since["entries"].as_array().unwrap().len(), 1);
    assert_eq!(since["entries"][0]["device"], "PC 2");
    // The future is clamped to now; history keeps 10 values.
    app.put("/v1/sync/settings", &t, json!({ "changes": [{ "scope": "f1", "key": "language", "value": "fr", "changed_at": "2099-01-01T00:00:00Z" }] })).await;
    for i in 0..12 {
        app.put("/v1/sync/settings", &t, json!({ "changes": [{ "scope": "hud", "key": "scale", "value": format!("{i}"), "changed_at": format!("2026-12-03T10:{i:02}:00Z") }] })).await;
    }
    let hist = app.get("/v1/sync/settings/history/hud/scale", &t).await.json;
    assert_eq!(hist["history"].as_array().unwrap().len(), 10);
    assert_eq!(hist["history"][0]["value"], "11");
    let lang: chrono::DateTime<chrono::Utc> = sqlx::query_scalar("SELECT changed_at FROM settings_kv WHERE key = 'language'").fetch_one(&app.db.pool).await.unwrap();
    assert!(lang < chrono::Utc::now() + chrono::Duration::seconds(5));
    // Bad keys and large values are refused.
    assert_eq!(app.put("/v1/sync/settings", &t, json!({ "changes": [{ "scope": "f1", "key": "a b", "value": "x", "changed_at": "2026-12-01T10:00:00Z" }] })).await.error(), "bad_key");
    assert_eq!(app.put("/v1/sync/settings", &t, json!({ "changes": [{ "scope": "f1", "key": "big", "value": "x".repeat(4097), "changed_at": "2026-12-01T10:00:00Z" }] })).await.error(), "value_too_large");
    // Delete removes them.
    assert_eq!(app.delete("/v1/sync/settings", &t).await.status, 204);
    assert!(app.get("/v1/sync/settings", &t).await.json["entries"].as_array().unwrap().is_empty());
    app.stop().await;
}

#[tokio::test]
async fn saves_keep_versions_report_conflicts_and_are_encrypted_at_rest() {
    let Some(app) = App::start(|c| c.save_quota_bytes = 3_000).await else { return };
    let (a, _) = app.signup("save9", "Saver").await;
    let t = token(&a);
    assert_eq!(upload(&app, &t, "SARC0001", &format!("blake3={HASH_A}"), b"x").await.error(), "sync_off");
    app.put("/v1/me/sync", &t, json!({ "saves": true })).await;
    // PC 1 uploads its slot.
    let plain = b"SLOT CONTENT, version one: Lucia at the pier".repeat(10);
    let r = upload(&app, &t, "SARC0001", &format!("blake3={HASH_A}&title=Pier&saved_at=1765600000&progress=12.5&device=PC%201"), &plain).await;
    assert_eq!(r.status, 201, "{r:?}");
    let v1 = r.json["version"]["version"].as_str().unwrap().to_owned();
    assert_eq!((r.json["version"]["title"].as_str(), r.json["version"]["progress"].as_f64()), (Some("Pier"), Some(12.5)));
    // At rest it is not the plain bytes.
    let blob: Vec<u8> = sqlx::query_scalar("SELECT blob FROM save_versions WHERE id = $1").bind(v1.parse::<i64>().unwrap()).fetch_one(&app.db.pool).await.unwrap();
    assert_ne!(blob, plain);
    assert!(!blob.windows(12).any(|w| w == b"SLOT CONTENT"), "encrypted at rest");
    // The same content again: nothing to do.
    assert_eq!(upload(&app, &t, "SARC0001", &format!("blake3={HASH_A}&base={v1}"), &plain).await.json["state"], "unchanged");
    // PC 2 changed it from v1: stored as v2.
    let r2 = upload(&app, &t, "SARC0001", &format!("blake3={HASH_B}&base={v1}&device=PC%202"), b"version two").await;
    assert_eq!(r2.status, 201);
    let v2 = r2.json["version"]["version"].as_str().unwrap().to_owned();
    // PC 1 still starts from v1: a conflict, nothing overwritten.
    let c = upload(&app, &t, "SARC0001", &format!("blake3={HASH_C}&base={v1}"), b"version three from PC 1").await;
    assert_eq!((c.status, c.error()), (409, "save_conflict"));
    assert_eq!(c.json["server"]["version"].as_str(), Some(v2.as_str()));
    // No base at all while the server has one: also a conflict.
    assert_eq!(upload(&app, &t, "SARC0001", &format!("blake3={HASH_C}"), b"v3").await.status, 409);
    // Having seen v2, PC 1 keeps its own: v3; v1 and v2 stay as versions.
    let r3 = upload(&app, &t, "SARC0001", &format!("blake3={HASH_C}&base={v2}"), b"version three from PC 1").await;
    assert_eq!(r3.status, 201);
    let list = app.get("/v1/sync/saves", &t).await.json;
    assert_eq!(list["slots"][0]["versions"].as_array().unwrap().len(), 3);
    assert_eq!(list["slots"][0]["latest"]["blake3"], HASH_C);
    // Download decrypts.
    let d = http("GET", &format!("{}/v1/sync/saves/main/SARC0001/{v1}", app.base), Some(&t), None, "").await;
    assert_eq!((d.status, d.body.clone()), (200, plain.clone()));
    assert_eq!(d.header("x-save-blake3"), Some(HASH_A));
    // The quota (3 000 bytes here): the oldest versions go, never a slot's newest.
    let big = vec![7u8; 1_400];
    let s2 = upload(&app, &t, "SARC0002", &format!("blake3={HASH_A}"), &big).await;
    assert_eq!(s2.status, 201, "{s2:?}");
    let s2v = s2.json["version"]["version"].as_str().unwrap().to_owned();
    let s2b = upload(&app, &t, "SARC0002", &format!("blake3={HASH_B}&base={s2v}"), &big).await;
    assert_eq!(s2b.status, 201);
    let list = app.get("/v1/sync/saves", &t).await.json;
    assert!(list["used_bytes"].as_i64().unwrap() <= 3_000, "{list}");
    let slot1 = list["slots"].as_array().unwrap().iter().find(|s| s["slot"] == "SARC0001").unwrap();
    assert_eq!(slot1["latest"]["blake3"], HASH_C, "the newest of a slot stays");
    let too_big = upload(&app, &t, "SARC0003", &format!("blake3={HASH_A}"), &vec![1u8; 2_000]).await;
    assert_eq!((too_big.status, too_big.error()), (413, "quota_full"));
    // Bad names are refused.
    assert_eq!(http("PUT", &format!("{}/v1/sync/saves/main/..?blake3={HASH_A}", app.base), Some(&t), Some(b"x".to_vec()), "application/octet-stream").await.status, 400);
    // Delete a slot.
    assert_eq!(app.delete("/v1/sync/saves/main/SARC0002", &t).await.status, 204);
    assert_eq!(app.get("/v1/sync/saves", &t).await.json["slots"].as_array().unwrap().len(), 1);
    app.stop().await;
}

#[tokio::test]
async fn achievements_merge_story_and_grant_mp_only_from_public_lobbies() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("ach10", "Achiever").await;
    let t = token(&a);
    assert_eq!(app.put("/v1/sync/achievements/story", &t, json!({ "entries": [] })).await.error(), "sync_off");
    app.put("/v1/me/sync", &t, json!({ "achievements": true })).await;
    // PC 1, then PC 2: the union, the highest percent, the earliest unlock.
    app.put("/v1/sync/achievements/story", &t, json!({ "entries": [
        { "id": "ACH_PIER", "percent": 100, "unlocked_at": "2026-12-05T10:00:00Z" },
        { "id": "ACH_HALF", "percent": 40 },
    ] })).await;
    let m = app.put("/v1/sync/achievements/story", &t, json!({ "entries": [
        { "id": "ACH_PIER", "percent": 100, "unlocked_at": "2026-12-01T09:00:00Z" },
        { "id": "ACH_HALF", "percent": 20 },
        { "id": "ACH_NEW", "percent": 5 },
    ] })).await;
    assert_eq!(m.status, 200, "{m:?}");
    let story = m.json["story"].as_array().unwrap();
    assert_eq!(story.len(), 3);
    let pier = story.iter().find(|x| x["id"] == "ACH_PIER").unwrap();
    assert_eq!(pier["unlocked_at"], "2026-12-01T09:00:00Z");
    assert_eq!(pier["source"], "reported_by_game");
    assert_eq!(story.iter().find(|x| x["id"] == "ACH_HALF").unwrap()["percent"], 40.0);
    // MP achievements: no client path writes them; a public lobby's facts do, a private one's do not.
    assert_eq!(app.put("/v1/sync/achievements/mp", &t, json!({})).await.status, 404);
    let acc = palmline_api::ids::parse_public_id(pid(&a)).unwrap() as u64;
    let private = app.post("/v1/sessions", Some(&t), common::create_body("private", 4)).await.json;
    let sp: u64 = private["session_id"].as_str().unwrap().parse().unwrap();
    let mut conn = app.db.pool.acquire().await.unwrap();
    for e in [WireEvent::PeerBound { session: sp, account: acc, peer: 0 }, WireEvent::Progress { session: sp, account: acc, play_secs: 900, distance_m: 100_000, kills: 0 }] {
        palmline_api::hubs::apply_event(&mut conn, &e).await.unwrap();
    }
    assert!(app.get("/v1/sync/achievements", &t).await.json["mp"].as_array().unwrap().is_empty(), "nothing from a private lobby");
    app.delete(&format!("/v1/sessions/{sp}"), &t).await;
    let public = app.post("/v1/sessions", Some(&t), common::create_body("public", 4)).await.json;
    let su: u64 = public["session_id"].as_str().unwrap().parse().unwrap();
    for e in [WireEvent::PeerBound { session: su, account: acc, peer: 0 }, WireEvent::Progress { session: su, account: acc, play_secs: 900, distance_m: 60_000, kills: 0 }] {
        palmline_api::hubs::apply_event(&mut conn, &e).await.unwrap();
    }
    drop(conn);
    let mp = app.get("/v1/sync/achievements", &t).await.json["mp"].clone();
    let first = mp.as_array().unwrap().iter().find(|x| x["id"] == "mp_first_public_session").unwrap();
    assert!(first["unlocked_at"].is_string() && first["source"] == "server");
    let hour = mp.as_array().unwrap().iter().find(|x| x["id"] == "mp_one_hour").unwrap();
    assert!(hour["unlocked_at"].is_null() && (hour["progress"].as_f64().unwrap() - 0.25).abs() < 0.01, "{hour}");
    app.stop().await;
}

#[tokio::test]
async fn the_export_holds_phase_three_data_and_deletion_removes_it() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("expo11", "Exporter").await;
    let (b, _) = app.signup("expb11", "Exportee").await;
    let t = token(&a);
    app.befriend(&a, &b).await;
    app.put(&format!("/v1/blocks/{}", pid(&b)), &token(&b), json!({})).await;
    let crew = app.post("/v1/crews", Some(&t), json!({ "name": "Export Crew", "tag": "EXP" })).await.json;
    app.post(&format!("/v1/crews/{}/messages", crew["id"].as_str().unwrap()), Some(&t), json!({ "body": "my words" })).await;
    app.post("/v1/reports", Some(&t), json!({ "target": pid(&b), "context": "profile", "reason": "name" })).await;
    app.put("/v1/me/sync", &t, json!({ "settings": true, "saves": true, "achievements": true })).await;
    app.put("/v1/sync/settings", &t, json!({ "changes": [{ "scope": "f1", "key": "language", "value": "de", "changed_at": "2026-12-01T10:00:00Z" }] })).await;
    let plain = b"my save".to_vec();
    assert_eq!(upload(&app, &t, "SARC0009", &format!("blake3={HASH_A}"), &plain).await.status, 201);
    app.put("/v1/sync/achievements/story", &t, json!({ "entries": [{ "id": "ACH_X", "percent": 100 }] })).await;
    let s = app.post("/v1/sessions", Some(&t), common::create_body("friends", 4)).await.json;
    app.post(&format!("/v1/sessions/{}/invite", s["session_id"].as_str().unwrap()), Some(&t), json!({ "to": pid(&b) })).await;
    // The export.
    let e = app.get("/v1/me/export", &t).await.json;
    assert_eq!(e["crew_memberships"][0]["tag"], "EXP");
    assert_eq!(e["crew_messages"][0]["body"], "my words");
    assert_eq!(e["reports_made"][0]["reason"], "name");
    assert_eq!(e["settings"][0]["value"], "de");
    assert_eq!(e["saves"][0]["slot"], "SARC0009");
    assert_eq!(e["saves"][0]["data_base64url"], palmline_social_proto::base64url(&plain), "decrypted in the export");
    assert_eq!(e["story_achievements"][0]["id"], "ACH_X");
    assert_eq!(e["account"][0]["sync_saves"], true);
    assert_eq!(e["blocks"].as_array().unwrap().len(), 0, "B's block of A is B's data");
    // Deletion after the grace period: everything of A goes.
    let id = app.row(&a).await;
    assert_eq!(app.call("DELETE", "/v1/me", Some(&t), Some(json!({ "password": common::PASSWORD }))).await.status, 202);
    sqlx::query("UPDATE accounts SET delete_after = now() - interval '1 minute' WHERE id = $1").bind(id).execute(&app.db.pool).await.unwrap();
    let mut conn = app.db.pool.acquire().await.unwrap();
    palmline_api::privacy::run_jobs(&mut conn).await.unwrap();
    for (table, col) in [
        ("settings_kv", "account_id"),
        ("settings_history", "account_id"),
        ("save_versions", "account_id"),
        ("story_achievements", "account_id"),
        ("crew_members", "account_id"),
        ("crew_messages", "author_id"),
        ("friendships", "a"),
        ("friendships", "b"),
        ("invites", "from_id"),
        ("reports", "reporter_id"),
    ] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM {table} WHERE {col} = $1")).bind(id).fetch_one(&mut *conn).await.unwrap();
        assert_eq!(n, 0, "{table}.{col}");
    }
    let crews: i64 = sqlx::query_scalar("SELECT count(*) FROM crews WHERE tag = 'EXP'").fetch_one(&mut *conn).await.unwrap();
    assert_eq!(crews, 0, "a crew led alone goes with its leader");
    drop(conn);
    app.stop().await;
}
