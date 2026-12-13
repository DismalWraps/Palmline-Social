// SPDX-License-Identifier: GPL-3.0-or-later
//! Export, deletion with grace, retention. Skipped without `DATABASE_URL`.

mod common;

use std::collections::BTreeSet;

use common::{App, PASSWORD, TestDb, token};
use palmline_api::privacy::{EXPORT, NOT_EXPORTED, run_jobs};
use serde_json::json;

#[tokio::test]
async fn the_export_covers_every_column_that_points_at_an_account() {
    let Some(db) = TestDb::new().await else { return };
    let fks: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.conrelid::regclass::text, a.attname::text FROM pg_constraint c
         JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY(c.conkey)
         WHERE c.contype = 'f' AND c.confrelid = 'accounts'::regclass",
    )
    .fetch_all(&db.pool)
    .await
    .unwrap();
    assert!(fks.len() > 30, "{fks:?}");
    let covered: BTreeSet<(&str, &str)> = EXPORT.iter().flat_map(|(_, cols, _)| cols.iter().copied()).chain(NOT_EXPORTED.iter().map(|(t, c, _)| (*t, *c))).collect();
    let missing: Vec<&(String, String)> = fks.iter().filter(|(t, c)| !covered.contains(&(t.as_str(), c.as_str()))).collect();
    assert!(missing.is_empty(), "columns pointing at accounts that the export does not cover: {missing:?}");
    // And every table holding a player's rows has a part (also those reached through another table).
    let tables: Vec<String> = sqlx::query_scalar("SELECT DISTINCT conrelid::regclass::text FROM pg_constraint WHERE contype = 'f' AND confrelid = 'accounts'::regclass").fetch_all(&db.pool).await.unwrap();
    for t in tables {
        assert!(EXPORT.iter().any(|(_, _, sql)| sql.contains(&format!("FROM {t} ")) || sql.contains(&format!("JOIN {t} "))) || NOT_EXPORTED.iter().any(|(nt, _, _)| *nt == t), "table {t}");
    }
    db.drop_db().await;
}

#[tokio::test]
async fn an_export_holds_the_players_data_and_no_secrets() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (t, _) = app.signup("mona", "Mona").await;
    let tok = token(&t);
    let id = app.account_id(t["account"]["id"].as_str().unwrap()).await;
    sqlx::query("INSERT INTO story_achievements (account_id, id, percent) VALUES ($1, 'ach_1', 50)").bind(id).execute(&app.db.pool).await.unwrap();
    sqlx::query("INSERT INTO settings_kv (account_id, scope, key, value, changed_at, device) VALUES ($1, 'f1', 'lang', 'de', now(), 'PC')").bind(id).execute(&app.db.pool).await.unwrap();
    sqlx::query("INSERT INTO play_time (account_id, day, mp_seconds) VALUES ($1, current_date, 77)").bind(id).execute(&app.db.pool).await.unwrap();
    let r = app.get("/v1/me/export", &tok).await;
    assert_eq!(r.status, 200);
    assert!(r.header("content-disposition").unwrap().contains("palmline-export.json"));
    let e = &r.json;
    for (name, _, _) in EXPORT {
        assert!(e.get(*name).is_some(), "{name}");
    }
    assert_eq!(e["account"][0]["display_name"], "Mona");
    assert_eq!(e["account"][0]["public_id"], t["account"]["id"]);
    assert_eq!(e["password_login"][0]["login_id"], "mona");
    assert_eq!(e["recovery_codes"].as_array().unwrap().len(), 10);
    assert_eq!(e["story_achievements"][0]["id"], "ach_1");
    assert_eq!(e["settings"][0]["value"], "de");
    assert_eq!(e["play_time"][0]["mp_seconds"], 77);
    let text = r.text();
    for secret in ["$argon2id$", "code_hash", "token_hash", "poll_hash", "confirm_hash", "\"hash\""] {
        assert!(!text.contains(secret), "{secret} in the export");
    }
    app.stop().await;
}

#[tokio::test]
async fn deletion_waits_14_days_and_signing_in_cancels_it() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (t, _) = app.signup("nina", "Nina").await;
    let (other, _) = app.signup("otto", "Otto").await;
    let tok = token(&t);
    let id = app.account_id(t["account"]["id"].as_str().unwrap()).await;
    let oid = app.account_id(other["account"]["id"].as_str().unwrap()).await;
    assert_eq!(app.call("DELETE", "/v1/me", Some(&tok), Some(json!({ "password": "wrong" }))).await.error(), "wrong_password");
    let d = app.call("DELETE", "/v1/me", Some(&tok), Some(json!({ "password": PASSWORD }))).await;
    assert_eq!((d.status, d.json["status"].as_str()), (202, Some("deleting")));
    // Every device is signed out.
    assert_eq!(app.post("/v1/auth/refresh", None, json!({ "refresh_token": t["refresh_token"] })).await.status, 401);
    // Signing in cancels.
    let back = app.login("nina", PASSWORD).await;
    assert_eq!(back.status, 200);
    assert_eq!(app.get("/v1/me", &token(&back.json)).await.json["status"], "active");
    // Again, and this time the grace period passes.
    app.call("DELETE", "/v1/me", Some(&token(&back.json)), Some(json!({ "password": PASSWORD }))).await;
    // Some rows of hers, one report about her and one by her.
    sqlx::query("INSERT INTO reports (reporter_id, target_id, context, reason) VALUES ($1, $2, 'profile', 'name'), ($2, $1, 'profile', 'spam')").bind(oid).bind(id).execute(&app.db.pool).await.unwrap();
    sqlx::query("INSERT INTO story_achievements (account_id, id, percent) VALUES ($1, 'x', 1)").bind(id).execute(&app.db.pool).await.unwrap();
    let mut conn = app.db.pool.acquire().await.unwrap();
    let early = run_jobs(&mut conn).await.unwrap();
    assert_eq!(early["accounts_deleted"], 0);
    sqlx::query("UPDATE accounts SET delete_after = now() - interval '1 minute' WHERE id = $1").bind(id).execute(&app.db.pool).await.unwrap();
    let done = run_jobs(&mut conn).await.unwrap();
    assert_eq!(done["accounts_deleted"], 1);
    drop(conn);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM accounts WHERE id = $1) + (SELECT count(*) FROM password_logins WHERE account_id = $1)
              + (SELECT count(*) FROM recovery_codes WHERE account_id = $1) + (SELECT count(*) FROM devices WHERE account_id = $1)
              + (SELECT count(*) FROM security_events WHERE account_id = $1) + (SELECT count(*) FROM story_achievements WHERE account_id = $1)",
    )
    .bind(id)
    .fetch_one(&app.db.pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
    // Her report is gone; the report about her stays, without her.
    let reports: Vec<(Option<i64>, Option<i64>)> = sqlx::query_as("SELECT reporter_id, target_id FROM reports").fetch_all(&app.db.pool).await.unwrap();
    assert_eq!(reports, vec![(Some(oid), None)]);
    assert_eq!(app.login("nina", PASSWORD).await.status, 401);
    assert_eq!(app.login("otto", PASSWORD).await.status, 200);
    app.stop().await;
}

#[tokio::test]
async fn retention_jobs_drop_old_rows() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (t, _) = app.signup("paul", "Paul").await;
    let id = app.account_id(t["account"]["id"].as_str().unwrap()).await;
    let p = &app.db.pool;
    sqlx::query("INSERT INTO crews (public_id, name, name_key, tag, created_by) VALUES (1, 'Crew', 'crew', 'CRW', $1)").bind(id).execute(p).await.unwrap();
    let crew: i64 = sqlx::query_scalar("SELECT id FROM crews").fetch_one(p).await.unwrap();
    sqlx::query("INSERT INTO crew_messages (crew_id, author_id, body, created_at) VALUES ($1, $2, 'old', now() - interval '91 days'), ($1, $2, 'new', now())")
        .bind(crew)
        .bind(id)
        .execute(p)
        .await
        .unwrap();
    sqlx::query("INSERT INTO security_events (account_id, kind, at) VALUES ($1, 'old', now() - interval '91 days')").bind(id).execute(p).await.unwrap();
    sqlx::query(
        "INSERT INTO sessions (id, host_id, name, lobby_type, rewards, max_players, palmline_version, protocol_version, game_build, hub, state, ended_at)
         VALUES (1, $1, 'old', 'private', false, 4, 'v', 3, '0123456789abcdef', 'h', 'ended', now() - interval '31 days'),
                (2, $1, 'new', 'private', false, 4, 'v', 3, '0123456789abcdef', 'h', 'ended', now() - interval '1 day')",
    )
    .bind(id)
    .execute(p)
    .await
    .unwrap();
    sqlx::query("INSERT INTO violations (account_id, kind, weight, at) VALUES ($1, 'Speed', 1, now() - interval '91 days')").bind(id).execute(p).await.unwrap();
    // A sign-up that was never confirmed, an hour and more ago.
    let pending = app.register("quinn", "Quinn", PASSWORD).await;
    assert_eq!(pending.status, 201);
    sqlx::query("UPDATE pending_signups SET expires_at = now() - interval '1 minute'").execute(p).await.unwrap();
    let mut conn = p.acquire().await.unwrap();
    let r = run_jobs(&mut conn).await.unwrap();
    drop(conn);
    assert_eq!((r["crew_messages_90d"].as_u64(), r["sessions_ended_30d"].as_u64(), r["security_events_90d"].as_u64()), (Some(1), Some(1), Some(1)), "{r}");
    assert_eq!(r["violations_90d"], 1);
    assert_eq!(r["pending_signups_expired"], 1);
    let bodies: Vec<String> = sqlx::query_scalar("SELECT body FROM crew_messages").fetch_all(p).await.unwrap();
    assert_eq!(bodies, vec!["new".to_owned()]);
    let sessions: Vec<i64> = sqlx::query_scalar("SELECT id FROM sessions").fetch_all(p).await.unwrap();
    assert_eq!(sessions, vec![2]);
    // The name of the dropped sign-up is free again.
    assert_eq!(app.register("quinn", "Quinn", PASSWORD).await.status, 201);
    app.stop().await;
}
