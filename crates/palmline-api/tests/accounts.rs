// SPDX-License-Identifier: GPL-3.0-or-later
//! Own accounts against a real Postgres: sign-up with proof of work and
//! recovery codes, login, lockout, refresh rotation, devices, recovery.
//! Skipped without `DATABASE_URL`.

mod common;

use common::{App, PASSWORD, http, token};
use serde_json::json;

#[tokio::test]
async fn meta_and_health() {
    let Some(app) = App::start(|_| {}).await else { return };
    let r = app.call("GET", "/v1/meta", None, None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json["api_version"], 1);
    assert_eq!(r.json["register_pow_bits"], 6);
    assert_eq!(r.json["discord_enabled"], false);
    let h = app.call("GET", "/healthz", None, None).await;
    assert_eq!((h.status, h.text().as_str()), (200, "ok"));
    let n = app.call("GET", "/v1/nothing", None, None).await;
    assert_eq!((n.status, n.error()), (404, "not_found"));
    assert_eq!(app.call("GET", "/v1/me", None, None).await.error(), "unauthorized");
    assert_eq!(app.call("GET", "/v1/me", Some("pa1.x.y"), None).await.status, 401);
    app.stop().await;
}

#[tokio::test]
async fn sign_up_needs_work_and_a_typed_back_code() {
    let Some(app) = App::start(|_| {}).await else { return };
    // No valid proof of work.
    let bad = app
        .post("/v1/auth/register", None, json!({ "login_id": "alice", "password": PASSWORD, "display_name": "Alice", "pow": { "challenge": "pc1.AAAA.BBBB", "nonce": "1" } }))
        .await;
    assert_eq!((bad.status, bad.error()), (400, "pow_failed"));
    // Weak password, bad name, bad login ID.
    assert_eq!(app.register("alice", "Alice", "password123").await.error(), "weak_password");
    assert_eq!(app.register("alice", "Adm1n", PASSWORD).await.error(), "name_reserved");
    assert_eq!(app.register("a", "Alice", PASSWORD).await.error(), "invalid_login_id");
    // A unknown field is refused.
    let extra = app.post("/v1/auth/register", None, json!({ "login_id": "alice", "password": PASSWORD, "display_name": "Alice", "pow": { "challenge": "x", "nonce": "1" }, "level": 99 })).await;
    assert_eq!((extra.status, extra.error()), (400, "bad_request"));

    let r = app.register("Alice", "Alice", PASSWORD).await;
    assert_eq!(r.status, 201, "{r:?}");
    let codes = r.json["recovery_codes"].as_array().unwrap();
    assert_eq!(codes.len(), 10);
    assert!(codes.iter().all(|c| c.as_str().unwrap().len() == 14));
    assert!(r.json["account"]["id"].as_str().unwrap().starts_with("P-"));
    // The login ID and the name are taken now (the name by its skeleton).
    assert_eq!(app.register("alice", "Other", PASSWORD).await.error(), "login_id_taken");
    assert_eq!(app.register("alice2", "AL1CE", PASSWORD).await.error(), "name_taken");
    // Not confirmed yet: no login.
    let early = app.login("alice", PASSWORD).await;
    assert_eq!((early.status, early.error()), (403, "signup_unconfirmed"));
    // A wrong code, then the right one (typed in lower case with spaces).
    let i = r.json["confirm_index"].as_u64().unwrap() as usize;
    let other = codes[(i + 1) % 10].as_str().unwrap();
    let wrong = app.post("/v1/auth/register/confirm", None, json!({ "confirm_token": r.json["confirm_token"], "code": other })).await;
    assert_eq!((wrong.status, wrong.error()), (400, "wrong_code"));
    let typed = codes[i].as_str().unwrap().to_lowercase().replace('-', " ");
    let ok = app.post("/v1/auth/register/confirm", None, json!({ "confirm_token": r.json["confirm_token"], "code": typed })).await;
    assert_eq!(ok.status, 200, "{ok:?}");
    assert!(ok.json["access_token"].as_str().unwrap().starts_with("pa1."));
    assert!(ok.json["refresh_token"].as_str().unwrap().starts_with("pr1."));
    assert_eq!(ok.json["access_expires_in"], 900);
    assert_eq!(ok.json["refresh_expires_in"], 2_592_000);
    // The confirmation is used up.
    let again = app.post("/v1/auth/register/confirm", None, json!({ "confirm_token": r.json["confirm_token"], "code": codes[i] })).await;
    assert_eq!(again.error(), "invalid_confirm_token");
    let me = app.get("/v1/me", &token(&ok.json)).await;
    assert_eq!(me.json["name"], "Alice");
    assert_eq!(me.json["logins"]["password"], true);
    assert_eq!(me.json["logins"]["discord"], false);
    assert_eq!(me.json["recovery_codes_left"], 10);
    assert_eq!(me.json["level"], 1);
    app.stop().await;
}

#[tokio::test]
async fn login_failures_look_alike_and_slow_down() {
    let Some(app) = App::start(|_| {}).await else { return };
    app.signup("bob", "Bob").await;
    let unknown = app.login("nobody", PASSWORD).await;
    let wrong = app.login("bob", "wrong password!").await;
    assert_eq!((unknown.status, unknown.error()), (401, "invalid_credentials"));
    assert_eq!((wrong.status, wrong.error(), &wrong.json["message"]), (401, "invalid_credentials", &unknown.json["message"]));
    for _ in 0..4 {
        assert_eq!(app.login("bob", "wrong password!").await.status, 401);
    }
    // Five failures: a delay, even for the right password.
    let locked = app.login("bob", PASSWORD).await;
    assert_eq!((locked.status, locked.error()), (429, "too_many_attempts"));
    assert!(locked.header("retry-after").is_some());
    // After the delay the right password works and clears the count.
    sqlx::query("UPDATE password_logins SET locked_until = now() - interval '1 second'").execute(&app.db.pool).await.unwrap();
    let ok = app.login("BOB", PASSWORD).await;
    assert_eq!(ok.status, 200, "{ok:?}");
    let sec = app.get("/v1/me/security", &token(&ok.json)).await;
    let kinds: Vec<&str> = sec.json["events"].as_array().unwrap().iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert!(kinds.contains(&"login_failed") && kinds.contains(&"login") && kinds.contains(&"signup"), "{kinds:?}");
    assert!(!sec.text().contains("127.0.0.1"), "no address in security events");
    app.stop().await;
}

#[tokio::test]
async fn refresh_rotates_and_a_reused_token_ends_the_device() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (t0, _) = app.signup("carol", "Carol").await;
    let r1 = app.post("/v1/auth/refresh", None, json!({ "refresh_token": t0["refresh_token"] })).await;
    assert_eq!(r1.status, 200, "{r1:?}");
    assert_ne!(r1.json["refresh_token"], t0["refresh_token"]);
    let r2 = app.post("/v1/auth/refresh", None, json!({ "refresh_token": r1.json["refresh_token"] })).await;
    assert_eq!(r2.status, 200);
    // The first token again: stolen. The device ends, the newest token too.
    let reuse = app.post("/v1/auth/refresh", None, json!({ "refresh_token": t0["refresh_token"] })).await;
    assert_eq!((reuse.status, reuse.error()), (401, "token_reused"));
    let after = app.post("/v1/auth/refresh", None, json!({ "refresh_token": r2.json["refresh_token"] })).await;
    assert_eq!((after.status, after.error()), (401, "invalid_token"));
    assert_eq!(app.post("/v1/auth/refresh", None, json!({ "refresh_token": "nonsense" })).await.status, 401);
    app.stop().await;
}

#[tokio::test]
async fn devices_list_revoke_and_logout() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("dave", "Dave").await;
    let b = app.login("dave", PASSWORD).await.json;
    let list = app.get("/v1/me/devices", &token(&a)).await;
    let devices = list.json["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 2);
    assert_eq!(devices.iter().filter(|d| d["current"] == true).count(), 1);
    let other = devices.iter().find(|d| d["current"] == false).unwrap()["id"].as_i64().unwrap();
    assert_eq!(app.call("DELETE", &format!("/v1/me/devices/{other}"), Some(&token(&a)), None).await.status, 204);
    assert_eq!(app.post("/v1/auth/refresh", None, json!({ "refresh_token": b["refresh_token"] })).await.status, 401);
    assert_eq!(app.call("DELETE", "/v1/me/devices/999999", Some(&token(&a)), None).await.status, 404);
    // Logout ends this device.
    assert_eq!(app.call("POST", "/v1/auth/logout", Some(&token(&a)), None).await.status, 204);
    assert_eq!(app.post("/v1/auth/refresh", None, json!({ "refresh_token": a["refresh_token"] })).await.status, 401);
    app.stop().await;
}

#[tokio::test]
async fn recovery_with_a_code_signs_everyone_out() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (t, codes) = app.signup("erin", "Erin").await;
    let wrong = app.post("/v1/auth/recover", None, json!({ "login_id": "erin", "recovery_code": "AAAA-BBBB-CCCC", "new_password": "A brand new password" })).await;
    assert_eq!((wrong.status, wrong.error()), (401, "invalid_recovery"));
    let r = app.post("/v1/auth/recover", None, json!({ "login_id": "erin", "recovery_code": codes[3], "new_password": "A brand new password" })).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.json["codes_left"], 9);
    // The old device is out, the old password too; the code is used up.
    assert_eq!(app.post("/v1/auth/refresh", None, json!({ "refresh_token": t["refresh_token"] })).await.status, 401);
    assert_eq!(app.login("erin", PASSWORD).await.status, 401);
    assert_eq!(app.login("erin", "A brand new password").await.status, 200);
    let again = app.post("/v1/auth/recover", None, json!({ "login_id": "erin", "recovery_code": codes[3], "new_password": "Another new password" })).await;
    assert_eq!(again.status, 401);
    // New codes need the password.
    let tok = token(&r.json);
    assert_eq!(app.post("/v1/me/recovery-codes", Some(&tok), json!({})).await.error(), "password_needed");
    assert_eq!(app.post("/v1/me/recovery-codes", Some(&tok), json!({ "password": "nope" })).await.error(), "wrong_password");
    let fresh = app.post("/v1/me/recovery-codes", Some(&tok), json!({ "password": "A brand new password" })).await;
    assert_eq!(fresh.json["recovery_codes"].as_array().unwrap().len(), 10);
    let old = app.post("/v1/auth/recover", None, json!({ "login_id": "erin", "recovery_code": codes[4], "new_password": "Another new password" })).await;
    assert_eq!(old.status, 401, "the old set is void");
    app.stop().await;
}

#[tokio::test]
async fn password_change_ends_other_devices() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (a, _) = app.signup("fred", "Fred").await;
    let b = app.login("fred", PASSWORD).await.json;
    let tok = token(&a);
    assert_eq!(app.post("/v1/me/password", Some(&tok), json!({ "old_password": "wrong", "new_password": "Something else 42" })).await.error(), "wrong_password");
    assert_eq!(app.post("/v1/me/password", Some(&tok), json!({ "old_password": PASSWORD, "new_password": "short" })).await.error(), "weak_password");
    assert_eq!(app.post("/v1/me/password", Some(&tok), json!({ "old_password": PASSWORD, "new_password": "Something else 42" })).await.status, 204);
    assert_eq!(app.post("/v1/auth/refresh", None, json!({ "refresh_token": b["refresh_token"] })).await.status, 401);
    assert_eq!(app.post("/v1/auth/refresh", None, json!({ "refresh_token": a["refresh_token"] })).await.status, 200);
    assert_eq!(app.login("fred", "Something else 42").await.status, 200);
    app.stop().await;
}

#[tokio::test]
async fn limits_answer_429_with_retry_after() {
    let Some(app) = App::start(|c| c.rate_limits = true).await else { return };
    for i in 0..3 {
        assert_eq!(app.register(&format!("user{i}"), &format!("User{i}"), PASSWORD).await.status, 201);
    }
    let r = app.register("user9", "User9", PASSWORD).await;
    assert_eq!((r.status, r.error()), (429, "rate_limited"));
    assert!(r.header("retry-after").unwrap().parse::<u64>().unwrap() > 0);
    app.stop().await;
}

#[tokio::test]
async fn bodies_are_limited() {
    let Some(app) = App::start(|_| {}).await else { return };
    let big = format!("{{\"login_id\":\"{}\"}}", "a".repeat(20_000));
    let r = http("POST", &format!("{}/v1/auth/login", app.base), None, Some(big.into_bytes()), "application/json").await;
    assert_eq!(r.status, 413);
    app.stop().await;
}
