// SPDX-License-Identifier: GPL-3.0-or-later
//! Discord login against the fake Discord, through the system's curl, as
//! in production: begin → browser → callback → poll → finish; linking and
//! unlinking; the Discord avatar through the API. Skipped without
//! `DATABASE_URL`.

mod common;

use std::path::PathBuf;

use common::{App, PASSWORD, Resp, http, token, web_cookie};
use palmline_api::config::DiscordConfig;
use palmline_api::fake_discord::{FakeConfig, PNG};
use serde_json::{Value, json};

const SECRET: &str = "fake-secret-for-tests";

/// The API with Discord pointed at a fake one started next to it.
async fn app_with_fake() -> Option<App> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake = format!("http://{}", listener.local_addr().unwrap());
    let f = fake.clone();
    let app = App::start(move |c| {
        c.discord = Some(DiscordConfig {
            client_id: "test-client".into(),
            client_secret: SECRET.into(),
            web_base: f.clone(),
            api_base: format!("{f}/api"),
            cdn_base: f,
            allow_http: true,
            curl: PathBuf::from("curl"),
        });
    })
    .await?;
    let router = palmline_api::fake_discord::router(FakeConfig {
        client_id: "test-client".into(),
        client_secret: SECRET.into(),
        redirect_uri: format!("{}/v1/auth/discord/callback", app.base),
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Some(app)
}

/// What the player's browser does: open the address, follow the redirect.
async fn browser(begin: &Value, user: &str, avatar: Option<&str>) -> Resp {
    let mut url = format!("{}&fake_user={user}", begin["browser_url"].as_str().unwrap());
    if let Some(a) = avatar {
        url.push_str(&format!("&fake_avatar={a}"));
    }
    let r = http("GET", &url, None, None, "").await;
    assert_eq!(r.status, 303, "{r:?}");
    http("GET", r.header("location").unwrap(), None, None, "").await
}

async fn poll(app: &App, begin: &Value) -> Resp {
    // One poll a second at most.
    tokio::time::sleep(std::time::Duration::from_millis(1050)).await;
    app.post("/v1/auth/discord/poll", None, json!({ "pending_id": begin["pending_id"], "poll_secret": begin["poll_secret"] })).await
}

#[tokio::test]
async fn a_new_player_signs_up_with_discord_and_comes_back() {
    let Some(app) = app_with_fake().await else { return };
    assert_eq!(app.call("GET", "/v1/meta", None, None).await.json["discord_enabled"], true);
    let b = app.post("/v1/auth/discord/begin", None, json!({ "device_label": "Test PC" })).await.json;
    assert!(b["browser_url"].as_str().unwrap().contains("scope=identify"));
    let code = b["confirm_code"].as_str().unwrap();
    assert_eq!(poll(&app, &b).await.json["state"], "waiting");
    let page = browser(&b, "555000111", Some("abc123")).await;
    assert_eq!(page.status, 200, "{}", page.text());
    assert!(page.text().contains(code), "the page shows the launcher's code");
    let p = poll(&app, &b).await;
    assert_eq!(p.json["state"], "needs_name", "{p:?}");
    let f = app.post("/v1/auth/discord/finish", None, json!({ "signup_token": p.json["signup_token"], "display_name": "Disco" })).await;
    assert_eq!(f.status, 200, "{f:?}");
    assert_eq!(f.json["recovery_codes"].as_array().unwrap().len(), 10);
    assert_eq!(f.json["recovery_codes_optional"], true);
    let me = app.get("/v1/me", &token(&f.json)).await.json;
    assert_eq!((me["name"].as_str(), me["logins"]["discord"].as_bool(), me["logins"]["password"].as_bool()), (Some("Disco"), Some(true), Some(false)));
    // The second time: straight in.
    let b2 = app.post("/v1/auth/discord/begin", None, json!({})).await.json;
    browser(&b2, "555000111", None).await;
    let p2 = poll(&app, &b2).await;
    assert_eq!(p2.json["state"], "done", "{p2:?}");
    assert_eq!(p2.json["account"]["name"], "Disco");
    // The login is finished: polling again finds nothing.
    assert_eq!(poll(&app, &b2).await.status, 404);
    // Only the Discord ID is kept.
    let stored: Vec<String> = sqlx::query_scalar("SELECT discord_id FROM discord_logins").fetch_all(&app.db.pool).await.unwrap();
    assert_eq!(stored, vec!["555000111".to_owned()]);
    // Discord is the only way in: no unlink.
    assert_eq!(app.call("DELETE", "/v1/me/discord", Some(&token(&f.json)), None).await.error(), "last_login_method");
    app.stop().await;
}

/// The website's poll (with its header).
async fn web_poll(app: &App, begin: &Value) -> Resp {
    tokio::time::sleep(std::time::Duration::from_millis(1050)).await;
    app.web("POST", "/v1/auth/discord/poll", None, None, Some(json!({ "pending_id": begin["pending_id"], "poll_secret": begin["poll_secret"] }))).await
}

#[tokio::test]
async fn the_website_signs_in_with_discord_and_gets_a_cookie() {
    let Some(app) = app_with_fake().await else { return };
    let b = app.web("POST", "/v1/auth/discord/begin", None, None, Some(json!({ "device_label": "Web browser" }))).await;
    assert_eq!(b.status, 200, "{b:?}");
    assert_eq!(web_poll(&app, &b.json).await.json["state"], "waiting");
    assert_eq!(browser(&b.json, "555000222", None).await.status, 200);
    let p = web_poll(&app, &b.json).await;
    assert_eq!(p.json["state"], "needs_name", "{p:?}");
    assert!(p.header("set-cookie").is_none(), "no tokens yet, no cookie");
    let f = app.web("POST", "/v1/auth/discord/finish", None, None, Some(json!({ "signup_token": p.json["signup_token"], "display_name": "Webdisco" }))).await;
    assert_eq!(f.status, 200, "{f:?}");
    web_cookie(&f);
    assert_eq!(f.json["recovery_codes"].as_array().unwrap().len(), 10);
    let me = app.get("/v1/me", &token(&f.json)).await;
    assert_eq!(me.json["name"], "Webdisco");
    // Back another day: the poll that signs in sets the cookie too.
    let b2 = app.web("POST", "/v1/auth/discord/begin", None, None, Some(json!({ "device_label": "Web browser" }))).await.json;
    assert_eq!(browser(&b2, "555000222", None).await.status, 200);
    let done = web_poll(&app, &b2).await;
    assert_eq!(done.json["state"], "done", "{done:?}");
    let cookie = web_cookie(&done);
    let r = app.web("POST", "/v1/auth/refresh", None, Some(&cookie), None).await;
    assert_eq!(r.status, 200, "{r:?}");
    web_cookie(&r);
    // The launcher's poll is as before: the refresh token in the body, no cookie.
    let b3 = app.post("/v1/auth/discord/begin", None, json!({ "device_label": "Test PC" })).await.json;
    assert_eq!(browser(&b3, "555000222", None).await.status, 200);
    let l = poll(&app, &b3).await;
    assert_eq!(l.json["state"], "done", "{l:?}");
    assert!(l.json["refresh_token"].as_str().unwrap().starts_with("pr1."));
    assert!(l.header("set-cookie").is_none());
    app.stop().await;
}

#[tokio::test]
async fn a_bad_state_or_a_cancel_fails_cleanly() {
    let Some(app) = app_with_fake().await else { return };
    let r = app.call("GET", "/v1/auth/discord/callback?code=x&state=nope.nope", None, None).await;
    assert_eq!(r.status, 400);
    let b = app.post("/v1/auth/discord/begin", None, json!({})).await.json;
    let state = format!("{}.wrongsecret", b["pending_id"].as_str().unwrap());
    assert_eq!(app.call("GET", &format!("/v1/auth/discord/callback?code=x&state={state}"), None, None).await.status, 400);
    // Cancelled at Discord.
    let url = b["browser_url"].as_str().unwrap();
    let real_state = url.split("state=").nth(1).unwrap().split('&').next().unwrap();
    let c = app.call("GET", &format!("/v1/auth/discord/callback?error=access_denied&state={real_state}"), None, None).await;
    assert!(c.text().contains("cancelled"));
    let p = poll(&app, &b).await;
    assert_eq!((p.json["state"].as_str(), p.json["reason"].as_str()), (Some("failed"), Some("cancelled")));
    // A wrong poll secret is "not found".
    let b = app.post("/v1/auth/discord/begin", None, json!({})).await.json;
    tokio::time::sleep(std::time::Duration::from_millis(1050)).await;
    assert_eq!(app.post("/v1/auth/discord/poll", None, json!({ "pending_id": b["pending_id"], "poll_secret": "x" })).await.status, 404);
    app.stop().await;
}

#[tokio::test]
async fn link_avatar_and_unlink() {
    let Some(app) = app_with_fake().await else { return };
    let (t, _) = app.signup("gina", "Gina").await;
    let tok = token(&t);
    // Linking needs a signed-in account.
    assert_eq!(app.post("/v1/auth/discord/begin", None, json!({ "link": true })).await.status, 401);
    let b = app.call("POST", "/v1/me/discord/begin", Some(&tok), None).await.json;
    let page = browser(&b, "777000222", Some("face99")).await;
    assert!(page.text().contains("Discord linked"), "{}", page.text());
    assert_eq!(poll(&app, &b).await.json["state"], "linked");
    assert_eq!(app.get("/v1/me", &tok).await.json["logins"]["discord"], true);
    // The Discord avatar, served by the API.
    let me = app.call("PATCH", "/v1/me", Some(&tok), Some(json!({ "avatar": "discord" }))).await;
    assert_eq!(me.status, 200, "{me:?}");
    let url = me.json["avatar_info"]["url"].as_str().unwrap().to_owned();
    assert!(!url.contains("777000222"), "no Discord ID reaches clients");
    let pic = app.get(&url, &tok).await;
    assert_eq!((pic.status, pic.header("content-type")), (200, Some("image/png")));
    assert_eq!(pic.body, PNG);
    // Another account cannot take the same Discord account.
    let (t2, _) = app.signup("hank", "Hank").await;
    let b2 = app.call("POST", "/v1/me/discord/begin", Some(&token(&t2)), None).await.json;
    let p = browser(&b2, "777000222", None).await;
    assert!(p.text().contains("linked to another account"), "{}", p.text());
    // Unlink (a password exists): the avatar falls back to a preset.
    assert_eq!(app.call("DELETE", "/v1/me/discord", Some(&tok), None).await.status, 204);
    let me = app.get("/v1/me", &tok).await.json;
    assert_eq!((me["logins"]["discord"].as_bool(), me["avatar"].as_str()), (Some(false), Some("p:0")));
    // Signing in with that Discord account now makes a new player.
    let b3 = app.post("/v1/auth/discord/begin", None, json!({})).await.json;
    browser(&b3, "777000222", None).await;
    assert_eq!(poll(&app, &b3).await.json["state"], "needs_name");
    assert!(app.login("gina", PASSWORD).await.status == 200);
    app.stop().await;
}
