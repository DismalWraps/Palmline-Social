// SPDX-License-Identifier: GPL-3.0-or-later
//! Web sessions (the website's account area): the refresh token only as a
//! cookie, web access tokens that change nothing without the header, and
//! the launcher's flow untouched. Skipped without `DATABASE_URL`.

mod common;

use common::{App, PASSWORD, clears_cookie, http_with, token, web_cookie};
use serde_json::json;

async fn web_login(app: &App, login: &str) -> common::Resp {
    app.web("POST", "/v1/auth/login", None, None, Some(json!({ "login_id": login, "password": PASSWORD, "device_label": "Web browser" }))).await
}

#[tokio::test]
async fn a_web_sign_in_keeps_the_refresh_token_in_a_cookie() {
    let Some(app) = App::start(|_| {}).await else { return };
    app.signup("webby", "Webby").await;
    let r = web_login(&app, "webby").await;
    assert_eq!(r.status, 200, "{r:?}");
    let c1 = web_cookie(&r);
    assert!(c1.starts_with("pr1."));
    let at = token(&r.json);
    // Reading needs no header; a change does.
    assert_eq!(app.get("/v1/me", &at).await.status, 200);
    let no = app.patch("/v1/me", &at, json!({ "avatar": "p:3" })).await;
    assert_eq!((no.status, no.error()), (403, "web_header_needed"));
    let yes = app.web("PATCH", "/v1/me", Some(&at), None, Some(json!({ "avatar": "p:3" }))).await;
    assert_eq!((yes.status, &yes.json["avatar"]), (200, &json!("p:3")), "{yes:?}");
    // Refresh from the cookie: a new cookie, no token in the body, again a web access token.
    let r2 = app.web("POST", "/v1/auth/refresh", None, Some(&c1), None).await;
    assert_eq!(r2.status, 200, "{r2:?}");
    let c2 = web_cookie(&r2);
    assert_ne!(c1, c2);
    let at2 = token(&r2.json);
    assert_eq!(app.web("PATCH", "/v1/me", Some(&at2), None, Some(json!({ "avatar": "p:4" }))).await.status, 200);
    assert_eq!(app.patch("/v1/me", &at2, json!({ "avatar": "p:5" })).await.error(), "web_header_needed");
    assert_eq!(app.call("DELETE", "/v1/me/devices/1", Some(&at2), None).await.error(), "web_header_needed");
    // A cookie without the header counts for nothing: the launcher's body is needed.
    let bare = http_with("POST", &format!("{}/v1/auth/refresh", app.base), None, &[("Cookie", &format!("palmline_refresh={c2}"))], None, "").await;
    assert_eq!(bare.status, 400, "{bare:?}");
    assert!(bare.header("set-cookie").is_none());
    // No cookie: refused and cleared.
    let none = app.web("POST", "/v1/auth/refresh", None, None, None).await;
    assert_eq!((none.status, none.error()), (401, "invalid_token"));
    assert!(clears_cookie(&none), "{none:?}");
    // The replaced cookie again: theft detection ends the device and clears the cookie.
    let reuse = app.web("POST", "/v1/auth/refresh", None, Some(&c1), None).await;
    assert_eq!((reuse.status, reuse.error()), (401, "token_reused"));
    assert!(clears_cookie(&reuse));
    assert_eq!(app.web("POST", "/v1/auth/refresh", None, Some(&c2), None).await.error(), "invalid_token");
    app.stop().await;
}

#[tokio::test]
async fn a_web_sign_out_ends_the_device_and_clears_the_cookie() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (launcher, _) = app.signup("webout", "Webout").await;
    let r = web_login(&app, "webout").await;
    let (cookie, at) = (web_cookie(&r), token(&r.json));
    let devices = app.get("/v1/me/devices", &at).await;
    let list = devices.json["devices"].as_array().unwrap();
    assert_eq!(list.len(), 2, "{devices:?}");
    assert!(list.iter().any(|d| d["label"] == "Web browser" && d["current"] == true));
    // Without the header a web token cannot sign out either.
    assert_eq!(app.call("POST", "/v1/auth/logout", Some(&at), None).await.error(), "web_header_needed");
    let out = app.web("POST", "/v1/auth/logout", Some(&at), Some(&cookie), None).await;
    assert_eq!(out.status, 204, "{out:?}");
    assert!(clears_cookie(&out));
    assert_eq!(app.web("POST", "/v1/auth/refresh", None, Some(&cookie), None).await.error(), "invalid_token");
    // The launcher's device lives on.
    let left = app.get("/v1/me/devices", &token(&launcher)).await;
    assert_eq!(left.json["devices"].as_array().unwrap().len(), 1, "{left:?}");
    app.stop().await;
}

#[tokio::test]
async fn the_website_revokes_other_devices_and_the_launcher_flow_is_unchanged() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (signup, _) = app.signup("plain", "Plain").await;
    assert!(signup["refresh_token"].as_str().unwrap().starts_with("pr1."));
    // The launcher: tokens in the body, no cookie, changes without any header.
    let l = app.login("plain", PASSWORD).await;
    assert_eq!(l.status, 200, "{l:?}");
    assert!(l.header("set-cookie").is_none());
    let refresh = l.json["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(app.patch("/v1/me", &token(&l.json), json!({ "avatar": "p:2" })).await.status, 200);
    let r = app.post("/v1/auth/refresh", None, json!({ "refresh_token": refresh })).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert!(r.header("set-cookie").is_none());
    assert!(r.json["refresh_token"].as_str().unwrap().starts_with("pr1."));
    // The website signs the launcher's device out.
    let w = web_login(&app, "plain").await;
    let at = token(&w.json);
    let devices = app.get("/v1/me/devices", &at).await.json;
    let other = devices["devices"].as_array().unwrap().iter().find(|d| d["current"] == false && d["label"] == "Test PC").unwrap()["id"].clone();
    let gone = app.web("DELETE", &format!("/v1/me/devices/{other}"), Some(&at), None, None).await;
    assert_eq!(gone.status, 204, "{gone:?}");
    let ended = app.post("/v1/auth/refresh", None, json!({ "refresh_token": r.json["refresh_token"] })).await;
    assert_eq!(ended.error(), "invalid_token", "{ended:?}");
    // The launcher's sign-out is as before.
    let l2 = app.login("plain", PASSWORD).await;
    let out = app.call("POST", "/v1/auth/logout", Some(&token(&l2.json)), None).await;
    assert_eq!(out.status, 204);
    assert!(out.header("set-cookie").is_none());
    app.stop().await;
}

#[tokio::test]
async fn a_web_session_exports_and_deletes_the_account() {
    let Some(app) = App::start(|_| {}).await else { return };
    app.signup("leaving", "Leaving").await;
    let w = web_login(&app, "leaving").await;
    let (cookie, at) = (web_cookie(&w), token(&w.json));
    let export = app.get("/v1/me/export", &at).await;
    assert_eq!(export.status, 200);
    assert_eq!(export.json["format"], "palmline-social-export-1");
    let wrong = app.web("DELETE", "/v1/me", Some(&at), None, Some(json!({ "password": "not the password" }))).await;
    assert_eq!(wrong.error(), "wrong_password");
    let del = app.web("DELETE", "/v1/me", Some(&at), None, Some(json!({ "password": PASSWORD }))).await;
    assert_eq!((del.status, &del.json["status"]), (202, &json!("deleting")), "{del:?}");
    // Every device is signed out, the website's too.
    let r = app.web("POST", "/v1/auth/refresh", None, Some(&cookie), None).await;
    assert_eq!(r.error(), "invalid_token");
    assert!(clears_cookie(&r));
    app.stop().await;
}
