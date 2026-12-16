// SPDX-License-Identifier: GPL-3.0-or-later
//! Log reports: upload and its checks, the rate limit, deletion with the
//! token, retention, the admin view. Skipped without `DATABASE_URL`.

mod common;

use std::path::PathBuf;

use common::{App, Resp, http};
use palmline_api::logreports::{MAX_ZIP, make_zip};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ADMIN: &str = "an-admin-token-for-the-tests-0123456789";

fn folder() -> PathBuf {
    let base = std::env::var_os("LOG_REPORTS_TEST_DIR").map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from);
    base.join(format!("palmline-log-reports-{}", palmline_api::config::hex(&palmline_api::ids::random::<6>())))
}

async fn start(per_hour: u32) -> Option<(App, PathBuf)> {
    let dir = folder();
    let d = dir.clone();
    let app = App::start(move |c| {
        c.log_reports.dir = Some(d);
        c.log_reports.admin_token = Some(ADMIN.into());
        c.log_reports.per_hour = per_hour;
    })
    .await?;
    Some((app, dir))
}

/// A POST of raw bytes with the report headers.
async fn send(base: &str, zip: &[u8], headers: &[(&str, &str)]) -> Resp {
    let rest = base.strip_prefix("http://").unwrap();
    let mut s = tokio::net::TcpStream::connect(rest).await.unwrap();
    let mut req = format!("POST /v1/log-reports HTTP/1.1\r\nHost: {rest}\r\nConnection: close\r\nContent-Type: application/zip\r\nContent-Length: {}\r\n", zip.len());
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    // (A server that refuses early may close before all is written.)
    let _ = s.write_all(zip).await;
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw).await;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("headers");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status: u16 = head.split(' ').nth(1).unwrap().parse().unwrap();
    let body = raw[split + 4..].to_vec();
    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    let headers = head.split("\r\n").skip(1).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())).collect();
    Resp { status, headers, body, json }
}

fn report() -> Vec<u8> {
    make_zip(&[
        ("launcher/history.json", b"[]", true),
        ("runtime/session.out", b"frame rate 30\r\nERROR something\r\n", true),
        ("system.txt", b"Windows 11", true),
        ("MANIFEST.txt", b"list", false),
    ])
}

async fn admin(app: &App, method: &str, path: &str, token: Option<&str>) -> Resp {
    http(method, &format!("{}{path}", app.base), token, None, "").await
}

#[tokio::test]
async fn a_report_is_kept_listed_downloaded_and_deleted_with_its_token() {
    let Some((app, dir)) = start(0).await else { return };
    let zip = report();
    let r = send(&app.base, &zip, &[("X-Report-Number", "PL-7F3A9C"), ("X-Launcher-Version", "1.9.6"), ("X-Card", "Test Card 9000"), ("X-Exit-Code", "0xC0000005"), ("X-Session-Secs", "1234")]).await;
    assert_eq!(r.status, 201, "{r:?}");
    let id = r.json["id"].as_str().unwrap().to_owned();
    let token = r.json["delete_token"].as_str().unwrap().to_owned();
    assert!(id.starts_with("LR-") && token.len() == 64 && r.json["expires_at"].is_string(), "{r:?}");
    // Kept encrypted: the file is not the zip.
    let kept = std::fs::read(dir.join(format!("{id}.bin"))).unwrap();
    assert!(!kept.windows(4).any(|w| w == b"PK\x03\x04"));
    // The meta says reports are taken.
    assert_eq!(app.call("GET", "/v1/meta", None, None).await.json["log_reports"], true);
    // The admin view: the list and the zip.
    let l = admin(&app, "GET", "/admin/log-reports", Some(ADMIN)).await;
    assert_eq!(l.status, 200, "{l:?}");
    let row = &l.json["reports"][0];
    assert_eq!((row["id"].as_str(), row["number"].as_str(), row["card"].as_str(), row["exit_code"].as_str(), row["session_secs"].as_str(), row["launcher_version"].as_str()), (Some(id.as_str()), Some("PL-7F3A9C"), Some("Test Card 9000"), Some("0xC0000005"), Some("1234"), Some("1.9.6")));
    assert_eq!((row["files"].as_i64(), row["size_bytes"].as_i64()), (Some(4), Some(zip.len() as i64)));
    let d = admin(&app, "GET", &format!("/admin/log-reports/{id}"), Some(ADMIN)).await;
    assert_eq!((d.status, d.header("content-type")), (200, Some("application/zip")));
    assert_eq!(d.body, zip);
    // Deleting needs the right token; a wrong one looks like no report.
    assert_eq!(admin(&app, "DELETE", &format!("/v1/log-reports/{id}"), Some(&"0".repeat(64))).await.status, 404);
    assert_eq!(admin(&app, "DELETE", &format!("/v1/log-reports/{id}"), None).await.status, 404);
    assert_eq!(admin(&app, "DELETE", &format!("/v1/log-reports/{id}"), Some(&token)).await.status, 204);
    assert_eq!(admin(&app, "DELETE", &format!("/v1/log-reports/{id}"), Some(&token)).await.status, 404);
    assert!(!dir.join(format!("{id}.bin")).exists());
    assert_eq!(admin(&app, "GET", "/admin/log-reports", Some(ADMIN)).await.json["reports"].as_array().unwrap().len(), 0);
    // The address is in no table: the only row-holding table has no such column.
    let cols: Vec<String> = sqlx::query_scalar("SELECT column_name::text FROM information_schema.columns WHERE table_name = 'log_reports'").fetch_all(&app.db.pool).await.unwrap();
    assert!(cols.iter().all(|c| !c.contains("ip") && !c.contains("addr")), "{cols:?}");
    app.stop().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn bad_reports_are_refused_and_nothing_is_kept() {
    let Some((app, dir)) = start(0).await else { return };
    let cases: Vec<(Vec<u8>, u16, &str)> = vec![
        (vec![0u8; MAX_ZIP + 10], 413, "too_large"),
        (b"not a zip".to_vec(), 400, "bad_zip"),
        (make_zip(&[("game.exe", b"MZ", false)]), 400, "bad_entry"),
        (make_zip(&[("../escape.log", b"x", false)]), 400, "bad_entry"),
        (make_zip(&[("saves/slot1.sav", b"x", false)]), 400, "bad_entry"),
        (make_zip(&[("bomb.log", &vec![b'a'; 40 * 1024 * 1024], true)]), 400, "zip_too_big"),
    ];
    for (zip, status, code) in cases {
        let r = send(&app.base, &zip, &[]).await;
        assert_eq!((r.status, r.json["error"].as_str().unwrap_or(&r.text()[..r.text().len().min(60)])), (status, code), "{code}");
    }
    let names: Vec<String> = (0..80).map(|i| format!("f{i}.log")).collect();
    let many: Vec<(&str, &[u8], bool)> = names.iter().map(|n| (n.as_str(), &b"x"[..], false)).collect();
    assert_eq!(send(&app.base, &make_zip(&many), &[]).await.json["error"], "too_many_files");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM log_reports").fetch_one(&app.db.pool).await.unwrap();
    assert_eq!(n, 0);
    app.stop().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn one_address_may_send_only_so_many_an_hour() {
    let Some((app, dir)) = start(2).await else { return };
    let zip = report();
    assert_eq!(send(&app.base, &zip, &[]).await.status, 201);
    assert_eq!(send(&app.base, &zip, &[]).await.status, 201);
    let r = send(&app.base, &zip, &[]).await;
    assert_eq!((r.status, r.json["error"].as_str()), (429, Some("rate_limited")));
    assert!(r.header("retry-after").is_some());
    app.stop().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn the_admin_view_needs_its_token_and_is_gone_without_one() {
    let Some((app, dir)) = start(0).await else { return };
    assert_eq!(admin(&app, "GET", "/admin/log-reports", None).await.status, 401);
    assert_eq!(admin(&app, "GET", "/admin/log-reports", Some("wrong-token-wrong-token-wrong-token")).await.status, 401);
    assert_eq!(admin(&app, "GET", "/admin/log-reports/LR-000000000000", Some("x")).await.status, 401);
    let r = send(&app.base, &report(), &[]).await;
    let id = r.json["id"].as_str().unwrap().to_owned();
    assert_eq!(admin(&app, "DELETE", &format!("/admin/log-reports/{id}"), None).await.status, 401);
    assert_eq!(admin(&app, "DELETE", &format!("/admin/log-reports/{id}"), Some(ADMIN)).await.status, 204);
    assert_eq!(admin(&app, "GET", &format!("/admin/log-reports/{id}"), Some(ADMIN)).await.status, 404);
    app.stop().await;
    let _ = std::fs::remove_dir_all(dir);
    // Without a token configured there is no admin view; without a folder no reports.
    let Some(app) = App::start(|_| {}).await else { return };
    assert_eq!(admin(&app, "GET", "/admin/log-reports", Some(ADMIN)).await.status, 404);
    let r = send(&app.base, &report(), &[]).await;
    assert_eq!((r.status, r.json["error"].as_str()), (503, Some("log_reports_off")));
    assert_eq!(app.call("GET", "/v1/meta", None, None).await.json["log_reports"], false);
    app.stop().await;
}

#[tokio::test]
async fn reports_past_their_time_are_deleted() {
    let Some((app, dir)) = start(0).await else { return };
    let old = send(&app.base, &report(), &[]).await.json["id"].as_str().unwrap().to_owned();
    let new = send(&app.base, &report(), &[]).await.json["id"].as_str().unwrap().to_owned();
    sqlx::query("UPDATE log_reports SET created_at = now() - interval '31 days' WHERE id = $1").bind(&old).execute(&app.db.pool).await.unwrap();
    assert_eq!(palmline_api::logreports::sweep(&app.running.state).await.unwrap(), 1);
    assert!(!dir.join(format!("{old}.bin")).exists());
    assert!(dir.join(format!("{new}.bin")).exists());
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM log_reports").fetch_all(&app.db.pool).await.unwrap();
    assert_eq!(ids, vec![new]);
    app.stop().await;
    let _ = std::fs::remove_dir_all(dir);
}
