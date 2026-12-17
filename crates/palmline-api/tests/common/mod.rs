// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared test helpers: a fresh database per test (made on the Postgres of
//! `DATABASE_URL`, dropped at the end), the API started in-process on free
//! ports, and a tiny HTTP client.
//!
//! Without `DATABASE_URL` the database tests are skipped with a message:
//! start the compose Postgres and point `DATABASE_URL` at it (see README).
#![allow(dead_code)]

use std::time::Duration;

use palmline_api::{Config, MIGRATOR, Running};
use palmline_social_proto::mint::Issuer;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The base URL, or a skip message.
pub fn database_url() -> Option<String> {
    match std::env::var("DATABASE_URL") {
        Ok(u) if !u.trim().is_empty() => Some(u),
        _ => {
            eprintln!("skipped: DATABASE_URL is not set (start the compose Postgres and set DATABASE_URL, see README.md)");
            None
        }
    }
}

/// A database of its own for one test.
pub struct TestDb {
    pub pool: PgPool,
    pub url: String,
    admin_url: String,
    name: String,
}

fn with_db(url: &str, name: &str) -> String {
    let (base, query) = url.split_once('?').map_or((url, None), |(b, q)| (b, Some(q)));
    let cut = base.rfind('/').expect("a database URL has a path");
    let mut out = format!("{}/{name}", &base[..cut]);
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

impl TestDb {
    pub async fn new() -> Option<TestDb> {
        let admin_url = database_url()?;
        let name = format!("palmline_test_{}", palmline_api::config::hex(&palmline_api::ids::random::<6>()));
        let admin = PgPoolOptions::new().max_connections(1).connect(&admin_url).await.expect("the test Postgres answers");
        sqlx::query(&format!("CREATE DATABASE {name}")).execute(&admin).await.expect("a test database");
        admin.close().await;
        let url = with_db(&admin_url, &name);
        let pool = PgPoolOptions::new().max_connections(10).connect(&url).await.expect("the test database");
        MIGRATOR.run(&pool).await.expect("migrations");
        Some(TestDb { pool, url, admin_url, name })
    }

    pub async fn drop_db(self) {
        self.pool.close().await;
        if let Ok(admin) = PgPoolOptions::new().max_connections(1).connect(&self.admin_url).await {
            let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name)).execute(&admin).await;
            admin.close().await;
        }
    }
}

/// The API running on a test database.
pub struct App {
    pub db: TestDb,
    pub running: Running,
    pub base: String,
}

impl App {
    pub async fn start(tune: impl FnOnce(&mut Config)) -> Option<App> {
        let db = TestDb::new().await?;
        let issuer = Issuer::generate(1, "127.0.0.1:27660");
        let mut config = Config::for_tests(&db.url, issuer);
        tune(&mut config);
        let running = palmline_api::start(config, db.pool.clone()).await.expect("the API starts");
        let base = running.base_url();
        Some(App { db, running, base })
    }

    pub async fn stop(self) {
        self.running.stop();
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.db.drop_db().await;
    }

    pub async fn call(&self, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> Resp {
        http(method, &format!("{}{path}", self.base), token, body.map(|b| b.to_string().into_bytes()), "application/json").await
    }

    pub async fn get(&self, path: &str, token: &str) -> Resp {
        self.call("GET", path, Some(token), None).await
    }

    pub async fn post(&self, path: &str, token: Option<&str>, body: Value) -> Resp {
        self.call("POST", path, token, Some(body)).await
    }

    /// Signs up (proof of work, recovery codes) without confirming.
    pub async fn register(&self, login: &str, name: &str, password: &str) -> Resp {
        let c = self.call("GET", "/v1/auth/register/challenge", None, None).await;
        assert_eq!(c.status, 200, "{c:?}");
        let challenge = c.json["challenge"].as_str().unwrap().to_owned();
        let nonce = palmline_api::pow::solve(&challenge, &login.to_lowercase()).unwrap();
        self.post(
            "/v1/auth/register",
            None,
            json!({ "login_id": login, "password": password, "display_name": name, "pow": { "challenge": challenge, "nonce": nonce }, "device_label": "Test PC" }),
        )
        .await
    }

    /// A whole sign-up: register and confirm. Returns (tokens, recovery codes).
    pub async fn signup(&self, login: &str, name: &str) -> (Value, Vec<String>) {
        let r = self.register(login, name, PASSWORD).await;
        assert_eq!(r.status, 201, "{r:?}");
        let codes: Vec<String> = r.json["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect();
        let i = r.json["confirm_index"].as_u64().unwrap() as usize;
        let t = self.post("/v1/auth/register/confirm", None, json!({ "confirm_token": r.json["confirm_token"], "code_index": i, "code": codes[i] })).await;
        assert_eq!(t.status, 200, "{t:?}");
        (t.json, codes)
    }

    pub async fn login(&self, login: &str, password: &str) -> Resp {
        self.post("/v1/auth/login", None, json!({ "login_id": login, "password": password, "device_label": "Test PC" })).await
    }

    /// A call as the website makes it: `X-Palmline-Web: 1`, and the refresh
    /// cookie when one is given.
    pub async fn web(&self, method: &str, path: &str, token: Option<&str>, cookie: Option<&str>, body: Option<Value>) -> Resp {
        let cookie = cookie.map(|c| format!("palmline_refresh={c}"));
        let mut headers = vec![("X-Palmline-Web", "1")];
        if let Some(c) = &cookie {
            headers.push(("Cookie", c));
        }
        http_with(method, &format!("{}{path}", self.base), token, &headers, body.map(|b| b.to_string().into_bytes()), "application/json").await
    }

    /// The account row id of a public id.
    pub async fn account_id(&self, public: &str) -> i64 {
        let p = palmline_api::ids::parse_public_id(public).unwrap();
        sqlx::query_scalar("SELECT id FROM accounts WHERE public_id = $1").bind(p).fetch_one(&self.db.pool).await.unwrap()
    }
}

impl App {
    pub async fn put(&self, path: &str, token: &str, body: Value) -> Resp {
        self.call("PUT", path, Some(token), Some(body)).await
    }

    pub async fn patch(&self, path: &str, token: &str, body: Value) -> Resp {
        self.call("PATCH", path, Some(token), Some(body)).await
    }

    pub async fn delete(&self, path: &str, token: &str) -> Resp {
        self.call("DELETE", path, Some(token), None).await
    }

    /// Reads the event stream by long-poll.
    pub async fn poll(&self, token: &str, after: u64, wait: u64) -> Resp {
        self.get(&format!("/v1/events/poll?after={after}&wait={wait}"), token).await
    }

    /// Makes two players friends through the API (request, accept).
    pub async fn befriend(&self, a: &Value, b: &Value) {
        let r = self.post("/v1/friends/requests", Some(&token(a)), json!({ "to": pid(b) })).await;
        assert_eq!(r.status, 201, "{r:?}");
        let a2 = self.post(&format!("/v1/friends/requests/{}/accept", r.json["id"].as_str().unwrap()), Some(&token(b)), json!({})).await;
        assert_eq!(a2.status, 200, "{a2:?}");
    }

    /// The account row id of a signed-in player.
    pub async fn row(&self, t: &Value) -> i64 {
        self.account_id(pid(t)).await
    }
}

/// The public id of a signed-in player's tokens.
pub fn pid(t: &Value) -> &str {
    t["account"]["id"].as_str().unwrap()
}

/// The event types of a poll answer.
pub fn kinds(r: &Resp) -> Vec<String> {
    r.json["events"].as_array().map(|a| a.iter().map(|e| e["type"].as_str().unwrap_or("").to_owned()).collect()).unwrap_or_default()
}

pub const BUILD: &str = "0123456789abcdef";

pub fn create_body(lobby: &str, max: u8) -> Value {
    json!({ "name": "Evening drive", "lobby": lobby, "max_players": max, "palmline_version": "0.1.0", "protocol_version": palmline_net::wire::PROTOCOL_VERSION, "game_build": BUILD })
}

pub fn join_body() -> Value {
    json!({ "palmline_version": "0.1.0", "protocol_version": palmline_net::wire::PROTOCOL_VERSION, "game_build": BUILD })
}

pub const PASSWORD: &str = "Palm trees at seven";

/// The refresh token in an answer's cookie, after checking that the cookie
/// is locked down and that the body holds no refresh token.
pub fn web_cookie(r: &Resp) -> String {
    let c = r.header("set-cookie").unwrap_or_else(|| panic!("no cookie: {r:?}"));
    for part in ["Path=/v1/auth", "HttpOnly", "Secure", "SameSite=Strict", "Max-Age=2592000"] {
        assert!(c.contains(part), "{c} lacks {part}");
    }
    assert!(r.json.get("refresh_token").is_none(), "a script could read the refresh token: {r:?}");
    c.split(';').next().unwrap().strip_prefix("palmline_refresh=").unwrap().to_owned()
}

/// Whether an answer clears the refresh cookie.
pub fn clears_cookie(r: &Resp) -> bool {
    r.header("set-cookie").is_some_and(|c| c.starts_with("palmline_refresh=;") && c.contains("Max-Age=0"))
}

pub fn token(tokens: &Value) -> String {
    tokens["access_token"].as_str().unwrap().to_owned()
}

/// An HTTP answer.
#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub json: Value,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn error(&self) -> &str {
        self.json["error"].as_str().unwrap_or("")
    }
}

/// One HTTP/1.1 request (`Connection: close`).
pub async fn http(method: &str, url: &str, token: Option<&str>, body: Option<Vec<u8>>, content_type: &str) -> Resp {
    http_with(method, url, token, &[], body, content_type).await
}

/// One HTTP/1.1 request with extra headers.
pub async fn http_with(method: &str, url: &str, token: Option<&str>, extra: &[(&str, &str)], body: Option<Vec<u8>>, content_type: &str) -> Resp {
    let rest = url.strip_prefix("http://").expect("http only");
    let (host, path) = rest.split_once('/').map_or((rest, "/".to_owned()), |(h, p)| (h, format!("/{p}")));
    let mut s = tokio::net::TcpStream::connect(host).await.expect("connect");
    let body = body.unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
    if !body.is_empty() {
        req.push_str(&format!("Content-Type: {content_type}\r\n"));
    }
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(&body).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut raw)).await.expect("an answer in time").unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("headers");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut body = raw[split + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().unwrap().split(' ').nth(1).unwrap().parse().unwrap();
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())).collect();
    if headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.contains("chunked")) {
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(eol) = body[at..].windows(2).position(|w| w == b"\r\n") {
            let n = usize::from_str_radix(String::from_utf8_lossy(&body[at..at + eol]).trim(), 16).unwrap_or(0);
            if n == 0 {
                break;
            }
            at += eol + 2;
            out.extend_from_slice(&body[at..at + n]);
            at += n + 2;
        }
        body = out;
    }
    let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
    Resp { status, headers, body, json }
}

/// Polls `check` until it holds or `limit` passes.
pub async fn eventually<F, Fut>(limit: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < end {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}
