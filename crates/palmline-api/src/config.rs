// SPDX-License-Identifier: GPL-3.0-or-later
//! Configuration from the environment. Secrets (keys, the database
//! password, the Discord client secret) come only from here or from files
//! named here; the repository holds none (`palmline-admin dev-secrets`
//! makes development ones into a folder of your choice).
//!
//! | Variable | Meaning | Default |
//! |---|---|---|
//! | `DATABASE_URL` | Postgres | required |
//! | `API_BIND` | public HTTP listener | `127.0.0.1:8080` |
//! | `INTERNAL_BIND` | the hubs' channel (never expose it) | `127.0.0.1:8081` |
//! | `PUBLIC_BASE_URL` | how browsers reach the API (Discord's callback) | `http://127.0.0.1:8080` |
//! | `ACCESS_TOKEN_KEY` | 64 hex digits: HMAC key of access tokens | required |
//! | `PASSWORD_PEPPER` | 64 hex digits: HMAC applied before argon2id | required |
//! | `HUB_LINK_KEY` or `HUB_LINK_KEY_FILE` | the hubs' shared key | required |
//! | `ISSUER_KEY_FILE` | the ticket issuer's keys (`issuer.secret`) | required |
//! | `HUB_PUBLIC_ADDR` | the hub address put in bundles | from the issuer file |
//! | `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET` | Discord login; off when unset | off |
//! | `DISCORD_WEB_BASE`, `DISCORD_API_BASE`, `DISCORD_CDN_BASE` | Discord's addresses (a fake one in development) | discord.com |
//! | `DISCORD_ALLOW_HTTP` | `1`: allow plain http to Discord (the fake only) | off |
//! | `CURL` | the curl program for the outgoing HTTPS calls | `curl` |
//! | `REGISTER_POW_BITS` | sign-up proof of work | 20 |
//! | `RATE_LIMITS` | `off` turns the limits off (tests) | on |
//! | `TRUST_PROXY` | `1`: take the client address from the reverse proxy's header | off |
//! | `PALMLINE_HASH_COST` | `low`: cheap password hashes (tests only) | standard |
//! | `JOBS_EVERY_SECS` | how often the retention and deletion jobs run | 3600 |
//! | `MIN_LAUNCHER` | the oldest launcher version served | `0.0.0` |
//! | `SAVE_KEY` | 64 hex digits: the key cloud saves are encrypted under at rest | derived from `PASSWORD_PEPPER` |
//! | `SAVE_QUOTA_MB` | cloud saves per account | 100 |
//! | `BLOCKED_WORDS_FILE` | the word filter's list (one word per line) | none: empty |
//! | `CREW_MIN_ACCOUNT_HOURS` | how old an account must be to make a crew | 24 |
//! | `CREWS_PER_WEEK` | crews one account may make in 7 days | 1 |
//! | `CREW_LOOK_COOLDOWN_HOURS` | hours a crew's name, tag and emblem stay locked after it is made and after each change (0: no lock) | 168 |
//! | `LOG_REPORTS_DIR` | the folder the log reports are kept in (encrypted); unset: log reports are off | off |
//! | `LOG_REPORTS_ADMIN_TOKEN` or `LOG_REPORTS_ADMIN_TOKEN_FILE` | at least 32 characters: the token of the admin view `/admin/log-reports`; unset: no admin view | none |
//! | `LOG_REPORTS_KEY` | 64 hex digits: the key log reports are encrypted under at rest | derived from `PASSWORD_PEPPER` |
//! | `LOG_REPORTS_RETENTION_DAYS` | days a log report is kept | 30 |
//! | `LOG_REPORTS_PER_HOUR` | log reports one address may send an hour (0: no limit) | 6 |

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use palmline_social_proto::mint::Issuer;

/// How expensive password and recovery-code hashes are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashCost {
    /// argon2id m = 64 MiB, t = 3 for passwords; m = 19 MiB, t = 2 for codes.
    Standard,
    /// Tiny parameters, for tests only.
    Low,
}

#[derive(Debug, Clone)]
pub struct DiscordConfig {
    pub client_id: String,
    pub client_secret: String,
    /// Where browsers go: `https://discord.com`.
    pub web_base: String,
    /// Where the API calls: `https://discord.com/api`.
    pub api_base: String,
    /// Avatars: `https://cdn.discordapp.com`.
    pub cdn_base: String,
    pub allow_http: bool,
    pub curl: PathBuf,
}

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub bind: SocketAddr,
    pub internal_bind: SocketAddr,
    pub public_base_url: String,
    pub access_key: [u8; 32],
    pub pepper: [u8; 32],
    pub hub_link_key: String,
    pub issuer: Issuer,
    pub discord: Option<DiscordConfig>,
    pub register_pow_bits: u8,
    pub rate_limits: bool,
    pub trust_proxy: bool,
    pub hash_cost: HashCost,
    pub jobs_every: Duration,
    pub min_launcher: String,
    /// The at-rest key of cloud saves.
    pub save_key: [u8; 32],
    pub save_quota_bytes: i64,
    pub words: crate::words::WordFilter,
    pub crew_min_account_hours: i32,
    pub crews_per_week: i64,
    /// Hours a crew's look stays locked after creation and each change.
    pub crew_look_cooldown_hours: i32,
    /// Log reports (`logreports`).
    pub log_reports: crate::logreports::LogReportsConfig,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never prints a secret.
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field("internal_bind", &self.internal_bind)
            .field("public_base_url", &self.public_base_url)
            .field("hub", &self.issuer.hub)
            .field("discord", &self.discord.is_some())
            .field("register_pow_bits", &self.register_pow_bits)
            .field("rate_limits", &self.rate_limits)
            .field("hash_cost", &self.hash_cost)
            .field("blocked_words", &self.words.len())
            .field("log_reports", &self.log_reports.dir.is_some())
            .field("log_reports_admin", &self.log_reports.admin_token.is_some())
            .finish_non_exhaustive()
    }
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

fn need(name: &str) -> Result<String, String> {
    var(name).ok_or_else(|| format!("{name} is not set"))
}

fn flag(name: &str, default: bool) -> bool {
    match var(name).as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("1" | "on" | "true" | "yes") => true,
        Some("0" | "off" | "false" | "no") => false,
        _ => default,
    }
}

/// 64 hex digits → 32 bytes.
pub fn key32(name: &str, text: &str) -> Result<[u8; 32], String> {
    let t = text.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{name} must be 64 hex digits"));
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).map_err(|_| format!("{name} must be 64 hex digits"))?;
    }
    Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl Config {
    pub fn from_env() -> Result<Config, String> {
        let addr = |name: &str, default: &str| -> Result<SocketAddr, String> {
            var(name).unwrap_or_else(|| default.to_owned()).parse().map_err(|_| format!("{name} must be an address with a port"))
        };
        let hub_link_key = match (var("HUB_LINK_KEY"), var("HUB_LINK_KEY_FILE")) {
            (Some(k), _) => k,
            (None, Some(f)) => std::fs::read_to_string(&f).map_err(|e| format!("HUB_LINK_KEY_FILE {f}: {e}"))?.trim().to_owned(),
            (None, None) => return Err("HUB_LINK_KEY or HUB_LINK_KEY_FILE is not set".into()),
        };
        if hub_link_key.len() < 32 {
            return Err("the hub link key must be at least 32 characters".into());
        }
        let issuer_file = need("ISSUER_KEY_FILE")?;
        let mut issuer = Issuer::from_text(&std::fs::read_to_string(&issuer_file).map_err(|e| format!("ISSUER_KEY_FILE {issuer_file}: {e}"))?)?;
        if let Some(h) = var("HUB_PUBLIC_ADDR") {
            issuer.hub = h;
        }
        let discord = match (var("DISCORD_CLIENT_ID"), var("DISCORD_CLIENT_SECRET")) {
            (Some(client_id), Some(client_secret)) => Some(DiscordConfig {
                client_id,
                client_secret,
                web_base: var("DISCORD_WEB_BASE").unwrap_or_else(|| "https://discord.com".into()),
                api_base: var("DISCORD_API_BASE").unwrap_or_else(|| "https://discord.com/api".into()),
                cdn_base: var("DISCORD_CDN_BASE").unwrap_or_else(|| "https://cdn.discordapp.com".into()),
                allow_http: flag("DISCORD_ALLOW_HTTP", false),
                curl: var("CURL").map_or_else(|| PathBuf::from("curl"), PathBuf::from),
            }),
            _ => None,
        };
        let hash_cost = if var("PALMLINE_HASH_COST").as_deref() == Some("low") { HashCost::Low } else { HashCost::Standard };
        let pepper = key32("PASSWORD_PEPPER", &need("PASSWORD_PEPPER")?)?;
        let save_key = match var("SAVE_KEY") {
            Some(k) => key32("SAVE_KEY", &k)?,
            None => crate::tokens::hmac256(&pepper, b"palmline save key v1"),
        };
        let number = |name: &str, default: i64| -> Result<i64, String> { var(name).map_or(Ok(default), |v| v.parse()).map_err(|_| format!("{name} must be a number")) };
        let admin_token = match (var("LOG_REPORTS_ADMIN_TOKEN"), var("LOG_REPORTS_ADMIN_TOKEN_FILE")) {
            (Some(t), _) => Some(t),
            (None, Some(f)) => Some(std::fs::read_to_string(&f).map_err(|e| format!("LOG_REPORTS_ADMIN_TOKEN_FILE {f}: {e}"))?.trim().to_owned()),
            (None, None) => None,
        };
        if admin_token.as_ref().is_some_and(|t| t.len() < 32) {
            return Err("LOG_REPORTS_ADMIN_TOKEN must be at least 32 characters".into());
        }
        let log_reports = crate::logreports::LogReportsConfig {
            dir: var("LOG_REPORTS_DIR").map(PathBuf::from),
            admin_token,
            retention_days: Some(number("LOG_REPORTS_RETENTION_DAYS", 30)?).filter(|d| (1..=3650).contains(d)).ok_or("LOG_REPORTS_RETENTION_DAYS must be 1 to 3650")?,
            per_hour: u32::try_from(number("LOG_REPORTS_PER_HOUR", 6)?).map_err(|_| "LOG_REPORTS_PER_HOUR must be 0 or more")?,
            key: match var("LOG_REPORTS_KEY") {
                Some(k) => key32("LOG_REPORTS_KEY", &k)?,
                None => crate::tokens::hmac256(&pepper, b"palmline log report key v1"),
            },
        };
        Ok(Config {
            database_url: need("DATABASE_URL")?,
            bind: addr("API_BIND", "127.0.0.1:8080")?,
            internal_bind: addr("INTERNAL_BIND", "127.0.0.1:8081")?,
            public_base_url: var("PUBLIC_BASE_URL").unwrap_or_else(|| "http://127.0.0.1:8080".into()).trim_end_matches('/').to_owned(),
            access_key: key32("ACCESS_TOKEN_KEY", &need("ACCESS_TOKEN_KEY")?)?,
            pepper,
            hub_link_key,
            issuer,
            discord,
            register_pow_bits: var("REGISTER_POW_BITS").map_or(Ok(20), |v| v.parse()).map_err(|_| "REGISTER_POW_BITS must be a number")?,
            rate_limits: flag("RATE_LIMITS", true),
            trust_proxy: flag("TRUST_PROXY", false),
            hash_cost,
            jobs_every: Duration::from_secs(var("JOBS_EVERY_SECS").map_or(Ok(3600), |v| v.parse()).map_err(|_| "JOBS_EVERY_SECS must be a number")?),
            min_launcher: var("MIN_LAUNCHER").unwrap_or_else(|| "0.0.0".into()),
            save_key,
            save_quota_bytes: number("SAVE_QUOTA_MB", 100)? * 1_000_000,
            words: crate::words::WordFilter::from_file(var("BLOCKED_WORDS_FILE").as_deref())?,
            crew_min_account_hours: number("CREW_MIN_ACCOUNT_HOURS", 24)? as i32,
            crews_per_week: number("CREWS_PER_WEEK", 1)?,
            crew_look_cooldown_hours: i32::try_from(number("CREW_LOOK_COOLDOWN_HOURS", 168)?).ok().filter(|h| *h >= 0).ok_or("CREW_LOOK_COOLDOWN_HOURS must be 0 or more")?,
            log_reports,
        })
    }

    /// A configuration with fresh random keys, for tests: cheap hashes, no
    /// rate limits, a light proof of work, listeners on free ports.
    pub fn for_tests(database_url: &str, issuer: Issuer) -> Config {
        Config {
            database_url: database_url.to_owned(),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            internal_bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            public_base_url: "http://127.0.0.1:0".into(),
            access_key: palmline_social_proto::random32(),
            pepper: palmline_social_proto::random32(),
            hub_link_key: hex(&palmline_social_proto::random32()),
            issuer,
            discord: None,
            register_pow_bits: 6,
            rate_limits: false,
            trust_proxy: false,
            hash_cost: HashCost::Low,
            jobs_every: Duration::from_secs(3600),
            min_launcher: "0.0.0".into(),
            save_key: palmline_social_proto::random32(),
            save_quota_bytes: 100_000_000,
            words: crate::words::WordFilter::default(),
            crew_min_account_hours: 0,
            crews_per_week: 100,
            crew_look_cooldown_hours: 168,
            log_reports: crate::logreports::LogReportsConfig {
                dir: None,
                admin_token: None,
                retention_days: 30,
                per_hour: 0,
                key: palmline_social_proto::random32(),
            },
        }
    }
}
