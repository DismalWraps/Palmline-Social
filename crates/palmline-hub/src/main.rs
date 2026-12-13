// SPDX-License-Identifier: GPL-3.0-or-later
//! The hub's command line.
//!
//! ```text
//! palmline-hub dev-keys   --dir <folder> [--hub <host:port>]
//! palmline-hub serve      --dir <folder> [--bind <addr:port>] [--stats <seconds>]
//!                          [--api ws://<host:port>/internal/hub --link-key-file <file> [--hub-id <name>]]
//! palmline-hub mint-ticket --dir <folder> --session <n> --peer <n> --name <name>
//!                          [--role lead|member] [--lobby public|crew|friends|private]
//!                          [--account <n>] [--crew <tag>] [--max <players>] [--mods]
//!                          [--minutes <n>]
//! ```
//!
//! `dev-keys` makes development keys in a folder of your choice (outside the
//! repository). `serve` reports to the API over its internal channel when
//! `--api` is given (the key file holds the shared key), else to the log.
//! `mint-ticket` prints a bundle for `PALMLINE_MP_TICKET` without the API:
//! a development command.
//!
//! Every flag can also come from the environment: `PALMLINE_HUB_<FLAG>`
//! (e.g. `PALMLINE_HUB_API`, `PALMLINE_HUB_LINK_KEY_FILE`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use palmline_hub::{Api, Hub, HubConfig, Link, LinkConfig, LogApi, cpu, link};
use palmline_social_proto::mint::{Seat, read_hub_keys, read_issuer, write_dev_keys};
use palmline_social_proto::{DEFAULT_HUB_PORT, HubRole, LobbyType, unix_now};

fn usage() -> &'static str {
    "usage:\n  palmline-hub dev-keys --dir <folder> [--hub <host:port>]\n  palmline-hub serve --dir <folder> [--bind <addr:port>] [--stats <seconds>]\n      [--api ws://<host:port>/internal/hub --link-key-file <file> [--hub-id <name>]]\n  palmline-hub mint-ticket --dir <folder> --session <n> --peer <n> --name <name> [--role lead|member]\n      [--lobby public|crew|friends|private] [--account <n>] [--crew <tag>] [--max <players>] [--mods] [--minutes <n>]"
}

fn flags(args: &[String]) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    for (k, v) in std::env::vars() {
        if let Some(name) = k.strip_prefix("PALMLINE_HUB_") {
            out.insert(name.to_ascii_lowercase().replace('_', "-"), v);
        }
    }
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(name) = a.strip_prefix("--") else { return Err(format!("unexpected {a:?}")) };
        if name == "mods" {
            out.insert(name.to_owned(), "1".to_owned());
            i += 1;
            continue;
        }
        let v = args.get(i + 1).ok_or_else(|| format!("--{name} needs a value"))?;
        out.insert(name.to_owned(), v.clone());
        i += 2;
    }
    Ok(out)
}

fn need<'a>(f: &'a HashMap<String, String>, name: &str) -> Result<&'a str, String> {
    f.get(name).map(String::as_str).ok_or_else(|| format!("--{name} is needed"))
}

fn number<T: std::str::FromStr>(f: &HashMap<String, String>, name: &str, default: Option<T>) -> Result<T, String> {
    match f.get(name) {
        Some(v) => v.parse().map_err(|_| format!("--{name} {v:?} is no number")),
        None => default.ok_or_else(|| format!("--{name} is needed")),
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let (cmd, rest) = args.split_first().ok_or_else(|| usage().to_owned())?;
    let f = flags(rest)?;
    match cmd.as_str() {
        "dev-keys" => {
            let dir = PathBuf::from(need(&f, "dir")?);
            let hub = f.get("hub").cloned().unwrap_or_else(|| format!("127.0.0.1:{DEFAULT_HUB_PORT}"));
            write_dev_keys(&dir, &hub)?;
            println!("development keys written to {} (secrets: keep them out of any repository)", dir.display());
            Ok(())
        }
        "serve" => {
            let dir = PathBuf::from(need(&f, "dir")?);
            let keys = read_hub_keys(&dir)?;
            let bind: SocketAddr = f
                .get("bind")
                .map_or(Ok(SocketAddr::from(([127, 0, 0, 1], DEFAULT_HUB_PORT))), |b| b.parse())
                .map_err(|_| "--bind must be an address with a port".to_owned())?;
            let every = Duration::from_secs(number(&f, "stats", Some(10u64))?);
            let (api, link): (Box<dyn Api>, Option<Link>) = match f.get("api") {
                Some(url) => {
                    let key_file = need(&f, "link-key-file")?;
                    let key = std::fs::read_to_string(key_file).map_err(|e| format!("{key_file}: {e}"))?.trim().to_owned();
                    let hub_id = f.get("hub-id").cloned().unwrap_or_else(|| "local-1".to_owned());
                    let (api, link) = Link::start(LinkConfig { url: url.clone(), key, hub_id });
                    (Box::new(api), Some(link))
                }
                None => (Box::new(LogApi), None),
            };
            let mut hub = Hub::bind(HubConfig::new(bind, &keys), api).map_err(|e| format!("bind {bind}: {e}"))?;
            tracing::info!("hub: listening on {}", hub.local_addr().map_err(|e| e.to_string())?);
            let (mut last, mut last_cpu, mut last_traffic) = (Instant::now(), cpu::thread_cpu(), hub.stats().traffic);
            loop {
                hub.poll(Duration::from_millis(2)).map_err(|e| format!("hub: {e}"))?;
                if let Some(l) = &link {
                    for c in l.take_commands() {
                        link::apply(&mut hub, c);
                    }
                }
                if last.elapsed() >= every {
                    let s = hub.stats();
                    let (cpu_now, secs) = (cpu::thread_cpu(), last.elapsed().as_secs_f64());
                    let t = s.traffic.since(&last_traffic);
                    tracing::info!(
                        "hub: {} sessions, {} seats; in {:.1} KB/s ({:.0}/s), out {:.1} KB/s ({:.0}/s); CPU {:.2} % of a core",
                        s.sessions_open,
                        s.seats_bound,
                        t.in_bytes as f64 / secs / 1000.0,
                        t.in_datagrams as f64 / secs,
                        t.out_bytes as f64 / secs / 1000.0,
                        t.out_datagrams as f64 / secs,
                        (cpu_now - last_cpu).as_secs_f64() / secs * 100.0
                    );
                    if let Some(l) = &link {
                        l.send_stats(&s);
                    }
                    (last, last_cpu, last_traffic) = (Instant::now(), cpu_now, s.traffic);
                }
            }
        }
        "mint-ticket" => {
            let dir = PathBuf::from(need(&f, "dir")?);
            let issuer = read_issuer(&dir)?;
            let role = match f.get("role").map(String::as_str).unwrap_or("member") {
                "lead" => HubRole::Lead,
                "member" => HubRole::Member,
                other => return Err(format!("--role {other:?}: lead or member")),
            };
            let lobby = LobbyType::parse(f.get("lobby").map(String::as_str).unwrap_or("private")).ok_or("--lobby: public, crew, friends or private")?;
            let seat = Seat {
                mods_allowed: f.contains_key("mods"),
                max_players: number(&f, "max", Some(16u8))?,
                crew_tag: f.get("crew").cloned().unwrap_or_default(),
                lifetime_secs: number(&f, "minutes", Some(30u64))? * 60,
                ..Seat::new(
                    role,
                    lobby,
                    number(&f, "session", None)?,
                    number(&f, "peer", None)?,
                    number(&f, "account", Some(number::<u64>(&f, "peer", None)? + 1))?,
                    need(&f, "name")?,
                )
            };
            let bundle = issuer.bundle(&seat, unix_now())?;
            println!("{}", bundle.to_text());
            Ok(())
        }
        _ => Err(usage().to_owned()),
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt().with_target(false).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
