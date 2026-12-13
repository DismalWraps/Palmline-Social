// SPDX-License-Identifier: GPL-3.0-or-later
//! The fake Discord for local development (see `palmline_api::fake_discord`).
//!
//! Environment: `FAKE_DISCORD_BIND` (default `127.0.0.1:8090`),
//! `DISCORD_CLIENT_ID`, `DISCORD_CLIENT_SECRET`, `PUBLIC_BASE_URL` (the
//! API's address as browsers reach it; the callback is derived from it).

use std::process::ExitCode;

use palmline_api::fake_discord::{FakeConfig, start};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().with_target(false).init();
    let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let (Some(client_id), Some(client_secret)) = (get("DISCORD_CLIENT_ID"), get("DISCORD_CLIENT_SECRET")) else {
        eprintln!("DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET are needed");
        return ExitCode::FAILURE;
    };
    let base = get("PUBLIC_BASE_URL").unwrap_or_else(|| "http://127.0.0.1:8080".into());
    let config = FakeConfig { client_id, client_secret, redirect_uri: format!("{}/v1/auth/discord/callback", base.trim_end_matches('/')) };
    let bind = match get("FAKE_DISCORD_BIND").unwrap_or_else(|| "127.0.0.1:8090".into()).parse() {
        Ok(b) => b,
        Err(_) => {
            eprintln!("FAKE_DISCORD_BIND must be an address with a port");
            return ExitCode::FAILURE;
        }
    };
    match start(bind, config).await {
        Ok((addr, h)) => {
            tracing::info!("fake Discord (development only) on http://{addr}");
            let _ = h.await;
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("bind {bind}: {e}");
            ExitCode::FAILURE
        }
    }
}
