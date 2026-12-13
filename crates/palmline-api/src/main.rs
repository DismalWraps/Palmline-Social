// SPDX-License-Identifier: GPL-3.0-or-later
//! `palmline-api`: the social API server. Settings come from the
//! environment (see `palmline_api::config`); migrations run at start
//! unless `MIGRATE_ON_START=0`.

use std::process::ExitCode;
use std::time::Duration;

use palmline_api::{Config, MIGRATOR, connect, start};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().with_target(false).init();
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("palmline-api: {e}");
            return ExitCode::FAILURE;
        }
    };
    if config.hash_cost == palmline_api::config::HashCost::Low {
        tracing::warn!("PALMLINE_HASH_COST=low: password hashes are cheap (development and tests only)");
    }
    let pool = match connect(&config.database_url, Duration::from_secs(60)).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("palmline-api: {e}");
            return ExitCode::FAILURE;
        }
    };
    if std::env::var("MIGRATE_ON_START").map_or(true, |v| v != "0")
        && let Err(e) = MIGRATOR.run(&pool).await
    {
        eprintln!("palmline-api: migrations: {e}");
        return ExitCode::FAILURE;
    }
    tracing::info!("palmline-api: {config:?}");
    let running = match start(config, pool).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("palmline-api: {e}");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!("palmline-api: public on {}, hubs on {}", running.public, running.internal);
    let stop = async {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(t) => t,
                Err(_) => return ctrl_c.await.unwrap_or(()),
            };
            tokio::select! { _ = ctrl_c => {}, _ = term.recv() => {} }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
    };
    stop.await;
    tracing::info!("palmline-api: stopping");
    running.stop();
    ExitCode::SUCCESS
}
