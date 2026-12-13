// SPDX-License-Identifier: GPL-3.0-or-later
//! ```text
//! palmline-bots load [--bots 16] [--secs 30] [--mode walk|drive] [--lobby public|private]
//! palmline-bots join --ticket <bundle> [--mode walk|drive|speed|teleport|vehicle-speed] [--secs 60]
//! ```
//!
//! `load` runs its own hub on 127.0.0.1; `join` joins a running hub with a
//! bundle from `palmline-hub mint-ticket`.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use palmline_bots::load::{self, LoadConfig};
use palmline_bots::{Behaviour, Bot};
use palmline_net::Bundle;
use palmline_social_proto::{LobbyType, unix_now};

fn value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

fn run(args: &[String]) -> Result<(), String> {
    let mode = Behaviour::parse(value(args, "--mode").unwrap_or("walk")).ok_or("--mode: walk, drive, speed, teleport or vehicle-speed")?;
    let secs: f64 = value(args, "--secs").unwrap_or("30").parse().map_err(|_| "--secs is no number")?;
    match args.first().map(String::as_str) {
        Some("load") => {
            let bots: usize = value(args, "--bots").unwrap_or("16").parse().map_err(|_| "--bots is no number")?;
            if !(1..=16).contains(&bots) {
                return Err("--bots: 1 to 16".to_owned());
            }
            let lobby = LobbyType::parse(value(args, "--lobby").unwrap_or("public")).ok_or("--lobby: public, crew, friends or private")?;
            let report = load::run(LoadConfig { bots, secs, behaviour: mode, lobby })?;
            for line in report.lines() {
                println!("{line}");
            }
            Ok(())
        }
        Some("join") => {
            let ticket = value(args, "--ticket").ok_or("--ticket is needed")?;
            let bundle = Bundle::from_text(ticket, unix_now())?;
            let mut bot = Bot::join(bundle, mode, [0.0, 0.0, 30.0])?;
            let end = Instant::now() + Duration::from_secs_f64(secs);
            let mut said = false;
            while Instant::now() < end && bot.closed.is_none() {
                bot.step();
                if let (Some(me), false) = (bot.me, said) {
                    println!("joined as player {}", me.0);
                    said = true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            bot.leave();
            println!(
                "{}; saw {} other players, {} states, {} world updates",
                bot.closed.as_deref().unwrap_or("done"),
                bot.seen.len(),
                bot.states_seen,
                bot.worlds_seen
            );
            Ok(())
        }
        _ => Err("usage: palmline-bots load [--bots 16] [--secs 30] [--mode walk|drive] [--lobby public|private]\n       palmline-bots join --ticket <bundle> [--mode ...] [--secs 60]".to_owned()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
