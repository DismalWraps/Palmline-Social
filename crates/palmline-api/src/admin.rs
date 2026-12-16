// SPDX-License-Identifier: GPL-3.0-or-later
//! The admin command line (`palmline-admin`), run where the database is
//! reachable (`DATABASE_URL`). No web panel in v1.
//!
//! ```text
//! palmline-admin dev-secrets --dir <folder> [--hub <host:port>] [--pg-port <port>]
//! palmline-admin migrate
//! palmline-admin users list [--name <prefix>] [--limit <n>]
//! palmline-admin users show <P-XXXX-XXXX>
//! palmline-admin suspend <P-XXXX-XXXX> --days <n> --reason <text>
//! palmline-admin unsuspend <P-XXXX-XXXX>
//! palmline-admin ban <P-XXXX-XXXX> --kind public|full [--days <n>] --reason <text>
//! palmline-admin unban <ban id>
//! palmline-admin bans list
//! palmline-admin builds list
//! palmline-admin builds add <blake3> --label <text>      (stub: the build check comes later)
//! palmline-admin builds revoke <blake3>
//! palmline-admin jobs run
//! palmline-admin reports list [--all] [--limit <n>]
//! palmline-admin reports show <report id>
//! palmline-admin reports close <report id> [--note <text>]
//! palmline-admin reports act <report id> warn|mute|suspend|ban [--reason <text>] [--minutes <n>] [--days <n>] [--kind public|full]
//! palmline-admin warn <P-XXXX-XXXX> --reason <text>
//! palmline-admin mute <P-XXXX-XXXX> --minutes <n> --reason <text>      (chat, every crew)
//! palmline-admin delete-message <message id> [--reason <text>]
//! palmline-admin hubs list
//! ```
//!
//! The moderation queue: players' reports wait as `open` until a person
//! closes them or acts on them (`reports act` closes the report with the
//! action). Every action tells the player with a `notice` event.
//!
//! Every moderation step is a `moderation_actions` row with the admin's
//! name (`PALMLINE_ADMIN`, default `admin`). Bans are always decided by a
//! person; a ban or suspension also tells the running hubs (through the
//! API, by Postgres `NOTIFY`) to remove the account from its sessions.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use palmline_social_proto::internal::ApiToHub;
use sqlx::{PgConnection, Row};

use crate::config::hex;
use crate::{MIGRATOR, connect, ids};

fn usage() -> &'static str {
    "usage:
  palmline-admin dev-secrets --dir <folder> [--hub <host:port>] [--pg-port <port>]
  palmline-admin migrate
  palmline-admin users list [--name <prefix>] [--limit <n>]
  palmline-admin users show <P-XXXX-XXXX>
  palmline-admin suspend <P-XXXX-XXXX> --days <n> --reason <text>
  palmline-admin unsuspend <P-XXXX-XXXX>
  palmline-admin ban <P-XXXX-XXXX> --kind public|full [--days <n>] --reason <text>
  palmline-admin unban <ban id>
  palmline-admin bans list
  palmline-admin builds list | add <blake3> --label <text> | revoke <blake3>
  palmline-admin jobs run
  palmline-admin reports list [--all] [--limit <n>] | show <id> | close <id> [--note <text>]
  palmline-admin reports act <id> warn|mute|suspend|ban [--reason <text>] [--minutes <n>] [--days <n>] [--kind public|full]
  palmline-admin warn <P-XXXX-XXXX> --reason <text>
  palmline-admin mute <P-XXXX-XXXX> --minutes <n> --reason <text>
  palmline-admin delete-message <message id> [--reason <text>]
  palmline-admin hubs list
DATABASE_URL must be set for everything but dev-secrets."
}

/// Flags that take no value.
const SWITCHES: &[&str] = &["all"];

/// Splits arguments into positional ones and `--flag value` pairs.
fn parse(args: &[String]) -> Result<(Vec<String>, HashMap<String, String>), String> {
    let (mut pos, mut flags) = (Vec::new(), HashMap::new());
    let mut i = 0;
    while i < args.len() {
        if let Some(name) = args[i].strip_prefix("--").filter(|n| SWITCHES.contains(n)) {
            flags.insert(name.to_owned(), String::new());
            i += 1;
        } else if let Some(name) = args[i].strip_prefix("--") {
            let v = args.get(i + 1).ok_or_else(|| format!("--{name} needs a value"))?;
            flags.insert(name.to_owned(), v.clone());
            i += 2;
        } else {
            pos.push(args[i].clone());
            i += 1;
        }
    }
    Ok((pos, flags))
}

fn admin_name() -> String {
    std::env::var("PALMLINE_ADMIN").ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| "admin".into())
}

async fn account(conn: &mut PgConnection, text: &str) -> Result<(i64, i64, String), String> {
    let public = ids::parse_public_id(text).ok_or_else(|| format!("{text:?} is no player id (P-XXXX-XXXX)"))?;
    let r = sqlx::query("SELECT id, display_name FROM accounts WHERE public_id = $1").bind(public).fetch_optional(conn).await.map_err(|e| e.to_string())?;
    let r = r.ok_or_else(|| format!("no player {text}"))?;
    Ok((r.get("id"), public, r.get("display_name")))
}

fn days(flags: &HashMap<String, String>) -> Result<Option<i32>, String> {
    flags.get("days").map(|d| d.parse::<i32>().map_err(|_| "--days must be a number".to_owned())).transpose()
}

/// Writes development secrets into `dir` (refuses to overwrite).
pub fn dev_secrets(dir: &Path, hub: &str, pg_port: u16) -> Result<(), String> {
    palmline_social_proto::mint::write_dev_keys(dir, hub)?;
    let r = || hex(&crate::ids::random::<32>());
    let pw = r();
    let client_secret = r();
    let files: [(&str, String); 5] = [
        ("hub-link.secret", format!("{}\n", r())),
        ("db.env", format!("# Development database (secret).\nPOSTGRES_USER=palmline\nPOSTGRES_PASSWORD={pw}\nPOSTGRES_DB=palmline\n")),
        (
            "api.env",
            format!(
                "# Development secrets of the API (secret: never commit).\nDATABASE_URL=postgres://palmline:{pw}@db:5432/palmline\nACCESS_TOKEN_KEY={}\nPASSWORD_PEPPER={}\nHUB_LINK_KEY_FILE=/secrets/hub-link.secret\nISSUER_KEY_FILE=/secrets/issuer.secret\nDISCORD_CLIENT_ID=fake-client\nDISCORD_CLIENT_SECRET={client_secret}\nSAVE_KEY={}\nLOG_REPORTS_ADMIN_TOKEN={}\n",
                r(),
                r(),
                r(),
                r()
            ),
        ),
        ("fake-discord.env", format!("# The fake Discord's client (development).\nDISCORD_CLIENT_ID=fake-client\nDISCORD_CLIENT_SECRET={client_secret}\n")),
        ("host.env", format!("# For tests and palmline-admin run on this PC against the compose database.\nDATABASE_URL=postgres://palmline:{pw}@127.0.0.1:{pg_port}/palmline\n")),
    ];
    for (name, _) in &files {
        if dir.join(name).exists() {
            return Err(format!("{} exists; delete the folder's secrets first to make new ones", dir.join(name).display()));
        }
    }
    for (name, text) in files {
        std::fs::write(dir.join(name), text).map_err(|e| format!("{}: {e}", dir.join(name).display()))?;
    }
    Ok(())
}

async fn notify(conn: &mut PgConnection, cmd: ApiToHub) -> Result<(), String> {
    crate::hubs::notify(conn, &cmd).await.map_err(|e| e.to_string())
}

/// Tells the player (a `notice` event on their stream).
async fn notice(conn: &mut PgConnection, account: i64, kind: &str, text: &str, until: Option<chrono::DateTime<chrono::Utc>>) -> Result<(), String> {
    crate::hubs::notify_event(conn, account, "notice", serde_json::json!({ "kind": kind, "text": text, "until": until })).await.map_err(|e| e.to_string())
}

/// One moderation step on an account: a `moderation_actions` row, the
/// change itself, the hubs told, a notice to the player. Returns a line
/// for the operator.
#[allow(clippy::too_many_arguments)]
async fn moderate(conn: &mut PgConnection, by: &str, acc: i64, public: i64, action: &str, flags: &HashMap<String, String>, report: Option<i64>) -> Result<String, String> {
    let e = |e: sqlx::Error| e.to_string();
    let reason = flags.get("reason").cloned().unwrap_or_default();
    let name: String = sqlx::query_scalar("SELECT display_name FROM accounts WHERE id = $1").bind(acc).fetch_one(&mut *conn).await.map_err(e)?;
    let id = ids::public_id_text(public);
    match action {
        "warn" => {
            if reason.is_empty() {
                return Err("--reason is needed".into());
            }
            sqlx::query("INSERT INTO moderation_actions (target_id, kind, reason, by_admin, report_id) VALUES ($1, 'warn', $2, $3, $4)").bind(acc).bind(&reason).bind(by).bind(report).execute(&mut *conn).await.map_err(e)?;
            notice(conn, acc, "warning", &reason, None).await?;
            Ok(format!("{name} ({id}) was warned"))
        }
        "mute" => {
            let minutes: i32 = flags.get("minutes").ok_or("--minutes is needed")?.parse().map_err(|_| "--minutes must be a number")?;
            let until: chrono::DateTime<chrono::Utc> =
                sqlx::query_scalar("UPDATE accounts SET chat_muted_until = now() + make_interval(mins => $2) WHERE id = $1 RETURNING chat_muted_until").bind(acc).bind(minutes).fetch_one(&mut *conn).await.map_err(e)?;
            sqlx::query("INSERT INTO moderation_actions (target_id, kind, reason, until, by_admin, report_id) VALUES ($1, 'chat_mute', $2, $3, $4, $5)")
                .bind(acc)
                .bind(&reason)
                .bind(until)
                .bind(by)
                .bind(report)
                .execute(&mut *conn)
                .await
                .map_err(e)?;
            notice(conn, acc, "chat_mute", &reason, Some(until)).await?;
            Ok(format!("{name} ({id}) is muted in chat until {}", until.format("%Y-%m-%d %H:%M UTC")))
        }
        "suspend" => {
            let d = days(flags)?.ok_or("--days is needed")?;
            if reason.is_empty() {
                return Err("--reason is needed".into());
            }
            let until: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
                "UPDATE accounts SET status = 'suspended', suspended_until = now() + make_interval(days => $2) WHERE id = $1 AND status IN ('active', 'suspended') RETURNING suspended_until",
            )
            .bind(acc)
            .bind(d)
            .fetch_optional(&mut *conn)
            .await
            .map_err(e)?;
            sqlx::query("INSERT INTO moderation_actions (target_id, kind, reason, until, by_admin, report_id) VALUES ($1, 'suspend', $2, now() + make_interval(days => $3), $4, $5)")
                .bind(acc)
                .bind(&reason)
                .bind(d)
                .bind(by)
                .bind(report)
                .execute(&mut *conn)
                .await
                .map_err(e)?;
            notify(conn, ApiToHub::RevokeAccount { account: public as u64 }).await?;
            notice(conn, acc, "suspension", &reason, until).await?;
            Ok(format!("{name} ({id}) is suspended for {d} days"))
        }
        "ban" => {
            let kind = flags.get("kind").map(String::as_str).ok_or("--kind public|full is needed")?;
            if !matches!(kind, "public" | "full") {
                return Err("--kind must be public or full".into());
            }
            if reason.is_empty() {
                return Err("--reason is needed".into());
            }
            let d = days(flags)?;
            let evidence = serde_json::json!({ "report": report });
            let ban: i64 = sqlx::query_scalar(
                "INSERT INTO bans (account_id, kind, reason, until, by_admin, evidence) VALUES ($1, $2, $3, CASE WHEN $4::int IS NULL THEN NULL ELSE now() + make_interval(days => $4::int) END, $5, $6) RETURNING id",
            )
            .bind(acc)
            .bind(kind)
            .bind(&reason)
            .bind(d)
            .bind(by)
            .bind(&evidence)
            .fetch_one(&mut *conn)
            .await
            .map_err(e)?;
            let until: Option<chrono::DateTime<chrono::Utc>> = sqlx::query_scalar(
                "INSERT INTO moderation_actions (target_id, kind, reason, until, by_admin, report_id) VALUES ($1, 'ban', $2, CASE WHEN $3::int IS NULL THEN NULL ELSE now() + make_interval(days => $3::int) END, $4, $5) RETURNING until",
            )
            .bind(acc)
            .bind(format!("{kind}: {reason}"))
            .bind(d)
            .bind(by)
            .bind(report)
            .fetch_one(&mut *conn)
            .await
            .map_err(e)?;
            notice(conn, acc, if kind == "full" { "ban" } else { "public_ban" }, &reason, until).await?;
            if kind == "full" {
                sqlx::query("UPDATE devices SET revoked_at = now() WHERE account_id = $1 AND revoked_at IS NULL").bind(acc).execute(&mut *conn).await.map_err(e)?;
                notify(conn, ApiToHub::RevokeAccount { account: public as u64 }).await?;
                crate::hubs::notify_event(conn, acc, "signed_out", serde_json::json!({})).await.map_err(e)?;
            } else {
                // Out of the public sessions it is in now.
                let live: Vec<i64> = sqlx::query_scalar(
                    "SELECT s.id FROM session_seats t JOIN sessions s ON s.id = t.session_id WHERE t.account_id = $1 AND s.state <> 'ended' AND s.lobby_type = 'public' AND t.freed_at IS NULL",
                )
                .bind(acc)
                .fetch_all(&mut *conn)
                .await
                .map_err(e)?;
                for sid in live {
                    notify(conn, ApiToHub::Kick { session: sid as u64, account: public as u64 }).await?;
                }
            }
            Ok(format!("ban {ban}: {name} ({id}), {kind}, {}", d.map_or("permanent".to_owned(), |d| format!("{d} days"))))
        }
        other => Err(format!("unknown action {other:?}: warn, mute, suspend or ban")),
    }
}

/// Runs one admin command (with `DATABASE_URL`).
pub async fn run(args: &[String]) -> Result<(), String> {
    let (pos, flags) = parse(args)?;
    let words: Vec<&str> = pos.iter().map(String::as_str).collect();
    if words.first() == Some(&"dev-secrets") {
        let dir = PathBuf::from(flags.get("dir").ok_or("--dir is needed")?);
        let hub = flags.get("hub").cloned().unwrap_or_else(|| format!("127.0.0.1:{}", palmline_social_proto::DEFAULT_HUB_PORT));
        let pg_port = flags.get("pg-port").map_or(Ok(15432), |p| p.parse()).map_err(|_| "--pg-port must be a port")?;
        dev_secrets(&dir, &hub, pg_port)?;
        println!("development secrets written to {} (keep them out of any repository)", dir.display());
        return Ok(());
    }
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is not set".to_owned())?;
    let pool = connect(&url, Duration::from_secs(10)).await?;
    for line in run_with(&pool, args).await? {
        println!("{line}");
    }
    Ok(())
}

/// Runs one admin command on a pool; the lines it would print.
pub async fn run_with(pool: &sqlx::PgPool, args: &[String]) -> Result<Vec<String>, String> {
    let (pos, flags) = parse(args)?;
    let words: Vec<&str> = pos.iter().map(String::as_str).collect();
    let mut out: Vec<String> = Vec::new();
    macro_rules! println {
        ($($t:tt)*) => { out.push(format!($($t)*)) };
    }
    let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
    let by = admin_name();
    let e = |e: sqlx::Error| e.to_string();
    match words.as_slice() {
        ["migrate"] => {
            MIGRATOR.run(pool).await.map_err(|e| e.to_string())?;
            println!("migrations applied");
        }
        ["users", "list"] => {
            let limit: i64 = flags.get("limit").map_or(Ok(50), |l| l.parse()).map_err(|_| "--limit must be a number")?;
            let prefix = flags.get("name").and_then(|n| crate::names::search_key(n)).unwrap_or_default();
            let rows = sqlx::query("SELECT public_id, display_name, status, created_at FROM accounts WHERE name_key LIKE $1 || '%' ORDER BY created_at DESC LIMIT $2")
                .bind(prefix)
                .bind(limit)
                .fetch_all(&mut *conn)
                .await
                .map_err(e)?;
            for r in rows {
                println!(
                    "{}  {:<16}  {:<9}  {}",
                    ids::public_id_text(r.get("public_id")),
                    r.get::<String, _>("display_name"),
                    r.get::<String, _>("status"),
                    r.get::<chrono::DateTime<chrono::Utc>, _>("created_at").format("%Y-%m-%d")
                );
            }
        }
        ["users", "show", id] => {
            let (acc, _, _) = account(&mut conn, id).await?;
            let mut v = crate::privacy::export_account(&mut conn, acc).await.map_err(e)?;
            if let Some(o) = v.as_object_mut() {
                o.retain(|k, _| matches!(k.as_str(), "account" | "password_login" | "discord_login" | "devices" | "bans" | "moderation" | "play_time" | "mp_stats" | "violations"));
            }
            println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
        }
        ["suspend", id] => {
            let (acc, public, _) = account(&mut conn, id).await?;
            println!("{}", moderate(&mut conn, &by, acc, public, "suspend", &flags, None).await?);
        }
        ["unsuspend", id] => {
            let (acc, public, name) = account(&mut conn, id).await?;
            sqlx::query("UPDATE accounts SET status = 'active', suspended_until = NULL WHERE id = $1 AND status = 'suspended'").bind(acc).execute(&mut *conn).await.map_err(e)?;
            sqlx::query("INSERT INTO moderation_actions (target_id, kind, reason, by_admin) VALUES ($1, 'unban', 'suspension lifted', $2)").bind(acc).bind(&by).execute(&mut *conn).await.map_err(e)?;
            notify(&mut conn, ApiToHub::RestoreAccount { account: public as u64 }).await?;
            notice(&mut conn, acc, "suspension_lifted", "the suspension was lifted", None).await?;
            println!("{name} ({id}) is no longer suspended");
        }
        ["ban", id] => {
            let (acc, public, _) = account(&mut conn, id).await?;
            println!("{}", moderate(&mut conn, &by, acc, public, "ban", &flags, None).await?);
        }
        ["warn", id] => {
            let (acc, public, _) = account(&mut conn, id).await?;
            println!("{}", moderate(&mut conn, &by, acc, public, "warn", &flags, None).await?);
        }
        ["mute", id] => {
            let (acc, public, _) = account(&mut conn, id).await?;
            println!("{}", moderate(&mut conn, &by, acc, public, "mute", &flags, None).await?);
        }
        ["reports", "list"] => {
            let limit: i64 = flags.get("limit").map_or(Ok(50), |l| l.parse()).map_err(|_| "--limit must be a number")?;
            let rows = sqlx::query(
                "SELECT r.id, r.created_at, r.context, r.reason, r.status, r.snapshot, a.public_id AS reporter, t.public_id AS target, t.display_name AS target_name,
                        (SELECT count(*) FROM reports x WHERE x.target_id = r.target_id) AS against
                 FROM reports r LEFT JOIN accounts a ON a.id = r.reporter_id LEFT JOIN accounts t ON t.id = r.target_id
                 WHERE $1 OR r.status = 'open' ORDER BY r.created_at LIMIT $2",
            )
            .bind(flags.contains_key("all"))
            .bind(limit)
            .fetch_all(&mut *conn)
            .await
            .map_err(e)?;
            for r in &rows {
                let snap: String = r.get::<String, _>("snapshot").chars().take(60).collect();
                println!(
                    "{:>5}  {}  {:<6}  {:<9}  {:<13}  {} {:<16} ({} reports)  by {}  {}",
                    r.get::<i64, _>("id"),
                    r.get::<chrono::DateTime<chrono::Utc>, _>("created_at").format("%Y-%m-%d %H:%M"),
                    r.get::<String, _>("status"),
                    r.get::<String, _>("context"),
                    r.get::<String, _>("reason"),
                    r.get::<Option<i64>, _>("target").map_or("(deleted)  ".into(), ids::public_id_text),
                    r.get::<Option<String>, _>("target_name").unwrap_or_default(),
                    r.get::<i64, _>("against"),
                    r.get::<Option<i64>, _>("reporter").map_or("(deleted)".into(), ids::public_id_text),
                    snap
                );
            }
            if rows.is_empty() {
                println!("no {}reports", if flags.contains_key("all") { "" } else { "open " });
            }
        }
        ["reports", "show", rid] => {
            let rid: i64 = rid.parse().map_err(|_| "the report id is a number")?;
            let r = sqlx::query(
                "SELECT r.*, a.public_id AS reporter, t.public_id AS target, t.display_name AS target_name, c.public_id AS crew
                 FROM reports r LEFT JOIN accounts a ON a.id = r.reporter_id LEFT JOIN accounts t ON t.id = r.target_id LEFT JOIN crews c ON c.id = r.crew_id WHERE r.id = $1",
            )
            .bind(rid)
            .fetch_optional(&mut *conn)
            .await
            .map_err(e)?
            .ok_or("no such report")?;
            println!("report {rid} ({}), {}", r.get::<String, _>("status"), r.get::<chrono::DateTime<chrono::Utc>, _>("created_at").format("%Y-%m-%d %H:%M UTC"));
            println!("  target:   {} {}", r.get::<Option<i64>, _>("target").map_or("(deleted)".into(), ids::public_id_text), r.get::<Option<String>, _>("target_name").unwrap_or_default());
            println!("  reporter: {}", r.get::<Option<i64>, _>("reporter").map_or("(deleted)".into(), ids::public_id_text));
            println!("  context:  {}{}", r.get::<String, _>("context"), r.get::<Option<i64>, _>("crew").map_or(String::new(), |c| format!(" (crew {})", crate::crews::crew_id_text(c))));
            println!("  reason:   {}", r.get::<String, _>("reason"));
            println!("  snapshot: {}", r.get::<String, _>("snapshot"));
            println!("  note:     {}", r.get::<String, _>("note"));
            if let Some(a) = r.get::<Option<String>, _>("action") {
                println!("  action:   {a}");
            }
            if let Some(t) = r.get::<Option<i64>, _>("target_id") {
                let past = sqlx::query("SELECT kind, reason, at FROM moderation_actions WHERE target_id = $1 ORDER BY at DESC LIMIT 10").bind(t).fetch_all(&mut *conn).await.map_err(e)?;
                for p in past {
                    println!("  earlier:  {} {} {}", p.get::<chrono::DateTime<chrono::Utc>, _>("at").format("%Y-%m-%d"), p.get::<String, _>("kind"), p.get::<String, _>("reason"));
                }
            }
        }
        ["reports", "close", rid] => {
            let rid: i64 = rid.parse().map_err(|_| "the report id is a number")?;
            let note = flags.get("note").cloned().unwrap_or_else(|| "closed, no action".into());
            let r = sqlx::query("UPDATE reports SET status = 'closed', handled_at = now(), action = $2 WHERE id = $1 AND status = 'open'").bind(rid).bind(&note).execute(&mut *conn).await.map_err(e)?;
            if r.rows_affected() == 0 {
                return Err("no open report with this id".into());
            }
            println!("report {rid} closed");
        }
        ["reports", "act", rid, action] => {
            let rid: i64 = rid.parse().map_err(|_| "the report id is a number")?;
            let target: Option<i64> = sqlx::query_scalar("SELECT target_id FROM reports WHERE id = $1").bind(rid).fetch_optional(&mut *conn).await.map_err(e)?.ok_or("no such report")?;
            let acc = target.ok_or("the reported account no longer exists")?;
            let public: i64 = sqlx::query_scalar("SELECT public_id FROM accounts WHERE id = $1").bind(acc).fetch_one(&mut *conn).await.map_err(e)?;
            let mut f = flags.clone();
            if !f.contains_key("reason") {
                let reason: String = sqlx::query_scalar("SELECT reason FROM reports WHERE id = $1").bind(rid).fetch_one(&mut *conn).await.map_err(e)?;
                f.insert("reason".into(), format!("reported: {reason}"));
            }
            let line = moderate(&mut conn, &by, acc, public, action, &f, Some(rid)).await?;
            sqlx::query("UPDATE reports SET status = 'closed', handled_at = now(), action = $2 WHERE id = $1").bind(rid).bind(action).execute(&mut *conn).await.map_err(e)?;
            println!("{line}; report {rid} closed");
        }
        ["delete-message", mid] => {
            let mid: i64 = mid.parse().map_err(|_| "the message id is a number")?;
            let r = sqlx::query("UPDATE crew_messages SET body = NULL, deleted_at = now() WHERE id = $1 AND deleted_at IS NULL RETURNING author_id, crew_id").bind(mid).fetch_optional(&mut *conn).await.map_err(e)?;
            let r = r.ok_or("no such message, or deleted already")?;
            let author: i64 = r.get("author_id");
            let reason = flags.get("reason").cloned().unwrap_or_else(|| "a message was removed".into());
            sqlx::query("INSERT INTO moderation_actions (target_id, kind, reason, by_admin) VALUES ($1, 'delete_message', $2, $3)").bind(author).bind(&reason).bind(&by).execute(&mut *conn).await.map_err(e)?;
            let crew: i64 = r.get("crew_id");
            let shown: i64 = sqlx::query_scalar("SELECT public_id FROM crews WHERE id = $1").bind(crew).fetch_one(&mut *conn).await.map_err(e)?;
            let members: Vec<i64> = sqlx::query_scalar("SELECT account_id FROM crew_members WHERE crew_id = $1").bind(crew).fetch_all(&mut *conn).await.map_err(e)?;
            for m in members {
                crate::hubs::notify_event(&mut conn, m, "crew_message_deleted", serde_json::json!({ "crew": crate::crews::crew_id_text(shown), "id": mid.to_string() })).await.map_err(e)?;
            }
            notice(&mut conn, author, "message_removed", &reason, None).await?;
            println!("message {mid} deleted");
        }
        ["hubs", "list"] => {
            let rows = sqlx::query("SELECT hub_id, at, sessions, seats, in_bytes, out_bytes, binds_refused, progress_blocked FROM hub_stats ORDER BY hub_id").fetch_all(&mut *conn).await.map_err(e)?;
            for r in &rows {
                println!(
                    "{:<12}  {}  {} sessions, {} seats, in {} KB, out {} KB, {} binds refused, {} progress held back",
                    r.get::<String, _>("hub_id"),
                    r.get::<chrono::DateTime<chrono::Utc>, _>("at").format("%Y-%m-%d %H:%M:%S"),
                    r.get::<i32, _>("sessions"),
                    r.get::<i32, _>("seats"),
                    r.get::<i64, _>("in_bytes") / 1000,
                    r.get::<i64, _>("out_bytes") / 1000,
                    r.get::<i64, _>("binds_refused"),
                    r.get::<i64, _>("progress_blocked")
                );
            }
            if rows.is_empty() {
                println!("no hub has reported yet");
            }
        }
        ["unban", ban] => {
            let ban: i64 = ban.parse().map_err(|_| "the ban id is a number")?;
            let r = sqlx::query("UPDATE bans SET state = 'lifted' WHERE id = $1 AND state <> 'lifted' RETURNING account_id, kind").bind(ban).fetch_optional(&mut *conn).await.map_err(e)?;
            let r = r.ok_or("no active ban with this id")?;
            let acc: i64 = r.get("account_id");
            sqlx::query("INSERT INTO moderation_actions (target_id, kind, reason, by_admin) VALUES ($1, 'unban', $2, $3)").bind(acc).bind(format!("ban {ban} lifted")).bind(&by).execute(&mut *conn).await.map_err(e)?;
            let public: i64 = sqlx::query_scalar("SELECT public_id FROM accounts WHERE id = $1").bind(acc).fetch_one(&mut *conn).await.map_err(e)?;
            notify(&mut conn, ApiToHub::RestoreAccount { account: public as u64 }).await?;
            println!("ban {ban} lifted");
        }
        ["bans", "list"] => {
            let rows = sqlx::query(
                "SELECT b.id, a.public_id, a.display_name, b.kind, b.reason, b.until, b.state, b.by_admin FROM bans b JOIN accounts a ON a.id = b.account_id ORDER BY b.id DESC LIMIT 200",
            )
            .fetch_all(&mut *conn)
            .await
            .map_err(e)?;
            for r in rows {
                println!(
                    "{:>5}  {}  {:<16}  {:<6}  {:<7}  {:<16}  by {}: {}",
                    r.get::<i64, _>("id"),
                    ids::public_id_text(r.get("public_id")),
                    r.get::<String, _>("display_name"),
                    r.get::<String, _>("kind"),
                    r.get::<String, _>("state"),
                    r.get::<Option<chrono::DateTime<chrono::Utc>>, _>("until").map_or("permanent".into(), |u| u.format("%Y-%m-%d").to_string()),
                    r.get::<String, _>("by_admin"),
                    r.get::<String, _>("reason")
                );
            }
        }
        ["builds", "list"] => {
            let rows = sqlx::query("SELECT blake3, label, accepted, added_at FROM game_builds ORDER BY added_at").fetch_all(&mut *conn).await.map_err(e)?;
            for r in rows {
                println!("{}  {:<8}  {}", r.get::<String, _>("blake3"), if r.get("accepted") { "accepted" } else { "revoked" }, r.get::<String, _>("label"));
            }
            println!("(stub: the official-build check of public lobbies comes with the anti-cheat phase)");
        }
        ["builds", "add", hash] => {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("the build is its BLAKE3: 64 hex digits".into());
            }
            let label = flags.get("label").ok_or("--label is needed")?;
            sqlx::query("INSERT INTO game_builds (blake3, label) VALUES ($1, $2) ON CONFLICT (blake3) DO UPDATE SET label = EXCLUDED.label, accepted = true")
                .bind(hash.to_ascii_lowercase())
                .bind(label)
                .execute(&mut *conn)
                .await
                .map_err(e)?;
            println!("build added");
        }
        ["builds", "revoke", hash] => {
            let r = sqlx::query("UPDATE game_builds SET accepted = false WHERE blake3 = $1").bind(hash.to_ascii_lowercase()).execute(&mut *conn).await.map_err(e)?;
            println!("{} build(s) revoked", r.rows_affected());
        }
        ["jobs", "run"] => {
            let v = crate::privacy::run_jobs(&mut conn).await.map_err(e)?;
            println!("{}", serde_json::to_string_pretty(&v).map_err(|e| e.to_string())?);
        }
        _ => return Err(usage().to_owned()),
    }
    Ok(out)
}
