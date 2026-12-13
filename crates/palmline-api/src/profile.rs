// SPDX-License-Identifier: GPL-3.0-or-later
//! The own account and other players' profiles.
//!
//! - Names: see [`crate::names`]; a change once in 30 days (the first one
//!   is free).
//! - Avatars: one of [`AVATAR_PRESETS`] built-in pictures (`p:<n>`, drawn
//!   by the launcher) or `discord`, the linked Discord account's picture,
//!   served through the API (`/players/{id}/avatar`) so no client learns
//!   the Discord user ID. No uploads in v1.
//! - Privacy: who sees level, play time and stats; who may send friend
//!   requests and invites (phase 3); online status; search.
//! - Level, XP, play time and stats are read-only here: only the server
//!   writes them (from public lobbies).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};

use crate::auth::{name_free, security_event, taken};
use crate::error::{ApiError, ApiResult, Body};
use crate::limits::per_min;
use crate::{AppState, Auth, ids, names};

/// Built-in avatar pictures: `p:0` … `p:23`.
pub const AVATAR_PRESETS: u16 = 24;
/// Days between name changes.
pub const NAME_CHANGE_DAYS: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Audience {
    Everyone,
    Friends,
    Nobody,
}

/// The privacy settings (all optional in a change; unknown keys refused).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Privacy {
    /// Who sees level, play time and stats (name and avatar are always seen).
    pub profile: Audience,
    /// Who sees when you are online (friends or nobody).
    pub online: Audience,
    /// Who may send friend requests (everyone or nobody).
    pub friend_requests: Audience,
    /// Who may invite you into sessions (friends or nobody).
    pub invites: Audience,
    pub appear_offline: bool,
    /// Whether name search finds you.
    pub searchable: bool,
}

impl Default for Privacy {
    fn default() -> Privacy {
        Privacy { profile: Audience::Everyone, online: Audience::Friends, friend_requests: Audience::Everyone, invites: Audience::Friends, appear_offline: false, searchable: true }
    }
}

impl Privacy {
    fn check(&self) -> ApiResult<()> {
        if self.online == Audience::Everyone {
            return Err(ApiError::bad("invalid_privacy", "online status is shown to friends or nobody"));
        }
        if self.friend_requests == Audience::Friends {
            return Err(ApiError::bad("invalid_privacy", "friend requests come from everyone or nobody"));
        }
        if self.invites == Audience::Everyone {
            return Err(ApiError::bad("invalid_privacy", "invites come from friends or nobody"));
        }
        Ok(())
    }

    pub fn from_db(v: &Value) -> Privacy {
        serde_json::from_value(v.clone()).unwrap_or_default()
    }
}

/// An avatar code as the game's identity carries it (preset number; `discord` is 0xFFFF).
pub fn avatar_code(avatar: &str) -> u16 {
    avatar.strip_prefix("p:").and_then(|n| n.parse().ok()).filter(|n| *n < AVATAR_PRESETS).unwrap_or(if avatar == "discord" { 0xFFFF } else { 0 })
}

fn avatar_json(public_id: i64, avatar: &str) -> Value {
    if avatar == "discord" {
        json!({ "kind": "discord", "url": format!("/v1/players/{}/avatar", ids::public_id_text(public_id)) })
    } else {
        json!({ "kind": "preset", "preset": avatar_code(avatar) })
    }
}

/// Server-derived stats of an account (public lobbies only).
pub async fn stats(conn: &mut PgConnection, account: i64) -> ApiResult<Value> {
    let r = sqlx::query(
        "SELECT coalesce((SELECT sum(mp_seconds) FROM play_time WHERE account_id = $1), 0)::bigint AS play,
                s.sessions_joined, s.sessions_hosted, s.distance_m, s.kills,
                (SELECT count(*) FROM friendships WHERE a = $1 OR b = $1) AS friends
         FROM (SELECT 1) one LEFT JOIN mp_stats s ON s.account_id = $1",
    )
    .bind(account)
    .fetch_one(conn)
    .await?;
    Ok(json!({
        "mp_play_seconds": r.get::<i64, _>("play"),
        "sessions_joined": r.get::<Option<i32>, _>("sessions_joined").unwrap_or(0),
        "sessions_hosted": r.get::<Option<i32>, _>("sessions_hosted").unwrap_or(0),
        "distance_m": r.get::<Option<i64>, _>("distance_m").unwrap_or(0),
        "kills": r.get::<Option<i64>, _>("kills").unwrap_or(0),
        "friends": r.get::<i64, _>("friends"),
    }))
}

/// `GET /me`
pub async fn me(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    let r = sqlx::query(
        "SELECT a.public_id, a.display_name, a.avatar, a.level, a.xp, a.privacy, a.status, a.delete_after, a.suspended_until, a.created_at, a.name_changed_at,
                a.sync_settings, a.sync_saves, a.sync_achievements, a.chat_muted_until,
                p.login_key, d.account_id IS NOT NULL AS discord, e.account_id IS NOT NULL AS email,
                c.public_id AS crew_id, c.tag AS crew_tag, c.name AS crew_name
         FROM accounts a
         LEFT JOIN password_logins p ON p.account_id = a.id
         LEFT JOIN discord_logins d ON d.account_id = a.id
         LEFT JOIN emails e ON e.account_id = a.id
         LEFT JOIN crews c ON c.id = a.active_crew_id
         WHERE a.id = $1",
    )
    .bind(auth.account)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(ApiError::unauthorized)?;
    let public_id: i64 = r.get("public_id");
    let changed: Option<DateTime<Utc>> = r.get("name_changed_at");
    let avatar: String = r.get("avatar");
    let codes_left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE account_id = $1 AND used_at IS NULL").bind(auth.account).fetch_one(&mut *conn).await?;
    let crew = r.get::<Option<i64>, _>("crew_id").map(|id| json!({ "id": crate::crews::crew_id_text(id), "tag": r.get::<String, _>("crew_tag"), "name": r.get::<String, _>("crew_name") }));
    Ok(Json(json!({
        "id": ids::public_id_text(public_id),
        "name": r.get::<String, _>("display_name"),
        "name_changeable_at": changed.map(|c| c + chrono::Duration::days(NAME_CHANGE_DAYS)),
        "avatar": avatar,
        "avatar_info": avatar_json(public_id, &avatar),
        "level": r.get::<i32, _>("level"),
        "xp": r.get::<i64, _>("xp"),
        "stats": stats(&mut conn, auth.account).await?,
        "privacy": Privacy::from_db(&r.get::<Value, _>("privacy")),
        "status": r.get::<String, _>("status"),
        "suspended_until": r.get::<Option<DateTime<Utc>>, _>("suspended_until"),
        "delete_after": r.get::<Option<DateTime<Utc>>, _>("delete_after"),
        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
        "logins": {
            "password": r.get::<Option<String>, _>("login_key").is_some(),
            "login_id": r.get::<Option<String>, _>("login_key"),
            "discord": r.get::<bool, _>("discord"),
            "email": r.get::<bool, _>("email"),
        },
        "recovery_codes_left": codes_left,
        "active_crew": crew,
        "sync": { "settings": r.get::<bool, _>("sync_settings"), "saves": r.get::<bool, _>("sync_saves"), "achievements": r.get::<bool, _>("sync_achievements") },
        "chat_muted_until": r.get::<Option<DateTime<Utc>>, _>("chat_muted_until").filter(|t| *t > Utc::now()),
    })))
}

/// The fields a player may change. Anything else (level, XP, play time …)
/// is refused: unknown fields are an error.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchMe {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar: Option<String>,
    #[serde(default)]
    pub privacy: Option<Value>,
}

/// `PATCH /me`
pub async fn patch_me(State(s): State<AppState>, auth: Auth, Body(b): Body<PatchMe>) -> ApiResult<Json<Value>> {
    let mut tx = s.pool.begin().await?;
    let r = sqlx::query("SELECT display_name, name_changed_at, privacy, status FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(auth.account)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(ApiError::unauthorized)?;
    if r.get::<String, _>("status") == "suspended" && b.display_name.is_some() {
        return Err(ApiError::forbidden("suspended", "the account is suspended"));
    }
    if let Some(new) = &b.display_name {
        let (name, key) = names::display_name(new)?;
        s.words.check_name(&name)?;
        if name != r.get::<String, _>("display_name") {
            if let Some(changed) = r.get::<Option<DateTime<Utc>>, _>("name_changed_at") {
                let next = changed + chrono::Duration::days(NAME_CHANGE_DAYS);
                if next > Utc::now() {
                    return Err(ApiError::conflict("name_change_too_soon", format!("the name can be changed again after {}", next.format("%Y-%m-%d"))));
                }
            }
            if !name_free(&mut tx, &key, Some(auth.account)).await? {
                return Err(ApiError::conflict("name_taken", "this name is taken"));
            }
            let old: String = r.get("display_name");
            sqlx::query("UPDATE accounts SET display_name = $2, name_key = $3, name_changed_at = now() WHERE id = $1")
                .bind(auth.account)
                .bind(&name)
                .bind(&key)
                .execute(&mut *tx)
                .await
                .map_err(taken)?;
            security_event(&mut tx, auth.account, "name_changed", json!({ "from": old, "to": name })).await?;
        }
    }
    if let Some(a) = &b.avatar {
        let ok = if a == "discord" {
            sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM discord_logins WHERE account_id = $1)").bind(auth.account).fetch_one(&mut *tx).await?
        } else {
            a.strip_prefix("p:").and_then(|n| n.parse::<u16>().ok()).is_some_and(|n| n < AVATAR_PRESETS && a == &format!("p:{n}"))
        };
        if !ok {
            return Err(ApiError::bad("invalid_avatar", format!("the avatar must be p:0 to p:{} or discord (with a linked Discord account)", AVATAR_PRESETS - 1)));
        }
        sqlx::query("UPDATE accounts SET avatar = $2 WHERE id = $1").bind(auth.account).bind(a).execute(&mut *tx).await?;
    }
    if let Some(change) = &b.privacy {
        let Value::Object(change) = change else { return Err(ApiError::bad("invalid_privacy", "privacy must be an object")) };
        let mut current = serde_json::to_value(Privacy::from_db(&r.get::<Value, _>("privacy"))).map_err(ApiError::internal)?;
        for (k, v) in change {
            current[k] = v.clone();
        }
        let p: Privacy = serde_json::from_value(current).map_err(|e| ApiError::bad("invalid_privacy", e.to_string()))?;
        p.check()?;
        sqlx::query("UPDATE accounts SET privacy = $2 WHERE id = $1").bind(auth.account).bind(serde_json::to_value(&p).map_err(ApiError::internal)?).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    me(State(s), auth).await
}

/// Whether either of two accounts blocks the other.
pub async fn blocked_either(conn: &mut PgConnection, a: i64, b: i64) -> ApiResult<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM blocks WHERE (blocker_id = $1 AND blocked_id = $2) OR (blocker_id = $2 AND blocked_id = $1))")
        .bind(a)
        .bind(b)
        .fetch_one(conn)
        .await?)
}

pub async fn friends(conn: &mut PgConnection, a: i64, b: i64) -> ApiResult<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM friendships WHERE a = least($1, $2)::bigint AND b = greatest($1, $2)::bigint)").bind(a).bind(b).fetch_one(conn).await?)
}

/// The account behind a shown public id, if it may be seen by `viewer`.
async fn visible(conn: &mut PgConnection, viewer: i64, id: &str) -> ApiResult<i64> {
    let public = ids::parse_public_id(id).ok_or_else(|| ApiError::not_found("no such player"))?;
    let account: Option<i64> = sqlx::query_scalar("SELECT id FROM accounts WHERE public_id = $1 AND status IN ('active', 'suspended')").bind(public).fetch_optional(&mut *conn).await?;
    let account = account.ok_or_else(|| ApiError::not_found("no such player"))?;
    if account != viewer && blocked_either(conn, viewer, account).await? {
        return Err(ApiError::not_found("no such player"));
    }
    Ok(account)
}

/// `GET /players/{public_id}`
pub async fn player(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    let account = visible(&mut conn, auth.account, &id).await?;
    let r = sqlx::query(
        "SELECT a.public_id, a.display_name, a.avatar, a.level, a.privacy, c.public_id AS crew_id, c.tag AS crew_tag, c.name AS crew_name
         FROM accounts a LEFT JOIN crews c ON c.id = a.active_crew_id WHERE a.id = $1",
    )
    .bind(account)
    .fetch_one(&mut *conn)
    .await?;
    let public_id: i64 = r.get("public_id");
    let avatar: String = r.get("avatar");
    let privacy = Privacy::from_db(&r.get::<Value, _>("privacy"));
    let is_self = account == auth.account;
    let is_friend = !is_self && friends(&mut conn, auth.account, account).await?;
    let relation = if is_self {
        "self"
    } else if is_friend {
        "friends"
    } else {
        let sent: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM friend_requests WHERE from_id = $1 AND to_id = $2)").bind(auth.account).bind(account).fetch_one(&mut *conn).await?;
        let got: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM friend_requests WHERE from_id = $2 AND to_id = $1)").bind(auth.account).bind(account).fetch_one(&mut *conn).await?;
        if sent { "request_sent" } else if got { "request_received" } else { "none" }
    };
    let show = is_self || privacy.profile == Audience::Everyone || (privacy.profile == Audience::Friends && is_friend);
    let mut out = json!({
        "id": ids::public_id_text(public_id),
        "name": r.get::<String, _>("display_name"),
        "avatar": avatar,
        "avatar_info": avatar_json(public_id, &avatar),
        "relation": relation,
        "crew": r.get::<Option<i64>, _>("crew_id").map(|id| json!({ "id": crate::crews::crew_id_text(id), "tag": r.get::<String, _>("crew_tag"), "name": r.get::<String, _>("crew_name") })),
        "hidden": !show,
    });
    if show {
        out["level"] = json!(r.get::<i32, _>("level"));
        out["stats"] = stats(&mut conn, account).await?;
    }
    if !is_self {
        out["presence"] = crate::presence::view(&s, &mut conn, auth.account, account).await?;
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct SearchQuery {
    pub name: String,
}

/// `GET /players?name=` (a prefix of at least 3 letters; at most 20 results).
pub async fn search(State(s): State<AppState>, auth: Auth, Query(q): Query<SearchQuery>) -> ApiResult<Json<Value>> {
    s.limits.check(&format!("search:{}", auth.account), per_min(30))?;
    let key = names::search_key(&q.name).ok_or_else(|| ApiError::bad("short_query", "type at least 3 letters or digits of the name"))?;
    let rows = sqlx::query(
        "SELECT a.public_id, a.display_name, a.avatar FROM accounts a
         WHERE a.name_key LIKE $1 || '%' AND a.status IN ('active', 'suspended')
           AND (a.id = $2 OR coalesce((a.privacy ->> 'searchable')::boolean, true))
           AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker_id = $2 AND b.blocked_id = a.id) OR (b.blocker_id = a.id AND b.blocked_id = $2))
         ORDER BY (a.name_key = $1) DESC, length(a.name_key), a.name_key LIMIT 20",
    )
    .bind(&key)
    .bind(auth.account)
    .fetch_all(&s.pool)
    .await?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let id: i64 = r.get("public_id");
            let avatar: String = r.get("avatar");
            json!({ "id": ids::public_id_text(id), "name": r.get::<String, _>("display_name"), "avatar": avatar, "avatar_info": avatar_json(id, &avatar) })
        })
        .collect();
    Ok(Json(json!({ "players": list })))
}

/// Discord avatars fetched through the API, kept an hour.
#[derive(Default)]
pub struct AvatarCache(Mutex<HashMap<String, (Instant, Vec<u8>)>>);

const AVATAR_KEEP: Duration = Duration::from_secs(3600);

/// `GET /players/{public_id}/avatar`: the Discord picture of a player who chose it.
pub async fn avatar(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<Response> {
    let cfg = s.config.discord.clone().ok_or_else(|| ApiError::not_found("no picture"))?;
    s.limits.check(&format!("avatar:{}", auth.account), per_min(120))?;
    let mut conn = s.pool.acquire().await?;
    let account = visible(&mut conn, auth.account, &id).await?;
    let r = sqlx::query("SELECT a.avatar, a.discord_avatar, d.discord_id FROM accounts a JOIN discord_logins d ON d.account_id = a.id WHERE a.id = $1")
        .bind(account)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| ApiError::not_found("no picture"))?;
    drop(conn);
    let (Some(hash), true) = (r.get::<Option<String>, _>("discord_avatar"), r.get::<String, _>("avatar") == "discord") else {
        return Err(ApiError::not_found("no picture"));
    };
    let discord_id: String = r.get("discord_id");
    let key = format!("{discord_id}/{hash}");
    let cached = {
        let map = s.avatars.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&key).filter(|(at, _)| at.elapsed() < AVATAR_KEEP).map(|(_, b)| b.clone())
    };
    let bytes = match cached {
        Some(b) => b,
        None => {
            let url = format!("{}/avatars/{discord_id}/{hash}.png?size=128", cfg.cdn_base);
            let (status, body) = crate::discord::curl(&cfg, &[("url", &url)]).await.map_err(|e| ApiError::unavailable("avatar_unavailable", e))?;
            if status != 200 || !body.starts_with(b"\x89PNG") {
                return Err(ApiError::not_found("no picture"));
            }
            let mut map = s.avatars.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if map.len() > 500 {
                map.retain(|_, (at, _)| at.elapsed() < AVATAR_KEEP);
            }
            map.insert(key, (Instant::now(), body.clone()));
            body
        }
    };
    let mut resp = bytes.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_defaults_merge_and_rules() {
        let p = Privacy::from_db(&json!({}));
        assert_eq!(p, Privacy::default());
        let p = Privacy::from_db(&json!({ "profile": "friends" }));
        assert_eq!(p.profile, Audience::Friends);
        assert!(p.searchable);
        assert!(Privacy { online: Audience::Everyone, ..Privacy::default() }.check().is_err());
        assert!(serde_json::from_value::<Privacy>(json!({ "level": 99 })).is_err(), "unknown keys are refused");
    }

    #[test]
    fn avatar_codes() {
        assert_eq!(avatar_code("p:3"), 3);
        assert_eq!(avatar_code("p:99"), 0);
        assert_eq!(avatar_code("discord"), 0xFFFF);
    }
}
