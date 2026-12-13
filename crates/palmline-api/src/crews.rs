// SPDX-License-Identifier: GPL-3.0-or-later
//! Crews (design §3.4, §4.5): create, find, join (invite, request, open),
//! roles, kick and leave, the active crew, crew chat.
//!
//! - **Names:** 3–24 characters (letters, digits, space, `' & . _ -`),
//!   unique by their skeleton like player names; **tags** 2–4 of `A-Z 0-9`,
//!   unique; **motto** up to 80 characters. The word filter applies.
//! - **Emblem:** JSON in the built-in editor's format ([`Emblem`]): a
//!   background shape and colour, up to 8 shape layers and the tag text.
//!   Only stored and checked here; drawn by the launchers. No uploads.
//! - **Look lock:** name, tag and emblem stay as they are for
//!   `CREW_LOOK_COOLDOWN_HOURS` (default 7 days) after the crew is made and
//!   after each change; one request changing several of them is one change.
//!   A change in that time is refused with `crew_look_locked` and
//!   `retry_at`; the card's `look_editable_at` says when it opens (null:
//!   now). Motto and join mode stay free.
//! - **Roles:** one leader, officers, members. The leader changes
//!   everything and hands leadership over (with `confirm`); officers
//!   invite, change the motto, delete messages, mute and kick members.
//! - A player is in at most 5 crews; one is the **active crew** (its tag is
//!   in the game's identity). A new crew needs an account at least 24 hours
//!   old and one crew made per 7 days at most.
//! - **Chat:** 1–500 characters after trimming, control characters
//!   removed, blocked words masked; one message a second (bursts of 5) and
//!   30 a minute per crew. Kept 90 days; a deleted message loses its body
//!   at once. A blocked author's messages are left out for the blocker.
//!   Officers and the leader delete messages and mute members.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgConnection, Row};

use crate::auth::{card, security_event};
use crate::error::{ApiError, ApiResult, Body};
use crate::friends::social_ok;
use crate::limits::{Rate, per_day, per_min};
use crate::profile::blocked_either;
use crate::sessions::player_row;
use crate::{AppState, Auth, ids, names, presence};

/// Crews a player may be in.
pub const MAX_CREWS: i64 = 5;
/// Days a crew invite or request lasts.
pub const INVITE_DAYS: i32 = 7;
/// The longest chat message.
pub const MAX_MESSAGE: usize = 500;
/// The longest crew mute.
pub const MAX_MUTE_MINUTES: i64 = 7 * 24 * 60;

// ------------------------------------------------------------------ emblem

/// Background shapes the editor offers.
pub const BACKGROUND_SHAPES: u8 = 16;
/// Layer shapes the editor offers.
pub const LAYER_SHAPES: u8 = 64;
/// Fonts for the tag text.
pub const FONTS: u8 = 4;
/// Layers an emblem may have.
pub const MAX_LAYERS: usize = 8;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Emblem {
    /// Format version: 1.
    pub v: u8,
    pub background: Background,
    #[serde(default)]
    pub layers: Vec<Layer>,
    #[serde(default)]
    pub text: Option<EmblemText>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Background {
    pub shape: u8,
    pub color: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer {
    pub shape: u8,
    pub color: String,
    /// Position in percent of the emblem's half size: -100 … 100.
    pub x: i16,
    pub y: i16,
    /// Size in percent: 10 … 200.
    pub scale: u16,
    /// Degrees: 0 … 359.
    #[serde(default)]
    pub rotation: u16,
    #[serde(default)]
    pub flip: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmblemText {
    /// Up to 4 of `A-Z 0-9` (usually the tag).
    pub value: String,
    pub color: String,
    #[serde(default)]
    pub font: u8,
}

fn color_ok(c: &str) -> bool {
    c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

impl Emblem {
    /// The emblem a new crew gets: its tag on a dark disc.
    pub fn default_for(tag: &str) -> Emblem {
        Emblem {
            v: 1,
            background: Background { shape: 0, color: "#1E1E1E".into() },
            layers: Vec::new(),
            text: Some(EmblemText { value: tag.to_owned(), color: "#FFFFFF".into(), font: 0 }),
        }
    }

    /// Reads and checks an emblem from JSON.
    pub fn parse(v: &Value) -> ApiResult<Emblem> {
        let bad = |m: &str| ApiError::bad("invalid_emblem", m.to_owned());
        if serde_json::to_string(v).map_or(usize::MAX, |t| t.len()) > 2048 {
            return Err(bad("the emblem is too large"));
        }
        let e: Emblem = serde_json::from_value(v.clone()).map_err(|e| ApiError::bad("invalid_emblem", e.to_string()))?;
        if e.v != 1 {
            return Err(bad("emblem format version must be 1"));
        }
        if e.background.shape >= BACKGROUND_SHAPES || !color_ok(&e.background.color) {
            return Err(bad("background: shape 0-15 and a colour #RRGGBB"));
        }
        if e.layers.len() > MAX_LAYERS {
            return Err(bad("at most 8 layers"));
        }
        for l in &e.layers {
            if l.shape >= LAYER_SHAPES || !color_ok(&l.color) || !(-100..=100).contains(&l.x) || !(-100..=100).contains(&l.y) || !(10..=200).contains(&l.scale) || l.rotation > 359 {
                return Err(bad("layer: shape 0-63, colour #RRGGBB, x and y -100 to 100, scale 10 to 200, rotation 0 to 359"));
            }
        }
        if let Some(t) = &e.text
            && (t.value.len() > 4 || !t.value.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) || !color_ok(&t.color) || t.font >= FONTS)
        {
            return Err(bad("text: up to 4 of A-Z and 0-9, a colour #RRGGBB, font 0-3"));
        }
        Ok(e)
    }
}

// ------------------------------------------------------------------ names and ids

/// `C-XXXX-XXXX`
pub fn crew_id_text(id: i64) -> String {
    let s = ids::crockford(id as u64, 8);
    format!("C-{}-{}", &s[..4], &s[4..])
}

/// Reads `C-XXXX-XXXX` (the `C-` may be left out).
pub fn parse_crew_id(text: &str) -> Option<i64> {
    let t = text.trim();
    let t = t.strip_prefix("C-").or_else(|| t.strip_prefix("c-")).unwrap_or(t);
    match ids::uncrockford(t)? {
        (v, 8) if v != 0 => Some(v as i64),
        _ => None,
    }
}

/// A crew name's shown form and skeleton.
pub fn crew_name(name: &str) -> ApiResult<(String, String)> {
    let n: String = name.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars = n.chars().count();
    let allowed = |c: char| (c.is_alphabetic() && (c.is_ascii() || ('\u{C0}'..='\u{24F}').contains(&c))) || c.is_ascii_digit() || matches!(c, ' ' | '\'' | '&' | '.' | '_' | '-');
    if !(3..=24).contains(&chars) || !n.chars().all(allowed) || !n.chars().next().is_some_and(char::is_alphanumeric) {
        return Err(ApiError::bad("invalid_crew_name", "the crew name must be 3 to 24 characters: letters, digits, spaces and ' & . _ -"));
    }
    let key = names::skeleton(&n).replace(['\'', '&'], "");
    if key.chars().count() < 3 {
        return Err(ApiError::bad("invalid_crew_name", "the crew name needs at least three letters or digits"));
    }
    if names::display_name_reserved(&key) {
        return Err(ApiError::conflict("name_reserved", "this name is reserved"));
    }
    Ok((n, key))
}

/// A crew tag in its stored form (upper case).
pub fn crew_tag(tag: &str) -> ApiResult<String> {
    let t = tag.trim().to_ascii_uppercase();
    if !(2..=4).contains(&t.len()) || !t.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
        return Err(ApiError::bad("invalid_tag", "the tag must be 2 to 4 of A-Z and 0-9"));
    }
    Ok(t)
}

fn motto(text: &str) -> ApiResult<String> {
    let m: String = text.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_owned();
    if m.chars().count() > 80 {
        return Err(ApiError::bad("motto_too_long", "the motto may have at most 80 characters"));
    }
    Ok(m)
}

fn join_mode(text: &str) -> ApiResult<&'static str> {
    match text {
        "invite" => Ok("invite"),
        "request" => Ok("request"),
        "open" => Ok("open"),
        _ => Err(ApiError::bad("bad_join_mode", "join_mode must be invite, request or open")),
    }
}

fn unique(e: sqlx::Error) -> ApiError {
    match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => match d.constraint() {
            Some("crews_tag_key") => ApiError::conflict("tag_taken", "this tag is taken"),
            Some("crews_name_key_key") => ApiError::conflict("crew_name_taken", "this crew name is taken"),
            _ => e.into(),
        },
        _ => e.into(),
    }
}

// ------------------------------------------------------------------ helpers

/// The crew's row id for a shown id.
async fn crew_row(conn: &mut PgConnection, text: &str) -> ApiResult<i64> {
    let p = parse_crew_id(text).ok_or_else(|| ApiError::not_found("no such crew"))?;
    sqlx::query_scalar("SELECT id FROM crews WHERE public_id = $1").bind(p).fetch_optional(conn).await?.ok_or_else(|| ApiError::not_found("no such crew"))
}

/// A member's role, if any.
pub async fn role_of(conn: &mut PgConnection, crew: i64, account: i64) -> ApiResult<Option<String>> {
    Ok(sqlx::query_scalar("SELECT role FROM crew_members WHERE crew_id = $1 AND account_id = $2").bind(crew).bind(account).fetch_optional(conn).await?)
}

fn rank(role: &str) -> u8 {
    match role {
        "leader" => 3,
        "officer" => 2,
        _ => 1,
    }
}

async fn member_role(conn: &mut PgConnection, crew: i64, account: i64) -> ApiResult<String> {
    role_of(conn, crew, account).await?.ok_or_else(|| ApiError::not_found("no such crew"))
}

async fn need_rank(conn: &mut PgConnection, crew: i64, account: i64, at_least: u8) -> ApiResult<String> {
    let r = member_role(conn, crew, account).await?;
    if rank(&r) < at_least {
        return Err(ApiError::forbidden("not_allowed", if at_least >= 3 { "only the crew's leader may do this" } else { "only the crew's leader and officers may do this" }));
    }
    Ok(r)
}

/// When the crew's look may change again, if that is still ahead (SQL;
/// `$2` is the lock in hours).
const LOOK_OPENS: &str = "CASE WHEN $2 > 0 AND COALESCE(look_changed_at, created_at) + make_interval(hours => $2) > now() THEN COALESCE(look_changed_at, created_at) + make_interval(hours => $2) END";

/// The crew's card; `look_hours` is the look lock (`CREW_LOOK_COOLDOWN_HOURS`).
pub async fn crew_card(conn: &mut PgConnection, crew: i64, look_hours: i32) -> ApiResult<Value> {
    let r = sqlx::query(&format!("SELECT public_id, name, tag, motto, emblem, join_mode, member_count, created_at, {LOOK_OPENS} AS look_editable_at FROM crews WHERE id = $1"))
        .bind(crew)
        .bind(look_hours)
        .fetch_one(conn)
        .await?;
    Ok(json!({
        "id": crew_id_text(r.get("public_id")),
        "name": r.get::<String, _>("name"),
        "tag": r.get::<String, _>("tag"),
        "motto": r.get::<String, _>("motto"),
        "emblem": r.get::<Value, _>("emblem"),
        "join_mode": r.get::<String, _>("join_mode"),
        "member_count": r.get::<i32, _>("member_count"),
        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
        "look_editable_at": r.get::<Option<DateTime<Utc>>, _>("look_editable_at"),
    }))
}

async fn members_of(conn: &mut PgConnection, crew: i64) -> ApiResult<Vec<i64>> {
    Ok(sqlx::query_scalar("SELECT account_id FROM crew_members WHERE crew_id = $1").bind(crew).fetch_all(conn).await?)
}

async fn recount(conn: &mut PgConnection, crew: i64) -> ApiResult<()> {
    sqlx::query("UPDATE crews SET member_count = (SELECT count(*) FROM crew_members WHERE crew_id = $1) WHERE id = $1").bind(crew).execute(conn).await?;
    Ok(())
}

/// Tells every member (and `also`) that something about the crew changed.
async fn tell(s: &AppState, crew: i64, also: &[i64], data: Value) -> ApiResult<()> {
    let mut conn = s.pool.acquire().await?;
    let mut to = members_of(&mut conn, crew).await?;
    to.extend_from_slice(also);
    to.sort_unstable();
    to.dedup();
    for a in to {
        s.streams.push(a, "crew_update", data.clone());
    }
    Ok(())
}

/// Puts `account` into `crew` as a member (inside a transaction).
async fn add_member(conn: &mut PgConnection, crew: i64, account: i64) -> ApiResult<()> {
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM crew_members WHERE account_id = $1").bind(account).fetch_one(&mut *conn).await?;
    if n >= MAX_CREWS {
        return Err(ApiError::conflict("crew_limit", format!("a player may be in at most {MAX_CREWS} crews")));
    }
    let r = sqlx::query("INSERT INTO crew_members (crew_id, account_id, role) VALUES ($1, $2, 'member') ON CONFLICT DO NOTHING").bind(crew).bind(account).execute(&mut *conn).await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::conflict("already_member", "already in this crew"));
    }
    sqlx::query("DELETE FROM crew_invites WHERE crew_id = $1 AND to_id = $2").bind(crew).bind(account).execute(&mut *conn).await?;
    sqlx::query("UPDATE accounts SET active_crew_id = $1 WHERE id = $2 AND active_crew_id IS NULL").bind(crew).bind(account).execute(&mut *conn).await?;
    recount(conn, crew).await
}

/// Takes `account` out of `crew` (inside a transaction).
async fn drop_member(conn: &mut PgConnection, crew: i64, account: i64) -> ApiResult<()> {
    sqlx::query("DELETE FROM crew_members WHERE crew_id = $1 AND account_id = $2").bind(crew).bind(account).execute(&mut *conn).await?;
    sqlx::query("UPDATE accounts SET active_crew_id = NULL WHERE id = $1 AND active_crew_id = $2").bind(account).bind(crew).execute(&mut *conn).await?;
    recount(conn, crew).await
}

// ------------------------------------------------------------------ crews

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateIn {
    pub name: String,
    pub tag: String,
    #[serde(default)]
    pub motto: String,
    #[serde(default)]
    pub emblem: Option<Value>,
    #[serde(default)]
    pub join_mode: Option<String>,
}

/// `POST /crews`
pub async fn create(State(s): State<AppState>, auth: Auth, Body(b): Body<CreateIn>) -> ApiResult<(StatusCode, Json<Value>)> {
    s.limits.check(&format!("crew-create:{}", auth.account), per_min(5))?;
    let (name, key) = crew_name(&b.name)?;
    let tag = crew_tag(&b.tag)?;
    let motto = motto(&b.motto)?;
    s.words.check_name(&name)?;
    s.words.check_name(&tag)?;
    if s.words.bad_name(&motto) {
        return Err(ApiError::bad("text_not_allowed", "the motto has a word that is not allowed"));
    }
    let emblem = match &b.emblem {
        Some(v) => Emblem::parse(v)?,
        None => Emblem::default_for(&tag),
    };
    let mode = join_mode(b.join_mode.as_deref().unwrap_or("invite"))?;
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let old_enough: bool = sqlx::query_scalar("SELECT created_at < now() - make_interval(hours => $2) FROM accounts WHERE id = $1")
        .bind(auth.account)
        .bind(s.config.crew_min_account_hours)
        .fetch_one(&mut *tx)
        .await?;
    if !old_enough {
        return Err(ApiError::forbidden("account_too_new", format!("an account must be {} hours old to make a crew", s.config.crew_min_account_hours)));
    }
    let made: i64 = sqlx::query_scalar("SELECT count(*) FROM security_events WHERE account_id = $1 AND kind = 'crew_created' AND at > now() - interval '7 days'").bind(auth.account).fetch_one(&mut *tx).await?;
    if made >= s.config.crews_per_week {
        return Err(ApiError::conflict("crew_create_limit", "one new crew per 7 days"));
    }
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM crew_members WHERE account_id = $1").bind(auth.account).fetch_one(&mut *tx).await?;
    if n >= MAX_CREWS {
        return Err(ApiError::conflict("crew_limit", format!("a player may be in at most {MAX_CREWS} crews")));
    }
    let taken: Option<String> = sqlx::query_scalar("SELECT CASE WHEN tag = $2 THEN 'tag' ELSE 'name' END FROM crews WHERE name_key = $1 OR tag = $2 LIMIT 1").bind(&key).bind(&tag).fetch_optional(&mut *tx).await?;
    match taken.as_deref() {
        Some("tag") => return Err(ApiError::conflict("tag_taken", "this tag is taken")),
        Some(_) => return Err(ApiError::conflict("crew_name_taken", "this crew name is taken")),
        None => {}
    }
    let crew: i64 = sqlx::query_scalar(
        "INSERT INTO crews (public_id, name, name_key, tag, motto, emblem, join_mode, created_by, member_count) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1) RETURNING id",
    )
    .bind(ids::new_public_id())
    .bind(&name)
    .bind(&key)
    .bind(&tag)
    .bind(&motto)
    .bind(serde_json::to_value(&emblem).map_err(ApiError::internal)?)
    .bind(mode)
    .bind(auth.account)
    .fetch_one(&mut *tx)
    .await
    .map_err(unique)?;
    sqlx::query("INSERT INTO crew_members (crew_id, account_id, role) VALUES ($1, $2, 'leader')").bind(crew).bind(auth.account).execute(&mut *tx).await?;
    sqlx::query("UPDATE accounts SET active_crew_id = $1 WHERE id = $2 AND active_crew_id IS NULL").bind(crew).bind(auth.account).execute(&mut *tx).await?;
    security_event(&mut tx, auth.account, "crew_created", json!({ "crew": name, "tag": tag })).await?;
    let out = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// A member row: account, role, joined, muted until.
type MemberRow = (i64, String, DateTime<Utc>, MutedUntil);
/// A chat mute end, if any.
type MutedUntil = Option<DateTime<Utc>>;

/// `GET /crews/{id}`: the crew page with its members.
pub async fn get(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    let crew = crew_row(&mut conn, &id).await?;
    let mut out = crew_card(&mut conn, crew, s.config.crew_look_cooldown_hours).await?;
    let rows: Vec<MemberRow> =
        sqlx::query_as("SELECT account_id, role, joined_at, chat_muted_until FROM crew_members WHERE crew_id = $1 ORDER BY (role = 'leader') DESC, (role = 'officer') DESC, joined_at")
            .bind(crew)
            .fetch_all(&mut *conn)
            .await?;
    let mine = rows.iter().find(|(a, ..)| *a == auth.account).map(|(_, r, ..)| r.clone());
    let mut members = Vec::new();
    for (a, role, joined, muted) in rows {
        let mut c = card(&mut conn, a).await?;
        c["role"] = json!(role);
        c["joined_at"] = json!(joined);
        if mine.is_some() {
            c["presence"] = presence::view(&s, &mut conn, auth.account, a).await?;
            c["muted_until"] = json!(muted.filter(|m| *m > Utc::now()));
        }
        members.push(c);
    }
    out["members"] = json!(members);
    out["my_role"] = json!(mine);
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct SearchQuery {
    pub name: String,
}

/// `GET /crews?name=`: by name prefix (3+ letters) or exact tag.
pub async fn search(State(s): State<AppState>, auth: Auth, Query(q): Query<SearchQuery>) -> ApiResult<Json<Value>> {
    s.limits.check(&format!("crew-search:{}", auth.account), per_min(30))?;
    let tag = q.name.trim().to_ascii_uppercase();
    let key = names::search_key(&q.name).unwrap_or_default();
    if key.is_empty() && !(2..=4).contains(&tag.len()) {
        return Err(ApiError::bad("short_query", "type at least 3 letters of the name, or the tag"));
    }
    let mut conn = s.pool.acquire().await?;
    let rows: Vec<i64> = sqlx::query_scalar("SELECT id FROM crews WHERE ($1 <> '' AND name_key LIKE $1 || '%') OR tag = $2 ORDER BY (tag = $2) DESC, member_count DESC LIMIT 20")
        .bind(&key)
        .bind(&tag)
        .fetch_all(&mut *conn)
        .await?;
    let mut out = Vec::new();
    for c in rows {
        out.push(crew_card(&mut conn, c, s.config.crew_look_cooldown_hours).await?);
    }
    Ok(Json(json!({ "crews": out })))
}

/// `GET /me/crews`: my crews, the active one, invites and requests.
pub async fn mine(State(s): State<AppState>, auth: Auth) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    let active: Option<i64> = sqlx::query_scalar("SELECT active_crew_id FROM accounts WHERE id = $1").bind(auth.account).fetch_one(&mut *conn).await?;
    let rows: Vec<(i64, String)> = sqlx::query_as("SELECT crew_id, role FROM crew_members WHERE account_id = $1 ORDER BY joined_at").bind(auth.account).fetch_all(&mut *conn).await?;
    let mut crews = Vec::new();
    for (c, role) in rows {
        let mut v = crew_card(&mut conn, c, s.config.crew_look_cooldown_hours).await?;
        v["my_role"] = json!(role);
        v["active"] = json!(active == Some(c));
        crews.push(v);
    }
    let mut invites = Vec::new();
    let mut requests = Vec::new();
    for (id, crew, by, to, exp) in sqlx::query_as::<_, (i64, i64, i64, i64, DateTime<Utc>)>(
        "SELECT i.id, i.crew_id, i.by_id, i.to_id, i.expires_at FROM crew_invites i
         WHERE i.expires_at > now() AND (i.to_id = $1 OR (i.by_id = i.to_id AND EXISTS (SELECT 1 FROM crew_members m WHERE m.crew_id = i.crew_id AND m.account_id = $1 AND m.role IN ('leader', 'officer'))))
         ORDER BY i.created_at DESC LIMIT 100",
    )
    .bind(auth.account)
    .fetch_all(&mut *conn)
    .await?
    {
        let v = json!({ "id": id.to_string(), "crew": crew_card(&mut conn, crew, s.config.crew_look_cooldown_hours).await?, "by": card(&mut conn, by).await?, "expires_at": exp });
        if by == to {
            requests.push(v);
        } else {
            invites.push(v);
        }
    }
    Ok(Json(json!({ "crews": crews, "invites": invites, "requests": requests })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchIn {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub motto: Option<String>,
    #[serde(default)]
    pub emblem: Option<Value>,
    #[serde(default)]
    pub join_mode: Option<String>,
}

/// `PATCH /crews/{id}`: the leader changes anything, officers the motto.
/// Name, tag and emblem only while the look is not locked; fields sent
/// unchanged do not count as a change.
pub async fn patch(State(s): State<AppState>, auth: Auth, Path(id): Path<String>, Body(b): Body<PatchIn>) -> ApiResult<Json<Value>> {
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let crew = crew_row(&mut tx, &id).await?;
    let role = need_rank(&mut tx, crew, auth.account, 2).await?;
    let leader_only = b.name.is_some() || b.tag.is_some() || b.emblem.is_some() || b.join_mode.is_some();
    if leader_only && role != "leader" {
        return Err(ApiError::forbidden("not_allowed", "officers may change the motto only"));
    }
    let look = sqlx::query(&format!("SELECT name, tag, emblem, {LOOK_OPENS} AS opens FROM crews WHERE id = $1 FOR UPDATE"))
        .bind(crew)
        .bind(s.config.crew_look_cooldown_hours)
        .fetch_one(&mut *tx)
        .await?;
    let name = match &b.name {
        Some(n) => Some(crew_name(n)?).filter(|(name, _)| *name != look.get::<String, _>("name")),
        None => None,
    };
    let tag = match &b.tag {
        Some(t) => Some(crew_tag(t)?).filter(|tag| *tag != look.get::<String, _>("tag")),
        None => None,
    };
    let emblem = match &b.emblem {
        Some(e) => Some(serde_json::to_value(Emblem::parse(e)?).map_err(ApiError::internal)?).filter(|e| *e != look.get::<Value, _>("emblem")),
        None => None,
    };
    if name.is_some() || tag.is_some() || emblem.is_some() {
        if let Some(at) = look.get::<Option<DateTime<Utc>>, _>("opens") {
            return Err(ApiError::locked_until("crew_look_locked", format!("the crew's name, tag and emblem can be changed again from {}", at.format("%Y-%m-%d %H:%M UTC")), at));
        }
        sqlx::query("UPDATE crews SET look_changed_at = now() WHERE id = $1").bind(crew).execute(&mut *tx).await?;
    }
    if let Some((name, key)) = &name {
        s.words.check_name(name)?;
        sqlx::query("UPDATE crews SET name = $2, name_key = $3 WHERE id = $1").bind(crew).bind(name).bind(key).execute(&mut *tx).await.map_err(unique)?;
    }
    if let Some(tag) = &tag {
        s.words.check_name(tag)?;
        sqlx::query("UPDATE crews SET tag = $2 WHERE id = $1").bind(crew).bind(tag).execute(&mut *tx).await.map_err(unique)?;
    }
    if let Some(m) = &b.motto {
        let m = motto(m)?;
        if s.words.bad_name(&m) {
            return Err(ApiError::bad("text_not_allowed", "the motto has a word that is not allowed"));
        }
        sqlx::query("UPDATE crews SET motto = $2 WHERE id = $1").bind(crew).bind(&m).execute(&mut *tx).await?;
    }
    if let Some(e) = &emblem {
        sqlx::query("UPDATE crews SET emblem = $2 WHERE id = $1").bind(crew).bind(e).execute(&mut *tx).await?;
    }
    if let Some(m) = &b.join_mode {
        sqlx::query("UPDATE crews SET join_mode = $2 WHERE id = $1").bind(crew).bind(join_mode(m)?).execute(&mut *tx).await?;
    }
    let out = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?;
    tx.commit().await?;
    tell(&s, crew, &[], json!({ "crew": out["id"], "what": "changed", "card": out })).await?;
    Ok(Json(out))
}

/// `DELETE /crews/{id}`: the leader ends the crew; its messages go with it.
pub async fn delete(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let mut tx = s.pool.begin().await?;
    let crew = crew_row(&mut tx, &id).await?;
    need_rank(&mut tx, crew, auth.account, 3).await?;
    let members = members_of(&mut tx, crew).await?;
    let shown = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?["id"].clone();
    sqlx::query("DELETE FROM crews WHERE id = $1").bind(crew).execute(&mut *tx).await?;
    tx.commit().await?;
    for a in members {
        s.streams.push(a, "crew_update", json!({ "crew": shown, "what": "deleted" }));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ joining

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InviteIn {
    pub to: String,
}

/// `POST /crews/{id}/invites { to }`: by the leader or an officer.
pub async fn invite(State(s): State<AppState>, auth: Auth, Path(id): Path<String>, Body(b): Body<InviteIn>) -> ApiResult<(StatusCode, Json<Value>)> {
    s.limits.check(&format!("crew-invite:{}", auth.account), per_day(50))?;
    let not_available = || ApiError::not_found("this player is not available");
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let crew = crew_row(&mut tx, &id).await?;
    need_rank(&mut tx, crew, auth.account, 2).await?;
    let target = player_row(&mut tx, &b.to).await?.ok_or_else(not_available)?;
    if blocked_either(&mut tx, auth.account, target).await? {
        return Err(not_available());
    }
    if role_of(&mut tx, crew, target).await?.is_some() {
        return Err(ApiError::conflict("already_member", "this player is in the crew already"));
    }
    // The player asked to join already: this lets them in.
    let asked: Option<i64> = sqlx::query_scalar("SELECT id FROM crew_invites WHERE crew_id = $1 AND to_id = $2 AND by_id = to_id AND expires_at > now()").bind(crew).bind(target).fetch_optional(&mut *tx).await?;
    if asked.is_some() {
        add_member(&mut tx, crew, target).await?;
        let c = card(&mut tx, target).await?;
        let shown = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?;
        tx.commit().await?;
        tell(&s, crew, &[], json!({ "crew": shown["id"], "what": "joined", "member": c })).await?;
        return Ok((StatusCode::OK, Json(json!({ "state": "joined", "crew": shown }))));
    }
    let inv: i64 = sqlx::query_scalar(
        "INSERT INTO crew_invites (crew_id, to_id, by_id, expires_at) VALUES ($1, $2, $3, now() + make_interval(days => $4))
         ON CONFLICT (crew_id, to_id) DO UPDATE SET by_id = EXCLUDED.by_id, created_at = now(), expires_at = EXCLUDED.expires_at RETURNING id",
    )
    .bind(crew)
    .bind(target)
    .bind(auth.account)
    .bind(INVITE_DAYS)
    .fetch_one(&mut *tx)
    .await?;
    let v = json!({ "id": inv.to_string(), "kind": "invite", "crew": crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?, "by": card(&mut tx, auth.account).await? });
    tx.commit().await?;
    s.streams.push(target, "crew_invite", v.clone());
    Ok((StatusCode::CREATED, Json(v)))
}

/// `POST /crews/{id}/requests`: ask to join (request mode) or join (open mode).
pub async fn request(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<(StatusCode, Json<Value>)> {
    s.limits.check(&format!("crew-request:{}", auth.account), per_day(50))?;
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let crew = crew_row(&mut tx, &id).await?;
    if role_of(&mut tx, crew, auth.account).await?.is_some() {
        return Err(ApiError::conflict("already_member", "you are in this crew already"));
    }
    let mode: String = sqlx::query_scalar("SELECT join_mode FROM crews WHERE id = $1").bind(crew).fetch_one(&mut *tx).await?;
    let invited: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM crew_invites WHERE crew_id = $1 AND to_id = $2 AND by_id <> to_id AND expires_at > now())")
        .bind(crew)
        .bind(auth.account)
        .fetch_one(&mut *tx)
        .await?;
    if mode == "open" || invited {
        add_member(&mut tx, crew, auth.account).await?;
        let c = card(&mut tx, auth.account).await?;
        let shown = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?;
        tx.commit().await?;
        tell(&s, crew, &[], json!({ "crew": shown["id"], "what": "joined", "member": c })).await?;
        return Ok((StatusCode::OK, Json(json!({ "state": "joined", "crew": shown }))));
    }
    if mode == "invite" {
        return Err(ApiError::forbidden("invite_only", "this crew takes members by invite only"));
    }
    let inv: i64 = sqlx::query_scalar(
        "INSERT INTO crew_invites (crew_id, to_id, by_id, expires_at) VALUES ($1, $2, $2, now() + make_interval(days => $3))
         ON CONFLICT (crew_id, to_id) DO UPDATE SET created_at = now(), expires_at = EXCLUDED.expires_at RETURNING id",
    )
    .bind(crew)
    .bind(auth.account)
    .bind(INVITE_DAYS)
    .fetch_one(&mut *tx)
    .await?;
    let v = json!({ "id": inv.to_string(), "kind": "request", "crew": crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?, "by": card(&mut tx, auth.account).await? });
    let officers: Vec<i64> = sqlx::query_scalar("SELECT account_id FROM crew_members WHERE crew_id = $1 AND role IN ('leader', 'officer')").bind(crew).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    let mut conn = s.pool.acquire().await?;
    for o in officers {
        if !blocked_either(&mut conn, o, auth.account).await? {
            s.streams.push(o, "crew_invite", v.clone());
        }
    }
    Ok((StatusCode::CREATED, Json(json!({ "state": "requested", "request": v }))))
}

fn invite_row_id(text: &str) -> ApiResult<i64> {
    text.parse::<i64>().ok().filter(|v| *v > 0).ok_or_else(|| ApiError::not_found("no such invite"))
}

/// `POST /crews/invites/{id}/accept`: the invited player accepts, or an
/// officer lets a requester in.
pub async fn accept(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let id = invite_row_id(&id)?;
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let r = sqlx::query("SELECT crew_id, to_id, by_id, expires_at > now() AS fresh FROM crew_invites WHERE id = $1 FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("no such invite"))?;
    let (crew, to, by): (i64, i64, i64) = (r.get("crew_id"), r.get("to_id"), r.get("by_id"));
    let allowed = if by == to { role_of(&mut tx, crew, auth.account).await?.is_some_and(|r| rank(&r) >= 2) } else { to == auth.account };
    if !allowed {
        return Err(ApiError::not_found("no such invite"));
    }
    if !r.get::<bool, _>("fresh") {
        return Err(ApiError::new(StatusCode::GONE, "invite_gone", "this invite has expired"));
    }
    add_member(&mut tx, crew, to).await?;
    let c = card(&mut tx, to).await?;
    let shown = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?;
    tx.commit().await?;
    tell(&s, crew, &[], json!({ "crew": shown["id"], "what": "joined", "member": c })).await?;
    Ok(Json(json!({ "state": "joined", "crew": shown })))
}

/// `POST /crews/invites/{id}/decline`: by the invited player, or withdrawn
/// by an officer; a request declined by an officer or withdrawn by its player.
pub async fn decline(State(s): State<AppState>, auth: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    let id = invite_row_id(&id)?;
    let mut conn = s.pool.acquire().await?;
    let r = sqlx::query("SELECT crew_id, to_id FROM crew_invites WHERE id = $1").bind(id).fetch_optional(&mut *conn).await?.ok_or_else(|| ApiError::not_found("no such invite"))?;
    let (crew, to): (i64, i64) = (r.get("crew_id"), r.get("to_id"));
    let officer = role_of(&mut conn, crew, auth.account).await?.is_some_and(|r| rank(&r) >= 2);
    if to != auth.account && !officer {
        return Err(ApiError::not_found("no such invite"));
    }
    sqlx::query("DELETE FROM crew_invites WHERE id = $1").bind(id).execute(&mut *conn).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ------------------------------------------------------------------ members

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleIn {
    pub role: String,
    #[serde(default)]
    pub confirm: bool,
}

async fn member_row(conn: &mut PgConnection, text: &str) -> ApiResult<i64> {
    let p = ids::parse_public_id(text).ok_or_else(|| ApiError::not_found("no such member"))?;
    sqlx::query_scalar("SELECT id FROM accounts WHERE public_id = $1").bind(p).fetch_optional(conn).await?.ok_or_else(|| ApiError::not_found("no such member"))
}

/// `PUT /crews/{id}/members/{acc} { role, confirm }`: the leader sets roles;
/// handing over leadership needs `confirm: true`.
pub async fn set_role(State(s): State<AppState>, auth: Auth, Path((id, acc)): Path<(String, String)>, Body(b): Body<RoleIn>) -> ApiResult<Json<Value>> {
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let crew = crew_row(&mut tx, &id).await?;
    need_rank(&mut tx, crew, auth.account, 3).await?;
    let target = member_row(&mut tx, &acc).await?;
    let current = role_of(&mut tx, crew, target).await?.ok_or_else(|| ApiError::not_found("no such member"))?;
    if target == auth.account {
        return Err(ApiError::bad("bad_request", "hand leadership to someone else instead"));
    }
    match b.role.as_str() {
        "officer" | "member" => {
            sqlx::query("UPDATE crew_members SET role = $3 WHERE crew_id = $1 AND account_id = $2").bind(crew).bind(target).bind(&b.role).execute(&mut *tx).await?;
        }
        "leader" => {
            if !b.confirm {
                return Err(ApiError::bad("confirm_needed", "handing over leadership needs confirm: true; you become an officer"));
            }
            sqlx::query("UPDATE crew_members SET role = 'officer' WHERE crew_id = $1 AND account_id = $2").bind(crew).bind(auth.account).execute(&mut *tx).await?;
            sqlx::query("UPDATE crew_members SET role = 'leader' WHERE crew_id = $1 AND account_id = $2").bind(crew).bind(target).execute(&mut *tx).await?;
        }
        _ => return Err(ApiError::bad("bad_role", "role must be leader, officer or member")),
    }
    let c = card(&mut tx, target).await?;
    let shown = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?["id"].clone();
    tx.commit().await?;
    tell(&s, crew, &[], json!({ "crew": shown, "what": "role", "member": c, "from": current, "role": b.role })).await?;
    Ok(Json(json!({ "member": c, "role": b.role })))
}

/// `DELETE /crews/{id}/members/{acc}`: leave (oneself) or kick (the leader
/// anyone, an officer members). A leader leaves only after handing over,
/// unless alone: then the crew ends.
pub async fn remove_member(State(s): State<AppState>, auth: Auth, Path((id, acc)): Path<(String, String)>) -> ApiResult<StatusCode> {
    let mut tx = s.pool.begin().await?;
    let crew = crew_row(&mut tx, &id).await?;
    let mine = member_role(&mut tx, crew, auth.account).await?;
    let target = member_row(&mut tx, &acc).await?;
    let theirs = role_of(&mut tx, crew, target).await?.ok_or_else(|| ApiError::not_found("no such member"))?;
    let shown = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?["id"].clone();
    let c = card(&mut tx, target).await?;
    if target == auth.account {
        if mine == "leader" {
            let others: i64 = sqlx::query_scalar("SELECT count(*) FROM crew_members WHERE crew_id = $1 AND account_id <> $2").bind(crew).bind(auth.account).fetch_one(&mut *tx).await?;
            if others > 0 {
                return Err(ApiError::conflict("leader_must_hand_over", "hand leadership to another member before leaving"));
            }
            sqlx::query("DELETE FROM crews WHERE id = $1").bind(crew).execute(&mut *tx).await?;
            tx.commit().await?;
            s.streams.push(auth.account, "crew_update", json!({ "crew": shown, "what": "deleted" }));
            return Ok(StatusCode::NO_CONTENT);
        }
        drop_member(&mut tx, crew, target).await?;
        tx.commit().await?;
        tell(&s, crew, &[target], json!({ "crew": shown, "what": "left", "member": c })).await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    social_ok(&mut tx, auth.account).await?;
    if rank(&mine) < 2 || rank(&theirs) >= rank(&mine) {
        return Err(ApiError::forbidden("not_allowed", "the leader kicks anyone, officers kick members"));
    }
    drop_member(&mut tx, crew, target).await?;
    tx.commit().await?;
    tell(&s, crew, &[target], json!({ "crew": shown, "what": "kicked", "member": c })).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveIn {
    pub crew: Option<String>,
}

/// `PUT /me/active-crew { crew }` (`null`: none).
pub async fn set_active(State(s): State<AppState>, auth: Auth, Body(b): Body<ActiveIn>) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    let crew = match &b.crew {
        Some(c) => {
            let crew = crew_row(&mut conn, c).await?;
            member_role(&mut conn, crew, auth.account).await?;
            Some(crew)
        }
        None => None,
    };
    sqlx::query("UPDATE accounts SET active_crew_id = $2 WHERE id = $1").bind(auth.account).bind(crew).execute(&mut *conn).await?;
    drop(conn);
    presence::changed(&s, auth.account).await?;
    let mut conn = s.pool.acquire().await?;
    Ok(Json(json!({ "active_crew": match crew { Some(c) => crew_card(&mut conn, c, s.config.crew_look_cooldown_hours).await?, None => Value::Null } })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MuteIn {
    pub minutes: i64,
}

/// `POST /crews/{id}/members/{acc}/mute { minutes }` (0 lifts it).
pub async fn mute(State(s): State<AppState>, auth: Auth, Path((id, acc)): Path<(String, String)>, Body(b): Body<MuteIn>) -> ApiResult<Json<Value>> {
    if !(0..=MAX_MUTE_MINUTES).contains(&b.minutes) {
        return Err(ApiError::bad("bad_request", format!("minutes must be 0 to {MAX_MUTE_MINUTES}")));
    }
    let mut tx = s.pool.begin().await?;
    let crew = crew_row(&mut tx, &id).await?;
    let mine = need_rank(&mut tx, crew, auth.account, 2).await?;
    let target = member_row(&mut tx, &acc).await?;
    let theirs = role_of(&mut tx, crew, target).await?.ok_or_else(|| ApiError::not_found("no such member"))?;
    if rank(&theirs) >= rank(&mine) {
        return Err(ApiError::forbidden("not_allowed", "only members of a lower role can be muted"));
    }
    let until: Option<DateTime<Utc>> = sqlx::query_scalar(
        "UPDATE crew_members SET chat_muted_until = CASE WHEN $3 = 0 THEN NULL ELSE now() + make_interval(mins => $3::int) END WHERE crew_id = $1 AND account_id = $2 RETURNING chat_muted_until",
    )
    .bind(crew)
    .bind(target)
    .bind(b.minutes as i32)
    .fetch_one(&mut *tx)
    .await?;
    let c = card(&mut tx, target).await?;
    let shown = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?["id"].clone();
    tx.commit().await?;
    tell(&s, crew, &[], json!({ "crew": shown, "what": "muted", "member": c, "until": until })).await?;
    Ok(Json(json!({ "member": c, "muted_until": until })))
}

// ------------------------------------------------------------------ chat

/// A chat message's text as stored: control characters out, trimmed, words masked.
pub fn clean_message(s: &AppState, body: &str) -> ApiResult<String> {
    let t: String = body.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().trim().to_owned();
    let n = t.chars().count();
    if n == 0 {
        return Err(ApiError::bad("empty_message", "the message is empty"));
    }
    if n > MAX_MESSAGE {
        return Err(ApiError::bad("message_too_long", format!("a message may have at most {MAX_MESSAGE} characters")));
    }
    Ok(s.words.mask(&t))
}

async fn message_json(conn: &mut PgConnection, crew_shown: &Value, id: i64) -> ApiResult<Value> {
    let r = sqlx::query("SELECT author_id, body, created_at, deleted_at FROM crew_messages WHERE id = $1").bind(id).fetch_one(&mut *conn).await?;
    let deleted = r.get::<Option<DateTime<Utc>>, _>("deleted_at").is_some();
    Ok(json!({
        "id": id.to_string(),
        "crew": crew_shown,
        "author": card(conn, r.get("author_id")).await?,
        "body": if deleted { Value::Null } else { json!(r.get::<Option<String>, _>("body")) },
        "deleted": deleted,
        "created_at": r.get::<DateTime<Utc>, _>("created_at"),
    }))
}

#[derive(Deserialize)]
pub struct HistoryQuery {
    #[serde(default)]
    pub before: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `GET /crews/{id}/messages?before=&limit=50`: newest first; authors the
/// reader blocked are left out.
pub async fn messages(State(s): State<AppState>, auth: Auth, Path(id): Path<String>, Query(q): Query<HistoryQuery>) -> ApiResult<Json<Value>> {
    let mut conn = s.pool.acquire().await?;
    let crew = crew_row(&mut conn, &id).await?;
    member_role(&mut conn, crew, auth.account).await?;
    let shown = crew_card(&mut conn, crew, s.config.crew_look_cooldown_hours).await?["id"].clone();
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT m.id FROM crew_messages m WHERE m.crew_id = $1 AND ($2::bigint IS NULL OR m.id < $2)
           AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id = $3 AND b.blocked_id = m.author_id)
         ORDER BY m.id DESC LIMIT $4",
    )
    .bind(crew)
    .bind(q.before)
    .bind(auth.account)
    .bind(q.limit.unwrap_or(50).clamp(1, 100))
    .fetch_all(&mut *conn)
    .await?;
    let mut out = Vec::new();
    for m in ids {
        out.push(message_json(&mut conn, &shown, m).await?);
    }
    Ok(Json(json!({ "messages": out })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostIn {
    pub body: String,
}

/// `POST /crews/{id}/messages { body }`
pub async fn post_message(State(s): State<AppState>, auth: Auth, Path(id): Path<String>, Body(b): Body<PostIn>) -> ApiResult<(StatusCode, Json<Value>)> {
    s.limits.check_always(&format!("chat:{}", auth.account), Rate { count: 5, per: std::time::Duration::from_secs(5) })?;
    let body = clean_message(&s, &b.body)?;
    let mut tx = s.pool.begin().await?;
    social_ok(&mut tx, auth.account).await?;
    let crew = crew_row(&mut tx, &id).await?;
    s.limits.check_always(&format!("chat-crew:{crew}:{}", auth.account), per_min(30))?;
    let muted: Option<(MutedUntil, MutedUntil)> = sqlx::query_as(
        "SELECT m.chat_muted_until, a.chat_muted_until FROM crew_members m JOIN accounts a ON a.id = m.account_id WHERE m.crew_id = $1 AND m.account_id = $2",
    )
    .bind(crew)
    .bind(auth.account)
    .fetch_optional(&mut *tx)
    .await?;
    let (crew_mute, global_mute) = muted.ok_or_else(|| ApiError::not_found("no such crew"))?;
    if let Some(u) = [crew_mute, global_mute].into_iter().flatten().filter(|u| *u > Utc::now()).max() {
        return Err(ApiError::forbidden("muted", format!("you are muted in chat until {}", u.format("%Y-%m-%d %H:%M UTC"))));
    }
    let mid: i64 = sqlx::query_scalar("INSERT INTO crew_messages (crew_id, author_id, body) VALUES ($1, $2, $3) RETURNING id").bind(crew).bind(auth.account).bind(&body).fetch_one(&mut *tx).await?;
    let shown = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?["id"].clone();
    let msg = message_json(&mut tx, &shown, mid).await?;
    // Members who blocked the author do not get it.
    let to: Vec<i64> = sqlx::query_scalar(
        "SELECT m.account_id FROM crew_members m WHERE m.crew_id = $1 AND NOT EXISTS (SELECT 1 FROM blocks b WHERE b.blocker_id = m.account_id AND b.blocked_id = $2)",
    )
    .bind(crew)
    .bind(auth.account)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    for a in to {
        s.streams.push(a, "crew_message", msg.clone());
    }
    Ok((StatusCode::CREATED, Json(msg)))
}

/// `DELETE /crews/{id}/messages/{mid}`: the author, an officer or the leader.
pub async fn delete_message(State(s): State<AppState>, auth: Auth, Path((id, mid)): Path<(String, String)>) -> ApiResult<StatusCode> {
    let mid: i64 = mid.parse().map_err(|_| ApiError::not_found("no such message"))?;
    let mut tx = s.pool.begin().await?;
    let crew = crew_row(&mut tx, &id).await?;
    let role = member_role(&mut tx, crew, auth.account).await?;
    let author: i64 = sqlx::query_scalar("SELECT author_id FROM crew_messages WHERE id = $1 AND crew_id = $2 AND deleted_at IS NULL")
        .bind(mid)
        .bind(crew)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::not_found("no such message"))?;
    if author != auth.account && rank(&role) < 2 {
        return Err(ApiError::forbidden("not_allowed", "only the author, officers and the leader delete messages"));
    }
    sqlx::query("UPDATE crew_messages SET body = NULL, deleted_at = now(), deleted_by = $2 WHERE id = $1").bind(mid).bind(auth.account).execute(&mut *tx).await?;
    let shown = crew_card(&mut tx, crew, s.config.crew_look_cooldown_hours).await?["id"].clone();
    let to = members_of(&mut tx, crew).await?;
    tx.commit().await?;
    for a in to {
        s.streams.push(a, "crew_message_deleted", json!({ "crew": shown, "id": mid.to_string() }));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crew_ids_round_trip() {
        for _ in 0..100 {
            let id = ids::new_public_id();
            assert_eq!(parse_crew_id(&crew_id_text(id)), Some(id));
        }
        assert_eq!(parse_crew_id("C-0000-0000"), None);
    }

    #[test]
    fn names_tags_and_mottos() {
        assert_eq!(crew_name("  Vice   Riders ").unwrap().0, "Vice Riders");
        assert_eq!(crew_name("Vice Riders").unwrap().1, crew_name("V1CE_RIDERS").unwrap().1);
        assert!(crew_name("ab").is_err());
        assert!(crew_name("Admins United").is_err(), "reserved words");
        assert!(crew_name(&"x".repeat(25)).is_err());
        assert_eq!(crew_tag("vice").unwrap(), "VICE");
        assert!(crew_tag("V").is_err());
        assert!(crew_tag("VICES").is_err());
        assert!(crew_tag("V-1").is_err());
        assert!(motto(&"m".repeat(81)).is_err());
        assert_eq!(motto(" night\u{7} drives ").unwrap(), "night drives");
    }

    #[test]
    fn emblems_are_checked() {
        let ok = json!({ "v": 1, "background": { "shape": 3, "color": "#102030" }, "layers": [{ "shape": 10, "color": "#FFAA00", "x": -20, "y": 40, "scale": 80, "rotation": 45 }], "text": { "value": "VICE", "color": "#FFFFFF", "font": 1 } });
        let e = Emblem::parse(&ok).unwrap();
        assert_eq!(e.layers.len(), 1);
        assert!(Emblem::parse(&serde_json::to_value(Emblem::default_for("AB")).unwrap()).is_ok());
        for bad in [
            json!({ "v": 2, "background": { "shape": 0, "color": "#000000" } }),
            json!({ "v": 1, "background": { "shape": 16, "color": "#000000" } }),
            json!({ "v": 1, "background": { "shape": 0, "color": "red" } }),
            json!({ "v": 1, "background": { "shape": 0, "color": "#000000" }, "layers": [{ "shape": 1, "color": "#000000", "x": 101, "y": 0, "scale": 50 }] }),
            json!({ "v": 1, "background": { "shape": 0, "color": "#000000" }, "text": { "value": "toolong", "color": "#000000" } }),
            json!({ "v": 1, "background": { "shape": 0, "color": "#000000" }, "url": "http://x" }),
        ] {
            assert!(Emblem::parse(&bad).is_err(), "{bad}");
        }
        let many = json!({ "v": 1, "background": { "shape": 0, "color": "#000000" }, "layers": (0..9).map(|_| json!({ "shape": 1, "color": "#000000", "x": 0, "y": 0, "scale": 50 })).collect::<Vec<_>>() });
        assert!(Emblem::parse(&many).is_err());
    }
}
