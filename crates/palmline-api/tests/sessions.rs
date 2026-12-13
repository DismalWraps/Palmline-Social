// SPDX-License-Identifier: GPL-3.0-or-later
//! Sessions and tickets from the API: seats, rules, the bundle's content,
//! and the hub events' effect (the lobby rule at the API). Skipped without
//! `DATABASE_URL`.

mod common;

use common::{App, token};
use palmline_api::hubs::apply_event;
use palmline_social_proto::internal::WireEvent;
use palmline_social_proto::ticket::Ticket;
use palmline_social_proto::{Bundle, HubRole, LobbyType, unix_now};
use serde_json::{Value, json};

const BUILD: &str = "0123456789abcdef";

fn create(lobby: &str, max: u8) -> Value {
    json!({ "name": "Evening drive", "lobby": lobby, "max_players": max, "palmline_version": "0.1.0", "protocol_version": palmline_net::wire::PROTOCOL_VERSION, "game_build": BUILD })
}

fn join_body() -> Value {
    json!({ "palmline_version": "0.1.0", "protocol_version": palmline_net::wire::PROTOCOL_VERSION, "game_build": BUILD })
}

fn bundle(r: &Value) -> Bundle {
    Bundle::from_text(r["bundle"].as_str().unwrap(), unix_now()).expect("a valid bundle")
}

#[tokio::test]
async fn bundles_carry_a_signed_ticket_for_the_right_seat() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (h, _) = app.signup("host1", "Hosty").await;
    let (m, _) = app.signup("member1", "Membo").await;
    let c = app.post("/v1/sessions", Some(&token(&h)), create("private", 4)).await;
    assert_eq!(c.status, 201, "{c:?}");
    let sid: u64 = c.json["session_id"].as_str().unwrap().parse().unwrap();
    let lead = bundle(&c.json);
    assert_eq!((lead.role, lead.lobby, lead.peer, lead.session, lead.name.as_str()), (HubRole::Lead, LobbyType::Private, 0, sid, "Hosty"));
    let keys = app.running.state.config.issuer.hub_keys();
    let t = Ticket::verify(&lead.ticket, |id| (id == keys.key_id).then_some(keys.public), unix_now()).unwrap();
    let host_public = palmline_api::ids::parse_public_id(h["account"]["id"].as_str().unwrap()).unwrap() as u64;
    assert_eq!((t.account, t.session, t.max_players), (host_public, sid, 4));
    // One open session per host.
    assert_eq!(app.post("/v1/sessions", Some(&token(&h)), create("private", 4)).await.error(), "session_open");
    // A private session: knowing its id is not enough.
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&m)), join_body()).await.status, 404);
    // Friends invite each other; the member joins with the invite.
    let (ih, im) = (app.account_id(h["account"]["id"].as_str().unwrap()).await, app.account_id(m["account"]["id"].as_str().unwrap()).await);
    sqlx::query("INSERT INTO friendships (a, b) VALUES (least($1, $2::bigint), greatest($1, $2::bigint))").bind(ih).bind(im).execute(&app.db.pool).await.unwrap();
    let inv = app.post(&format!("/v1/sessions/{sid}/invite"), Some(&token(&h)), json!({ "to": m["account"]["id"] })).await;
    assert_eq!(inv.status, 201, "{inv:?}");
    // A member gets seat 1, the same seat again on a second request.
    let j = app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&m)), join_body()).await;
    assert_eq!(j.status, 200, "{j:?}");
    let mb = bundle(&j.json);
    assert_eq!((mb.role, mb.peer, mb.name.as_str()), (HubRole::Member, 1, "Membo"));
    assert_eq!(bundle(&app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&m)), join_body()).await.json).peer, 1);
    // The host joining again gets the lead seat.
    let again = app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&h)), join_body()).await;
    assert_eq!(bundle(&again.json).role, HubRole::Lead);
    // Another build is refused.
    let mut other = join_body();
    other["game_build"] = json!("ffffffffffffffff");
    let (x, _) = app.signup("xeno1", "Xeno").await;
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&x)), other.clone()).await.status, 404, "not invited: not available");
    let ix = app.account_id(x["account"]["id"].as_str().unwrap()).await;
    sqlx::query("INSERT INTO friendships (a, b) VALUES (least($1, $2::bigint), greatest($1, $2::bigint))").bind(ih).bind(ix).execute(&app.db.pool).await.unwrap();
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/invite"), Some(&token(&h)), json!({ "to": x["account"]["id"] })).await.status, 201);
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&x)), other).await.error(), "build_mismatch");
    // Session info for those in it, not for others.
    let info = app.get(&format!("/v1/sessions/{sid}"), &token(&m)).await;
    assert_eq!((info.json["state"].as_str(), info.json["members"].as_array().unwrap().len()), (Some("open"), 2));
    assert_eq!(app.get(&format!("/v1/sessions/{sid}"), &token(&x)).await.status, 404);
    app.stop().await;
}

#[tokio::test]
async fn seats_run_out_and_kicked_players_stay_out() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (h, _) = app.signup("host2", "Hoster").await;
    let c = app.post("/v1/sessions", Some(&token(&h)), create("public", 3)).await.json;
    let sid = c["session_id"].as_str().unwrap().to_owned();
    let mut players = Vec::new();
    for i in 0..3 {
        players.push(app.signup(&format!("p{i}x"), &format!("Player{i}")).await.0);
    }
    assert_eq!(bundle(&app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&players[0])), join_body()).await.json).peer, 1);
    assert_eq!(bundle(&app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&players[1])), join_body()).await.json).peer, 2);
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&players[2])), join_body()).await.error(), "session_full");
    // The host kicks player 0: banned from the session, the seat frees after 10 s.
    let k = app.post(&format!("/v1/sessions/{sid}/kick"), Some(&token(&h)), json!({ "account": players[0]["account"]["id"] })).await;
    assert_eq!(k.status, 204, "{k:?}");
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&players[0])), join_body()).await.error(), "kicked");
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&players[2])), join_body()).await.error(), "session_full");
    sqlx::query("UPDATE session_seats SET freed_at = now() - interval '11 seconds' WHERE freed_at IS NOT NULL").execute(&app.db.pool).await.unwrap();
    assert_eq!(bundle(&app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&players[2])), join_body()).await.json).peer, 1);
    // Only the host kicks or ends.
    assert_eq!(app.call("DELETE", &format!("/v1/sessions/{sid}"), Some(&token(&players[1])), None).await.status, 404);
    assert_eq!(app.call("DELETE", &format!("/v1/sessions/{sid}"), Some(&token(&h)), None).await.status, 204);
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&players[1])), join_body()).await.status, 410);
    // Ended: the host may open a new one.
    assert_eq!(app.post("/v1/sessions", Some(&token(&h)), create("public", 3)).await.status, 201);
    app.stop().await;
}

#[tokio::test]
async fn friends_lobbies_blocks_and_bans() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (h, _) = app.signup("host3", "Hostess").await;
    let (f, _) = app.signup("friend3", "Frieda").await;
    let (s, _) = app.signup("stranger3", "Stranger").await;
    let (ih, if_, is) = (app.account_id(h["account"]["id"].as_str().unwrap()).await, app.account_id(f["account"]["id"].as_str().unwrap()).await, app.account_id(s["account"]["id"].as_str().unwrap()).await);
    sqlx::query("INSERT INTO friendships (a, b) VALUES (least($1, $2::bigint), greatest($1, $2::bigint))").bind(ih).bind(if_).execute(&app.db.pool).await.unwrap();
    let c = app.post("/v1/sessions", Some(&token(&h)), create("friends", 8)).await.json;
    let sid = c["session_id"].as_str().unwrap().to_owned();
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&f)), join_body()).await.status, 200);
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&s)), join_body()).await.status, 404, "not a friend: not available");
    // A crew lobby needs an active crew.
    assert_eq!(app.post("/v1/sessions", Some(&token(&s)), create("crew", 8)).await.error(), "no_crew");
    // Blocking the host hides the session.
    let p = app.post("/v1/sessions", Some(&token(&s)), create("public", 8)).await.json;
    let psid = p["session_id"].as_str().unwrap().to_owned();
    sqlx::query("INSERT INTO blocks (blocker_id, blocked_id) VALUES ($1, $2)").bind(is).bind(ih).execute(&app.db.pool).await.unwrap();
    assert_eq!(app.post(&format!("/v1/sessions/{psid}/join"), Some(&token(&h)), join_body()).await.status, 404);
    // A public ban keeps a player out of public lobbies only.
    sqlx::query("INSERT INTO bans (account_id, kind, reason, by_admin) VALUES ($1, 'public', 'speed hacks', 'test')").bind(if_).execute(&app.db.pool).await.unwrap();
    assert_eq!(app.post(&format!("/v1/sessions/{psid}/join"), Some(&token(&f)), join_body()).await.error(), "banned");
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&f)), join_body()).await.status, 200);
    // Suspended: no tickets at all.
    sqlx::query("UPDATE accounts SET status = 'suspended', suspended_until = now() + interval '1 day' WHERE id = $1").bind(if_).execute(&app.db.pool).await.unwrap();
    assert_eq!(app.post(&format!("/v1/sessions/{sid}/join"), Some(&token(&f)), join_body()).await.error(), "suspended");
    app.stop().await;
}

#[tokio::test]
async fn the_api_writes_no_progress_for_lobbies_that_do_not_count() {
    let Some(app) = App::start(|_| {}).await else { return };
    let (h, _) = app.signup("host4", "Hostel").await;
    let (h2, _) = app.signup("host5", "Hostile").await;
    let private = app.post("/v1/sessions", Some(&token(&h)), create("private", 4)).await.json;
    let public = app.post("/v1/sessions", Some(&token(&h2)), create("public", 4)).await.json;
    let (sp, su): (u64, u64) = (private["session_id"].as_str().unwrap().parse().unwrap(), public["session_id"].as_str().unwrap().parse().unwrap());
    let acc = palmline_api::ids::parse_public_id(h["account"]["id"].as_str().unwrap()).unwrap() as u64;
    let acc2 = palmline_api::ids::parse_public_id(h2["account"]["id"].as_str().unwrap()).unwrap() as u64;
    let mut conn = app.db.pool.acquire().await.unwrap();
    // A forged progress event for the private session: refused at the API too.
    for e in [
        WireEvent::SessionOpened { session: sp, lobby: "private".into(), max_players: 4, counts_globally: false },
        WireEvent::PeerBound { session: sp, account: acc, peer: 0 },
        WireEvent::Progress { session: sp, account: acc, play_secs: 300, distance_m: 900, kills: 3 },
        WireEvent::SessionOpened { session: su, lobby: "public".into(), max_players: 4, counts_globally: true },
        WireEvent::PeerBound { session: su, account: acc2, peer: 0 },
        WireEvent::Progress { session: su, account: acc2, play_secs: 120, distance_m: 50, kills: 1 },
        WireEvent::Progress { session: su, account: acc2, play_secs: 100_000, distance_m: 0, kills: 0 },
    ] {
        apply_event(&mut conn, &e).await.unwrap();
    }
    drop(conn);
    let id = app.account_id(h["account"]["id"].as_str().unwrap()).await;
    let id2 = app.account_id(h2["account"]["id"].as_str().unwrap()).await;
    let play = |a: i64| {
        let p = app.db.pool.clone();
        async move { sqlx::query_scalar::<_, Option<i64>>("SELECT sum(mp_seconds)::bigint FROM play_time WHERE account_id = $1").bind(a).fetch_one(&p).await.unwrap().unwrap_or(0) }
    };
    assert_eq!(play(id).await, 0, "a private lobby writes no play time");
    let stats: Option<i64> = sqlx::query_scalar("SELECT distance_m FROM mp_stats WHERE account_id = $1").bind(id).fetch_optional(&app.db.pool).await.unwrap();
    assert_eq!(stats, None, "nor stats");
    assert_eq!(play(id2).await, 120 + 900, "public counts; one event counts at most 15 minutes");
    let me = app.get("/v1/me", &token(&h2)).await.json;
    assert_eq!((me["stats"]["sessions_hosted"].as_i64(), me["stats"]["kills"].as_i64()), (Some(1), Some(1)));
    let me1 = app.get("/v1/me", &token(&h)).await.json;
    assert_eq!((me1["stats"]["sessions_hosted"].as_i64(), me1["stats"]["mp_play_seconds"].as_i64()), (Some(0), Some(0)));
    // The sessions went live from the hub's word.
    let info = app.get(&format!("/v1/sessions/{sp}"), &token(&h)).await.json;
    assert_eq!((info["state"].as_str(), info["members"][0]["in_session"].as_bool()), (Some("live"), Some(true)));
    app.stop().await;
}
