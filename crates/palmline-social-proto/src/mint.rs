// SPDX-License-Identifier: GPL-3.0-or-later
//! Making bundles: what the API (and, until it exists, the hub's
//! `mint-ticket` development command) hands a launcher for one seat.
//!
//! An [`Issuer`] holds the Ed25519 signing key and the netcode master
//! secret it shares with the hub. The hub holds the public key and the
//! same master secret ([`HubKeys`]); from the master it derives each
//! session's netcode key, so it needs no list of sessions.
//!
//! Key files are plain `name=hex` lines. They are secrets: made at run time
//! into a folder outside the repository, never committed.

use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::ticket::Ticket;
use crate::{Bundle, HubIdentity, HubRole, LobbyType, session_netcode_key};

/// How long a minted ticket is valid by default (seconds).
pub const DEFAULT_LIFETIME_SECS: u64 = 30 * 60;

/// One seat to issue a bundle for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seat {
    pub role: HubRole,
    pub lobby: LobbyType,
    pub mods_allowed: bool,
    pub max_players: u8,
    pub session: u64,
    pub peer: u16,
    pub account: u64,
    pub name: String,
    pub crew_tag: String,
    pub avatar: u16,
    pub lifetime_secs: u64,
}

impl Seat {
    /// A seat with the usual defaults: 16 players, no crew, 30 minutes.
    pub fn new(role: HubRole, lobby: LobbyType, session: u64, peer: u16, account: u64, name: &str) -> Seat {
        Seat {
            role,
            lobby,
            mods_allowed: false,
            max_players: 16,
            session,
            peer,
            account,
            name: name.to_owned(),
            crew_tag: String::new(),
            avatar: 0,
            lifetime_secs: DEFAULT_LIFETIME_SECS,
        }
    }
}

/// The issuing side's keys.
#[derive(Clone)]
pub struct Issuer {
    pub key_id: u8,
    pub signing: SigningKey,
    pub netcode_master: [u8; 32],
    /// The hub's address as games reach it, `host:port`.
    pub hub: String,
}

/// The hub's side of the keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubKeys {
    pub key_id: u8,
    pub public: VerifyingKey,
    pub netcode_master: [u8; 32],
}

impl Issuer {
    /// New random keys.
    pub fn generate(key_id: u8, hub: &str) -> Issuer {
        Issuer { key_id, signing: SigningKey::from_bytes(&crate::random32()), netcode_master: crate::random32(), hub: hub.to_owned() }
    }

    /// What the hub needs.
    pub fn hub_keys(&self) -> HubKeys {
        HubKeys { key_id: self.key_id, public: self.signing.verifying_key(), netcode_master: self.netcode_master }
    }

    /// The signed ticket alone (tests use it to forge variants).
    pub fn ticket(&self, seat: &Seat, now: u64) -> Ticket {
        Ticket {
            role: seat.role,
            key_id: self.key_id,
            lobby: seat.lobby,
            mods_allowed: seat.mods_allowed && seat.lobby != LobbyType::Public,
            max_players: seat.max_players,
            session: seat.session,
            account: seat.account,
            peer: seat.peer,
            nonce: crate::random16(),
            expires: now + seat.lifetime_secs,
        }
    }

    /// A whole bundle for a seat at `now` (unix seconds).
    pub fn bundle(&self, seat: &Seat, now: u64) -> Result<Bundle, String> {
        if seat.max_players == 0 || usize::from(seat.max_players) > crate::MAX_HUB_PLAYERS || seat.peer >= u16::from(seat.max_players) {
            return Err(format!("seat {} does not fit a session of {} players", seat.peer, seat.max_players));
        }
        let ticket = self.ticket(seat, now);
        let identity = HubIdentity {
            account: seat.account,
            session: seat.session,
            lobby: seat.lobby,
            role: seat.role,
            avatar: seat.avatar,
            name: seat.name.clone(),
            crew_tag: seat.crew_tag.clone(),
        };
        if HubIdentity::from_user_data(&identity.to_user_data()).as_ref() != Some(&identity) {
            return Err("the name must be 1 to 24 characters and the crew tag 0 to 4 letters or digits".to_owned());
        }
        let key = session_netcode_key(&self.netcode_master, seat.session);
        let connect_token = palmline_net::hub::connect_token(
            &key,
            seat.peer,
            &identity,
            std::time::Duration::from_secs(now),
            seat.lifetime_secs,
        )?;
        Ok(Bundle {
            role: seat.role,
            lobby: seat.lobby,
            mods_allowed: ticket.mods_allowed,
            hub: self.hub.clone(),
            session: seat.session,
            peer: seat.peer,
            expires: ticket.expires,
            name: seat.name.clone(),
            crew_tag: seat.crew_tag.clone(),
            ticket: ticket.sign(&self.signing),
            connect_token,
        })
    }

    /// The issuer's key file.
    pub fn to_text(&self) -> String {
        format!(
            "# Palmline social: ticket issuer keys (development). Secret: never commit, never share.\nkey_id={}\nsigning={}\nnetcode_master={}\nhub={}\n",
            self.key_id,
            hex(self.signing.as_bytes()),
            hex(&self.netcode_master),
            self.hub
        )
    }

    pub fn from_text(text: &str) -> Result<Issuer, String> {
        let get = |name: &str| field(text, name).ok_or_else(|| format!("the issuer key file has no {name}"));
        Ok(Issuer {
            key_id: get("key_id")?.parse().map_err(|_| "key_id is no number".to_owned())?,
            signing: SigningKey::from_bytes(&unhex32(&get("signing")?)?),
            netcode_master: unhex32(&get("netcode_master")?)?,
            hub: get("hub")?,
        })
    }
}

impl HubKeys {
    /// The hub's key file.
    pub fn to_text(&self) -> String {
        format!(
            "# Palmline social: hub keys (development). Secret (the netcode master): never commit, never share.\nkey_id={}\npublic={}\nnetcode_master={}\n",
            self.key_id,
            hex(self.public.as_bytes()),
            hex(&self.netcode_master)
        )
    }

    pub fn from_text(text: &str) -> Result<HubKeys, String> {
        let get = |name: &str| field(text, name).ok_or_else(|| format!("the hub key file has no {name}"));
        Ok(HubKeys {
            key_id: get("key_id")?.parse().map_err(|_| "key_id is no number".to_owned())?,
            public: VerifyingKey::from_bytes(&unhex32(&get("public")?)?).map_err(|_| "the public key is not valid".to_owned())?,
            netcode_master: unhex32(&get("netcode_master")?)?,
        })
    }
}

/// The two key files in `dir`: `issuer.secret` and `hub.secret`.
pub const ISSUER_FILE: &str = "issuer.secret";
pub const HUB_FILE: &str = "hub.secret";

/// Makes new development keys in `dir` (refuses to overwrite).
pub fn write_dev_keys(dir: &Path, hub: &str) -> Result<Issuer, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let (issuer_path, hub_path) = (dir.join(ISSUER_FILE), dir.join(HUB_FILE));
    if issuer_path.exists() || hub_path.exists() {
        return Err(format!("{} already holds keys; delete them first to make new ones", dir.display()));
    }
    let issuer = Issuer::generate(1, hub);
    std::fs::write(&issuer_path, issuer.to_text()).map_err(|e| format!("{}: {e}", issuer_path.display()))?;
    std::fs::write(&hub_path, issuer.hub_keys().to_text()).map_err(|e| format!("{}: {e}", hub_path.display()))?;
    Ok(issuer)
}

pub fn read_issuer(dir: &Path) -> Result<Issuer, String> {
    let p = dir.join(ISSUER_FILE);
    Issuer::from_text(&std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?)
}

pub fn read_hub_keys(dir: &Path) -> Result<HubKeys, String> {
    let p = dir.join(HUB_FILE);
    HubKeys::from_text(&std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?)
}

fn field(text: &str, name: &str) -> Option<String> {
    text.lines().filter(|l| !l.trim_start().starts_with('#')).find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == name).then(|| v.trim().to_owned())
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex32(text: &str) -> Result<[u8; 32], String> {
    let t = text.trim();
    if t.len() != 64 || !t.is_ascii() {
        return Err("a key must be 64 hex digits".to_owned());
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).map_err(|_| "a key must be 64 hex digits".to_owned())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unix_now;

    #[test]
    fn a_minted_bundle_carries_a_verifiable_ticket_and_token() {
        let issuer = Issuer::generate(1, "127.0.0.1:27660");
        let seat = Seat { crew_tag: "PLM".into(), ..Seat::new(HubRole::Lead, LobbyType::Private, 9, 0, 77, "Möwe") };
        let now = unix_now();
        let b = issuer.bundle(&seat, now).unwrap();
        let keys = issuer.hub_keys();
        let t = Ticket::verify(&b.ticket, |id| (id == keys.key_id).then_some(keys.public), now).unwrap();
        assert_eq!((t.session, t.peer, t.account, t.lobby, t.role), (9, 0, 77, LobbyType::Private, HubRole::Lead));
        let round = Bundle::from_text(&b.to_text(), now).unwrap();
        assert_eq!(round, b);
        assert_eq!(round.token().unwrap().client_id, 0);
    }

    #[test]
    fn key_files_round_trip() {
        let issuer = Issuer::generate(3, "hub.example:27660");
        let back = Issuer::from_text(&issuer.to_text()).unwrap();
        assert_eq!(back.signing.as_bytes(), issuer.signing.as_bytes());
        assert_eq!((back.key_id, back.netcode_master, back.hub.as_str()), (3, issuer.netcode_master, "hub.example:27660"));
        assert_eq!(HubKeys::from_text(&issuer.hub_keys().to_text()).unwrap(), issuer.hub_keys());
        assert!(HubKeys::from_text("key_id=1\npublic=00\n").is_err());
    }

    #[test]
    fn a_bad_name_or_seat_is_refused() {
        let issuer = Issuer::generate(1, "127.0.0.1:27660");
        let now = unix_now();
        assert!(issuer.bundle(&Seat::new(HubRole::Member, LobbyType::Public, 1, 1, 1, ""), now).is_err());
        assert!(issuer.bundle(&Seat { max_players: 4, ..Seat::new(HubRole::Member, LobbyType::Public, 1, 4, 1, "A") }, now).is_err());
        let bad_tag = Seat { crew_tag: "TOOLONG".into(), ..Seat::new(HubRole::Member, LobbyType::Public, 1, 1, 1, "A") };
        assert!(issuer.bundle(&bad_tag, now).is_err());
    }
}
