// SPDX-License-Identifier: GPL-3.0-or-later
//! The hub ticket: one seat in one session, signed with Ed25519.
//!
//! ```text
//! version  u8   = 1
//! role     u8   1 = lead (opens the session), 2 = member
//! key_id   u8   which signing key (rotation)
//! lobby    u8   1 public, 2 crew, 3 friends, 4 private
//! flags    u8   bit 0: mods allowed
//! max      u8   the session's most players (the lead's ticket sets it)
//! session  u64
//! account  u64  the account; the hub only reports it back
//! peer     u16  the seat, 0 to max - 1
//! nonce    [16] single use: the hub remembers it until it expires
//! expires  u64  unix seconds
//! sig      [64] Ed25519 over the 48 bytes before
//! ```
//!
//! 112 bytes. The lobby type is in the signed part: the hub, and later the
//! API, can rely on it to keep private, friends and crew lobbies out of
//! anything global.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::{BindError, HubRole, LobbyType};

pub const TICKET_VERSION: u8 = 1;
/// The signed part.
pub const TICKET_BODY_BYTES: usize = 48;
/// The whole ticket.
pub const TICKET_BYTES: usize = TICKET_BODY_BYTES + 64;
/// The longest a ticket may be valid for (a later expiry is refused).
pub const MAX_TICKET_LIFETIME_SECS: u64 = 2 * 3600;

/// A ticket's fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ticket {
    pub role: HubRole,
    pub key_id: u8,
    pub lobby: LobbyType,
    pub mods_allowed: bool,
    pub max_players: u8,
    pub session: u64,
    pub account: u64,
    pub peer: u16,
    pub nonce: [u8; 16],
    pub expires: u64,
}

/// Why a ticket is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TicketError {
    Malformed,
    Version,
    UnknownKey,
    BadSignature,
    Expired,
    /// Valid for longer than [`MAX_TICKET_LIFETIME_SECS`].
    TooLong,
}

impl TicketError {
    /// The hub's answer for it.
    pub fn bind_error(self) -> BindError {
        match self {
            TicketError::Malformed => BindError::Malformed,
            TicketError::Version => BindError::Version,
            TicketError::UnknownKey | TicketError::BadSignature | TicketError::TooLong => BindError::BadSignature,
            TicketError::Expired => BindError::Expired,
        }
    }
}

impl std::fmt::Display for TicketError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TicketError::Malformed => "malformed ticket",
            TicketError::Version => "ticket of another version",
            TicketError::UnknownKey => "ticket signed with an unknown key",
            TicketError::BadSignature => "ticket signature does not match",
            TicketError::Expired => "ticket expired",
            TicketError::TooLong => "ticket valid for too long",
        })
    }
}

impl std::error::Error for TicketError {}

impl Ticket {
    /// The signed bytes.
    pub fn body(&self) -> [u8; TICKET_BODY_BYTES] {
        let mut b = [0u8; TICKET_BODY_BYTES];
        b[0] = TICKET_VERSION;
        b[1] = self.role.code();
        b[2] = self.key_id;
        b[3] = self.lobby.code();
        b[4] = u8::from(self.mods_allowed);
        b[5] = self.max_players;
        b[6..14].copy_from_slice(&self.session.to_le_bytes());
        b[14..22].copy_from_slice(&self.account.to_le_bytes());
        b[22..24].copy_from_slice(&self.peer.to_le_bytes());
        b[24..40].copy_from_slice(&self.nonce);
        b[40..48].copy_from_slice(&self.expires.to_le_bytes());
        b
    }

    /// The signed ticket.
    pub fn sign(&self, key: &SigningKey) -> Vec<u8> {
        let body = self.body();
        let sig = key.sign(&body);
        let mut out = Vec::with_capacity(TICKET_BYTES);
        out.extend_from_slice(&body);
        out.extend_from_slice(&sig.to_bytes());
        out
    }

    /// Reads a ticket's fields without checking the signature.
    pub fn parse(bytes: &[u8]) -> Result<(Ticket, [u8; 64]), TicketError> {
        if bytes.len() != TICKET_BYTES {
            return Err(TicketError::Malformed);
        }
        if bytes[0] != TICKET_VERSION {
            return Err(TicketError::Version);
        }
        let u64_at = |i: usize| u64::from_le_bytes(bytes[i..i + 8].try_into().expect("8 bytes"));
        let role = HubRole::from_code(bytes[1]).ok_or(TicketError::Malformed)?;
        let lobby = LobbyType::from_code(bytes[3]).ok_or(TicketError::Malformed)?;
        let mods_allowed = match bytes[4] {
            0 => false,
            1 => true,
            _ => return Err(TicketError::Malformed),
        };
        let max_players = bytes[5];
        let peer = u16::from_le_bytes([bytes[22], bytes[23]]);
        if max_players == 0 || usize::from(max_players) > crate::MAX_HUB_PLAYERS || peer >= u16::from(max_players) {
            return Err(TicketError::Malformed);
        }
        // Public lobbies never allow mods (only allowlisted ones, later).
        if lobby == LobbyType::Public && mods_allowed {
            return Err(TicketError::Malformed);
        }
        let ticket = Ticket {
            role,
            key_id: bytes[2],
            lobby,
            mods_allowed,
            max_players,
            session: u64_at(6),
            account: u64_at(14),
            peer,
            nonce: bytes[24..40].try_into().expect("16 bytes"),
            expires: u64_at(40),
        };
        Ok((ticket, bytes[TICKET_BODY_BYTES..].try_into().expect("64 bytes")))
    }

    /// Reads and checks a ticket: format, key, signature, expiry against
    /// `now` (unix seconds). `key` gives the public key of a key id.
    pub fn verify(bytes: &[u8], key: impl Fn(u8) -> Option<VerifyingKey>, now: u64) -> Result<Ticket, TicketError> {
        let (ticket, sig) = Ticket::parse(bytes)?;
        let public = key(ticket.key_id).ok_or(TicketError::UnknownKey)?;
        public
            .verify(&bytes[..TICKET_BODY_BYTES], &Signature::from_bytes(&sig))
            .map_err(|_| TicketError::BadSignature)?;
        if ticket.expires <= now {
            return Err(TicketError::Expired);
        }
        if ticket.expires > now + MAX_TICKET_LIFETIME_SECS {
            return Err(TicketError::TooLong);
        }
        Ok(ticket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn ticket() -> Ticket {
        Ticket {
            role: HubRole::Member,
            key_id: 1,
            lobby: LobbyType::Friends,
            mods_allowed: true,
            max_players: 16,
            session: 0xABCD,
            account: 42,
            peer: 5,
            nonce: [9; 16],
            expires: 1_000_000,
        }
    }

    fn keys(id: u8) -> Option<VerifyingKey> {
        (id == 1).then(|| key().verifying_key())
    }

    #[test]
    fn a_signed_ticket_verifies_and_round_trips() {
        let bytes = ticket().sign(&key());
        assert_eq!(bytes.len(), TICKET_BYTES);
        assert_eq!(Ticket::verify(&bytes, keys, 999_000), Ok(ticket()));
    }

    #[test]
    fn every_flipped_bit_is_refused() {
        let bytes = ticket().sign(&key());
        for i in 0..bytes.len() * 8 {
            let mut b = bytes.clone();
            b[i / 8] ^= 1 << (i % 8);
            assert!(Ticket::verify(&b, keys, 999_000).is_err(), "bit {i}");
        }
    }

    #[test]
    fn expiry_and_lifetime_are_checked() {
        let bytes = ticket().sign(&key());
        assert_eq!(Ticket::verify(&bytes, keys, 1_000_000), Err(TicketError::Expired));
        assert_eq!(Ticket::verify(&bytes, keys, 1_000_000 - MAX_TICKET_LIFETIME_SECS - 1), Err(TicketError::TooLong));
    }

    #[test]
    fn another_key_is_refused() {
        let other = SigningKey::from_bytes(&[8; 32]);
        let bytes = ticket().sign(&other);
        assert_eq!(Ticket::verify(&bytes, keys, 999_000), Err(TicketError::BadSignature));
        let unknown = Ticket { key_id: 2, ..ticket() }.sign(&key());
        assert_eq!(Ticket::verify(&unknown, keys, 999_000), Err(TicketError::UnknownKey));
    }

    #[test]
    fn public_tickets_never_allow_mods_and_seats_fit() {
        let modded_public = Ticket { lobby: LobbyType::Public, mods_allowed: true, ..ticket() }.sign(&key());
        assert_eq!(Ticket::verify(&modded_public, keys, 999_000), Err(TicketError::Malformed));
        let seat_out = Ticket { peer: 16, ..ticket() }.sign(&key());
        assert_eq!(Ticket::verify(&seat_out, keys, 999_000), Err(TicketError::Malformed));
        let too_many = Ticket { max_players: 17, ..ticket() }.sign(&key());
        assert_eq!(Ticket::verify(&too_many, keys, 999_000), Err(TicketError::Malformed));
    }

    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]
        #[test]
        fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = Ticket::verify(&bytes, keys, 999_000);
            let _ = Ticket::parse(&bytes);
        }

        #[test]
        fn any_valid_ticket_round_trips(
            lead in any::<bool>(), lobby in 1u8..=4, mods in any::<bool>(), max in 1u8..=16, peer_raw in any::<u16>(),
            session in any::<u64>(), account in any::<u64>(), nonce in any::<[u8; 16]>(), ahead in 1u64..MAX_TICKET_LIFETIME_SECS,
        ) {
            let lobby = LobbyType::from_code(lobby).unwrap();
            let t = Ticket {
                role: if lead { HubRole::Lead } else { HubRole::Member },
                key_id: 1,
                lobby,
                mods_allowed: mods && lobby != LobbyType::Public,
                max_players: max,
                session,
                account,
                peer: peer_raw % u16::from(max),
                nonce,
                expires: 500_000 + ahead,
            };
            prop_assert_eq!(Ticket::verify(&t.sign(&key()), keys, 500_000), Ok(t));
        }
    }
}
