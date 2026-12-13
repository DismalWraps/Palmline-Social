// SPDX-License-Identifier: GPL-3.0-or-later
//! The sign-up proof of work: a small cost (about a second on a PC at the
//! default 20 bits) against scripted mass sign-ups, without a third-party
//! captcha.
//!
//! - `GET /v1/auth/register/challenge` gives a challenge: 16 random bytes,
//!   the difficulty and an expiry, signed with a server key so the server
//!   keeps no list of handed-out challenges.
//! - The client looks for a `nonce` (a decimal number) such that
//!   SHA-256(`challenge` 0x00 `login_id` 0x00 `nonce`) starts with `bits`
//!   zero bits. The login ID is bound in, so one solution signs up once.
//! - Each challenge is accepted once (kept in memory until it expires).

use std::collections::HashMap;
use std::sync::Mutex;

use palmline_social_proto::{base64url, from_base64url};

use crate::tokens::{hmac256, same, sha256};

/// How long a challenge is valid.
pub const CHALLENGE_SECS: i64 = 10 * 60;

/// Hands out and checks challenges.
pub struct Pow {
    key: [u8; 32],
    pub bits: u8,
    used: Mutex<HashMap<String, i64>>,
}

impl Pow {
    pub fn new(server_key: &[u8; 32], bits: u8) -> Pow {
        Pow { key: hmac256(server_key, b"palmline register pow"), bits: bits.min(32), used: Mutex::new(HashMap::new()) }
    }

    /// A new challenge, valid until `now + CHALLENGE_SECS`.
    pub fn challenge(&self, now: i64) -> String {
        let mut body = Vec::with_capacity(25);
        body.extend_from_slice(&crate::ids::random::<16>());
        body.push(self.bits);
        body.extend_from_slice(&(now + CHALLENGE_SECS).to_le_bytes());
        let head = format!("pc1.{}", base64url(&body));
        let m = hmac256(&self.key, head.as_bytes());
        format!("{head}.{}", base64url(&m[..16]))
    }

    /// Checks a solution; uses the challenge up.
    pub fn check(&self, challenge: &str, login_key: &str, nonce: &str, now: i64) -> Result<(), &'static str> {
        let (head, sig) = challenge.rsplit_once('.').ok_or("malformed")?;
        let body = from_base64url(head.strip_prefix("pc1.").ok_or("malformed")?).ok_or("malformed")?;
        let sig = from_base64url(sig).ok_or("malformed")?;
        if !same(&sig, &hmac256(&self.key, head.as_bytes())[..16]) || body.len() != 25 {
            return Err("not ours");
        }
        let bits = body[16];
        let expires = i64::from_le_bytes(body[17..25].try_into().expect("8 bytes"));
        if expires <= now {
            return Err("expired");
        }
        if nonce.is_empty() || nonce.len() > 20 || !nonce.bytes().all(|b| b.is_ascii_digit()) {
            return Err("malformed");
        }
        if leading_zero_bits(&digest(challenge, login_key, nonce)) < u32::from(bits) {
            return Err("wrong");
        }
        let mut used = self.used.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        used.retain(|_, exp| *exp > now);
        if used.insert(challenge.to_owned(), expires).is_some() {
            return Err("used");
        }
        Ok(())
    }
}

fn digest(challenge: &str, login_key: &str, nonce: &str) -> [u8; 32] {
    let mut d = Vec::with_capacity(challenge.len() + login_key.len() + nonce.len() + 2);
    d.extend_from_slice(challenge.as_bytes());
    d.push(0);
    d.extend_from_slice(login_key.as_bytes());
    d.push(0);
    d.extend_from_slice(nonce.as_bytes());
    sha256(&d)
}

fn leading_zero_bits(h: &[u8; 32]) -> u32 {
    let mut n = 0;
    for b in h {
        if *b == 0 {
            n += 8;
        } else {
            return n + b.leading_zeros();
        }
    }
    n
}

/// The difficulty written into a challenge.
pub fn challenge_bits(challenge: &str) -> Option<u8> {
    let head = challenge.rsplit_once('.')?.0;
    let body = from_base64url(head.strip_prefix("pc1.")?)?;
    (body.len() == 25).then(|| body[16])
}

/// Solves a challenge (what a launcher does; tests use it too).
pub fn solve(challenge: &str, login_key: &str) -> Option<String> {
    let bits = u32::from(challenge_bits(challenge)?);
    (0u64..u64::MAX).map(|n| n.to_string()).find(|n| leading_zero_bits(&digest(challenge, login_key, n)) >= bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_solution_works_once_and_only_for_its_login() {
        let pow = Pow::new(&[1u8; 32], 8);
        let c = pow.challenge(1000);
        let n = solve(&c, "alice").unwrap();
        if leading_zero_bits(&digest(&c, "bob", &n)) < 8 {
            assert_eq!(pow.check(&c, "bob", &n, 1001), Err("wrong"), "another login ID needs its own work");
        }
        assert_eq!(pow.check(&c, "alice", &n, 1001), Ok(()));
        assert_eq!(pow.check(&c, "alice", &n, 1002), Err("used"));
    }

    #[test]
    fn foreign_and_expired_challenges_fail() {
        let pow = Pow::new(&[1u8; 32], 4);
        let other = Pow::new(&[2u8; 32], 4);
        let c = other.challenge(1000);
        let n = solve(&c, "a").unwrap();
        assert_eq!(pow.check(&c, "a", &n, 1001), Err("not ours"));
        let c = pow.challenge(1000);
        let n = solve(&c, "a").unwrap();
        assert_eq!(pow.check(&c, "a", &n, 1000 + CHALLENGE_SECS), Err("expired"));
        assert_eq!(pow.check(&c, "a", "12x", 1001), Err("malformed"));
        assert_eq!(pow.check("pc1.AAAA.BBBB", "a", "1", 1001), Err("not ours"));
    }
}
