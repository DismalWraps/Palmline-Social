// SPDX-License-Identifier: GPL-3.0-or-later
//! Tokens.
//!
//! - **Access token** (15 minutes), a compact format of our own, checked
//!   without the database: `pa1.<payload>.<mac>`, both base64url. The
//!   payload is version (1 byte), account row id, device id and expiry
//!   (i64 LE each); the MAC is HMAC-SHA256 over `pa1.<payload>` with the
//!   server's key. No JWT library (they pull in `ring`).
//! - **Refresh token** (30 days, rotating): `pr1.<32 random bytes>`. Only
//!   its SHA-256 is stored; a used one is replaced, and presenting a
//!   replaced one again revokes the whole device (theft detection).

use hmac::{Hmac, KeyInit, Mac};
use palmline_social_proto::{base64url, from_base64url};
use sha2::{Digest, Sha256};

pub const ACCESS_SECS: i64 = 15 * 60;
pub const REFRESH_SECS: i64 = 30 * 24 * 3600;

const ACCESS_PREFIX: &str = "pa1.";
const REFRESH_PREFIX: &str = "pr1.";

/// What an access token says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessClaims {
    pub account: i64,
    pub device: i64,
    pub expires: i64,
}

fn mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// HMAC-SHA256 (also used for the password pepper and the PoW challenges).
pub fn hmac256(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    mac(key, data)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Compares in constant time.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn issue_access(key: &[u8; 32], account: i64, device: i64, now: i64) -> String {
    let mut p = Vec::with_capacity(25);
    p.push(1u8);
    p.extend_from_slice(&account.to_le_bytes());
    p.extend_from_slice(&device.to_le_bytes());
    p.extend_from_slice(&(now + ACCESS_SECS).to_le_bytes());
    let head = format!("{ACCESS_PREFIX}{}", base64url(&p));
    let m = mac(key, head.as_bytes());
    format!("{head}.{}", base64url(&m))
}

pub fn verify_access(key: &[u8; 32], token: &str, now: i64) -> Option<AccessClaims> {
    if token.len() > 200 {
        return None;
    }
    let (head, sig) = token.rsplit_once('.')?;
    let payload = head.strip_prefix(ACCESS_PREFIX)?;
    let sig = from_base64url(sig)?;
    if !same(&sig, &mac(key, head.as_bytes())) {
        return None;
    }
    let p = from_base64url(payload)?;
    if p.len() != 25 || p[0] != 1 {
        return None;
    }
    let num = |i: usize| i64::from_le_bytes(p[i..i + 8].try_into().expect("8 bytes"));
    let claims = AccessClaims { account: num(1), device: num(9), expires: num(17) };
    (claims.expires > now).then_some(claims)
}

/// A new refresh token and the hash to store.
pub fn new_refresh() -> (String, [u8; 32]) {
    let t = format!("{REFRESH_PREFIX}{}", crate::ids::new_secret());
    let h = sha256(t.as_bytes());
    (t, h)
}

/// The stored hash of a presented refresh token, if it looks like one.
pub fn refresh_hash(token: &str) -> Option<[u8; 32]> {
    (token.starts_with(REFRESH_PREFIX) && token.len() < 100).then(|| sha256(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_tokens_verify_and_expire() {
        let key = [7u8; 32];
        let t = issue_access(&key, 42, 9, 1000);
        assert!(t.starts_with("pa1."));
        let c = verify_access(&key, &t, 1000).unwrap();
        assert_eq!((c.account, c.device, c.expires), (42, 9, 1000 + ACCESS_SECS));
        assert!(verify_access(&key, &t, 1000 + ACCESS_SECS).is_none(), "expired");
        assert!(verify_access(&[8u8; 32], &t, 1000).is_none(), "another key");
        // One character of the payload changed.
        let mut b = t.clone().into_bytes();
        b[6] = if b[6] == b'A' { b'B' } else { b'A' };
        assert!(verify_access(&key, &String::from_utf8(b).unwrap(), 1000).is_none());
        assert!(verify_access(&key, "pa1..", 0).is_none());
        assert!(verify_access(&key, "", 0).is_none());
    }

    #[test]
    fn refresh_tokens_hash() {
        let (t, h) = new_refresh();
        assert_eq!(refresh_hash(&t), Some(h));
        assert_eq!(refresh_hash("garbage"), None);
        assert_ne!(new_refresh().0, t);
    }
}
