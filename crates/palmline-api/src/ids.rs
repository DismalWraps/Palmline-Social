// SPDX-License-Identifier: GPL-3.0-or-later
//! Public ids and random values.
//!
//! - An account's public id is a random 40-bit number shown in Crockford
//!   base32 as `P-XXXX-XXXX`. The same number is the account in hub
//!   tickets and in the identity other players see; the database's own
//!   row ids are never shown.
//! - Session ids are random 63-bit numbers (they double as the secret a
//!   private session is joined by until invites exist, phase 3).

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Random bytes from the operating system.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        let r = palmline_social_proto::random32();
        let n = (N - i).min(32);
        out[i..i + n].copy_from_slice(&r[..n]);
        i += n;
    }
    out
}

pub fn random_u64() -> u64 {
    u64::from_le_bytes(random::<8>())
}

/// A new public account number (1 ..= 2^40 - 1).
pub fn new_public_id() -> i64 {
    loop {
        let v = random_u64() & ((1 << 40) - 1);
        if v != 0 {
            return v as i64;
        }
    }
}

/// A new session id (1 ..= 2^63 - 1).
pub fn new_session_id() -> i64 {
    loop {
        let v = (random_u64() >> 1) as i64;
        if v != 0 {
            return v;
        }
    }
}

/// Crockford base32 of the low `chars * 5` bits, most significant first.
pub fn crockford(value: u64, chars: usize) -> String {
    (0..chars).rev().map(|i| char::from(CROCKFORD[((value >> (i * 5)) & 31) as usize])).collect()
}

/// Reads Crockford base32 leniently: case, `O`→0, `I`/`L`→1, dashes and spaces ignored.
pub fn uncrockford(text: &str) -> Option<(u64, usize)> {
    let mut v: u64 = 0;
    let mut n = 0;
    for c in text.chars() {
        let c = c.to_ascii_uppercase();
        let d = match c {
            '-' | ' ' => continue,
            'O' => 0,
            'I' | 'L' => 1,
            _ => CROCKFORD.iter().position(|x| char::from(*x) == c)? as u64,
        };
        if n >= 12 {
            return None;
        }
        v = (v << 5) | d;
        n += 1;
    }
    Some((v, n))
}

/// `P-XXXX-XXXX`
pub fn public_id_text(id: i64) -> String {
    let s = crockford(id as u64, 8);
    format!("P-{}-{}", &s[..4], &s[4..])
}

/// Reads `P-XXXX-XXXX` (the `P-` may be left out).
pub fn parse_public_id(text: &str) -> Option<i64> {
    let t = text.trim();
    let t = t.strip_prefix("P-").or_else(|| t.strip_prefix("p-")).unwrap_or(t);
    match uncrockford(t)? {
        (v, 8) if v != 0 => Some(v as i64),
        _ => None,
    }
}

/// A one-time recovery code: 12 Crockford characters (60 bits), `XXXX-XXXX-XXXX`.
pub fn new_recovery_code() -> String {
    let v = random_u64() & ((1 << 60) - 1);
    let s = crockford(v, 12);
    format!("{}-{}-{}", &s[..4], &s[4..8], &s[8..])
}

/// The canonical form of a typed recovery code, or `None`.
pub fn normalize_recovery_code(text: &str) -> Option<String> {
    match uncrockford(text)? {
        (v, 12) => {
            let s = crockford(v, 12);
            Some(format!("{}-{}-{}", &s[..4], &s[4..8], &s[8..]))
        }
        _ => None,
    }
}

/// The code a player compares between launcher and browser: `K7Q-2MX`.
pub fn new_confirm_code() -> String {
    let s = crockford(random_u64(), 6);
    format!("{}-{}", &s[..3], &s[3..])
}

/// A random secret as base64url (32 bytes).
pub fn new_secret() -> String {
    palmline_social_proto::base64url(&random::<32>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_ids_round_trip_and_read_leniently() {
        for _ in 0..200 {
            let id = new_public_id();
            let t = public_id_text(id);
            assert_eq!(t.len(), 11);
            assert_eq!(parse_public_id(&t), Some(id));
            assert_eq!(parse_public_id(&t.to_lowercase()), Some(id));
        }
        assert_eq!(parse_public_id("P-0000-0000"), None);
        assert_eq!(parse_public_id("P-7KX2-9QM"), None);
        assert_eq!(parse_public_id("P-OOOO-OOO1"), Some(1));
        assert_eq!(parse_public_id("P-7KX2-9QMU"), None, "U is no Crockford digit");
    }

    #[test]
    fn recovery_codes_normalize() {
        let c = new_recovery_code();
        assert_eq!(c.len(), 14);
        assert_eq!(normalize_recovery_code(&c.to_lowercase().replace('-', " ")).as_deref(), Some(c.as_str()));
        assert_eq!(normalize_recovery_code("1234"), None);
        assert_eq!(normalize_recovery_code("OOOO-IIII-LLLL").as_deref(), Some("0000-1111-1111"));
    }

    #[test]
    fn session_ids_are_positive() {
        for _ in 0..1000 {
            assert!(new_session_id() > 0);
        }
    }
}
