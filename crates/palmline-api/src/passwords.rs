// SPDX-License-Identifier: GPL-3.0-or-later
//! Password and recovery-code hashing.
//!
//! - Passwords: HMAC-SHA256 with the server's pepper first, then argon2id
//!   (m = 64 MiB, t = 3, p = 1, 16-byte salt, 32-byte tag) as a PHC string.
//!   Parameters live in each hash, so they can be raised later: a login
//!   with an older hash rehashes it.
//! - Recovery codes: the same with m = 19 MiB, t = 2 (rarely checked).
//! - At most four hashes run at once (a semaphore), on blocking threads,
//!   so a login flood cannot eat the memory.
//! - Rules for new passwords: 10–128 characters, not one of the common
//!   passwords in `common-passwords.txt`, not the login ID or name, not one
//!   character repeated.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use tokio::sync::Semaphore;

use crate::config::HashCost;
use crate::error::ApiError;
use crate::tokens::hmac256;

/// What a hash is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Password,
    RecoveryCode,
}

/// The hashing service.
#[derive(Clone)]
pub struct Hasher {
    pepper: [u8; 32],
    cost: HashCost,
    gate: Arc<Semaphore>,
}

fn params(kind: Kind, cost: HashCost) -> Params {
    let (m, t) = match (kind, cost) {
        (Kind::Password, HashCost::Standard) => (64 * 1024, 3),
        (Kind::RecoveryCode, HashCost::Standard) => (19 * 1024, 2),
        (_, HashCost::Low) => (256, 1),
    };
    Params::new(m, t, 1, Some(32)).expect("valid argon2 parameters")
}

fn argon(kind: Kind, cost: HashCost) -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params(kind, cost))
}

/// A hash for comparing against when the login ID does not exist, so
/// both cases take the same time.
static DUMMY: LazyLock<std::sync::Mutex<Option<(HashCost, String)>>> = LazyLock::new(|| std::sync::Mutex::new(None));

impl Hasher {
    pub fn new(pepper: [u8; 32], cost: HashCost) -> Hasher {
        Hasher { pepper, cost, gate: Arc::new(Semaphore::new(4)) }
    }

    fn peppered(&self, secret: &str) -> [u8; 32] {
        hmac256(&self.pepper, secret.as_bytes())
    }

    /// A new PHC string.
    pub async fn hash(&self, kind: Kind, secret: &str) -> Result<String, ApiError> {
        let _permit = self.gate.acquire().await.map_err(ApiError::internal)?;
        let input = self.peppered(secret);
        let cost = self.cost;
        tokio::task::spawn_blocking(move || {
            let salt = crate::ids::random::<16>();
            argon(kind, cost).hash_password_with_salt(&input, &salt).map(|h| h.to_string()).map_err(ApiError::internal)
        })
        .await
        .map_err(ApiError::internal)?
    }

    /// Whether `secret` matches `phc`, and whether the hash should be
    /// renewed (its parameters are older than today's).
    pub async fn verify(&self, kind: Kind, secret: &str, phc: &str) -> Result<(bool, bool), ApiError> {
        let _permit = self.gate.acquire().await.map_err(ApiError::internal)?;
        let input = self.peppered(secret);
        let (phc, cost) = (phc.to_owned(), self.cost);
        tokio::task::spawn_blocking(move || {
            let Ok(parsed) = PasswordHash::new(&phc) else { return Ok((false, false)) };
            let ok = argon(kind, cost).verify_password(&input, &parsed).is_ok();
            let want = params(kind, cost);
            let stale = Params::try_from(&parsed).map_or(true, |p| p.m_cost() != want.m_cost() || p.t_cost() != want.t_cost() || p.p_cost() != want.p_cost());
            Ok((ok, ok && stale))
        })
        .await
        .map_err(ApiError::internal)?
    }

    /// Spends the time of a password check without an account behind it.
    pub async fn verify_nothing(&self, secret: &str) -> Result<(), ApiError> {
        let cached = DUMMY.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone().filter(|(c, _)| *c == self.cost);
        let phc = match cached {
            Some((_, h)) => h,
            None => {
                let h = self.hash(Kind::Password, "palmline dummy password").await?;
                *DUMMY.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((self.cost, h.clone()));
                h
            }
        };
        self.verify(Kind::Password, secret, &phc).await.map(|_| ())
    }
}

static COMMON: LazyLock<HashSet<String>> =
    LazyLock::new(|| include_str!("common-passwords.txt").lines().map(|l| l.trim().to_lowercase()).filter(|l| !l.is_empty() && !l.starts_with('#')).collect());

/// Checks a new password against the rules.
pub fn check_new_password(password: &str, login_key: Option<&str>, name: Option<&str>) -> Result<(), ApiError> {
    let n = password.chars().count();
    if n < 10 {
        return Err(ApiError::bad("weak_password", "the password must be at least 10 characters long"));
    }
    if n > 128 {
        return Err(ApiError::bad("weak_password", "the password must be at most 128 characters long"));
    }
    let lower = password.to_lowercase();
    if COMMON.contains(&lower) {
        return Err(ApiError::bad("weak_password", "this password is one of the most common ones; choose another"));
    }
    let first = lower.chars().next().unwrap_or(' ');
    if lower.chars().all(|c| c == first) {
        return Err(ApiError::bad("weak_password", "the password must not be one character repeated"));
    }
    for part in [login_key, name.map(|n| n.to_lowercase()).as_deref()].into_iter().flatten() {
        if part.chars().count() >= 4 && lower.contains(part) {
            return Err(ApiError::bad("weak_password", "the password must not contain the login ID or the name"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_verify_and_report_old_parameters() {
        let h = Hasher::new([3u8; 32], HashCost::Low);
        let phc = h.hash(Kind::Password, "correct horse battery").await.unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert_eq!(h.verify(Kind::Password, "correct horse battery", &phc).await.unwrap(), (true, false));
        assert_eq!(h.verify(Kind::Password, "wrong horse battery", &phc).await.unwrap(), (false, false));
        // Another pepper: no match.
        let other = Hasher::new([4u8; 32], HashCost::Low);
        assert!(!other.verify(Kind::Password, "correct horse battery", &phc).await.unwrap().0);
        // A hash with other parameters is renewed at the next login.
        let code = h.hash(Kind::RecoveryCode, "ABCD").await.unwrap();
        let strong = Hasher::new([3u8; 32], HashCost::Standard);
        assert_eq!(strong.verify(Kind::RecoveryCode, "ABCD", &code).await.unwrap(), (true, true));
        assert!(!h.verify(Kind::Password, "x", "not a hash").await.unwrap().0);
        h.verify_nothing("whatever").await.unwrap();
    }

    #[test]
    fn password_rules() {
        assert!(check_new_password("short", None, None).is_err());
        assert!(check_new_password("password123", None, None).is_err(), "common");
        assert!(check_new_password("aaaaaaaaaaaa", None, None).is_err());
        assert!(check_new_password("alice-is-great-7", Some("alice"), None).is_err());
        assert!(check_new_password("my-name-is-Möwe!", None, Some("Möwe")).is_err());
        assert!(check_new_password(&"x".repeat(129), None, None).is_err());
        assert!(check_new_password("Palm trees at 7 am", Some("alice"), Some("Möwe")).is_ok());
    }
}
