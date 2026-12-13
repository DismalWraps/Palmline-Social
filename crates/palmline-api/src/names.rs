// SPDX-License-Identifier: GPL-3.0-or-later
//! Login IDs and display names.
//!
//! - **Login ID:** 3–32 of `a-z 0-9 . _ -`, case-insensitive, never shown
//!   to anyone else.
//! - **Display name:** 3–16 characters (at most 24 bytes, so it fits the
//!   game's identity), Latin letters (accents allowed), digits and
//!   `_ - .`, starting with a letter or digit. Unique by its **skeleton**:
//!   NFKD, accents dropped, lower case, look-alikes folded (`0`→o, `1`/`i`→l,
//!   `5`→s, `rn`→m, `vv`→w, …), separators dropped. So `Adm1n`, `ADMIN`
//!   and `a.d.m.i.n` are the same name. Reserved names are refused.

use unicode_normalization::UnicodeNormalization;

use crate::error::ApiError;

/// The login ID's stored form, or why it is refused.
pub fn login_key(login_id: &str) -> Result<String, ApiError> {
    let k = login_id.trim().to_ascii_lowercase();
    let n = k.chars().count();
    if !(3..=32).contains(&n) || !k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')) {
        return Err(ApiError::bad("invalid_login_id", "the login ID must be 3 to 32 characters: letters a-z, digits, '.', '_' or '-'"));
    }
    Ok(k)
}

fn latin_letter(c: char) -> bool {
    c.is_alphabetic() && (c.is_ascii() || ('\u{C0}'..='\u{24F}').contains(&c))
}

/// A display name in its shown form (NFC, trimmed) and its skeleton.
pub fn display_name(name: &str) -> Result<(String, String), ApiError> {
    let n: String = name.trim().nfc().collect();
    let chars = n.chars().count();
    let first_ok = n.chars().next().is_some_and(|c| latin_letter(c) || c.is_ascii_digit());
    if !(3..=16).contains(&chars) || n.len() > 24 || !first_ok || !n.chars().all(|c| latin_letter(c) || c.is_ascii_digit() || matches!(c, '_' | '-' | '.')) {
        return Err(ApiError::bad(
            "invalid_name",
            "the name must be 3 to 16 characters: letters, digits, '_', '-' or '.', starting with a letter or digit",
        ));
    }
    let key = skeleton(&n);
    if key.len() < 2 {
        return Err(ApiError::bad("invalid_name", "the name needs at least two letters or digits"));
    }
    if reserved(&key) {
        return Err(ApiError::conflict("name_reserved", "this name is reserved"));
    }
    Ok((n, key))
}

/// The comparison form of a name (also used for search).
pub fn skeleton(name: &str) -> String {
    let mut s = String::with_capacity(name.len());
    for c in name.nfkd() {
        if ('\u{300}'..='\u{36F}').contains(&c) {
            continue;
        }
        match c {
            'ß' => s.push_str("ss"),
            'æ' | 'Æ' => s.push_str("ae"),
            'œ' | 'Œ' => s.push_str("oe"),
            'ø' | 'Ø' => s.push('o'),
            'đ' | 'Đ' | 'ð' | 'Ð' => s.push('d'),
            'ł' | 'Ł' | 'ı' => s.push('l'),
            'þ' | 'Þ' => s.push_str("th"),
            '_' | '-' | '.' | ' ' => {}
            c => {
                for l in c.to_lowercase() {
                    s.push(match l {
                        '0' => 'o',
                        '1' | 'i' => 'l',
                        '3' => 'e',
                        '4' => 'a',
                        '5' => 's',
                        '7' => 't',
                        '8' => 'b',
                        '9' => 'g',
                        other => other,
                    });
                }
            }
        }
    }
    // Pairs that look like one letter.
    s.replace("rn", "m").replace("vv", "w")
}

/// Names nobody may take (compared by skeleton).
const RESERVED: &[&str] = &[
    "admin", "administrator", "moderator", "support", "palmline", "rockstar", "discord", "system", "official", "staff", "server", "owner",
    "operator", "security", "helpdesk", "anonymous", "deleted", "victory",
];

/// Short words reserved only as the whole name.
const RESERVED_WHOLE: &[&str] = &["mod", "root", "gm", "dev", "team", "null", "none", "you", "me"];

/// Whether a skeleton holds a reserved name (also used for crew names).
pub fn display_name_reserved(key: &str) -> bool {
    reserved(key)
}

fn reserved(key: &str) -> bool {
    RESERVED.iter().any(|r| key.contains(&skeleton(r))) || RESERVED_WHOLE.iter().any(|r| key == skeleton(r))
}

/// The prefix a search may use: the skeleton, only if it is plain.
pub fn search_key(q: &str) -> Option<String> {
    let k = skeleton(q.trim());
    (k.chars().count() >= 3 && k.len() <= 64 && k.chars().all(|c| c.is_alphanumeric())).then_some(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_ids() {
        assert_eq!(login_key(" Alice.B ").unwrap(), "alice.b");
        assert!(login_key("ab").is_err());
        assert!(login_key("al ice").is_err());
        assert!(login_key("älice").is_err());
        assert!(login_key(&"a".repeat(33)).is_err());
    }

    #[test]
    fn names_and_their_skeletons() {
        let (n, k) = display_name("Möwe").unwrap();
        assert_eq!(n, "Möwe");
        assert_eq!(k, skeleton("Mowe"));
        assert_eq!(display_name("Möwe").unwrap().1, display_name("M\u{f6}we").unwrap().1);
        assert_eq!(skeleton("Paul_99"), skeleton("PAUL-99"));
        assert_eq!(skeleton("Wolf"), skeleton("VVolf"));
        assert_eq!(skeleton("Bill"), skeleton("B1ll"));
        assert_eq!(skeleton("Corn"), skeleton("Com"));
        assert_eq!(skeleton("Straße"), skeleton("Strasse"));
        assert!(display_name("ab").is_err());
        assert!(display_name("_lead").is_err());
        assert!(display_name("has space").is_err());
        assert!(display_name("Ωmega").is_err(), "Greek is out (look-alikes)");
        assert!(display_name("ÄÖÜäöüÄÖÜäöüÄÖ").is_err(), "more than 24 bytes");
        assert!(display_name("1234567890123456").is_ok());
        assert!(display_name("12345678901234567").is_err());
    }

    #[test]
    fn reserved_names_are_refused_in_any_spelling() {
        for n in ["Admin", "ADM1N", "a.d.m.i.n", "TheAdmin", "Palmline_Team", "Disc0rd", "mod", "Supp0rt"] {
            assert!(display_name(n).is_err(), "{n}");
        }
        assert!(display_name("Modest").is_ok(), "'mod' is reserved only as the whole name");
    }

    #[test]
    fn search_keys() {
        assert_eq!(search_key("Mö"), None);
        assert_eq!(search_key("Möw").as_deref(), Some(skeleton("Mow").as_str()));
        assert_eq!(search_key("a%b_c"), None);
    }
}
