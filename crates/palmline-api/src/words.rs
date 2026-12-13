// SPDX-License-Identifier: GPL-3.0-or-later
//! A small word filter for chat, names and other player text.
//!
//! - The list is **empty by default**. `BLOCKED_WORDS_FILE` names a file
//!   with one word per line (`#` starts a comment); the repository ships a
//!   short starter list in `config/blocked-words.starter.txt` that the
//!   operator may use or extend.
//! - Words are compared on their skeleton (see [`crate::names::skeleton`]):
//!   case, accents, look-alike digits and separators do not help.
//! - In **chat** a blocked word is masked (`****`) where it stands as a
//!   word of its own, so longer harmless words that contain it are left
//!   alone. In **names** (players, crews, tags, sessions) a name whose
//!   skeleton contains a blocked word of 4 or more letters, or is one, is
//!   refused.
//! - Reports and moderation remain the main tool; the filter only takes
//!   the obvious cases.

use crate::error::ApiError;
use crate::names::skeleton;

#[derive(Debug, Clone, Default)]
pub struct WordFilter {
    /// Skeletons of the blocked words.
    words: Vec<String>,
}

impl WordFilter {
    /// A filter from a list's text (one word per line, `#` comments).
    pub fn from_text(text: &str) -> WordFilter {
        let mut words: Vec<String> = text
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .filter(|l| !l.is_empty())
            .map(skeleton)
            .filter(|w| w.len() >= 2)
            .collect();
        words.sort();
        words.dedup();
        WordFilter { words }
    }

    /// The filter named by `BLOCKED_WORDS_FILE`, or an empty one.
    pub fn from_file(path: Option<&str>) -> Result<WordFilter, String> {
        match path {
            None => Ok(WordFilter::default()),
            Some(p) => std::fs::read_to_string(p).map(|t| WordFilter::from_text(&t)).map_err(|e| format!("BLOCKED_WORDS_FILE {p}: {e}")),
        }
    }

    pub fn len(&self) -> usize {
        self.words.len()
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Chat: each word that is a blocked word is replaced by asterisks.
    pub fn mask(&self, text: &str) -> String {
        if self.words.is_empty() {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut word = String::new();
        let flush = |word: &mut String, out: &mut String| {
            if !word.is_empty() {
                if self.words.binary_search(&skeleton(word)).is_ok() {
                    out.extend(std::iter::repeat_n('*', word.chars().count()));
                } else {
                    out.push_str(word);
                }
                word.clear();
            }
        };
        for c in text.chars() {
            if c.is_alphanumeric() {
                word.push(c);
            } else {
                flush(&mut word, &mut out);
                out.push(c);
            }
        }
        flush(&mut word, &mut out);
        out
    }

    /// Whether a name is refused.
    pub fn bad_name(&self, name: &str) -> bool {
        if self.words.is_empty() {
            return false;
        }
        let whole = skeleton(name);
        name.split(|c: char| !c.is_alphanumeric()).any(|w| !w.is_empty() && self.words.binary_search(&skeleton(w)).is_ok())
            || self.words.iter().any(|w| w.len() >= 4 && whole.contains(w.as_str()))
    }

    /// Refuses a name with a blocked word.
    pub fn check_name(&self, name: &str) -> Result<(), ApiError> {
        if self.bad_name(name) {
            return Err(ApiError::bad("name_not_allowed", "this name is not allowed"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_by_default() {
        let f = WordFilter::default();
        assert_eq!(f.mask("anything goes"), "anything goes");
        assert!(!f.bad_name("Anything"));
    }

    #[test]
    fn masks_whole_words_and_sees_through_look_alikes() {
        let f = WordFilter::from_text("# test list\nbadword\nfoo\n");
        assert_eq!(f.len(), 2);
        assert_eq!(f.mask("a BADWORD here, b4dw0rd too"), "a ******* here, ******* too");
        assert_eq!(f.mask("food is fine, foo is not"), "food is fine, *** is not");
        assert!(f.bad_name("xxBadWordxx"), "long words are refused inside names");
        assert!(f.bad_name("Foo-Club"), "short ones as a word of their own");
        assert!(!f.bad_name("Foodies"), "short ones not inside longer words");
    }

    #[test]
    fn the_starter_list_loads() {
        let f = WordFilter::from_text(include_str!("../../../config/blocked-words.starter.txt"));
        assert!(f.len() >= 10, "{}", f.len());
        assert!(!f.bad_name("Night Riders") && !f.bad_name("Palmline"));
    }
}
