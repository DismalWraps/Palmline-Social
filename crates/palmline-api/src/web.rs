// SPDX-License-Identifier: GPL-3.0-or-later
//! Web sessions: the website's account area signs in through the same
//! endpoints as the launcher, marked by the header `X-Palmline-Web: 1`.
//!
//! - **Refresh token as a cookie.** With the header, `login`, the Discord
//!   `poll` and `finish`, `register/confirm` and `recover` answer without
//!   `refresh_token` in the body; it comes as the cookie [`COOKIE`]
//!   (`HttpOnly; Secure; SameSite=Strict; Path=/v1/auth`), which no script
//!   can read. `POST /auth/refresh` with the header takes the token from
//!   that cookie only (the body is ignored) and rotates it the same way,
//!   theft detection included. `POST /auth/logout` with the header also
//!   ends the cookie's device and clears the cookie.
//! - **Access token in the page's memory.** A web session's access token is
//!   marked (version 2, under the MAC, see [`crate::tokens`]). Every
//!   state-changing call made with one (any method but `GET`, `HEAD` and
//!   `OPTIONS`) must carry the header as well, or it is refused with
//!   `web_header_needed`: another site cannot set it without a CORS
//!   preflight, which this API never grants.
//! - **The launcher is untouched.** Without the header every endpoint
//!   answers as before; a cookie sent without the header is ignored.

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use crate::error::{ApiError, ApiResult};
use crate::tokens::{REFRESH_SECS, issue_web_access, verify_access};
use crate::{AppState, now_unix};

/// The header that marks a call from the website.
pub const HEADER: &str = "x-palmline-web";
/// The refresh token's cookie.
pub const COOKIE: &str = "palmline_refresh";
/// The only path the cookie is sent to.
pub const COOKIE_PATH: &str = "/v1/auth";

/// Whether a request comes from the website (`X-Palmline-Web: 1`).
pub fn is_web(headers: &HeaderMap) -> bool {
    headers.get(HEADER).is_some_and(|v| v.as_bytes() == b"1")
}

/// The refresh token in the request's cookie, if any.
pub fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE)
        .map(|(_, v)| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn cookie(value: &str, max_age: i64) -> HeaderValue {
    HeaderValue::from_str(&format!("{COOKIE}={value}; Path={COOKIE_PATH}; Max-Age={max_age}; HttpOnly; Secure; SameSite=Strict"))
        .unwrap_or_else(|_| HeaderValue::from_static("palmline_refresh=; Path=/v1/auth; Max-Age=0; HttpOnly; Secure; SameSite=Strict"))
}

/// The header that removes the cookie.
pub fn clear_cookie() -> HeaderValue {
    cookie("", 0)
}

/// Adds the header that removes the cookie to an answer.
pub fn clearing(mut r: Response) -> Response {
    r.headers_mut().append(header::SET_COOKIE, clear_cookie());
    r
}

/// Answers a token-issuing call. For the launcher: the JSON as it is. For
/// the website: the refresh token moves into the cookie and the access
/// token is re-issued as a web one. An answer without tokens (e.g. a
/// Discord poll that is still waiting) passes unchanged.
pub fn deliver(s: &AppState, web: bool, mut tokens: Value) -> ApiResult<Response> {
    if !web {
        return Ok(Json(tokens).into_response());
    }
    let Some(Value::String(refresh)) = tokens.as_object_mut().and_then(|o| o.remove("refresh_token")) else {
        return Ok(Json(tokens).into_response());
    };
    let now = now_unix();
    let claims = tokens["access_token"]
        .as_str()
        .and_then(|t| verify_access(&s.config.access_key, t, now))
        .ok_or_else(|| ApiError::internal("a token answer without a valid access token"))?;
    tokens["access_token"] = Value::String(issue_web_access(&s.config.access_key, claims.account, claims.device, now));
    let mut r = Json(tokens).into_response();
    r.headers_mut().append(header::SET_COOKIE, cookie(&refresh, REFRESH_SECS));
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_and_the_cookie_are_read_exactly() {
        let mut h = HeaderMap::new();
        assert!(!is_web(&h));
        h.insert(HEADER, HeaderValue::from_static("true"));
        assert!(!is_web(&h), "only the value 1 counts");
        h.insert(HEADER, HeaderValue::from_static("1"));
        assert!(is_web(&h));
        h.append(header::COOKIE, HeaderValue::from_static("other=1; xpalmline_refresh=no"));
        assert_eq!(cookie_token(&h), None);
        h.append(header::COOKIE, HeaderValue::from_static("a=b;  palmline_refresh=pr1.abc_DEF-1 ; c=d"));
        assert_eq!(cookie_token(&h).as_deref(), Some("pr1.abc_DEF-1"));
    }

    #[test]
    fn the_cookie_is_locked_down() {
        let c = cookie("pr1.x", REFRESH_SECS);
        let c = c.to_str().unwrap();
        for part in ["palmline_refresh=pr1.x", "Path=/v1/auth", "HttpOnly", "Secure", "SameSite=Strict", "Max-Age=2592000"] {
            assert!(c.contains(part), "{c} lacks {part}");
        }
        assert!(clear_cookie().to_str().unwrap().contains("Max-Age=0"));
    }
}
