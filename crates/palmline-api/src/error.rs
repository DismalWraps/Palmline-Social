// SPDX-License-Identifier: GPL-3.0-or-later
//! The error model: every failure is `{ "error": "<code>", "message": "…" }`
//! with a stable code the launchers translate, and a fitting status.
//! Database and other internal errors are logged here and answered with
//! `internal` only, so nothing of the server's inside reaches a client.
//! A refusal that ends at a known time also carries `retry_at` (RFC 3339).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde_json::json;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub retry_after: Option<u64>,
    /// When the refused action becomes possible (sent as `retry_at`).
    pub retry_at: Option<DateTime<Utc>>,
}

pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError { status, code, message: message.into(), retry_after: None, retry_at: None }
    }

    pub fn bad(code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn unauthorized() -> ApiError {
        ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "sign in first (the access token is missing, invalid or expired)")
    }

    pub fn forbidden(code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::FORBIDDEN, code, message)
    }

    pub fn not_found(message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::NOT_FOUND, "not_found", message)
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::CONFLICT, code, message)
    }

    pub fn too_many(retry_after_secs: u64) -> ApiError {
        ApiError {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            message: format!("too many requests; try again in {retry_after_secs} s"),
            retry_after: Some(retry_after_secs.max(1)),
            retry_at: None,
        }
    }

    /// 429 until a known time: `retry_at` in the body, `Retry-After` in seconds.
    pub fn locked_until(code: &'static str, message: impl Into<String>, at: DateTime<Utc>) -> ApiError {
        let secs = (at - Utc::now()).num_seconds().max(1) as u64;
        ApiError { status: StatusCode::TOO_MANY_REQUESTS, code, message: message.into(), retry_after: Some(secs), retry_at: Some(at) }
    }

    pub fn internal(what: impl std::fmt::Display) -> ApiError {
        tracing::error!("internal error: {what}");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "something went wrong on the server")
    }

    pub fn unavailable(code: &'static str, message: impl Into<String>) -> ApiError {
        ApiError::new(StatusCode::SERVICE_UNAVAILABLE, code, message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.code, "message": self.message });
        if let Some(at) = self.retry_at {
            body["retry_at"] = json!(at);
        }
        let mut r = (self.status, Json(body)).into_response();
        if let Some(s) = self.retry_after
            && let Ok(v) = HeaderValue::from_str(&s.to_string())
        {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        r
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> ApiError {
        ApiError::internal(format!("database: {e}"))
    }
}

/// A JSON body whose rejection follows the error model.
pub struct Body<T>(pub T);

impl<S, T> FromRequest<S> for Body<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(v)) => Ok(Body(v)),
            Err(JsonRejection::JsonDataError(e)) => Err(ApiError::bad("bad_request", e.body_text())),
            Err(JsonRejection::BytesRejection(_)) => Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "the request is too large")),
            Err(e) => Err(ApiError::bad("bad_request", e.body_text())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lock_until_a_time_says_when() {
        let at = Utc::now() + chrono::Duration::hours(2);
        let e = ApiError::locked_until("crew_look_locked", "later", at);
        assert_eq!((e.status.as_u16(), e.code, e.retry_at), (429, "crew_look_locked", Some(at)));
        assert!(e.retry_after.is_some_and(|s| (7190..=7200).contains(&s)), "{:?}", e.retry_after);
        let r = e.into_response();
        assert!(r.headers().get(header::RETRY_AFTER).is_some());
        let past = ApiError::locked_until("crew_look_locked", "now", Utc::now() - chrono::Duration::hours(1));
        assert_eq!(past.retry_after, Some(1));
    }
}
