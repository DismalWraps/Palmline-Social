// SPDX-License-Identifier: GPL-3.0-or-later
//! Rate limits: token buckets in memory (one API process), keyed by client
//! address or by account, answered with 429 and `Retry-After`.
//!
//! - [`layer`] is the middleware every request passes: it finds the
//!   client's address (the socket's, or the reverse proxy's header when
//!   `TRUST_PROXY` is on), applies an overall limit per address and leaves
//!   the address in the request for the handlers' own limits.
//! - Handlers call [`Limits::check`] with a key and a rate (design §9.1).
//! - Addresses live only here, in memory; they are never written to the
//!   database or the log.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::AppState;
use crate::error::ApiError;

/// A rate: `count` per `per`, with a burst of `count`.
#[derive(Debug, Clone, Copy)]
pub struct Rate {
    pub count: u32,
    pub per: Duration,
}

pub const fn per_sec(count: u32) -> Rate {
    Rate { count, per: Duration::from_secs(1) }
}
pub const fn per_min(count: u32) -> Rate {
    Rate { count, per: Duration::from_secs(60) }
}
pub const fn per_hour(count: u32) -> Rate {
    Rate { count, per: Duration::from_secs(3600) }
}
pub const fn per_day(count: u32) -> Rate {
    Rate { count, per: Duration::from_secs(86_400) }
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

/// The buckets.
pub struct Limits {
    on: bool,
    buckets: Mutex<HashMap<String, Bucket>>,
    last_sweep: Mutex<Instant>,
}

impl Limits {
    pub fn new(on: bool) -> Limits {
        Limits { on, buckets: Mutex::new(HashMap::new()), last_sweep: Mutex::new(Instant::now()) }
    }

    /// Takes one token from `key`'s bucket, or says how long to wait.
    pub fn check(&self, key: &str, rate: Rate) -> Result<(), ApiError> {
        self.check_at(key, rate, Instant::now(), false)
    }

    /// Like [`Limits::check`], also when limits are off (abuse limits that
    /// tests rely on, e.g. Discord polls).
    pub fn check_always(&self, key: &str, rate: Rate) -> Result<(), ApiError> {
        self.check_at(key, rate, Instant::now(), true)
    }

    fn check_at(&self, key: &str, rate: Rate, now: Instant, always: bool) -> Result<(), ApiError> {
        if !self.on && !always {
            return Ok(());
        }
        self.sweep(now);
        let refill = f64::from(rate.count) / rate.per.as_secs_f64();
        let cap = f64::from(rate.count);
        let mut map = self.buckets.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let b = map.entry(key.to_owned()).or_insert(Bucket { tokens: cap, at: now });
        b.tokens = (b.tokens + now.saturating_duration_since(b.at).as_secs_f64() * refill).min(cap);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(ApiError::too_many(((1.0 - b.tokens) / refill).ceil() as u64))
        }
    }

    /// Drops buckets that have been full for a day.
    fn sweep(&self, now: Instant) {
        let mut last = self.last_sweep.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if now.saturating_duration_since(*last) < Duration::from_secs(600) {
            return;
        }
        *last = now;
        let mut map = self.buckets.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.retain(|_, b| now.saturating_duration_since(b.at) < Duration::from_secs(86_400));
    }
}

/// The client's address, as the limits see it.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl ClientIp {
    /// A key part for limits: IPv6 clients are grouped by their /64.
    pub fn key(&self) -> String {
        match self.0 {
            IpAddr::V4(a) => a.to_string(),
            IpAddr::V6(a) => {
                let s = a.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        }
    }
}

fn from_proxy(req: &Request) -> Option<IpAddr> {
    let h = req.headers();
    if let Some(v) = h.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        return v.trim().parse().ok();
    }
    // The last entry is the one our proxy added.
    h.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()).and_then(|v| v.trim().parse().ok())
}

/// The overall limit per address: 300 requests a minute.
pub const OVERALL: Rate = per_min(300);

/// The middleware: finds the address, applies the overall limit.
pub async fn layer(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let socket = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let ip = if state.config.trust_proxy { from_proxy(&req).or(socket) } else { socket };
    let ip = ClientIp(ip.unwrap_or(IpAddr::from([0, 0, 0, 0])));
    if let Err(e) = state.limits.check(&format!("all:{}", ip.key()), OVERALL) {
        return e.into_response();
    }
    req.extensions_mut().insert(ip);
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_refill_over_time() {
        let l = Limits::new(true);
        let t0 = Instant::now();
        let r = Rate { count: 3, per: Duration::from_secs(3) };
        for _ in 0..3 {
            l.check_at("k", r, t0, false).unwrap();
        }
        let e = l.check_at("k", r, t0, false).unwrap_err();
        assert_eq!((e.status.as_u16(), e.retry_after), (429, Some(1)));
        l.check_at("other", r, t0, false).unwrap();
        l.check_at("k", r, t0 + Duration::from_millis(1100), false).unwrap();
        assert!(l.check_at("k", r, t0 + Duration::from_millis(1200), false).is_err());
    }

    #[test]
    fn limits_can_be_off_but_not_the_forced_ones() {
        let l = Limits::new(false);
        let r = per_hour(1);
        let t = Instant::now();
        for _ in 0..5 {
            l.check_at("k", r, t, false).unwrap();
        }
        l.check_at("f", r, t, true).unwrap();
        assert!(l.check_at("f", r, t, true).is_err());
    }

    #[test]
    fn v6_clients_share_their_64() {
        let a = ClientIp("2001:db8:1:2:aaaa::1".parse().unwrap());
        let b = ClientIp("2001:db8:1:2:bbbb::9".parse().unwrap());
        assert_eq!(a.key(), b.key());
    }
}
