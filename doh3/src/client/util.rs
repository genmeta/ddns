use std::{
    io,
    time::{Duration, Instant, SystemTime},
};

use http::{
    HeaderMap,
    header::{AGE, CACHE_CONTROL, DATE, EXPIRES},
};
use httpdate::parse_http_date;

pub(crate) fn request_error(error: dhttp::Error) -> io::Error {
    match error {
        dhttp::Error::Io(source) => source,
        dhttp::Error::Http3(source) => source.into(),
        dhttp::Error::InvalidRequest(_) => io::Error::new(io::ErrorKind::InvalidInput, error),
        dhttp::Error::NetworkNotInitialized => io::Error::new(io::ErrorKind::NotConnected, error),
        _ => io::Error::other(error),
    }
}

/// HTTP freshness at receipt of the response headers, shared by all answers.
pub(crate) struct Freshness {
    received: Instant,
    wall: SystemTime,
    age: Duration,
    lifetime: Duration,
}

impl Freshness {
    pub(crate) fn from_headers(
        headers: &HeaderMap,
        sent: Instant,
        received: Instant,
        wall: SystemTime,
    ) -> Option<Self> {
        let mut max_age = None;
        for field in headers.get_all(CACHE_CONTROL) {
            for directive in field.to_str().ok()?.split(',') {
                let (key, value) = directive.split_once('=').unwrap_or((directive, ""));
                let key = key.trim();
                if key.eq_ignore_ascii_case("no-store") || key.eq_ignore_ascii_case("no-cache") {
                    return None;
                }
                if key.eq_ignore_ascii_case("max-age") {
                    if max_age.is_some() {
                        return None;
                    }
                    max_age = Some(seconds(value.trim())?);
                }
            }
        }
        let date = parse_http_date(headers.get(DATE)?.to_str().ok()?).ok()?;
        let lifetime = match max_age {
            Some(duration) => duration,
            None => {
                let expires = parse_http_date(headers.get(EXPIRES)?.to_str().ok()?).ok()?;
                if headers.get_all(EXPIRES).iter().count() > 1 {
                    return None;
                }
                expires.duration_since(date).ok()?
            }
        };
        if headers.get_all(DATE).iter().count() > 1 || headers.get_all(AGE).iter().count() > 1 {
            return None;
        }
        let age = match headers.get(AGE) {
            Some(value) => seconds(value.to_str().ok()?)?,
            None => Duration::ZERO,
        };
        // RFC 9111 §4.2.3. Account for transit once, even when the clocks disagree.
        let apparent = wall.duration_since(date).unwrap_or_default();
        let age = apparent.max(age.checked_add(received - sent)?);
        Some(Self {
            received,
            wall,
            age,
            lifetime,
        })
    }

    pub(crate) fn expire_at(&self, ttl: u32, valid_until: SystemTime) -> Option<Instant> {
        let lifetime = self.lifetime.min(Duration::from_secs(ttl.into()));
        let remaining = lifetime.checked_sub(self.age)?;
        let validity = valid_until.duration_since(self.wall).ok()?;
        let deadline = self.received.checked_add(remaining.min(validity))?;
        (deadline > Instant::now()).then_some(deadline)
    }
}

fn seconds(value: &str) -> Option<Duration> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Duration::from_secs(value.parse().ok()?))
}
