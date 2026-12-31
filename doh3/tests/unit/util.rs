use std::time::{Duration, Instant, UNIX_EPOCH};

use http::{
    HeaderMap,
    header::{AGE, CACHE_CONTROL, DATE, EXPIRES},
};

use crate::client::util::Freshness;

fn remaining(headers: &HeaderMap, ttl: u32) -> Option<Duration> {
    let received = Instant::now();
    let delay = Duration::from_millis(250);
    let wall = UNIX_EPOCH + Duration::from_secs(100);
    Freshness::from_headers(headers, received - delay, received, wall)?
        .expire_at(ttl, wall + Duration::from_secs(300))
        .map(|deadline| deadline.duration_since(received))
}

#[test]
fn response_age_consumes_both_http_and_signed_ttl() {
    let mut headers = HeaderMap::new();
    headers.insert(
        DATE,
        httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(97))
            .parse()
            .unwrap(),
    );
    headers.insert(
        CACHE_CONTROL,
        "private, MaX-aGe=20, must-revalidate".parse().unwrap(),
    );
    assert_eq!(remaining(&headers, 300), Some(Duration::from_secs(17)));
    headers.insert(AGE, "5".parse().unwrap());
    assert_eq!(remaining(&headers, 300), Some(Duration::from_millis(14750)));
    assert_eq!(remaining(&headers, 10), Some(Duration::from_millis(4750)));
    assert_eq!(remaining(&headers, 5), None);
    headers.insert(AGE, "20".parse().unwrap());
    assert_eq!(remaining(&headers, 300), None);
}

#[test]
fn expires_is_a_fallback_and_ambiguous_lifetimes_are_not_cached() {
    let mut headers = HeaderMap::new();
    assert_eq!(remaining(&headers, 300), None);
    for (name, seconds) in [(DATE, 100), (EXPIRES, 130)] {
        let value = httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(seconds));
        headers.insert(name, value.parse().unwrap());
    }
    assert_eq!(remaining(&headers, 300), Some(Duration::from_millis(29750)));
    for value in [
        "no-cache",
        "max-age=10, No-Store",
        "max-age=0",
        "max-age=-1",
        "max-age=foo",
        "max-age=10, max-age=20",
    ] {
        headers.insert(CACHE_CONTROL, value.parse().unwrap());
        assert_eq!(remaining(&headers, 300), None, "{value}");
    }
    headers.insert(CACHE_CONTROL, "max-age=9".parse().unwrap());
    assert_eq!(remaining(&headers, 300), Some(Duration::from_millis(8750)));
    assert_eq!(remaining(&headers, 0), None);
    headers.append(CACHE_CONTROL, "no-cache".parse().unwrap());
    assert_eq!(remaining(&headers, 300), None);
}
