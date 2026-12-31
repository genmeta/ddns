use std::{
    io,
    sync::Arc,
    time::{Duration, Instant, UNIX_EPOCH},
};

use ddns::{
    E, Endpoint, EndpointAddr, Family, HostId, Signer,
    io::{Class, Packet, RData, ResourceRecord},
};
use dhttp::H3ErrorCode;
use http::{
    HeaderMap,
    header::{CACHE_CONTROL, DATE},
};
use qtls::SignatureScheme;

use crate::{
    client::{
        error::request_error,
        lookup::{decode_lookup_response, is_retryable},
        util::Freshness,
    },
    support::endpoint,
};

#[test]
fn only_transient_errors_are_retryable() {
    for code in [
        H3ErrorCode::MessageError,
        H3ErrorCode::GeneralProtocolError,
        H3ErrorCode::SettingsError,
    ] {
        assert!(!is_retryable(&request_error(
            code.connection("invalid request").into()
        )));
    }
    assert!(is_retryable(&io::ErrorKind::ConnectionReset.into()));
    assert!(is_retryable(&request_error(
        H3ErrorCode::RequestIncomplete.stream("closed").into()
    )));
    assert!(!is_retryable(&request_error(
        dhttp::Error::NetworkNotInitialized
    )));
    assert!(!is_retryable(&request_error(dhttp::Error::InvalidRequest(
        "bad URI".into()
    ))));
}

#[test]
fn accepts_a_plain_dns_response_with_no_answers() {
    let body = Packet::answer_records(42, vec![]).to_bytes().unwrap();
    let hosts = decode_lookup_response("demo.dhttp.net", None, None, &body, &[], None).unwrap();
    assert!(hosts.is_empty());
}

const NAME: &str = "demo.dhttp.net";

fn signed(owner: &Arc<Endpoint>, record: E) -> ResourceRecord {
    signed_with_ttl(owner, record, 300)
}

fn signed_with_ttl(owner: &Arc<Endpoint>, record: E, ttl: u32) -> ResourceRecord {
    let mut answer = ResourceRecord::new(NAME, Class::IN, ttl, RData::E(record));
    let signer = Signer::new(owner.clone(), SignatureScheme::ED25519);
    answer.credential = Some(signer.sign(&answer).unwrap());
    answer
}

#[test]
fn only_valid_signed_answers_for_the_requested_name_are_usable() {
    let owner = endpoint(NAME, 1, 0);
    let roots = &owner.cert_chain()[1..];
    let address = EndpointAddr::direct("192.0.2.10:4433".parse().unwrap());
    let valid = signed(&owner, E::new(true, 1u8.into(), None, [address]));
    let mut tampered = valid.clone();
    tampered.ttl += 1;
    let mut unsigned = valid.clone();
    unsigned.credential = None;
    let other = endpoint(NAME, 2, 0);
    let untrusted = signed(&other, E::new(true, 2u8.into(), None, [address]));

    for bad in [unsigned, tampered, untrusted] {
        let body = Packet::answer_records(0, vec![bad.clone()])
            .to_bytes()
            .unwrap();
        assert_eq!(
            decode_lookup_response(NAME, None, None, &body, roots, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let body = Packet::answer_records(42, vec![valid.clone(), bad])
            .to_bytes()
            .unwrap();
        let hosts = decode_lookup_response(NAME, None, None, &body, roots, None).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[&HostId::new(true, 1u8.into())][&None].expire_at, None);
        assert_eq!(
            hosts[&HostId::new(true, 1u8.into())][&None].addresses,
            [address]
        );
    }
    let body = Packet::answer_records(0, vec![valid]).to_bytes().unwrap();
    for (name, family, sequence) in [
        (NAME, Some(Family::V6), None),
        (NAME, None, Some(2u8.into())),
        ("other.dhttp.net", None, None),
    ] {
        assert!(
            decode_lookup_response(name, family, sequence, &body, roots, None)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn sequence_filter_uses_the_signing_certificate_even_when_the_record_disagrees() {
    let owner = endpoint(NAME, 1, 0);
    let roots = &owner.cert_chain()[1..];
    let address = "192.0.2.1:443".parse().unwrap();
    let answer = signed(&owner, E::new(false, 9u8.into(), None, [address]));
    let body = Packet::answer_records(0, vec![answer]).to_bytes().unwrap();
    assert!(
        decode_lookup_response(NAME, None, Some(9u8.into()), &body, roots, None)
            .unwrap()
            .is_empty()
    );
    let hosts = decode_lookup_response(NAME, None, Some(1u8.into()), &body, roots, None).unwrap();
    assert_eq!(
        hosts[&HostId::new(true, 1u8.into())][&None].addresses,
        [address]
    );
}

fn freshness(start: Instant) -> Freshness {
    let mut headers = HeaderMap::new();
    let wall = UNIX_EPOCH;
    headers.insert(DATE, httpdate::fmt_http_date(wall).parse().unwrap());
    headers.insert(CACHE_CONTROL, "max-age=120".parse().unwrap());
    Freshness::from_headers(&headers, start, start, wall).unwrap()
}

#[test]
fn a_repeated_host_replaces_its_addresses_and_expiration() {
    let owner = endpoint(NAME, 1, 0);
    let roots = &owner.cert_chain()[1..];
    let old = "192.0.2.1:443".parse().unwrap();
    let current = [
        "192.0.2.2:443".parse().unwrap(),
        "[2001:db8::1]:443".parse().unwrap(),
    ];
    let answers = vec![
        signed(&owner, E::new(true, 1u8.into(), None, [old])),
        signed_with_ttl(&owner, E::new(true, 1u8.into(), None, current), 0),
    ];
    let body = Packet::answer_records(0, answers).to_bytes().unwrap();
    let freshness = freshness(Instant::now());
    let id = HostId::new(true, 1u8.into());
    let hosts = decode_lookup_response(NAME, None, None, &body, roots, Some(&freshness)).unwrap();
    assert_eq!(hosts[&id][&None].addresses, current);
    assert_eq!(hosts[&id][&None].expire_at, None);
    let hosts =
        decode_lookup_response(NAME, Some(Family::V4), None, &body, roots, Some(&freshness))
            .unwrap();
    assert_eq!(hosts[&id][&None].addresses, current[..1]);
    assert_eq!(hosts[&id][&None].expire_at, None);
}

#[test]
fn hosts_with_the_same_name_and_sequence_keep_separate_addresses_and_expirations() {
    let shared = "192.0.2.1:443".parse().unwrap();
    let other = "192.0.2.2:443".parse().unwrap();
    let primary = endpoint(NAME, 1, 0);
    let secondary = endpoint(NAME, 1, 1);
    let roots = [
        primary.cert_chain()[1].clone(),
        secondary.cert_chain()[1].clone(),
    ];
    let answers = vec![
        signed_with_ttl(&primary, E::new(false, 0u8.into(), None, [shared]), 60),
        signed(&secondary, E::new(false, 0u8.into(), None, [other, shared])),
    ];
    let body = Packet::answer_records(7, answers).to_bytes().unwrap();
    let start = Instant::now();
    let freshness = freshness(start);
    let hosts = decode_lookup_response(
        NAME,
        None,
        Some(1u8.into()),
        &body,
        &roots,
        Some(&freshness),
    )
    .unwrap();
    assert_eq!(hosts.len(), 2);
    let primary = &hosts[&HostId::new(true, 1u8.into())][&None];
    let secondary = &hosts[&HostId::new(false, 1u8.into())][&None];
    assert_eq!(primary.addresses, [shared]);
    assert_eq!(secondary.addresses, [other, shared]);
    assert_eq!(primary.expire_at, Some(start + Duration::from_secs(60)));
    assert_eq!(secondary.expire_at, Some(start + Duration::from_secs(120)));
}

#[test]
fn malformed_trailing_or_query_data_is_rejected() {
    let mut trailing = Packet::answer_records(0, vec![]).to_bytes().unwrap();
    trailing.push(42);
    for body in [
        vec![0; 4],
        trailing,
        Packet::query(NAME, 1).to_bytes().unwrap(),
    ] {
        assert_eq!(
            decode_lookup_response(NAME, None, None, &body, &[], None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
