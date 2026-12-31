use std::{
    io,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
        lookup::{parse_response, should_retry},
        util::Freshness,
    },
    publisher::MAX_SIGNATURE_AGE,
    support::endpoint,
};

#[test]
fn only_transient_errors_are_retryable() {
    for code in [
        H3ErrorCode::MessageError,
        H3ErrorCode::GeneralProtocolError,
        H3ErrorCode::SettingsError,
    ] {
        assert!(!should_retry(&request_error(
            code.connection("invalid request").into()
        )));
    }
    assert!(should_retry(&io::ErrorKind::ConnectionReset.into()));
    assert!(should_retry(&request_error(
        H3ErrorCode::RequestIncomplete.stream("closed").into()
    )));
    assert!(!should_retry(&request_error(
        dhttp::Error::NetworkNotInitialized
    )));
    assert!(!should_retry(&request_error(dhttp::Error::InvalidRequest(
        "bad URI".into()
    ))));
}

#[test]
fn accepts_a_plain_dns_response_with_no_answers() {
    let body = Packet::answer_records(42, vec![]).to_bytes().unwrap();
    let hosts = parse_response("demo.dhttp.net", None, None, &body, &[], None).unwrap();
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
            parse_response(NAME, None, None, &body, roots, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let body = Packet::answer_records(42, vec![valid.clone(), bad])
            .to_bytes()
            .unwrap();
        let hosts = parse_response(NAME, None, None, &body, roots, None).unwrap();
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
            parse_response(name, family, sequence, &body, roots, None)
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
        parse_response(NAME, None, Some(9u8.into()), &body, roots, None)
            .unwrap()
            .is_empty()
    );
    let hosts = parse_response(NAME, None, Some(1u8.into()), &body, roots, None).unwrap();
    assert_eq!(
        hosts[&HostId::new(true, 1u8.into())][&None].addresses,
        [address]
    );
}

fn freshness(start: Instant, wall: SystemTime) -> Freshness {
    let mut headers = HeaderMap::new();
    headers.insert(DATE, httpdate::fmt_http_date(wall).parse().unwrap());
    headers.insert(CACHE_CONTROL, "max-age=120".parse().unwrap());
    Freshness::from_headers(&headers, start, start, wall).unwrap()
}

#[test]
fn cache_deadline_cannot_outlive_the_signature() {
    let owner = endpoint(NAME, 1, 0);
    let roots = &owner.cert_chain()[1..];
    let address = "192.0.2.1:443".parse().unwrap();
    let answer = signed(&owner, E::new(true, 1u8.into(), None, [address]));
    let created = u64::from(answer.credential.as_ref().unwrap().signed_at);
    let body = Packet::answer_records(0, vec![answer]).to_bytes().unwrap();
    let start = Instant::now();
    let wall = UNIX_EPOCH + Duration::from_secs(created + MAX_SIGNATURE_AGE - 30);
    let freshness = freshness(start, wall);
    let hosts = parse_response(NAME, None, None, &body, roots, Some(&freshness)).unwrap();
    let result = &hosts[&HostId::new(true, 1u8.into())][&None];
    assert_eq!(result.expire_at, Some(start + Duration::from_secs(30)));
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
    let freshness = freshness(Instant::now(), UNIX_EPOCH);
    let id = HostId::new(true, 1u8.into());
    let hosts = parse_response(NAME, None, None, &body, roots, Some(&freshness)).unwrap();
    assert_eq!(hosts[&id][&None].addresses, current);
    assert_eq!(hosts[&id][&None].expire_at, None);
    let hosts =
        parse_response(NAME, Some(Family::V4), None, &body, roots, Some(&freshness)).unwrap();
    assert_eq!(hosts[&id][&None].addresses, current[..1]);
    assert_eq!(hosts[&id][&None].expire_at, None);
}

#[test]
fn lookup_rejects_signers_without_both_publisher_usages() {
    use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};

    let ski = format!("1:0:{}", "0123456789abcdef".repeat(4));
    let address = "192.0.2.1:443".parse().unwrap();
    for usages in [vec![ClientAuth], vec![ServerAuth], vec![]] {
        let owner = crate::support::owner(NAME, &ski, usages);
        let roots = &owner.cert_chain()[1..];
        let answer = signed(&owner, E::new(true, 1u8.into(), None, [address]));
        let body = Packet::answer_records(0, vec![answer]).to_bytes().unwrap();
        assert_eq!(
            parse_response(NAME, None, None, &body, roots, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn only_authorized_hosts_keep_separate_addresses_and_expirations() {
    let shared = "192.0.2.1:443".parse().unwrap();
    let other = "192.0.2.2:443".parse().unwrap();
    let first = endpoint(NAME, 1, 0);
    let second = endpoint(NAME, 2, 0);
    let unauthorized = endpoint(NAME, 3, 1);
    let roots = [
        first.cert_chain()[1].clone(),
        second.cert_chain()[1].clone(),
        unauthorized.cert_chain()[1].clone(),
    ];
    let answers = vec![
        signed_with_ttl(&first, E::new(true, 1u8.into(), None, [shared]), 60),
        signed(&unauthorized, E::new(false, 3u8.into(), None, [other])),
        signed(&second, E::new(true, 2u8.into(), None, [other, shared])),
    ];
    let body = Packet::answer_records(7, answers).to_bytes().unwrap();
    let start = Instant::now();
    let freshness = freshness(start, UNIX_EPOCH);
    let hosts = parse_response(NAME, None, None, &body, &roots, Some(&freshness)).unwrap();
    assert_eq!(hosts.len(), 2);
    let first = &hosts[&HostId::new(true, 1u8.into())][&None];
    let second = &hosts[&HostId::new(true, 2u8.into())][&None];
    assert_eq!(first.addresses, [shared]);
    assert_eq!(second.addresses, [other, shared]);
    assert_eq!(first.expire_at, Some(start + Duration::from_secs(60)));
    assert_eq!(second.expire_at, Some(start + Duration::from_secs(120)));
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
            parse_response(NAME, None, None, &body, &[], None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
