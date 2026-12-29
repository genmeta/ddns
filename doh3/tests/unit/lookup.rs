include!("../../src/lookup.rs");

use ddns::{
    E, EndpointAddr, Signer,
    io::{Class, Packet},
};
use qtls::SignatureScheme;

use super::ext::request_error;
use crate::support::endpoint;

#[test]
fn only_transient_errors_are_retryable() {
    for code in [
        Http3ErrorCode::MessageError,
        Http3ErrorCode::GeneralProtocolError,
        Http3ErrorCode::SettingsError,
    ] {
        assert!(!is_retryable(&request_error(
            code.connection("invalid request").into()
        )));
    }
    assert!(is_retryable(&io::ErrorKind::ConnectionReset.into()));
    assert!(is_retryable(&request_error(
        Http3ErrorCode::RequestIncomplete.stream("closed").into()
    )));
    assert!(!is_retryable(&request_error(
        dhttp::Error::NetworkNotInitialized
    )));
    assert!(!is_retryable(&request_error(
        dhttp::Error::RemoteIdentityChanged
    )));
}

#[test]
fn accepts_a_plain_dns_response_with_no_answers() {
    let body = Packet::answer_records(42, vec![]).to_bytes().unwrap();
    let hosts = decode_lookup_response("demo.dhttp.net", None, None, &body, &[]).unwrap();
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
            decode_lookup_response(NAME, None, None, &body, roots)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let body = Packet::answer_records(42, vec![valid.clone(), bad])
            .to_bytes()
            .unwrap();
        let hosts = decode_lookup_response(NAME, None, None, &body, roots).unwrap();
        assert_eq!(hosts.len(), 1);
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
            decode_lookup_response(name, family, sequence, &body, roots)
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn signature_time_window_accounts_for_skew_and_limits_age() {
    let owner = endpoint(NAME, 1, 0);
    let roots = &owner.cert_chain()[1..];
    let answer = signed(&owner, E::new(true, 1u8.into(), None, []));
    let created = u64::from(answer.credential.as_ref().unwrap().signed_at);
    let earliest = created - MAX_SIGNATURE_CLOCK_SKEW;
    let latest = created + MAX_SIGNATURE_AGE;
    assert!(verified_host_id(&answer, roots, earliest - 1).is_none());
    assert!(verified_host_id(&answer, roots, earliest).is_some());
    assert!(verified_host_id(&answer, roots, latest).is_some());
    assert!(verified_host_id(&answer, roots, latest + 1).is_none());
}

#[test]
fn sequence_filter_uses_the_signing_certificate_even_when_the_record_disagrees() {
    let owner = endpoint(NAME, 1, 0);
    let roots = &owner.cert_chain()[1..];
    let address = "192.0.2.1:443".parse().unwrap();
    let answer = signed(&owner, E::new(false, 9u8.into(), None, [address]));
    let body = Packet::answer_records(0, vec![answer]).to_bytes().unwrap();
    assert!(
        decode_lookup_response(NAME, None, Some(9u8.into()), &body, roots)
            .unwrap()
            .is_empty()
    );
    let hosts = decode_lookup_response(NAME, None, Some(1u8.into()), &body, roots).unwrap();
    assert_eq!(
        hosts[&HostId::new(true, 1u8.into())][&None].addresses,
        [address]
    );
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
    let id = HostId::new(true, 1u8.into());
    let hosts = decode_lookup_response(NAME, None, None, &body, roots).unwrap();
    assert_eq!(hosts[&id][&None].addresses, current);
    assert_eq!(hosts[&id][&None].expire_at, None);
    let hosts = decode_lookup_response(NAME, Some(Family::V4), None, &body, roots).unwrap();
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
    let hosts = decode_lookup_response(NAME, None, Some(1u8.into()), &body, &roots).unwrap();
    let end = Instant::now();
    assert_eq!(hosts.len(), 2);
    let primary = &hosts[&HostId::new(true, 1u8.into())][&None];
    let secondary = &hosts[&HostId::new(false, 1u8.into())][&None];
    assert_eq!(primary.addresses, [shared]);
    assert_eq!(secondary.addresses, [other, shared]);
    let received = primary.expire_at.unwrap() - Duration::from_secs(60);
    assert!((start..=end).contains(&received));
    assert_eq!(
        secondary.expire_at,
        Some(received + Duration::from_secs(300))
    );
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
            decode_lookup_response(NAME, None, None, &body, &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}

fn host_id(params: &rcgen::CertificateParams) -> Option<HostId> {
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = params.self_signed(&key).unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.der()).unwrap();
    publisher_host_id(&cert)
}

#[test]
fn publisher_identity_uses_the_subject_sequence_and_extended_key_usage() {
    use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};

    let sequence = VarInt::from_u64(4_294_967_296).unwrap();
    for ski in ["4294967296:Alice", "4294967296:1:Alice"] {
        let mut params = crate::support::leaf_with_ski("demo.dhttp.net", ski);
        params.extended_key_usages.push(ClientAuth);
        assert_eq!(host_id(&params), Some(HostId::new(false, sequence)));
        params.extended_key_usages.push(ServerAuth);
        assert_eq!(host_id(&params), Some(HostId::new(true, sequence)));
    }
}

#[test]
fn invalid_subject_key_identifiers_do_not_supply_a_host_id() {
    let owner = "0123456789abcdef".repeat(4);
    for ski in [
        None,
        Some(format!("4611686018427387904:0:{owner}")),
        Some(format!("1:2:{owner}")),
        Some(format!("1:0:{}", owner.to_ascii_uppercase())),
        Some("1:0:abc".to_owned()),
        Some(format!("1:0:{owner}:extra")),
    ] {
        let params = match ski {
            Some(ski) => crate::support::leaf_with_ski("demo.dhttp.net", &ski),
            None => rcgen::CertificateParams::new(vec!["demo.dhttp.net".into()]).unwrap(),
        };
        assert_eq!(host_id(&params), None);
    }
}

#[test]
fn legacy_certificates_without_extended_key_usage_require_a_unique_identifier() {
    for (kind, primary) in [(0, true), (1, false)] {
        let ski = format!("65536:{kind}:{}", "0123456789abcdef".repeat(4));
        let mut params = crate::support::leaf_with_ski("demo.dhttp.net", &ski);
        assert_eq!(
            host_id(&params),
            Some(HostId::new(primary, 65536u32.into()))
        );
        params
            .custom_extensions
            .push(params.custom_extensions[0].clone());
        assert_eq!(host_id(&params), None);
    }
}
