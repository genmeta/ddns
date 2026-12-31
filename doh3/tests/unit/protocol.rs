use std::io;

use ddns::{
    HostId, VarInt,
    io::{Class, RData, ResourceRecord},
};

use crate::{
    MAX_SIGNATURE_AGE, MAX_SIGNATURE_CLOCK_SKEW, publisher_identity, read_body_limited,
    verified_publisher,
};

#[tokio::test]
async fn bounded_reader_accepts_limit_and_rejects_limit_plus_one() {
    let exact = &b"1234"[..];
    assert_eq!(read_body_limited(exact, 4).await.unwrap(), b"1234");
    let over = &b"12345"[..];
    assert_eq!(
        read_body_limited(over, 4).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn signature_time_window_accounts_for_skew_and_limits_age() {
    let name = "demo.dhttp.net";
    let owner = crate::support::endpoint(name, 1, 0);
    let roots = &owner.cert_chain()[1..];
    let mut answer = ResourceRecord::new(
        name,
        Class::IN,
        300,
        RData::E(ddns::E::new(true, 1u8.into(), None, [])),
    );
    let signer = ddns::Signer::new(owner.clone(), qtls::SignatureScheme::ED25519);
    answer.credential = Some(signer.sign(&answer).unwrap());
    let created = u64::from(answer.credential.as_ref().unwrap().signed_at);
    let earliest = created - MAX_SIGNATURE_CLOCK_SKEW;
    let latest = created + MAX_SIGNATURE_AGE;
    assert!(verified_publisher(&answer, roots, earliest - 1).is_none());
    assert!(verified_publisher(&answer, roots, earliest).is_some());
    assert!(verified_publisher(&answer, roots, latest).is_some());
    assert!(verified_publisher(&answer, roots, latest + 1).is_none());
}

fn identity(params: &rcgen::CertificateParams) -> Option<(HostId, bool)> {
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf = params.self_signed(&key).unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.der()).unwrap();
    publisher_identity(&cert)
}

#[test]
fn publisher_identity_uses_the_subject_sequence_and_extended_key_usage() {
    use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};

    let sequence = VarInt::from_u64(4_294_967_296).unwrap();
    for ski in ["4294967296:Alice", "4294967296:1:Alice"] {
        let mut params = crate::support::leaf_with_ski("demo.dhttp.net", ski);
        params.extended_key_usages.push(ClientAuth);
        assert_eq!(
            identity(&params),
            Some((HostId::new(false, sequence), false))
        );
        params.extended_key_usages.push(ServerAuth);
        assert_eq!(identity(&params), Some((HostId::new(true, sequence), true)));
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
        assert_eq!(identity(&params), None);
    }
}

#[test]
fn legacy_certificates_without_extended_key_usage_require_a_unique_identifier() {
    for (kind, primary) in [(0, true), (1, false)] {
        let ski = format!("65536:{kind}:{}", "0123456789abcdef".repeat(4));
        let mut params = crate::support::leaf_with_ski("demo.dhttp.net", &ski);
        assert_eq!(
            identity(&params),
            Some((HostId::new(primary, 65536u32.into()), false))
        );
        params
            .custom_extensions
            .push(params.custom_extensions[0].clone());
        assert_eq!(identity(&params), None);
    }
}
