include!("../../src/publish.rs");

use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, CodeSigning, ServerAuth};

#[tokio::test]
async fn publication_and_withdrawal_each_carry_one_signed_e_record() {
    use ddns::io::{RData, be_packet};
    use http_body_util::BodyExt;

    let service = Doh3::with_server("https://dns.example").unwrap();
    let name = "Alice.DHTTP.NET";
    let addresses = [
        EndpointAddr::direct("192.0.2.1:443".parse().unwrap()),
        "[2001:db8::2]:9000".parse().unwrap(),
    ];
    for (ski, sequence) in [("4294967296:Alice", 4_294_967_296u64), ("0:1:Alice", 0)] {
        let owner = crate::support::owner(name, ski, vec![ClientAuth, ServerAuth]);
        for addrs in [addresses.to_vec(), vec![]] {
            let request = service.publish_request(addrs.clone(), &owner).unwrap();
            assert_eq!(request.uri().query(), Some("host=alice.dhttp.net"));
            for field in ["content-digest", "signature-input", "signature"] {
                assert!(!request.headers().contains_key(field));
            }
            let bytes = request.into_body().collect().await.unwrap().to_bytes();
            let (tail, packet) = be_packet(&bytes, Some(&owner.cert_chain()[1..])).unwrap();
            assert!(tail.is_empty());
            assert!(packet.is_response());
            assert_eq!(packet.answers.len(), 1);
            assert_eq!(packet.answers[0].name(), "alice.dhttp.net");
            let RData::E(record) = packet.answers[0].data() else {
                panic!("expected E record");
            };
            assert!(record.is_primary());
            assert_eq!(record.sequence(), sequence);
            assert_eq!(record.addresses(), &addrs);
        }
        assert_eq!(owner.name(), name);
    }
}

#[test]
fn rejects_mixed_address_families_before_signing() {
    let service = Doh3::with_server("https://dns.example").unwrap();
    let owner = crate::support::endpoint("alice.dhttp.net", 1, 0);
    let mixed = EndpointAddr::mediate(
        "[::1]:443".parse().unwrap(),
        "127.0.0.1:8443".parse().unwrap(),
    );
    let err = service.publish_request(vec![mixed], &owner).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn publishing_and_withdrawing_require_the_same_owner_credentials() {
    let service = Doh3::with_server("https://dns.example").unwrap();
    let name = "alice.dhttp.net";
    let addr = EndpointAddr::direct("192.0.2.1:443".parse().unwrap());
    let malformed = crate::support::owner(name, "invalid", vec![ClientAuth, ServerAuth]);
    for addrs in [vec![addr], vec![]] {
        for usages in [
            vec![],
            vec![ClientAuth],
            vec![ClientAuth, CodeSigning],
            vec![ServerAuth],
        ] {
            let owner = crate::support::owner(name, "7:0:Alice", usages);
            let err = service.publish_request(addrs.clone(), &owner).unwrap_err();
            assert!(matches!(
                err.get_ref().unwrap().downcast_ref(),
                Some(EncodeAuthorityError::SecondaryAuthority)
            ));
        }
        let err = service.publish_request(addrs, &malformed).unwrap_err();
        assert!(matches!(
            err.get_ref().unwrap().downcast_ref(),
            Some(EncodeAuthorityError::InvalidSubjectId)
        ));
    }
}

#[tokio::test]
async fn publication_groups_more_than_255_addresses_in_one_record() {
    use ddns::io::{RData, be_packet};
    use http_body_util::BodyExt;

    let service = Doh3::with_server("https://dns.example").unwrap();
    let owner = crate::support::endpoint("alice.dhttp.net", 1, 0);
    let addr = EndpointAddr::direct("192.0.2.1:443".parse().unwrap());
    let request = service.publish_request(vec![addr; 256], &owner).unwrap();
    let bytes = request.into_body().collect().await.unwrap().to_bytes();
    let (tail, packet) = be_packet(&bytes, None).unwrap();
    assert!(tail.is_empty());
    assert_eq!(packet.answers.len(), 1);
    let RData::E(record) = packet.answers[0].data() else {
        panic!("expected E record");
    };
    assert_eq!(record.addresses().len(), 256);
}

#[test]
fn requires_one_numeric_header_with_matching_clear_semantics() {
    let mut headers = http::HeaderMap::new();
    for empty in [false, true] {
        assert!(matches!(
            publish_lease(&headers, empty),
            Err(ref error) if error.kind() == io::ErrorKind::InvalidData
        ));
    }
    for value in ["", "-1", "+1", "1.5", "18446744073709551616", "30000,30000"] {
        headers.insert("dhttp-dns-lease-millis", value.parse().unwrap());
        assert!(
            matches!(
                publish_lease(&headers, false),
                Err(ref error) if error.kind() == io::ErrorKind::InvalidData
            ),
            "{value}"
        );
    }
    headers.insert("dhttp-dns-lease-millis", "30000".parse().unwrap());
    assert_eq!(
        publish_lease(&headers, false).unwrap(),
        std::time::Duration::from_secs(30)
    );
    assert!(matches!(
        publish_lease(&headers, true),
        Err(ref error) if error.kind() == io::ErrorKind::InvalidData
    ));
    headers.append("dhttp-dns-lease-millis", "30000".parse().unwrap());
    assert!(matches!(
        publish_lease(&headers, false),
        Err(ref error) if error.kind() == io::ErrorKind::InvalidData
    ));
    headers.insert("dhttp-dns-lease-millis", "0".parse().unwrap());
    assert_eq!(
        publish_lease(&headers, true).unwrap(),
        std::time::Duration::ZERO
    );
    assert!(matches!(
        publish_lease(&headers, false),
        Err(ref error) if error.kind() == io::ErrorKind::InvalidData
    ));
    headers.insert("dhttp-dns-lease-millis", "1".parse().unwrap());
    assert_eq!(
        publish_lease(&headers, false).unwrap(),
        std::time::Duration::from_millis(1)
    );
}
