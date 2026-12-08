use super::*;
use crate::wire::{RData, Type, be_packet};

#[test]
fn modern_direct_and_mediated_records_roundtrip_with_metadata() {
    let ipv4 = "192.0.2.1:443".parse().unwrap();
    let ipv6 = "[2001:db8::1]:8443".parse().unwrap();
    let agent = "192.0.2.2:9000".parse().unwrap();
    let agent6 = "[2001:db8::2]:9000".parse().unwrap();
    assert!(ERecord::mediate(ipv4, ipv6).is_err());
    for mut record in [
        ERecord::direct(ipv4),
        ERecord::direct(ipv6),
        ERecord::mediate(agent, ipv4).unwrap(),
        ERecord::mediate(agent6, ipv6).unwrap(),
    ] {
        record.set_main(true);
        record.set_sequence(7u8.into());
        record.set_load(Some(f32::from_bits(0x7fc0_1234)));
        let mut bytes = Vec::new();
        record.write(&mut bytes);
        assert_eq!(
            bytes[0] & (FLAG_MAIN | FLAG_CLUSTERED | FLAG_LOAD | FLAG_SIGNED),
            0x68
        );
        let (tail, decoded) = be_endpoint(&bytes).unwrap();
        assert!(tail.is_empty());
        assert_eq!(decoded, record);
        assert_eq!(decoded.certificate_chain_key().sequence().get(), 7);
        assert_eq!(
            decoded.certificate_chain_key().usage(),
            CertificateUsage::ClientAndServer
        );
        record.set_sequence(0u8.into());
        assert_eq!(record.sequence(), None);
        assert_eq!(record.normalized_sequence().get(), 0);
    }
}

#[test]
fn legacy_lengths_and_rrtype_aliases_decode() {
    let ipv4 = "192.0.2.1:443".parse().unwrap();
    let ipv6 = "[2001:db8::1]:443".parse().unwrap();
    let agent4 = "192.0.2.2:4000".parse().unwrap();
    let agent6 = "[2001:db8::2]:4000".parse().unwrap();
    for (typ, primary, agent) in [
        (266u16, ipv4, None),
        (267, ipv6, None),
        (268, ipv4, Some(agent4)),
        (269, ipv6, Some(agent6)),
    ] {
        let mut rdata = Vec::new();
        put_addr(&mut rdata, primary);
        if let Some(agent) = agent {
            put_addr(&mut rdata, agent);
        }
        let mut packet = vec![0, 0, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0];
        packet.put_u16(typ);
        packet.put_u16(1);
        packet.put_u32(300);
        packet.put_u16(rdata.len().try_into().unwrap());
        packet.extend(rdata);
        let (tail, packet) = be_packet(&packet).unwrap();
        assert!(tail.is_empty());
        assert_eq!(packet.answers[0].typ(), Type::E);
        let RData::E(record) = packet.answers[0].data() else {
            unreachable!()
        };
        assert_eq!(
            record.endpoint(),
            match agent {
                Some(agent) => QdnsEndpointAddr::Mediate {
                    agent,
                    outer: primary
                },
                None => QdnsEndpointAddr::Direct { addr: primary },
            }
        );
    }
}

#[test]
fn modern_length_takes_precedence_and_historical_signature_is_skipped() {
    let mut record = ERecord::direct("192.0.2.1:443".parse().unwrap());
    record.set_load(Some(0.75));
    record.set_sequence(1u8.into());
    let mut bytes = Vec::new();
    record.write(&mut bytes);
    assert_eq!(bytes.len(), 12);
    assert_eq!(
        be_endpoint_compat(&bytes, 12).unwrap(),
        (&[][..], record.clone())
    );
    bytes[0] |= FLAG_SIGNED;
    bytes.extend_from_slice(&[0x08, 0x07, 3, 1, 2, 3]);
    assert_eq!(
        be_endpoint_compat(&bytes, 18).unwrap(),
        (&[][..], record.clone())
    );
    assert!(be_endpoint(&bytes[..bytes.len() - 1]).is_err());
    let mut encoded = Vec::new();
    record.write(&mut encoded);
    assert_eq!(encoded[0] & FLAG_SIGNED, 0);
    assert_eq!(encoded.len(), 12);
}

#[test]
fn quic_varint_widths_and_sequence_range() {
    for value in [
        0,
        63,
        64,
        16383,
        16384,
        (1 << 30) - 1,
        1 << 30,
        (1 << 62) - 1,
    ] {
        let mut bytes = Vec::new();
        put_varint(&mut bytes, value);
        assert_eq!(bytes.len(), varint_len(value));
        assert_eq!(be_varint(&bytes).unwrap(), (&[][..], value));
        assert!(be_varint(&bytes[..bytes.len() - 1]).is_err());
    }
    let mut bytes = vec![FLAG_CLUSTERED];
    put_varint(&mut bytes, u64::from(CertificateSequence::MAX) + 1);
    assert!(be_endpoint(&bytes).is_err());
}

#[test]
fn publication_checks_identity_and_usage() {
    let name = "client.example.dhttp.net";
    let primary = crate::test_support::authority(name, 7, 0);
    let secondary = crate::test_support::authority(name, 7, 1);
    let endpoint = QdnsEndpointAddr::direct("192.0.2.1:443".parse().unwrap());
    let bytes = encode_authority_packet(&primary, name, [endpoint]).unwrap();
    let (tail, parsed) = be_packet(&bytes).unwrap();
    assert!(tail.is_empty());
    assert!(parsed.is_response());
    let RData::E(record) = parsed.answers[0].data() else {
        unreachable!()
    };
    assert!(record.is_main());
    assert_eq!(record.sequence().unwrap().get(), 7);
    assert_eq!(record.endpoint(), endpoint);
    assert!(matches!(
        encode_authority_endpoints(&primary, "other.dhttp.net", []),
        Err(EncodeAuthorityError::AuthorityNameMismatch)
    ));
    assert!(matches!(
        encode_authority_endpoints(&secondary, name, [endpoint]),
        Err(EncodeAuthorityError::SecondaryAuthority)
    ));
    assert!(
        encode_authority_endpoints(&secondary, name, [])
            .unwrap()
            .is_empty()
    );
}
