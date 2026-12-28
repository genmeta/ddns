mod e;

use std::io;

use ddns::io::{
    Class, Packet, Ptr, RData, ResourceRecord, Srv, Txt, be_name, be_packet, be_question, be_record,
};

fn record_prefix_for_a(name: &[u8], rdlen: u16) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(name);
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes());
    buf.extend_from_slice(&rdlen.to_be_bytes());
    buf
}

#[test]
fn parse_record_incomplete_rdata_returns_incomplete() {
    let name = b"\x07example\x03com\x00";
    let mut buf = record_prefix_for_a(name, 4);
    buf.extend_from_slice(&[127, 0, 0]);
    let ret = be_record(&buf, &buf, None);
    assert!(matches!(ret, Err(nom::Err::Incomplete(_))));
}

#[test]
fn parse_record_extra_rdata_bytes_is_error() {
    let name = b"\x07example\x03com\x00";
    let mut buf = record_prefix_for_a(name, 5);
    buf.extend_from_slice(&[127, 0, 0, 1, 9]);
    let ret = be_record(&buf, &buf, None);
    assert!(matches!(ret, Err(nom::Err::Error(_))));
}

#[test]
fn restored_record_types_keep_their_wire_codes_and_data() {
    let target = "target.example.com";
    for (code, data) in [
        (2u16, RData::Ns(target.into())),
        (5, RData::CName(target.into())),
        (12, RData::Ptr(Ptr::new(target))),
        (16, RData::Txt(Txt::new(b"\x03foo\x03bar".to_vec()))),
        (33, RData::Srv(Srv::new(10, 5, 443, target.into()))),
    ] {
        let answer = ResourceRecord::new("owner.example.com", Class::IN, 600, data);
        let bytes = Packet::answer_records(12, vec![answer]).to_bytes().unwrap();
        let (rr_header, _) = be_name(&bytes[12..], &bytes).unwrap();
        assert_eq!(&rr_header[..2], &code.to_be_bytes());
        let (remain, decoded) = be_packet(&bytes, None).unwrap();
        assert!(remain.is_empty());
        assert_eq!(decoded.to_bytes().unwrap(), bytes);
    }
}

#[test]
fn oversized_txt_is_rejected_before_the_rdata_length_wraps() {
    let data = RData::Txt(Txt::new(vec![0; usize::from(u16::MAX) + 1]));
    let record = ResourceRecord::new("example.com", Class::IN, 30, data);
    let error = Packet::answer_records(1, vec![record])
        .to_bytes()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn srv_reads_a_compressed_target_and_writes_an_uncompressed_target() {
    let mut bytes = Packet::query("host.local", 7).to_bytes().unwrap();
    bytes[2] = 0x80; // QR
    bytes[7] = 1; // ANCOUNT
    bytes.extend_from_slice(&[
        0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 60, 0, 8, // RR header
        0, 1, 0, 2, 0x1f, 0x90, 0xc0, 12, // priority, weight, port, target pointer
    ]);

    let (remain, packet) = be_packet(&bytes, None).unwrap();
    assert!(remain.is_empty());
    let RData::Srv(srv) = packet.answers[0].data() else {
        panic!("expected SRV record");
    };
    assert_eq!(srv, &Srv::new(1, 2, 8080, "host.local".into()));

    let encoded = packet.to_bytes().unwrap();
    let (rr, _) = be_question(&encoded[12..], &encoded).unwrap();
    let (rr_header, _) = be_name(rr, &encoded).unwrap();
    assert_eq!(&rr_header[16..], b"\x04host\x05local\0");
}

#[test]
fn signed_rr_uses_network_order_and_the_length_through_signed_at() {
    use ddns::{E, Signer, io::WritePacket};
    use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
    use rustls::{SignatureScheme, crypto::ring};
    use rustls_pki_types::UnixTime;

    let owner = super::authority::owner("alice.dhttp.net", "7:Alice", vec![ClientAuth, ServerAuth]);
    let record = E::new(true, 7u8.into(), Some([0.5, 1.0, 2.0]), []);
    let mut packet = Packet::answer_e_records(7, [(owner.name(), &[record][..])]);
    let before = UnixTime::now().as_secs();
    let mut wire = Vec::new();
    let scheme = SignatureScheme::ED25519;
    let signer = Signer::new(owner.clone(), scheme);
    packet.answers[0].credential = Some(signer.sign(&packet.answers[0]).unwrap());
    wire.put_packet(&packet).unwrap();

    let rr = &wire[12..];
    let (fields, _) = be_name(rr, &wire).unwrap();
    let data = &fields[10..];
    assert_eq!(&fields[..8], &[1, 10, 0, 1, 0, 0, 1, 44]);
    assert_eq!(&fields[8..10], &(data.len() as u16).to_be_bytes());
    assert_eq!(&data[..3], &[0x69, 0, 7]);
    let der = owner.cert_chain()[0].as_ref();
    let end = 17 + der.len();
    assert_eq!(&data[15..17], &(der.len() as u16).to_be_bytes());
    assert_eq!(&data[17..end], der);
    assert_eq!(&data[end..end + 2], &[0x08, 0x07]);
    let time = u32::from_be_bytes(data[end + 2..end + 6].try_into().unwrap());
    assert!((before..=UnixTime::now().as_secs()).contains(&u64::from(time)));
    assert_eq!(&data[end + 6..end + 8], &[0, 64]);

    // Verify the specified signing input independently of be_record.
    let mut message = rr[..rr.len() - 66].to_vec();
    let length_at = rr.len() - fields.len() + 8;
    message[length_at..length_at + 2].copy_from_slice(&((end + 6) as u16).to_be_bytes());
    let provider = ring::default_provider();
    let (_, algorithms) = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ED25519)
        .unwrap();
    let leaf = owner.leaf_cert().unwrap();
    let key = leaf.public_key().subject_public_key.data.as_ref();
    algorithms[0]
        .verify_signature(key, &message, &data[end + 8..])
        .unwrap();
}

#[test]
fn expired_leaf_is_rejected_even_with_a_trusted_issuer() {
    use ddns::{E, Signer, io::WritePacket};

    let mut leaf = rcgen::CertificateParams::default();
    leaf.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let (owner, root) = crate::support::issued_owner(&leaf, &rcgen::PKCS_ED25519);
    let mut packet = Packet::answer_e_records(
        1,
        [(owner.name(), &[E::new(true, 0u8.into(), None, [])][..])],
    );
    let mut wire = Vec::new();
    let scheme = rustls::SignatureScheme::ED25519;
    let signer = Signer::new(owner, scheme);
    packet.answers[0].credential = Some(signer.sign(&packet.answers[0]).unwrap());
    wire.put_packet(&packet).unwrap();
    assert!(be_packet(&wire, None).is_ok());
    let provider = rustls::crypto::ring::default_provider();
    assert!(be_packet(&wire, Some((&[root], &provider))).is_err());
}
