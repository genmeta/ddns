use super::*;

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
    let ret = be_record(&buf, &buf);
    assert!(matches!(ret, Err(nom::Err::Incomplete(_))));
}

#[test]
fn parse_record_extra_rdata_bytes_is_error() {
    let name = b"\x07example\x03com\x00";
    let mut buf = record_prefix_for_a(name, 5);
    buf.extend_from_slice(&[127, 0, 0, 1, 9]);
    let ret = be_record(&buf, &buf);
    assert!(matches!(ret, Err(nom::Err::Error(_))));
}

#[test]
fn restored_record_types_keep_their_wire_codes_and_data() {
    use crate::core::parser::{Packet, be_packet};

    let target = "target.example.com";
    for (code, data) in [
        (2u16, RData::Ns(target.into())),
        (5, RData::CName(target.into())),
        (12, RData::Ptr(Ptr::new(target))),
        (16, RData::Txt(Txt::new(b"\x03foo\x03bar".to_vec()))),
        (33, RData::Srv(Srv::new(10, 5, 443, target.into()))),
    ] {
        let answer = ResourceRecord::new("owner.example.com", Class::IN, 600, data);
        let bytes = Packet::answer_records(12, vec![answer.clone()])
            .to_bytes()
            .unwrap();
        let (rr_header, _) = be_name(&bytes[12..], &bytes).unwrap();
        assert_eq!(&rr_header[..2], &code.to_be_bytes());
        let (remain, decoded) = be_packet(&bytes).unwrap();
        assert!(remain.is_empty());
        assert_eq!(decoded.answers, [answer]);
    }
}

#[test]
fn oversized_txt_is_rejected_before_the_rdata_length_wraps() {
    use crate::core::parser::Packet;

    let data = RData::Txt(Txt::new(vec![0; usize::from(u16::MAX) + 1]));
    let record = ResourceRecord::new("example.com", Class::IN, 30, data);
    let error = Packet::answer_records(1, vec![record])
        .to_bytes()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn srv_reads_a_compressed_target_and_writes_an_uncompressed_target() {
    use crate::core::parser::{Packet, be_packet, be_question};

    let mut bytes = Packet::query("host.local", 7).to_bytes().unwrap();
    bytes[2] = 0x80; // QR
    bytes[7] = 1; // ANCOUNT
    bytes.extend_from_slice(&[
        0xc0, 12, 0, 33, 0, 1, 0, 0, 0, 60, 0, 8, // RR header
        0, 1, 0, 2, 0x1f, 0x90, 0xc0, 12, // priority, weight, port, target pointer
    ]);

    let (remain, packet) = be_packet(&bytes).unwrap();
    assert!(remain.is_empty());
    assert_eq!(
        packet.answers[0].data(),
        &RData::Srv(Srv::new(1, 2, 8080, "host.local".into()))
    );

    let encoded = packet.to_bytes().unwrap();
    let (rr, _) = be_question(&encoded[12..], &encoded).unwrap();
    let (rr_header, _) = be_name(rr, &encoded).unwrap();
    assert_eq!(&rr_header[16..], b"\x04host\x05local\0");
}
