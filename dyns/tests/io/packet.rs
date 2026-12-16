use std::{io, net::Ipv4Addr};

use ddns::io::{Class, E, Header, Opcode, Packet, RData, ResourceRecord, be_name, be_packet};

#[test]
fn qr_bit_and_actual_section_lengths_survive_roundtrip() {
    assert_eq!(Header::default().flags.opcode(), Opcode::StandardQuery);
    assert!(!Header::default().flags.response());
    let query = Packet::query("www.example.com", 99);
    let rr = ResourceRecord::new(
        "mail.example.com",
        Class::IN,
        300,
        RData::A("192.0.2.1".parse().unwrap()),
    );
    let mut answer = Packet::answer_records(
        99,
        vec![
            rr.clone(),
            ResourceRecord::new(
                "mail.example.com",
                Class::IN,
                300,
                RData::AAAA("2001:db8::1".parse().unwrap()),
            ),
            ResourceRecord::new(
                "mail.example.com",
                Class::IN,
                300,
                RData::E(E::new(
                    true,
                    0u8.into(),
                    None,
                    ["192.0.2.1:443".parse().unwrap()],
                )),
            ),
        ],
    );
    answer.header.answers_count = 0;
    answer.header.nameservers_count = 0;
    answer.nameservers.push(rr);
    for (packet, response) in [(query, false), (answer, true)] {
        let bytes = packet.to_bytes().unwrap();
        assert_eq!(bytes[2] & 0x80 != 0, response);
        let (remain, decoded) = be_packet(&bytes, None).unwrap();
        assert!(remain.is_empty());
        assert_eq!(decoded.id(), 99);
        assert_eq!(decoded.is_query(), !response);
        assert_eq!(decoded.answers.len(), packet.answers.len());
        assert_eq!(decoded.nameservers.len(), packet.nameservers.len());
        assert_eq!(decoded.to_bytes().unwrap(), bytes);
    }
}

#[test]
fn unknown_classes_and_rrtypes_do_not_discard_supported_answers() {
    for (field_offset, invalid) in [(0, 41u16), (0, 47), (0, 65), (0, 64500), (2, 1234)] {
        let mut answers = Vec::new();
        for last_octet in [1, 2] {
            let mut record = ResourceRecord::new(
                "mail.example.com",
                Class::IN,
                30,
                RData::A(Ipv4Addr::new(192, 0, 2, last_octet)),
            );
            record.multicast_unique = true;
            answers.push(record);
        }
        let packet = Packet::answer_records(99, answers);
        let mut bytes = packet.to_bytes().unwrap();
        let (remain, _) = be_name(&bytes[12..], &bytes).unwrap();
        let first = bytes.len() - remain.len() + field_offset;
        bytes[first..first + 2].copy_from_slice(&invalid.to_be_bytes());
        let ([], decoded) = be_packet(&bytes, None).unwrap() else {
            panic!("unexpected trailing bytes");
        };
        assert_eq!(decoded.answers.len(), 1);
        assert!(
            matches!(decoded.answers[0].data(), RData::A(ip) if *ip == Ipv4Addr::new(192, 0, 2, 2))
        );
        assert!(decoded.answers[0].multicast_unique);
    }
}

#[test]
fn impossible_counts_and_truncated_records_fail() {
    for bytes in [
        [0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1],
    ] {
        assert!(matches!(be_packet(&bytes, None), Err(nom::Err::Failure(_))));
    }
    let record = ResourceRecord::new("example.com", Class::IN, 30, RData::A(Ipv4Addr::LOCALHOST));
    let mut bytes = Packet::answer_records(0, vec![record]).to_bytes().unwrap();
    bytes.pop();
    assert!(be_packet(&bytes, None).is_err());
}

#[test]
fn question_and_answer_share_compression_context() {
    let mut packet = Packet::query("www.example.com", 7);
    packet.answers.push(ResourceRecord::new(
        "mail.example.com",
        Class::IN,
        1,
        RData::A(Ipv4Addr::LOCALHOST),
    ));
    let bytes = packet.to_bytes().unwrap();
    let mail = bytes.windows(5).position(|w| w == b"\x04mail").unwrap();
    assert_eq!(&bytes[mail + 5..mail + 7], &[0xc0, 16]);
}

#[test]
fn section_encoding_rejects_more_records_than_the_header_can_represent() {
    let mut packet = Packet::query("example.com", 0);
    packet
        .questions
        .resize(usize::from(u16::MAX) + 1, packet.questions[0].clone());
    assert_eq!(
        packet.to_bytes().unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}
