#[test]
fn signed_e_record_without_a_certificate_is_rejected() {
    use ddns::io::be_packet;

    let packet = [
        0, 7, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0x01, 0x0a, 0, 1, 0, 0, 1, 44, 0, 28,
        0x69, 1, 0, 0x01, 0xbb, 192, 0, 2, 1, 0x40, 0x40, 0x3f, 0, 0, 0, 0x3f, 0x80, 0, 0, 0x40, 0,
        0, 0, 0x07, 3, 1, 2, 3,
    ];
    assert!(be_packet(&packet, None).is_err());
}

#[test]
fn io_and_wire_share_the_same_records_and_packets() {
    use ddns::{io::Packet, wire::E};

    let record: ddns::io::record::e::E =
        E::new(false, 0u8.into(), None, ["127.0.0.1:443".parse().unwrap()]);
    let packet: ddns::wire::Packet =
        Packet::answer_e_records(0, [("demo.dhttp.net", &[record][..])]);
    let bytes = packet.to_bytes().unwrap();
    let (tail, decoded) = ddns::io::be_packet(&bytes, None).unwrap();
    assert!(tail.is_empty());
    assert_eq!(decoded.to_bytes().unwrap(), bytes);
}

#[test]
fn e_record_type_266_and_mixed_addresses_match_the_wire_fixture() {
    use ddns::{
        E, EndpointAddr,
        io::{Packet, RData, be_packet},
    };

    let addresses = [
        EndpointAddr::mediate(
            "192.0.2.2:9000".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
        ),
        "[2001:db8::1]:8443".parse().unwrap(),
    ];
    let mut record = E::new(false, 64u8.into(), None, addresses);
    record.set_primary(true);
    record.set_workload([0.5, 1.0, 2.0]);
    let fixture = [
        0, 7, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0x01, 0x0a, 0, 1, 0, 0, 1, 44, 0, 48,
        0x68, 2, 1, 0x23, 0x28, 192, 0, 2, 2, 0x01, 0xbb, 192, 0, 2, 1, 2, 0x20, 0xfb, 0x20, 0x01,
        0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x40, 0x40, 0x3f, 0, 0, 0, 0x3f, 0x80, 0,
        0, 0x40, 0, 0, 0,
    ];
    let packet = Packet::answer_e_records(7, [("a", std::slice::from_ref(&record))]);
    assert_eq!(packet.to_bytes().unwrap(), fixture);
    let (remaining, parsed) = be_packet(&fixture, None).unwrap();
    assert!(remaining.is_empty());
    let RData::E(decoded) = parsed.answers[0].data() else {
        panic!("expected E record");
    };
    assert_eq!(decoded.host_id(), record.host_id());
    assert_eq!(decoded.addresses(), &addresses);
    assert_eq!(decoded.workload(), record.workload());
}

#[test]
fn independent_writers_append_to_bytes_mut() {
    use bytes::BytesMut;
    use ddns::io::{E, Srv, Txt, WriteE, WriteSrv, WriteTxt};

    let mut buf = BytesMut::new();
    buf.put_txt(&Txt::new(b"\x02ok".to_vec()));
    buf.put_srv(&Srv::new(1, 2, 443, "host.local.".into()))
        .unwrap();
    buf.put_e(&E::new(
        true,
        7u8.into(),
        None,
        ["192.0.2.1:443".parse().unwrap()],
    ))
    .unwrap();
    assert_eq!(
        &buf[..],
        b"\x02ok\0\x01\0\x02\x01\xbb\x04host\x05local\0\x60\x01\0\x01\xbb\xc0\0\x02\x01\x07"
    );
}

#[test]
fn srv_validates_the_target_before_writing_and_encodes_the_root_once() {
    use bytes::BytesMut;
    use ddns::io::{Srv, WriteSrv};

    let mut buf = BytesMut::new();
    buf.put_srv(&Srv::new(0, 0, 0, ".".into())).unwrap();
    assert_eq!(&buf[..], &[0; 7]);
    let invalid = Srv::new(1, 2, 443, "bad..local".into());
    assert_eq!(
        buf.put_srv(&invalid).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(&buf[..], &[0; 7]);
}

#[test]
fn appended_packets_use_offsets_relative_to_each_header() {
    use ddns::io::{Class, Packet, Ptr, RData, ResourceRecord, WritePacket, be_packet};

    let mut packet = Packet::query("host.local", 7);
    packet.answers.push(ResourceRecord::new(
        "host.local",
        Class::IN,
        10,
        RData::Ptr(Ptr::new("other.local")),
    ));
    let mut bytes = vec![0xaa; 0x4000];
    for _ in 0..2 {
        let start = bytes.len();
        bytes.put_packet(&packet).unwrap();
        let wire = &bytes[start..];
        // The owner points to host.local at 12. The PTR suffix points to local at 17.
        assert_eq!(
            &wire[28..],
            b"\xc0\x0c\0\x0c\0\x01\0\0\0\x0a\0\x08\x05other\xc0\x11"
        );
        let (tail, decoded) = be_packet(wire, None).unwrap();
        assert!(tail.is_empty());
        assert_eq!(decoded.to_bytes().unwrap(), wire);
    }
    assert!(bytes[..0x4000].iter().all(|&byte| byte == 0xaa));
}

#[test]
fn failed_append_preserves_previous_packet() {
    use ddns::io::{Class, Packet, RData, ResourceRecord, Txt, WritePacket};

    let mut bytes = Packet::query("host.local", 1).to_bytes().unwrap();
    let original = bytes.clone();
    let oversized = ResourceRecord::new(
        "host.local",
        Class::IN,
        1,
        RData::Txt(Txt::new(vec![0; 65536])),
    );
    let packet = Packet::answer_records(2, vec![oversized]);
    assert_eq!(
        bytes.put_packet(&packet).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(bytes, original);
}
