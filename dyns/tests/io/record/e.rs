use ddns::{
    E, EndpointAddr, VarInt,
    io::{WriteE, be_e},
};

#[test]
fn all_address_kinds_share_one_sequence_and_workload() {
    let v4 = "192.0.2.1:443".parse().unwrap();
    let v6 = "[2001:db8::1]:8443".parse().unwrap();
    let addresses = [
        EndpointAddr::direct(v4),
        EndpointAddr::mediate("192.0.2.2:9000".parse().unwrap(), v4),
        EndpointAddr::direct(v6),
        EndpointAddr::mediate("[2001:db8::2]:9000".parse().unwrap(), v6),
    ];
    let workload = [0.5, -0.0, f32::from_bits(0x7fc0_1234)];
    let record = E::new(true, 7u8.into(), Some(workload), addresses);
    let mut bytes = Vec::new();
    bytes.put_e(&record).unwrap();
    assert_eq!(&bytes[..2], &[0x68, 4]);
    assert_eq!([bytes[2], bytes[9], bytes[22], bytes[41]], [0, 1, 2, 3]);
    let (tail, decoded) = be_e(&bytes).unwrap();
    assert!(tail.is_empty());
    assert_eq!(decoded.host_id(), record.host_id());
    assert_eq!(decoded.addresses(), &addresses);
    assert_eq!(
        decoded.workload().unwrap().map(f32::to_bits),
        workload.map(f32::to_bits)
    );
    for end in 0..bytes.len() {
        assert!(be_e(&bytes[..end]).is_err(), "truncated at {end}");
    }
}

#[test]
fn absent_sequence_and_workload_require_no_payload() {
    let record = E::new(false, VarInt::default(), None, []);
    let mut bytes = Vec::new();
    bytes.put_e(&record).unwrap();
    assert_eq!(bytes, [0, 0]);
    let (tail, decoded) = be_e(&[0, 0, 42]).unwrap();
    assert_eq!(tail, [42]);
    assert_eq!(decoded.sequence(), 0);
    assert_eq!(decoded.workload(), None);
    assert!(decoded.addresses().is_empty());
}

#[test]
fn quic_varint_widths_and_sequence_range() {
    for value in [63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1] {
        let sequence = VarInt::from_u64(value).unwrap();
        let record = E::new(false, sequence, None, ["192.0.2.1:443".parse().unwrap()]);
        let mut bytes = Vec::new();
        bytes.put_e(&record).unwrap();
        assert_eq!(bytes[0], 0x20);
        assert_eq!(bytes.len(), 9 + sequence.encoding_size());
        let (tail, decoded) = be_e(&bytes).unwrap();
        assert!(tail.is_empty());
        assert_eq!(decoded.sequence(), sequence);
        assert_eq!(decoded.addresses(), record.addresses());
        assert!(be_e(&bytes[..bytes.len() - 1]).is_err());
    }
}

#[test]
fn address_count_uses_quic_varint() {
    let address: EndpointAddr = "192.0.2.1:443".parse().unwrap();
    for (count, prefix) in [
        (63, &[0x3f][..]),
        (64, &[0x40, 0x40]),
        (255, &[0x40, 0xff]),
        (256, &[0x41, 0x00]),
        (16383, &[0x7f, 0xff]),
        (16384, &[0x80, 0x00, 0x40, 0x00]),
    ] {
        let record = E::new(true, 7u8.into(), None, vec![address; count]);
        let mut bytes = Vec::new();
        bytes.put_e(&record).unwrap();
        assert_eq!(&bytes[1..1 + prefix.len()], prefix, "count {count}");
        let (tail, decoded) = be_e(&bytes).unwrap();
        assert!(tail.is_empty());
        assert_eq!(decoded.addresses(), record.addresses());
        assert_eq!(decoded.host_id(), record.host_id());
    }
}

#[test]
fn truncated_address_lists_fail_without_reserving_the_declared_count() {
    assert!(be_e(&[0, 0x40]).is_err());
    assert!(be_e(&[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
}
