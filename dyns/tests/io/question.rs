use ddns::io::{Packet, QueryClass, QueryType, be_packet};

#[test]
fn question_preserves_unknown_type_and_unicast_bit() {
    let mut query = Packet::query("example.com", 1);
    query.questions[0].prefer_unicast = true;
    query.questions[0].qtype = QueryType::Unknown(64500);
    let bytes = query.to_bytes().unwrap();
    let (_, decoded) = be_packet(&bytes, None).unwrap();
    assert_eq!(decoded.questions[0].qtype(), QueryType::Unknown(64500));
    assert_eq!(decoded.questions[0].qclass(), QueryClass::IN);
    assert!(decoded.questions[0].prefer_unicast());
}

#[test]
fn legacy_endpoint_question_types_keep_their_wire_codes() {
    for (code, qtype) in [
        (267u16, QueryType::E6),
        (268, QueryType::EE),
        (269, QueryType::EE6),
    ] {
        let mut query = Packet::query("example.com", 1);
        query.questions[0].qtype = qtype;
        let bytes = query.to_bytes().unwrap();
        assert_eq!(
            &bytes[bytes.len() - 4..bytes.len() - 2],
            &code.to_be_bytes()
        );
        let (remain, decoded) = be_packet(&bytes, None).unwrap();
        assert!(remain.is_empty());
        assert_eq!(decoded.questions[0].qtype(), qtype);
    }
}
