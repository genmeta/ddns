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
fn only_type_266_is_an_endpoint_question() {
    for (code, qtype) in [
        (266u16, QueryType::E),
        (267, QueryType::Unknown(267)),
        (268, QueryType::Unknown(268)),
        (269, QueryType::Unknown(269)),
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
