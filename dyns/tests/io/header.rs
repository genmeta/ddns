use bytes::BytesMut;
use ddns::io::{Flags, Header, Opcode, ResponseCode, WriteHeader, be_header};
use nom::AsBytes;

#[test]
fn parse_example_query() {
    let query = b"\x06%\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\
                  \x07example\x03com\x00\x00\x01\x00\x01";

    let (remain, header) = be_header(query).unwrap();
    assert_eq!(remain.len(), query.len() - 12);
    assert_eq!(header.id, 1573);
    assert_eq!(header.questions_count, 1);
    assert_eq!(header.answers_count, 0);
    assert_eq!(header.nameservers_count, 0);
    assert_eq!(header.additional_count, 0);
    let flags = Flags::new()
        .with_recursion_desired(true)
        .with_response_code(ResponseCode::NoError)
        .with_opcode(Opcode::StandardQuery);
    assert_eq!(header.flags.into_bits(), 0x0100);
    assert_eq!(header.flags, flags);
}

#[test]
fn parse_example_response() {
    let response = b"\x06%\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\
                 \x07example\x03com\x00\x00\x01\x00\x01\
                 \xc0\x0c\x00\x01\x00\x01\x00\x00\x04\xf8\
                 \x00\x04]\xb8\xd8\"";

    let (remain, header) = be_header(response).unwrap();
    assert_eq!(remain.len(), response.len() - 12);
    assert_eq!(header.id, 1573);
    assert_eq!(header.questions_count, 1);
    assert_eq!(header.answers_count, 1);
    assert_eq!(header.nameservers_count, 0);
    assert_eq!(header.additional_count, 0);
    // response
    let flag = Flags::new()
        .with_recursion_desired(true)
        .with_recursion_available(true)
        .with_response(true)
        .with_response_code(ResponseCode::NoError)
        .with_opcode(Opcode::StandardQuery);
    assert_eq!(header.flags.into_bits(), 0x8180);
    assert_eq!(header.flags, flag);
}

#[test]
fn parse_query_with_ad_set() {
    let query = b"\x06%\x01\x20\x00\x01\x00\x00\x00\x00\x00\x00\
              \x07example\x03com\x00\x00\x01\x00\x01";
    let (remain, header) = be_header(query).unwrap();
    assert_eq!(remain.len(), query.len() - 12);
    assert_eq!(header.id, 1573);
    assert_eq!(header.questions_count, 1);
    assert_eq!(header.answers_count, 0);
    assert_eq!(header.nameservers_count, 0);
    assert_eq!(header.additional_count, 0);

    let flags = Flags::new()
        .with_recursion_desired(true)
        .with_authenticated_data(true)
        .with_response_code(ResponseCode::NoError)
        .with_opcode(Opcode::StandardQuery);
    assert_eq!(header.flags.into_bits(), 0x0120);
    assert_eq!(header.flags, flags);
}

#[test]
fn parse_query_with_cd_set() {
    let query = b"\x06%\x01\x10\x00\x01\x00\x00\x00\x00\x00\x00\
                  \x07example\x03com\x00\x00\x01\x00\x01";
    let (remain, header) = be_header(query).unwrap();
    assert_eq!(remain.len(), query.len() - 12);
    assert_eq!(header.id, 1573);
    assert_eq!(header.questions_count, 1);
    assert_eq!(header.answers_count, 0);
    assert_eq!(header.nameservers_count, 0);
    assert_eq!(header.additional_count, 0);
    let flags = Flags::new()
        .with_recursion_desired(true)
        .with_checking_disabled(true)
        .with_response_code(ResponseCode::NoError)
        .with_opcode(Opcode::StandardQuery);
    assert_eq!(header.flags.into_bits(), 0x0110);
    assert_eq!(header.flags, flags);
}

#[test]
fn write_example_query() {
    let header = Header {
        id: 1573,
        flags: Flags::from(0x0100),
        questions_count: 1,
        answers_count: 0,
        nameservers_count: 0,
        additional_count: 0,
    };
    let mut buf = BytesMut::with_capacity(12);
    buf.put_header(&header);
    assert_eq!(
        buf.as_bytes(),
        b"\x06%\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    );
}

#[test]
fn write_example_response() {
    let header = Header {
        id: 1573,
        flags: Flags::from(0x8180),
        questions_count: 1,
        answers_count: 1,
        nameservers_count: 0,
        additional_count: 0,
    };
    let mut buf = BytesMut::with_capacity(28);
    buf.put_header(&header);
    assert_eq!(
        buf.as_bytes(),
        b"\x06%\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
    );
}
