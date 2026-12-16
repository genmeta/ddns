use ddns::io::{NameCompression, be_name, put_name};

fn gen_ascii_label_bytes(len: usize, state: &mut u64) -> Vec<u8> {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let idx = (*state as usize) % ALPHABET.len();
        out.push(ALPHABET[idx]);
    }
    out
}

fn gen_ascii_wire_name(state: &mut u64) -> Vec<u8> {
    *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
    let label_count = 1 + ((*state as usize) % 5);
    let mut out = Vec::new();
    for _ in 0..label_count {
        *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let len = 1 + ((*state as usize) % 20);
        out.push(len as u8);
        out.extend_from_slice(&gen_ascii_label_bytes(len, state));
    }
    out.push(0);
    out
}

#[test]
fn parse_example_name() {
    let name = b"\x07example\x03com\x00";
    let (remain, parsed_name) = be_name(name, name).unwrap();
    assert_eq!(remain.len(), 0);
    assert_eq!(parsed_name, "example.com");
}

#[test]
fn parse_badpointer_same_offset() {
    // A buffer where an offset points to itself,
    // which is a bad compression pointer.
    let same_offset = [192, 2, 192, 2];
    let ret = be_name(&same_offset, &same_offset);
    assert!(ret.is_err())
}

#[test]
fn parse_badpointer_loop_between_offsets() {
    let buf = [0xC0, 0x02, 0xC0, 0x00];
    let ret = be_name(&buf, &buf);
    assert!(ret.is_err());
}

#[test]
fn parse_badpointer_out_of_bounds() {
    let buf = [0xC0, 0x10, 0x00];
    let ret = be_name(&buf, &buf);
    assert!(ret.is_err());
}

#[test]
fn parse_label_too_long_is_error() {
    let mut buf = Vec::new();
    buf.push(64);
    buf.extend(std::iter::repeat_n(b'a', 64));
    buf.push(0);
    let ret = be_name(&buf, &buf);
    assert!(ret.is_err());
}

#[test]
fn parse_pointer_to_root() {
    let buf = b"\x00\xc0\x00";
    let (remain, parsed) = be_name(&buf[1..], buf).unwrap();
    assert!(remain.is_empty());
    assert_eq!(parsed, ".");
}

#[test]
fn pointer_terminates_name_and_does_not_consume_trailing_bytes() {
    let buf = b"\x03com\x00\x03www\xc0\x00\x00";
    let (remain, parsed) = be_name(&buf[5..], buf).unwrap();
    assert_eq!(parsed, "www.com");
    assert_eq!(remain, b"\x00");
}

#[test]
fn parse_chained_compression_pointers() {
    let buf = b"\x03com\x00\xc0\x00\x03www\xc0\x05";
    let (remain, parsed) = be_name(&buf[7..], buf).unwrap();
    assert!(remain.is_empty());
    assert_eq!(parsed, "www.com");
}

#[test]
fn nested_names() {
    let buf = b"\x02xx\x00\x02yy\xc0\x00\x02zz\xc0\x04";

    let (remaining, parsed) = be_name(buf, buf).unwrap();
    assert_eq!(remaining.len(), 10);
    assert_eq!(parsed, "xx");

    let (_remaining, parsed) = be_name(&buf[4..], buf).unwrap();
    assert_eq!(parsed, "yy.xx");

    // offset only
    let (_remaining, parsed) = be_name(&buf[7..], buf).unwrap();
    assert_eq!(parsed, "xx");

    let (_remaining, parsed) = be_name(&buf[9..], buf).unwrap();
    assert_eq!(parsed, "zz.yy.xx");
}

#[test]
fn write_name_compressed_reuses_suffix_pointer() {
    let mut buf = Vec::new();
    let mut ctx = NameCompression::new();

    let first = "www.skype.com".to_string();
    let second = "mail.skype.com".to_string();

    put_name(&mut buf, &first, &mut ctx).unwrap();
    let second_pos = buf.len();
    put_name(&mut buf, &second, &mut ctx).unwrap();

    assert_eq!(&buf, b"\x03www\x05skype\x03com\x00\x04mail\xc0\x04");

    let (remain, first_parsed) = be_name(&buf, &buf).unwrap();
    assert_eq!(first_parsed, "www.skype.com");
    assert_eq!(remain.len(), buf.len() - second_pos);

    let (remain, second_parsed) = be_name(&buf[second_pos..], &buf).unwrap();
    assert!(remain.is_empty());
    assert_eq!(second_parsed, "mail.skype.com");
}

#[test]
fn write_name_compressed_prefers_longer_suffix() {
    let mut buf = Vec::new();
    let mut ctx = NameCompression::new();

    let first = "a.b.c.com".to_string();
    let second = "x.c.com".to_string();

    put_name(&mut buf, &first, &mut ctx).unwrap();
    put_name(&mut buf, &second, &mut ctx).unwrap();

    assert_eq!(&buf, b"\x01a\x01b\x01c\x03com\x00\x01x\xc0\x04");
}

#[test]
fn write_and_parse_roundtrip() {
    let raw_name = "HP Color LaserJet Pro M478f-9f [EC3C83]._http._tcp.local".to_string();

    let mut buf = Vec::new();
    let mut ctx = NameCompression::new();
    put_name(&mut buf, &raw_name, &mut ctx).unwrap();

    let (remaining, parsed) = be_name(&buf, &buf).unwrap();
    assert!(remaining.is_empty());
    assert_eq!(parsed, raw_name);
}

#[test]
fn random_ascii_name_roundtrip_without_compression_pointer() {
    let mut state = 0x1234_5678_9abc_def0u64;
    for _ in 0..1000 {
        let wire = gen_ascii_wire_name(&mut state);
        let (_, name) = be_name(&wire, &wire).unwrap();
        let mut buf = Vec::new();
        let mut ctx = NameCompression::new();
        put_name(&mut buf, &name, &mut ctx).unwrap();
        assert_eq!(buf, wire);
    }
}

#[test]
fn pointer_chain_obeys_the_configured_depth_limit() {
    const MAX_POINTERS: usize = 16;
    let mut name = vec![0];
    for hop in 0..=MAX_POINTERS {
        let previous = if hop == 0 { 0 } else { 2 * hop - 1 };
        let pointer = 0xc000 | u16::try_from(previous).unwrap();
        name.extend_from_slice(&pointer.to_be_bytes());
    }
    let allowed = 2 * MAX_POINTERS - 1;
    assert_eq!(be_name(&name[allowed..], &name).unwrap().1, ".");
    assert!(be_name(&name[allowed + 2..], &name).is_err());
}

#[test]
fn dns_names_enforce_expanded_and_label_lengths() {
    let valid = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    let mut wire = Vec::new();
    let mut compression = NameCompression::new();
    assert_eq!(put_name(&mut wire, &valid, &mut compression).unwrap(), 255);
    assert_eq!(be_name(&wire, &wire).unwrap().1, valid);
    for invalid in [format!("{valid}x"), "a".repeat(64)] {
        assert!(put_name(&mut wire, &invalid, &mut compression).is_err());
        assert_eq!(wire.len(), 255);
    }
    let mut expanded = wire;
    expanded[192] += 1;
    expanded.insert(254, b'd');
    assert!(be_name(&expanded, &expanded).is_err());
}
