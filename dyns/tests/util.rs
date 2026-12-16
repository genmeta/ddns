use ddns::DhttpNameExt;

#[test]
fn dhttp_names_require_a_valid_subdomain() {
    assert!("alice.dhttp.net".is_dhttp());
    assert!("Alice.dhttp.net".is_dhttp());
    assert!("Alice.DHTTP.NET".is_dhttp());
    assert!("Alice.smith.dhttp.net".is_dhttp());
    assert!("alice-1.smith.dhttp.net".is_dhttp());
    for name in [
        "alice.smith",
        "dhttp.net",
        "DHTTP.NET.",
        ".dhttp.net",
        "evil-dhttp.net",
        "dhttp.net.example",
        "alice..dhttp.net",
        "*.dhttp.net",
        "bad_name.dhttp.net",
        "-bad.dhttp.net",
        "bad-.dhttp.net",
        "alice.dhttp.net.",
        "Alice.DHTTP.NET.",
        "alice.dhttp.net..",
        "alice.dhttp.net:1",
    ] {
        assert!(!name.is_dhttp(), "{name}");
    }
    assert!(!format!("{}.dhttp.net", "a".repeat(64)).is_dhttp());
}

#[test]
fn dhttp_lookup_preserves_sequences_beyond_port_range() {
    assert_eq!(
        "alice.dhttp.net.".parse_dhttp_lookup(),
        Some(("alice.dhttp.net", None))
    );
    assert_eq!(
        "Alice.DHTTP.NET.:65536".parse_dhttp_lookup(),
        Some(("Alice.DHTTP.NET", Some(65536u64.try_into().unwrap())))
    );
    assert_eq!(
        "alice.dhttp.net:4294967296".parse_dhttp_lookup(),
        Some((
            "alice.dhttp.net",
            Some(4_294_967_296u64.try_into().unwrap())
        ))
    );
    for name in [
        "example.com",
        "dhttp.net",
        "DHTTP.NET.",
        "dhttp.net:1",
        "evil-dhttp.net",
        "::1",
        "alice.dhttp.net:",
        "alice.dhttp.net:1:2",
        "alice.dhttp.net:+2",
        "alice.dhttp.net:4611686018427387904",
        "-bad.dhttp.net",
        "alice.dhttp.net..",
    ] {
        assert_eq!(name.parse_dhttp_lookup(), None, "{name}");
    }
}

#[test]
fn name_matching_ignores_case_and_trailing_dots_but_requires_the_whole_name() {
    let answer = String::from("Alice.DHTTP.NET.");
    assert!(answer.equal("alice.dhttp.net"));
    assert!("printer.local".equal("Printer.LOCAL."));
    assert!(!answer.equal("dhttp.net"));
    assert!(!answer.equal("alice.dhttp.net:1"));
}
