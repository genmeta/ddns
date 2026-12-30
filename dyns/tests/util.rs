use ddns::DhttpNameExt;

#[test]
fn dhttp_names_require_a_valid_subdomain() {
    assert!("alice.dhttp.net".is_dhttp_name());
    assert!("Alice.dhttp.net".is_dhttp_name());
    assert!("Alice.DHTTP.NET".is_dhttp_name());
    assert!("Alice.smith.dhttp.net".is_dhttp_name());
    assert!("alice-1.smith.dhttp.net".is_dhttp_name());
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
        assert!(!name.is_dhttp_name(), "{name}");
    }
    assert!(!format!("{}.dhttp.net", "a".repeat(64)).is_dhttp_name());
}

#[test]
fn full_and_short_names_preserve_all_labels() {
    for name in ["alice.smith", "Alice.Smith~", "ALICE.Smith.DHTTP.NET"] {
        assert_eq!(name.full_name().as_deref(), Some("alice.smith.dhttp.net"));
        assert_eq!(name.short_name().as_deref(), Some("alice.smith~"));
    }
}

#[test]
fn full_and_short_names_require_a_concrete_host() {
    for name in [
        "", "~", "alice~~", "*.name", "a..b", "_user", "foo:1", "name.",
    ] {
        assert!(name.full_name().is_none(), "{name}");
        assert!(name.short_name().is_none(), "{name}");
    }
}

#[test]
fn split_by_colon_does_not_validate_the_host() {
    assert_eq!("example.com".split_by_colon(), ("example.com", None));
    assert_eq!(
        "printer.local.:443".split_by_colon(),
        ("printer.local", Some(443u16.into()))
    );
    assert_eq!(
        "-bad.dhttp.net:1".split_by_colon(),
        ("-bad.dhttp.net", Some(1u8.into()))
    );
    assert_eq!(
        "alice.dhttp.net.".split_by_colon(),
        ("alice.dhttp.net", None)
    );
}

#[test]
fn split_by_colon_only_takes_a_suffix_from_bracketed_ipv6() {
    for ip in ["::1", "2001:db8::1:443", "::ffff:192.0.2.1"] {
        assert_eq!(ip.split_by_colon(), (ip, None));
        assert_eq!(format!("[{ip}]").split_by_colon(), (ip, None));
        assert_eq!(
            format!("[{ip}]:443").split_by_colon(),
            (ip, Some(443u16.into()))
        );
    }
}

#[test]
fn split_by_colon_leaves_port_range_checks_to_the_caller() {
    assert_eq!(
        "[::1]:65536".split_by_colon(),
        ("::1", Some(65536u32.into()))
    );
    assert_eq!(
        "localhost:65536".split_by_colon(),
        ("localhost", Some(65536u32.into()))
    );
}

#[test]
fn dhttp_lookup_preserves_sequences_beyond_port_range() {
    assert_eq!(
        "Alice.DHTTP.NET.:65536".split_by_colon(),
        ("Alice.DHTTP.NET", Some(65536u64.try_into().unwrap()))
    );
    assert_eq!(
        "alice.dhttp.net:4294967296".split_by_colon(),
        (
            "alice.dhttp.net",
            Some(4_294_967_296u64.try_into().unwrap())
        )
    );
}

#[test]
fn split_by_colon_preserves_malformed_suffixes_for_validation() {
    for name in [
        "::1.",
        "[::1",
        "[::1]:443.",
        "[not:ipv6]:443",
        "[::1]:",
        "[::1]:https",
        "[::1]:1:2",
        "[::1]:4611686018427387904",
        "alice.dhttp.net:",
        "alice.dhttp.net:1:2",
        "alice.dhttp.net:+2",
        "alice.dhttp.net:4611686018427387904",
    ] {
        assert_eq!(name.split_by_colon(), (name, None), "{name}");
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
