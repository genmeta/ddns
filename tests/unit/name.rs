use super::*;

#[test]
fn dhttp_lookup_preserves_sequences_beyond_port_range() {
    assert_eq!(
        parse_dhttp_lookup("Alice.DHTTP.NET.:65536"),
        Some(("Alice.DHTTP.NET", Some(65536u32.try_into().unwrap())))
    );
    assert_eq!(parse_dhttp_lookup("DHTTP.NET."), Some(("DHTTP.NET", None)));
    for name in [
        "example.com",
        "evil-dhttp.net",
        "::1",
        "alice.dhttp.net:1:2",
        "alice.dhttp.net:+2",
        "alice.dhttp.net:2147483648",
        "-bad.dhttp.net",
        "alice.dhttp.net..",
    ] {
        assert_eq!(parse_dhttp_lookup(name), None, "{name}");
    }
}

#[test]
fn mdns_names_distinguish_sequences_from_ports() {
    assert_eq!(
        parse_mdns_lookup("printer.LOCAL.:443"),
        Some(("printer.LOCAL", None))
    );
    assert_eq!(parse_mdns_lookup("printer.local:65536"), None);
    assert_eq!(parse_mdns_lookup("[printer.local]:443"), None);
    assert_eq!(parse_mdns_lookup("printer.local.."), None);
    assert_eq!(
        parse_mdns_lookup("alice.dhttp.net:2"),
        Some(("alice.dhttp.net", Some(2u8.into())))
    );
    assert!(valid_mdns_service_name("_DHTTP.local"));
    assert!(!valid_mdns_service_name("local"));
    assert!(!valid_mdns_service_name("-.local"));
    assert_eq!(
        to_mdns_local_name("_DHTTP.Local", "Alice.DHTTP.NET."),
        "alice._dhttp.local"
    );
}

#[test]
fn publisher_names_must_be_canonical() {
    assert!(valid_publisher_name("alice.smith.dhttp.net"));
    for name in [
        "Alice.smith.dhttp.net",
        "*.smith.dhttp.net",
        "alice.smith",
        "alice.smith.dhttp.net:1",
    ] {
        assert!(!valid_publisher_name(name), "{name}");
    }
}
