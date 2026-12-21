use dmns::{DHTTP_MDNS_SERVICE_DOMAIN, MulticastNameExt};

#[test]
fn mdns_names_require_a_valid_host_under_local() {
    assert!("_DHTTP.LOCAL".is_mdns_name());
    for name in ["local", ".local", "-.local", "printer.local.", "notlocal"] {
        assert!(!name.is_mdns_name(), "{name}");
    }
}

#[test]
fn mdns_names_round_trip_through_the_service_domain() {
    let local = "Alice.DHTTP.NET.".local_name();
    assert_eq!(
        local,
        format!("alice{DHTTP_MDNS_SERVICE_DOMAIN}").to_ascii_lowercase()
    );
    assert_eq!(local.domain_name().as_deref(), Some("alice.dhttp.net"));
    assert_eq!("printer.local".local_name(), "printer.local");
    assert_eq!(
        "printer.local".domain_name().as_deref(),
        Some("printer.local")
    );
    assert_eq!("example.com".domain_name(), None);
}

#[test]
fn service_domain_must_start_at_a_label_boundary() {
    let domain = DHTTP_MDNS_SERVICE_DOMAIN.strip_prefix('.').unwrap();
    let name = format!("other{domain}").to_ascii_lowercase();
    assert_eq!(name.domain_name().as_deref(), Some(name.as_str()));
    assert_eq!("otherdhttp.net".local_name(), "otherdhttp.net");
}
