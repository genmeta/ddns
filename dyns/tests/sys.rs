use std::io::ErrorKind;

use ddns::{EndpointAddr, Family, HostId, Resolve, SystemDns};

// The inferred type becomes ambiguous if SystemDns gains Publish.
#[test]
fn system_dns_only_implements_resolve() {
    trait Check<T> {
        fn check() {}
    }
    impl<T: Resolve> Check<()> for T {}
    impl<T: ddns::Publish> Check<u8> for T {}
    <SystemDns as Check<_>>::check();
}

#[tokio::test]
async fn localhost_resolves_to_one_unbound_host_in_the_requested_family() {
    for (name, port) in [
        ("localhost", 443),
        ("localhost:8443", 8443),
        ("localhost: 8443", 8443),
    ] {
        let hosts = SystemDns
            .resolve(name, Some(Family::V4), None)
            .await
            .unwrap();
        assert_eq!(hosts.len(), 1);
        let bindings = &hosts[&HostId::new(true, 0u8.into())];
        assert_eq!(bindings.len(), 1);
        let result = &bindings[&None];
        assert_eq!(result.expire_at, None);
        let addresses = &result.addresses;
        assert!(!addresses.is_empty());
        for (index, addr) in addresses.iter().enumerate() {
            assert!(addr.is_ipv4());
            assert_eq!(addr.port(), port);
            assert!(!addresses[..index].contains(addr));
        }
    }
}

#[tokio::test]
async fn literals_preserve_ports_and_bare_ipv6_uses_the_default_port() {
    for (name, expected) in [
        ("127.0.0.1", "127.0.0.1:443"),
        ("127.0.0.1:8080", "127.0.0.1:8080"),
        ("::443", "[::443]:443"),
        ("[::1]", "[::1]:443"),
        ("[::1]:9443", "[::1]:9443"),
    ] {
        let hosts = SystemDns.resolve(name, None, None).await.unwrap();
        let result = &hosts[&HostId::new(true, 0u8.into())][&None];
        assert_eq!(result.expire_at, None);
        assert_eq!(
            result.addresses,
            [EndpointAddr::direct(expected.parse().unwrap())]
        );
    }
    for (name, family) in [("127.0.0.1", Family::V6), ("[::1]:9443", Family::V4)] {
        assert!(
            SystemDns
                .resolve(name, Some(family), None)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn dhttp_sequences_are_never_treated_as_system_ports() {
    for name in [
        "dhttp.net",
        "alice.dhttp.net",
        "ALICE.DHTTP.NET.:7",
        "alice.dhttp.net:65536",
        "alice.dhttp.net:999999999999999999999",
    ] {
        assert_eq!(
            SystemDns
                .resolve(name, None, None)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported,
            "{name}"
        );
    }
}

#[tokio::test]
async fn invalid_hosts_and_ports_are_rejected() {
    for name in [
        "",
        ":443",
        "localhost:",
        "localhost:65536",
        "localhost:https",
        "[::1]:bad",
    ] {
        assert_eq!(
            SystemDns
                .resolve(name, None, None)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput,
            "{name}"
        );
    }
}
