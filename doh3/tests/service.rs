use std::io::ErrorKind;

use ddns::{Endpoint, EndpointAddr, Publish, Resolve};
use doh3::H3NameService;

mod support {
    pub mod authority;
}
use support::authority as credentials;

#[test]
fn origin_validation_blocks_recursive_and_non_origin_urls() {
    for url in [
        "not a URL",
        "http://dns.example",
        "https://dhttp.net/",
        "https://dns.dhttp.net/",
        "https://dns~/",
        "https://~/",
        "https://DNS.DHTTP.NET./",
        "https://DHTTP.NET./",
        "https://dns.example/api",
        "https://user:pass@dns.example",
        "https://dns.example?x",
        "https://dns.example#fragment",
    ] {
        assert!(H3NameService::with_server(url).is_err(), "{url}");
    }
    assert!(H3NameService::with_server("https://dns.example:4433/").is_ok());
    assert!(H3NameService::with_server("https://other-dhttp.net/").is_ok());
}

#[tokio::test]
async fn rejects_invalid_names_without_network_initialization() {
    let service = H3NameService::with_server("https://dns.example/").unwrap();
    for name in [
        "dns.example",
        "printer.local",
        "127.0.0.1",
        "dhttp.net",
        "demo.dhttp.net:invalid",
    ] {
        assert_eq!(
            service.resolve(name, None, None).await.unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    for name in [
        "alice.smith",
        "dhttp.net",
        "alice.smith.dhttp.net.",
        "*.smith.dhttp.net",
    ] {
        let owner = credentials::endpoint(name, 1, 0);
        assert_eq!(
            service.publish(vec![], owner).await.unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
}

#[tokio::test]
async fn invalid_addresses_and_credentials_never_cause_withdrawal() {
    let service = H3NameService::with_server("https://dns.example/").unwrap();
    let name = "alice.dhttp.net";
    let primary = credentials::endpoint(name, 1, 0);
    let secondary = credentials::endpoint(name, 1, 1);
    let key = rcgen::KeyPair::generate().unwrap();
    let wrong_key = Endpoint::new(
        name,
        primary.cert_chain().to_vec(),
        qtls::load_private_key(
            rustls_pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap(),
        vec![1],
    );
    let address = EndpointAddr::direct("192.0.2.10:4433".parse().unwrap());
    let mixed = EndpointAddr::Mediate {
        agent: "[::1]:443".parse().unwrap(),
        outer: "127.0.0.1:8443".parse().unwrap(),
    };
    for (addrs, owner) in [
        (vec![mixed], primary.clone()),
        (vec![address, mixed], primary.clone()),
        // Each IPv4 address occupies seven bytes, including its descriptor.
        (vec![address; 10_000], primary),
        (vec![address], wrong_key.clone()),
        (vec![], wrong_key),
        (vec![address], secondary.clone()),
        (vec![], secondary),
    ] {
        assert_eq!(
            service.publish(addrs, owner).await.unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
}
