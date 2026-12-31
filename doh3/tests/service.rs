use std::io::ErrorKind;

use ddns::{Endpoint, EndpointAddr, Publish, Resolve};
use doh3::H3NameService;

mod support {
    pub mod authority;
}
use support::authority as credentials;

#[test]
fn server_url_parsing_preserves_url_errors() {
    for url in ["not a URL", "https://", "https://dns.example:99999"] {
        let error = H3NameService::with_server(url).unwrap_err();
        assert_eq!(error, url::Url::parse(url).unwrap_err());
    }
    for url in [
        "https://dns.example:4433/",
        "https://other-dhttp.net/",
        "https://dns.example/api?x=1#fragment",
    ] {
        H3NameService::with_server(url).unwrap();
    }
}

#[tokio::test]
async fn dhttp_rejects_invalid_request_origins() {
    for url in ["http://dns.example", "https://user:pass@dns.example"] {
        let service = H3NameService::with_server(url).unwrap();
        let error = service
            .resolve("alice.dhttp.net", None, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn rejects_dhttp_server_names_before_resolution() {
    for url in [
        "https://dhttp.net/",
        "https://dns.dhttp.net/",
        "https://dns~/",
        "https://~/",
        "https://DNS.DHTTP.NET./",
        "https://DHTTP.NET./",
        "dhttp://DNS.DHTTP.NET/",
    ] {
        let service = H3NameService::with_server(url).unwrap();
        let error = service
            .resolve("alice.dhttp.net", None, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
        assert!(error.to_string().contains("SystemDns"), "{error}");
    }
}

#[tokio::test]
async fn rejects_invalid_lookup_names_without_network_initialization() {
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
}

#[tokio::test]
async fn invalid_addresses_and_credentials_never_cause_withdrawal() {
    let service = H3NameService::with_server("https://dns.example/").unwrap();
    let name = "alice.dhttp.net";
    let primary = credentials::endpoint(name, 1, 0);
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
    ] {
        assert_eq!(
            service.publish(addrs, owner).await.unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
}
