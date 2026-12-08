use super::*;

#[test]
fn publish_url_percent_encodes_name() {
    let url = publish_url(
        &url::Url::parse("https://dns.example:4433/").unwrap(),
        "demo name.dhttp.net",
    );
    assert_eq!(
        url.as_str(),
        "https://dns.example:4433/api/v2/publish?host=demo+name.dhttp.net"
    );
}

#[tokio::test]
async fn publisher_validates_endpoint_name_at_construction() {
    let origin: Url = "https://dns.example/".parse().unwrap();
    assert!(matches!(
        DdnsPublisher::new(origin.clone(), &dhttp::Endpoint::anonymous()),
        Err(BuildPublisherError::IdentityRequired)
    ));

    let key = rcgen::KeyPair::generate().unwrap();
    let name = "alice.smith.dhttp.net";
    let cert = rcgen::CertificateParams::new(vec![name.into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let ep = |name| {
        dhttp::Endpoint::from(
            qbase::endpoint::Endpoint::new(
                name,
                vec![cert.der().clone()],
                qtls::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
                b"test-ocsp".to_vec(),
            )
            .unwrap(),
        )
    };
    for invalid in ["alice.smith", "Alice.smith.dhttp.net", "*.smith.dhttp.net"] {
        assert!(matches!(
            DdnsPublisher::new(origin.clone(), &ep(invalid)),
            Err(BuildPublisherError::InvalidName)
        ));
    }
    let publisher = DdnsPublisher::new(origin.clone(), &ep(name)).unwrap();
    assert_eq!(publisher.name(), name);
    assert_eq!(publisher.server_origin(), &origin);
}
