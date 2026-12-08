use super::*;

const NAME: &str = "alice.smith.dhttp.net";

fn endpoint(name: &str, kind_flag: u8) -> Endpoint {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let certificate = crate::test_support::leaf_params(NAME, 1, kind_flag)
        .self_signed(&key)
        .unwrap();
    Endpoint::from(
        qbase::endpoint::Endpoint::new(
            name,
            vec![certificate.der().clone()],
            qtls::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            b"test-ocsp".to_vec(),
        )
        .unwrap(),
    )
}

#[test]
fn anonymous_endpoint_is_rejected_even_for_loopback() {
    assert!(matches!(
        Publisher::new(&Endpoint::anonymous(), Scope::Loopback.into()),
        Err(PublishError::IdentityRequired)
    ));
}

#[test]
fn invalid_name_is_rejected_at_construction() {
    assert!(matches!(
        Publisher::new(
            &endpoint("Alice.smith.dhttp.net", 0),
            Scope::Loopback.into()
        ),
        Err(PublishError::InvalidName)
    ));
}

#[test]
fn secondary_credentials_are_rejected_even_for_loopback() {
    assert!(matches!(
        Publisher::new(&endpoint(NAME, 1), Scope::Loopback.into()),
        Err(PublishError::SecondaryAuthority)
    ));
}

#[test]
fn loopback_validates_credentials_without_starting_network_work() {
    let publisher = Publisher::new(&endpoint(NAME, 0), Scope::Loopback.into()).unwrap();
    assert!(publisher.external.is_none());
    assert!(publisher.mdns.is_none());
}

#[test]
fn preflight_requires_primary_credentials_without_network_work() {
    assert!(matches!(
        Publisher::validate(&endpoint(NAME, 1)),
        Err(PublishError::SecondaryAuthority)
    ));
    Publisher::validate(&endpoint(NAME, 0)).unwrap();
}

#[test]
fn internal_publication_requires_an_active_mdns_resolver() {
    assert!(matches!(
        Publisher::new(&endpoint(NAME, 0), Scope::Internal.into()),
        Err(PublishError::MdnsNotStarted)
    ));
}

#[tokio::test(start_paused = true)]
async fn dropping_the_publisher_aborts_external_renewal() {
    let renewal = tokio::spawn(std::future::pending::<()>());
    let publisher = Publisher {
        external: Some(renewal.abort_handle()),
        mdns: None,
    };
    drop(publisher);
    let result = tokio::time::timeout(std::time::Duration::from_secs(1), renewal)
        .await
        .unwrap();
    assert!(result.unwrap_err().is_cancelled());
}
