use super::*;

#[test]
fn lookup_url_encodes_exact_sequence() {
    let lookup = EndpointLookup::exact(dhttp_identity::certificate::CertificateSequence::from(1u8));
    assert_eq!(
        lookup_url(
            &url::Url::parse("https://dns.example/").unwrap(),
            "demo.dhttp.net",
            lookup,
        )
        .as_str(),
        "https://dns.example/api/v2/lookup?host=demo.dhttp.net&sequence=1"
    );
}

#[test]
fn permanent_h3_failures_are_not_retryable() {
    for source in [
        dhttp::Error::NetworkNotInitialized,
        dhttp::Error::InvalidRequest("invalid lookup".to_owned()),
        dhttp::Error::RemoteIdentityChanged,
    ] {
        assert!(!is_retryable(&H3LookupError::Request { source }));
    }
    let transport_failure = H3LookupError::Request {
        source: io::Error::from(io::ErrorKind::ConnectionReset).into(),
    };
    assert!(is_retryable(&transport_failure));

    let bad_message = dhttp::Http3ErrorCode::MessageError.stream("invalid response body");
    assert!(!is_retryable(&H3LookupError::Body {
        source: bad_message.into()
    }));
    let closed_stream = dhttp::Http3ErrorCode::RequestIncomplete.stream("response stream closed");
    assert!(is_retryable(&H3LookupError::Body {
        source: closed_stream.into()
    }));
}

#[test]
fn quic_errors_are_not_retryable() {
    use qbase::{
        error::{AppError, ErrorKind, QuicError},
        varint::VarInt,
    };
    for kind in [
        ErrorKind::NoViablePath,
        ErrorKind::None,
        ErrorKind::Crypto(42),
        ErrorKind::Crypto(120),
        ErrorKind::ProtocolViolation,
    ] {
        let error = qbase::error::Error::from(QuicError::with_default_fty(kind, "test"));
        assert!(!is_retryable(&H3LookupError::Request {
            source: error.into()
        }));
    }
    let error = qbase::error::Error::from(AppError::new(VarInt::from(1u8), "rejected"));
    assert!(!is_retryable(&H3LookupError::Request {
        source: error.into()
    }));
}

#[tokio::test]
async fn candidate_lookup_rejects_unsupported_names_and_recursive_origins() {
    assert!(matches!(
        H3Resolver::new("https://dns.dhttp.net/".parse().unwrap()),
        Err(InvalidServerOrigin::DhttpOrigin)
    ));
    let mut resolver = H3Resolver::new("https://dns.example:4433/".parse().unwrap()).unwrap();
    resolver
        .publish(&mut std::iter::once(EndpointAddr::direct(
            "127.0.0.1:443".parse().unwrap(),
        )))
        .await
        .unwrap();
    for name in [
        "dns.example",
        "printer.local",
        "127.0.0.1",
        "demo.dhttp.net:invalid",
    ] {
        assert!(matches!(
            resolver
                .lookup_candidates(name, EndpointLookup::all())
                .await,
            Err(H3LookupError::NoRecordFound)
        ));
        assert!(matches!(
            resolver.lookup(name, "", None).await,
            Err(H3LookupError::NoRecordFound)
        ));
    }
    // Exercise the guard directly. The constructor already refuses this origin.
    resolver.server_origin = "https://origin.dhttp.net/".parse().unwrap();
    assert!(matches!(
        resolver
            .lookup_candidates("ORIGIN.DHTTP.NET.:70000", EndpointLookup::all())
            .await,
        Err(H3LookupError::NoRecordFound)
    ));
}
