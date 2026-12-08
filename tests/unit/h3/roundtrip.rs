use std::{
    env, fs,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use dhttp::{Body, HandshakeSummary, Scope};
use futures::StreamExt;
use http_body_util::{BodyExt, Full};
use qdns::{EndpointAddr, Family, NameService, Publish, Source};
use qprotocol::Dock;
use qtls::{CertificateDer, PemObject};

use super::H3Resolver;
use crate::{
    DdnsPublisher, Resolver,
    candidates::EndpointLookup,
    h3::H3LookupError,
    wire::{
        CONTENT_DIGEST_HEADER, MultiResponse, ResponseRecord, SIGNATURE_HEADER,
        SIGNATURE_INPUT_HEADER, SignatureFields, be_packet, encode_authority_packet,
    },
};

#[path = "../../support/h3_credentials.rs"]
mod credentials;

#[tokio::test]
#[ignore = "requires OpenSSL and local UDP socket permission"]
async fn named_publication_and_anonymous_lookup_roundtrip() {
    let root = env::temp_dir().join(format!("ddns-h3-roundtrip-{}", std::process::id()));
    let _files = scopeguard::guard(root.clone(), |root| {
        let _ = fs::remove_dir_all(root);
    });
    credentials::generate(
        &root,
        &[("origin", "localhost"), ("client", "client.dhttp.net")],
    );
    dhttp::init().await.unwrap();
    let ca = fs::read(root.join("ca.crt")).unwrap();
    let roots = CertificateDer::pem_slice_iter(&ca)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    qtls::RootCerts::set(roots).unwrap();

    let socket = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = socket.socket().address();
    let origin = credentials::load(&root, "origin", "localhost");
    let client = credentials::load(&root, "client", "client.dhttp.net");
    let expected = EndpointAddr::direct("192.0.2.10:4433".parse().unwrap());
    let authority = client.local_authority().unwrap().unwrap();
    let dns = encode_authority_packet(&authority, "client.dhttp.net", [expected]).unwrap();
    let signature = SignatureFields::sign(&dns, &authority).unwrap();
    let client_cert = client.identity().unwrap().cert_chain()[0].clone();
    let answer =
        MultiResponse::new([ResponseRecord::new(signature, dns, client_cert.to_vec())]).encode();
    let lookups = Arc::new(AtomicUsize::new(0));
    let publishes = Arc::new(AtomicUsize::new(0));
    let _listener = {
        let lookups = lookups.clone();
        let publishes = publishes.clone();
        origin
            .listen(
                Scope::Loopback.into(),
                tower::service_fn(move |request: http::Request<Body>| {
                    let answer = answer.clone();
                    let client_cert = client_cert.clone();
                    let lookups = lookups.clone();
                    let publishes = publishes.clone();
                    async move {
                        assert_eq!(request.version(), http::Version::HTTP_3);
                        assert_eq!(
                            request.uri().authority().unwrap().port_u16(),
                            Some(address.port())
                        );
                        let handshake = request.extensions().get::<HandshakeSummary>().unwrap();
                        let mut response = http::Response::new(Full::new(Bytes::new()));
                        match request.uri().path() {
                            "/api/v2/publish" => {
                                assert_eq!(
                                    handshake.remote.as_ref().unwrap().name(),
                                    "client.dhttp.net"
                                );
                                assert_eq!(request.method(), http::Method::POST);
                                assert_eq!(request.uri().query(), Some("host=client.dhttp.net"));
                                assert_eq!(
                                    request.headers()[http::header::CONTENT_TYPE],
                                    "application/octet-stream"
                                );
                                let fields = SignatureFields {
                                    content_digest: request.headers()[CONTENT_DIGEST_HEADER]
                                        .as_bytes()
                                        .to_vec(),
                                    signature_input: request.headers()[SIGNATURE_INPUT_HEADER]
                                        .as_bytes()
                                        .to_vec(),
                                    signature: request.headers()[SIGNATURE_HEADER]
                                        .as_bytes()
                                        .to_vec(),
                                };
                                let body = request.into_body().collect().await?.to_bytes();
                                assert!(fields.verify(&body, client_cert.as_ref()).unwrap());
                                let (remaining, packet) = be_packet(&body).unwrap();
                                assert!(remaining.is_empty());
                                assert!(packet.answers.len() <= 1);
                                if let Some(answer) = packet.answers.first() {
                                    assert_eq!(answer.name(), "client.dhttp.net");
                                }
                                response.headers_mut().insert(
                                    "dhttp-dns-lease-millis",
                                    if packet.answers.is_empty() {
                                        "0"
                                    } else {
                                        "30000"
                                    }
                                    .parse()
                                    .unwrap(),
                                );
                                publishes.fetch_add(1, Ordering::SeqCst);
                            }
                            "/api/v2/lookup" => {
                                assert!(handshake.remote.is_none());
                                assert_eq!(request.method(), http::Method::GET);
                                let query = request.uri().query().unwrap();
                                lookups.fetch_add(1, Ordering::SeqCst);
                                if query.starts_with("host=missing.dhttp.net") {
                                    *response.status_mut() = http::StatusCode::NOT_FOUND;
                                } else {
                                    assert!(query.starts_with("host=client.dhttp.net"));
                                    *response.body_mut() = Full::new(Bytes::from(answer));
                                }
                            }
                            path => panic!("unexpected DNS API path: {path}"),
                        }
                        Ok::<_, dhttp::BoxError>(response)
                    }
                }),
            )
            .unwrap()
    };

    let url = format!("https://localhost:{}/", address.port());
    let resolver = Arc::new(H3Resolver::new(url.parse().unwrap()).unwrap());
    let _local = Resolver::new(Scope::Loopback.into()).unwrap();
    NameService::add(resolver.clone());
    let publisher = DdnsPublisher::new(url.parse().unwrap(), &client).unwrap();
    let lookup = EndpointLookup::exact(1u8.into()).with_family(Some(Family::V4));
    let candidates = tokio::time::timeout(
        Duration::from_secs(10),
        resolver.lookup_candidates(
            "client.dhttp.net:1",
            EndpointLookup::all().with_family(Some(Family::V4)),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(candidates.groups[0].endpoints, vec![expected]);
    assert_eq!(candidates.groups[0].chain.sequence().get(), 1);
    let before_repeat = lookups.load(Ordering::SeqCst);
    resolver
        .lookup_candidates("client.dhttp.net", lookup)
        .await
        .unwrap();
    assert_eq!(lookups.load(Ordering::SeqCst), before_repeat + 1);
    tokio::time::timeout(
        Duration::from_secs(10),
        Publish::publish(&publisher, &mut std::iter::once(expected)),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(publishes.load(Ordering::SeqCst), 1);

    // Publication and withdrawal retain the loaded credentials after profile deletion.
    fs::remove_dir_all(root.join("client")).unwrap();
    assert_eq!(
        publisher.publish([expected]).await.unwrap(),
        Duration::from_secs(30)
    );
    assert_eq!(publisher.publish([]).await.unwrap(), Duration::ZERO);
    assert_eq!(publishes.load(Ordering::SeqCst), 3);
    let record = tokio::time::timeout(Duration::from_secs(10), async {
        NameService::get()
            .lookup("client.dhttp.net", "443", Some(Family::V4))
            .await
            .unwrap()
            .filter(|(source, _)| std::future::ready(matches!(source, Source::Doh { .. })))
            .next()
            .await
    })
    .await
    .unwrap();
    assert_eq!(
        record,
        Some((
            Source::Doh {
                url: Arc::from(url.trim_end_matches('/'))
            },
            expected
        ))
    );
    assert!(matches!(
        resolver.lookup("missing.dhttp.net", "443", None).await,
        Err(H3LookupError::NoRecordFound)
    ));
}
