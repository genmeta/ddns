use std::{
    env, fs,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use ddns::{
    EndpointAddr, Family, HostId, Publish, Resolve,
    io::{Packet, RData, be_packet},
};
use dhttp::{
    Body, HandshakeSummary, Scope,
    resolve::{NameService, SystemDNS},
};
use doh3::Doh3;
use http_body_util::{BodyExt, Full};
use qprotocol::Dock;
use qtls::{CertificateDer, PemObject};

mod support {
    pub mod h3_credentials;
}
use support::h3_credentials as credentials;

#[tokio::test]
#[ignore = "requires OpenSSL and local UDP socket permission"]
async fn per_request_identities_signed_publication_lookup_and_withdrawal() {
    const ALICE: &str = "Alice.DHTTP.NET";
    const BOB: &str = "bob.dhttp.net";
    let root = env::temp_dir().join(format!("ddns-h3-roundtrip-{}", std::process::id()));
    let _files = scopeguard::guard(root.clone(), |root| {
        let _ = fs::remove_dir_all(root);
    });
    credentials::generate(
        &root,
        &[
            ("origin", "localhost"),
            ("alice", ALICE),
            ("bob", BOB),
            ("renewed", ALICE),
        ],
    );
    dhttp::init().await.unwrap();
    NameService::add(Arc::new(SystemDNS));
    let ca = fs::read(root.join("ca.crt")).unwrap();
    let roots = CertificateDer::pem_slice_iter(&ca)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    qtls::RootCerts::set(roots.clone()).unwrap();

    let socket = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = socket.socket().address();
    let origin = dhttp::Endpoint::from(credentials::load(&root, "origin", "localhost"));
    let alice = credentials::load(&root, "alice", ALICE);
    let bob = credentials::load(&root, "bob", BOB);
    let renewed = credentials::load(&root, "renewed", ALICE);
    let expected = [
        EndpointAddr::direct("192.0.2.10:4433".parse().unwrap()),
        EndpointAddr::direct("192.0.2.11:4433".parse().unwrap()),
    ];
    let published = Arc::new(Mutex::new(Vec::new()));
    let publisher_roots = roots.clone();
    let owners = [alice.clone(), bob.clone(), renewed.clone()];
    let observed = Arc::new(Mutex::new(Vec::new()));
    let requests = observed.clone();
    let listener = origin
        .listen(
            Scope::Loopback.into(),
            tower::service_fn(move |request: http::Request<Body>| {
                let published = published.clone();
                let roots = publisher_roots.clone();
                let owners = owners.clone();
                let requests = requests.clone();
                async move {
                    let handshake = request.extensions().get::<HandshakeSummary>().unwrap();
                    let remote = handshake.remote.as_ref();
                    let peer = remote.map(|authority| authority.name().to_owned());
                    let handshake_key = remote.map(|peer| peer.certificates()[0].clone());
                    let query = request.uri().query().unwrap().to_owned();
                    assert_eq!(request.version(), http::Version::HTTP_3);
                    assert_eq!(request.uri().port_u16(), Some(address.port()));
                    let mut response = http::Response::new(Full::new(Bytes::new()));
                    let mut signer = None;
                    match request.uri().path() {
                        "/api/v2/lookup" => {
                            assert_eq!(request.method(), http::Method::GET);
                            if query == "host=missing.dhttp.net" {
                                *response.status_mut() = http::StatusCode::NOT_FOUND;
                            } else {
                                // Repack the published RR under a new DNS header without re-signing.
                                let packet =
                                    Packet::answer_records(42, published.lock().unwrap().clone());
                                *response.body_mut() =
                                    Full::new(Bytes::from(packet.to_bytes().unwrap()));
                            }
                        }
                        "/api/v2/publish" => {
                            assert_eq!(request.method(), http::Method::POST);
                            let name = peer.as_deref().unwrap();
                            let host = name.to_ascii_lowercase();
                            assert_eq!(query, format!("host={host}"));
                            assert_eq!(
                                request.headers()[http::header::CONTENT_TYPE],
                                "application/octet-stream"
                            );
                            for field in ["content-digest", "signature-input", "signature"] {
                                assert!(!request.headers().contains_key(field));
                            }
                            let bytes = request.into_body().collect().await.unwrap().to_bytes();
                            let (remaining, packet) = be_packet(&bytes, Some(&roots)).unwrap();
                            assert!(remaining.is_empty());
                            assert!(packet.is_response());
                            assert_eq!(packet.answers.len(), 1);
                            let answer = &packet.answers[0];
                            assert_eq!(answer.name(), host);
                            let cert = &answer.credential.as_ref().unwrap().cert;
                            signer = owners.iter().position(|owner| {
                                owner.name() == name && &owner.cert_chain()[0] == cert
                            });
                            let owner = &owners[signer.expect("missing valid owner signature")];
                            // dhttp 0.8 can reuse an established handshake after a same-name rotation.
                            let same_certificate =
                                handshake_key.as_ref() == Some(&owner.cert_chain()[0]);
                            assert!(
                                same_certificate
                                    || (signer == Some(2)
                                        && handshake_key.as_ref()
                                            == Some(&owners[0].cert_chain()[0]))
                            );
                            let RData::E(record) = answer.data() else {
                                panic!("expected E record")
                            };
                            assert!(record.is_primary());
                            assert_eq!(record.sequence(), owner.sequence());
                            let lease = if record.addresses().is_empty() {
                                published.lock().unwrap().clear();
                                "0"
                            } else {
                                assert_eq!(record.addresses().as_slice(), &expected);
                                *published.lock().unwrap() = packet.answers;
                                "30000"
                            };
                            response
                                .headers_mut()
                                .insert("dhttp-dns-lease-millis", lease.parse().unwrap());
                        }
                        path => panic!("unexpected DNS API path: {path}"),
                    }
                    requests.lock().unwrap().push((peer, query, signer));
                    Ok::<_, dhttp::BoxError>(response)
                }
            }),
        )
        .unwrap();

    let url = format!("https://localhost:{}/", address.port());
    let mut service = Doh3::with_server(&url).unwrap();
    fs::remove_dir_all(root.join("alice")).unwrap();
    assert_eq!(
        service
            .publish(expected.to_vec(), alice.clone())
            .await
            .unwrap(),
        Duration::from_secs(30)
    );
    // Trusting the test CA for the connection does not authorize its publishers.
    assert_eq!(
        service.resolve(ALICE, None, None).await.unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    service.publisher_roots = roots;
    let other = service.clone();
    let found = other
        .resolve("ALICE.DHTTP.NET.:1", Some(Family::V4), None)
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    let result = &found[&HostId::new(true, alice.sequence())];
    assert_eq!(result.len(), 1);
    assert_eq!(result[&None].addresses, expected);
    assert!(result[&None].expire_at.is_some());
    drop(other);
    assert!(
        service
            .resolve("missing.dhttp.net", None, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        service
            .resolve(ALICE, Some(Family::V6), Some(bob.clone()))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        service.publish(vec![], alice).await.unwrap(),
        Duration::ZERO
    );
    assert!(service.resolve(ALICE, None, None).await.unwrap().is_empty());
    for owner in [bob, renewed] {
        assert_eq!(
            service.publish(expected.to_vec(), owner).await.unwrap(),
            Duration::from_secs(30)
        );
    }
    assert_eq!(
        *observed.lock().unwrap(),
        [
            (Some(ALICE.into()), "host=alice.dhttp.net".into(), Some(0)),
            (None, "host=alice.dhttp.net".into(), None),
            (None, "host=alice.dhttp.net&sequence=1".into(), None),
            (None, "host=missing.dhttp.net".into(), None),
            (Some(BOB.into()), "host=alice.dhttp.net".into(), None),
            (Some(ALICE.into()), "host=alice.dhttp.net".into(), Some(0)),
            (None, "host=alice.dhttp.net".into(), None),
            (Some(BOB.into()), "host=bob.dhttp.net".into(), Some(1)),
            (Some(ALICE.into()), "host=alice.dhttp.net".into(), Some(2)),
        ]
    );
    drop(listener);
    dhttp::shutdown().await.unwrap();
}
