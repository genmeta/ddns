use std::{
    env, fs,
    io::ErrorKind,
    time::{Duration, Instant},
};

use ddns::{EndpointAddr, Family, HostId, Publish, Resolve, io::be_packet};
use dhttp::{ArcH3Endpoint, AsClient, AsServer, Router, Scope, StatusCode};
use doh3::{H3NameService, NameServer};
use dquic::Dock;
use http::header::{CACHE_CONTROL, DATE, EXPIRES, LAST_MODIFIED};
use httpdate::parse_http_date;
use qtls::{CertificateDer, PemObject};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    let ca = fs::read(root.join("ca.crt")).unwrap();
    let roots = CertificateDer::pem_slice_iter(&ca)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    qtls::RootCerts::set(roots.clone()).unwrap();
    dhttp::init().await.unwrap();

    let socket = Dock::global()
        .ephemeral_socket("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let address = socket.socket().address();
    let origin = credentials::load(&root, "origin", "localhost");
    let alice = credentials::load(&root, "alice", ALICE);
    let bob = credentials::load(&root, "bob", BOB);
    let renewed = credentials::load(&root, "renewed", ALICE);
    let mut server = NameServer::default();
    server.root_certs = roots.clone();
    let mut router = Router::default();
    server.mount(&mut router).unwrap();
    origin.serve(router);
    origin.listen(Scope::Loopback).await.unwrap();

    // No manual resolver entry. The HTTP origin goes through SystemDns.
    let url = format!("https://localhost:{}", address.port());
    let mut service = H3NameService::with_server(&url).unwrap();
    let expected = [
        EndpointAddr::direct("192.0.2.10:4433".parse().unwrap()),
        EndpointAddr::direct("192.0.2.11:4433".parse().unwrap()),
    ];
    fs::remove_dir_all(root.join("alice")).unwrap();
    let start = Instant::now();
    let lease = service
        .publish(expected.to_vec(), alice.clone())
        .await
        .unwrap();
    assert_eq!(lease, Duration::from_secs(300));
    // Trusting the test CA for the connection does not authorize its publishers.
    assert_eq!(
        service.resolve(ALICE, None, None).await.unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    service.root_certs = roots.clone();
    let found = service
        .resolve("ALICE.DHTTP.NET.:1", Some(Family::V4), None)
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    let result = &found[&HostId::new(true, alice.sequence())][&None];
    assert_eq!(result.addresses, expected);
    assert!(result.expire_at.unwrap() <= start + lease);
    assert!(
        service
            .resolve(ALICE, Some(Family::V6), Some(bob.clone()))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        service
            .resolve("missing.dhttp.net", None, None)
            .await
            .unwrap()
            .is_empty()
    );

    tokio::time::timeout(Duration::from_secs(10), async {
        let anonymous = ArcH3Endpoint::anonymous();
        let lookup = format!("{url}/api/v2/lookup");
        let (mut req, mut res) = anonymous
            .get(format!("{lookup}?host=alice.dhttp.net"))
            .await
            .unwrap();
        req.shutdown().await.unwrap();
        res.head_ready().await.unwrap();
        assert_eq!(res.status().unwrap(), StatusCode::OK);
        let headers = res.headers().unwrap();
        let date = |name| parse_http_date(headers.get(name).unwrap().to_str().unwrap()).unwrap();
        let lifetime = date(EXPIRES).duration_since(date(DATE)).unwrap().as_secs();
        assert!((1..300).contains(&lifetime));
        assert!(date(LAST_MODIFIED) <= date(DATE));
        assert_eq!(
            headers[CACHE_CONTROL],
            format!("private, max-age={lifetime}, must-revalidate")
        );
        let mut body = Vec::new();
        res.read_to_end(&mut body).await.unwrap();
        let (tail, packet) = be_packet(&body, Some((&roots, &qtls::default_provider()))).unwrap();
        assert!(tail.is_empty());
        assert_eq!(packet.answers[0].ttl, 300);

        for (query, status) in [
            ("?host=missing.dhttp.net", StatusCode::NOT_FOUND),
            ("/invalid?host=alice.dhttp.net", StatusCode::NOT_FOUND),
            (
                "?host=alice.dhttp.net&sequence=bad",
                StatusCode::BAD_REQUEST,
            ),
            (
                "?host=alice.dhttp.net&host=bob.dhttp.net",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let (mut req, res) = anonymous.get(format!("{lookup}{query}")).await.unwrap();
            req.shutdown().await.unwrap();
            res.head_ready().await.unwrap();
            assert_eq!(res.status().unwrap(), status);
            assert_eq!(res.headers().unwrap()[CACHE_CONTROL], "no-store");
        }
        for host in [
            "alice.smith",
            "dhttp.net",
            "alice.smith.dhttp.net.",
            "*.smith.dhttp.net",
        ] {
            let (mut req, res) = anonymous
                .post(format!("{url}/api/v2/publish?host={host}"))
                .await
                .unwrap();
            req.shutdown().await.unwrap();
            res.head_ready().await.unwrap();
            assert_eq!(res.status().unwrap(), StatusCode::BAD_REQUEST);
        }
        let publish = format!("{url}/api/v2/publish?host=alice.dhttp.net");
        let (mut req, res) = anonymous.post(publish.as_str()).await.unwrap();
        req.shutdown().await.unwrap();
        res.head_ready().await.unwrap();
        assert_eq!(res.status().unwrap(), StatusCode::FORBIDDEN);
        assert_eq!(res.headers().unwrap()[CACHE_CONTROL], "no-store");
        let (mut req, res) = AsClient::post(&bob, publish).await.unwrap();
        req.shutdown().await.unwrap();
        res.head_ready().await.unwrap();
        assert_eq!(res.status().unwrap(), StatusCode::FORBIDDEN);
    })
    .await
    .unwrap();

    // A connection established with the old certificate cannot publish the new one.
    let update = vec![EndpointAddr::direct("192.0.2.20:443".parse().unwrap())];
    let error = service
        .publish(update.clone(), renewed.clone())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("403"), "{error}");
    ArcH3Endpoint::from(alice.clone()).dismiss();
    service
        .publish(update.clone(), renewed.clone())
        .await
        .unwrap();
    let both = service.resolve(ALICE, None, None).await.unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(
        both[&HostId::new(true, renewed.sequence())][&None].addresses,
        update
    );
    assert_eq!(
        service.publish(vec![], renewed.clone()).await.unwrap(),
        Duration::ZERO
    );
    let remaining = service.resolve(ALICE, None, None).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(
        remaining[&HostId::new(true, alice.sequence())][&None].addresses,
        expected
    );
    ArcH3Endpoint::from(renewed).dismiss();
    assert_eq!(
        service.publish(vec![], alice).await.unwrap(),
        Duration::ZERO
    );
    assert!(service.resolve(ALICE, None, None).await.unwrap().is_empty());
    ArcH3Endpoint::from(origin).dismiss();
}
