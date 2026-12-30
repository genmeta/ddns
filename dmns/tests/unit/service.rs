use std::net::Ipv4Addr;

use ddns::{E, Endpoint, EndpointAddr};

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/service.rs"));

fn loopback() -> (u32, IpAddr) {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    (crate::support::index(ip), ip)
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires permission to bind mDNS UDP sockets")]
async fn quit_and_drop_release_both_sockets_even_without_traffic() {
    for explicit in [true, false] {
        let mdns = MulticastNameService::with(
            |_, _, _| None,
            Arc::from([]),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .unwrap();
        let service = Arc::downgrade(&mdns.service);
        tokio::task::yield_now().await;
        if explicit {
            mdns.quit();
        } else {
            drop(mdns);
        }
        time::timeout(Duration::from_secs(1), async {
            while service.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires permission to bind mDNS UDP sockets")]
async fn query_distinguishes_sequences_from_ports_before_sending() {
    let mdns = MulticastNameService::with(
        |_, _, _| None,
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    for name in ["printer.LOCAL.:65535", "alice.dhttp.net:65536"] {
        assert_eq!(
            mdns.query(name, Duration::ZERO).await.unwrap_err().kind(),
            io::ErrorKind::NotConnected,
            "{name}"
        );
    }
    for name in [
        "printer.local:65536",
        "printer.local:bad",
        "[printer.local]:443",
        "printer.local..",
        "example.com:443",
        "alice.dhttp.net:bad",
        "alice.dhttp.net:4611686018427387904",
    ] {
        assert_eq!(
            mdns.query(name, Duration::ZERO).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "{name}"
        );
    }
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn query_ids_are_released_on_send_failure_cancellation_and_completion() {
    let mdns = MulticastNameService::with(
        |_, _, _| None,
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    let queries = &mdns.service.queries;
    let name = "no-response.local";
    assert_eq!(
        mdns.query(name, Duration::ZERO).await.unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert!(queries.lock().unwrap().is_empty());

    let (index, ip) = loopback();
    mdns.join(index, ip).unwrap();
    let mut active = Vec::new();
    for _ in 0..MAX_QUERIES {
        let mut query = Box::pin(mdns.query(name, Duration::from_secs(60)));
        tokio::select! {
            biased;
            _ = &mut query => panic!("query returned early"),
            _ = tokio::task::yield_now() => {}
        }
        active.push(query);
    }
    assert_eq!(queries.lock().unwrap().len(), MAX_QUERIES);
    assert!(!queries.lock().unwrap().contains_key(&0));
    assert_eq!(
        mdns.query(name, Duration::ZERO).await.unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    active.pop();
    assert!(mdns.query(name, Duration::ZERO).await.unwrap().is_empty());
    assert_eq!(queries.lock().unwrap().len(), MAX_QUERIES - 1);
    drop(active);
    assert!(queries.lock().unwrap().is_empty());
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn only_matching_replies_fill_the_active_query() {
    let (index, ip) = loopback();
    let mdns = MulticastNameService::with(
        |_, _, _| None,
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    mdns.join(index, ip).unwrap();
    let name = "answers.local";
    let mut query = Box::pin(mdns.query("answers.LOCAL.:443", Duration::from_millis(200)));
    tokio::select! {
        biased;
        _ = &mut query => panic!("query returned early"),
        _ = tokio::task::yield_now() => {}
    }
    let id = *mdns.service.queries.lock().unwrap().keys().next().unwrap();
    let local = EndpointAddr::direct((ip, 443).into());
    let other = "192.0.2.10:443".parse().unwrap();
    let v6 = "[::1]:443".parse().unwrap();
    let send = |id, name: &str, seq: u8| {
        let record = E::new(true, seq.into(), None, [other, local, v6]);
        let v6_only = E::new(true, 5u8.into(), None, [v6]);
        Packet::answer_e_records(id, [(name, [record, v6_only].as_slice())])
            .to_bytes()
            .unwrap()
    };
    let socket = &mdns.service.sock4;
    socket.send(index, ip, &send(id, name, 1)).await.unwrap();
    socket
        .send(index, ip, &send(id, "other.local", 2))
        .await
        .unwrap();
    socket
        .send(index, ip, &send(id.wrapping_add(1), name, 3))
        .await
        .unwrap();
    let hosts = query.await.unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(
        hosts[&HostId::new(true, 1u8.into())][&Some(ip)].addresses,
        [local, other]
    );
    assert!(mdns.service.queries.lock().unwrap().is_empty());
    socket.send(index, ip, &send(id, name, 4)).await.unwrap();
    assert!(
        mdns.query("other.local", Duration::from_millis(50))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(mdns.service.queries.lock().unwrap().is_empty());
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn deduplicates_questions_and_ignores_retired_query_types() {
    use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
    let (index, ip) = loopback();
    let name = "dedup-alice.dhttp.net";
    let owner = crate::support::owner(name, "7:test", vec![ClientAuth, ServerAuth]);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let log = calls.clone();
    let mdns = MulticastNameService::with(
        move |host, ifindex, bound| {
            // Other tests can multicast on the same loopback interface.
            if !host.starts_with("dedup-") {
                return None;
            }
            log.lock().unwrap().push((host.to_owned(), ifindex, bound));
            Some(crate::support::answer(
                &owner,
                EndpointAddr::direct((bound, 8443).into()),
            ))
        },
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    mdns.join(index, ip).unwrap();
    let mut packet = Packet::query(format!("Dedup-Alice{DHTTP_MDNS_SERVICE_DOMAIN}."), 42);
    packet.questions[0].qtype = QueryType::E;
    packet.questions.push(packet.questions[0].clone());
    for code in [16, 267, 268, 269] {
        packet.questions.push(ddns::io::Question {
            name: format!("dedup-{code}.local"),
            qtype: QueryType::from(code),
            ..packet.questions[0].clone()
        });
    }
    packet.questions.push(ddns::io::Question {
        name: "dedup-ch.local".to_string(),
        qclass: QueryClass::CH,
        ..packet.questions[0].clone()
    });
    mdns.service
        .sock4
        .send(index, ip, &packet.to_bytes().unwrap())
        .await
        .unwrap();
    time::timeout(Duration::from_secs(1), async {
        while calls.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*calls.lock().unwrap(), vec![(name.to_string(), index, ip)]);
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn only_trusted_signed_and_unsigned_records_reach_the_query() {
    use ddns::Signer;
    use rustls::SignatureScheme;

    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer =
        rcgen::CertifiedIssuer::self_signed(ca, rcgen::KeyPair::generate().unwrap()).unwrap();
    let name = "signed.dhttp.net";
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 14],
            b"\x04\x067:test".to_vec(),
        ));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.signed_by(&key, &issuer).unwrap();
    let key = rustls::crypto::ring::sign::any_supported_type(&key.into()).unwrap();
    let owner = Endpoint::new(name, vec![cert.der().clone()], key, vec![]);
    let signer = Signer::new(owner, SignatureScheme::ED25519);
    let signed = |name: &str, sequence: u8| {
        let data = E::new(
            false,
            sequence.into(),
            None,
            ["192.168.2.4:443".parse().unwrap()],
        );
        let mut rr = ResourceRecord::new(name.local_name(), Class::IN, 300, RData::E(data));
        rr.credential = Some(signer.sign(&rr).unwrap());
        rr
    };
    let (index, ip) = loopback();
    let mdns = MulticastNameService::with(
        |_, _, _| None,
        Arc::from([issuer.der().clone()]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    mdns.join(index, ip).unwrap();
    for (host, accepted) in [(name, true), ("wrong.dhttp.net", false)] {
        let mut query = Box::pin(mdns.query(host, Duration::from_millis(150)));
        tokio::select! {
            biased;
            _ = &mut query => panic!("query returned early"),
            _ = tokio::task::yield_now() => {}
        }
        let id = *mdns.service.queries.lock().unwrap().keys().next().unwrap();
        let mut tampered = signed(host, 7);
        // Keep the signed name, sequence and certificate valid. Only change the address.
        tampered.data = RData::E(E::new(
            false,
            7u8.into(),
            None,
            ["192.168.2.99:443".parse().unwrap()],
        ));
        let mut unsigned = signed(host, 10);
        unsigned.credential = None;
        let packet = Packet::answer_records(
            id,
            vec![signed(host, 7), tampered, signed(host, 8), unsigned],
        );
        mdns.service
            .sock4
            .send(index, ip, &packet.to_bytes().unwrap())
            .await
            .unwrap();
        let hosts = query.await.unwrap();
        assert_eq!(
            hosts.contains_key(&HostId::new(false, 7u8.into())),
            accepted
        );
        if accepted {
            assert_eq!(
                hosts[&HostId::new(false, 7u8.into())][&Some(ip)].addresses[0].addr(),
                "192.168.2.4:443".parse().unwrap()
            );
        }
        assert!(hosts.contains_key(&HostId::new(false, 10u8.into())));
        assert_eq!(hosts.len(), 1 + usize::from(accepted));
    }
    mdns.leave(index, ip).unwrap();

    // Round-trip the callback's signed record through the responder as well as the parser.
    let responder = signed(name, 7);
    let mdns = MulticastNameService::with(
        move |host, _, _| (host == name).then(|| responder.clone()),
        Arc::from([issuer.der().clone()]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    mdns.join(index, ip).unwrap();
    let hosts = mdns
        .query("signed.dhttp.net:7", Duration::from_millis(300))
        .await
        .unwrap();
    let result = &hosts[&HostId::new(false, 7u8.into())][&Some(ip)];
    assert_eq!(
        result.addresses[0].addr(),
        "192.168.2.4:443".parse().unwrap()
    );
    assert_eq!(result.expire_at, None);
}

#[tokio::test(start_paused = true)]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn sending_and_receiving_share_one_deadline() {
    let mdns = MulticastNameService::with(
        |_, _, _| None,
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    let (index, ip) = loopback();
    mdns.join(index, ip).unwrap();
    let window = Duration::from_millis(300);
    let start = time::Instant::now();
    let mut query = Box::pin(mdns.query("deadline.local", window));
    // Advance the clock before the I/O driver reports the socket writable.
    tokio::select! {
        biased;
        _ = &mut query => panic!("query returned early"),
        _ = time::advance(Duration::from_millis(80)) => {}
    }
    assert!(query.await.unwrap().is_empty());
    assert_eq!(start.elapsed(), window);
}

#[test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
fn stalled_send_returns_collected_answers_or_times_out() {
    use tokio::runtime::Builder;

    // Leave the socket's runtime idle so only the query timer can make progress.
    let network = Builder::new_current_thread().enable_io().build().unwrap();
    let mdns = {
        let _entered = network.enter();
        MulticastNameService::with(
            |_, _, _| None,
            Arc::from([]),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .unwrap()
    };
    let (index, ip) = loopback();
    mdns.join(index, ip).unwrap();
    let clock = Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    clock.block_on(async {
        let queries = &mdns.service.queries;
        let window = Duration::from_millis(300);
        let query = |name| time::timeout(window * 2, mdns.query(name, window));
        let start = time::Instant::now();
        let error = query("stalled.local").await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), window);
        assert!(queries.lock().unwrap().is_empty());

        let mut partial = Box::pin(query("partial.local"));
        tokio::select! {
            biased;
            _ = &mut partial => panic!("query returned early"),
            _ = tokio::task::yield_now() => {}
        }
        let id = *queries.lock().unwrap().keys().next().unwrap();
        let address = EndpointAddr::direct((ip, 443).into());
        let record = E::new(true, 1u8.into(), None, [address]);
        let packet =
            Packet::answer_e_records(id, [("partial.local", std::slice::from_ref(&record))]);
        mdns.service
            .on_reply(packet, index, Membership::Single(ip), (ip, 5353).into());

        let hosts = partial.await.unwrap().unwrap();
        assert_eq!(hosts[&record.host_id()][&Some(ip)].addresses, [address]);
        assert!(queries.lock().unwrap().is_empty());
    });
}
