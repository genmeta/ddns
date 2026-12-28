use std::net::Ipv4Addr;

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/service.rs"));

fn loopback() -> (u32, IpAddr) {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    (crate::support::index(ip), ip)
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires permission to bind mDNS UDP sockets")]
async fn quit_and_drop_release_both_sockets_even_without_traffic() {
    for explicit in [true, false] {
        let mdns = MulticastNameService::with(|_, _| None).unwrap();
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
    let mdns = MulticastNameService::with(|_, _| None).unwrap();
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
    let mdns = MulticastNameService::with(|_, _| None).unwrap();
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
    let mdns = MulticastNameService::with(|_, _| None).unwrap();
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
        hosts[&HostId::new(true, 1u8.into())][&Some(ip)].as_slice(),
        &[local, other]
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
    let mdns = MulticastNameService::with(move |host, bound| {
        // Other tests can multicast on the same loopback interface.
        if !host.starts_with("dedup-") {
            return None;
        }
        log.lock().unwrap().push((host.to_owned(), bound));
        Some((owner.clone(), EndpointAddr::direct((bound, 8443).into())))
    })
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
    assert_eq!(*calls.lock().unwrap(), vec![(name.to_string(), ip)]);
}
