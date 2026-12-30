include!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/socket.rs"));

#[cfg(all(unix, not(target_os = "espidf")))]
#[tokio::test]
async fn replacing_each_ipv6_address_preserves_the_other_binding() {
    let index = crate::support::index(Ipv6Addr::LOCALHOST.into());
    let socket = MdnsSocket::bind(Family::V6).unwrap();
    let lla = "fe80::1".parse().unwrap();
    let ula = "fd00::1".parse().unwrap();
    let new_lla = "fe80::2".parse().unwrap();
    let new_ula = "fd00::2".parse().unwrap();
    let source = || socket.joined.lock().unwrap()[&index].source();

    // Only the interface needs to exist for IPv6 group membership.
    socket.join(index, ula).unwrap();
    socket.join(index, lla).unwrap();
    socket.join(index, new_lla).unwrap();
    socket.leave(index, lla).unwrap();
    socket.join(index, new_ula).unwrap();
    socket.leave(index, ula).unwrap();
    assert_eq!(source(), new_lla);
    socket.leave(index, new_lla).unwrap();
    assert_eq!(source(), new_ula);
    socket.leave(index, new_ula).unwrap();
    assert!(!socket.multicast_query(&[]).await.unwrap());
}

#[cfg(all(unix, not(target_os = "espidf")))]
#[tokio::test]
async fn ipv6_receive_skips_truncated_and_malformed_datagrams() {
    use tokio::time::{Duration, timeout};

    // Use a private port so this exercises packet info without an IPv6 multicast route.
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let index = crate::support::index(ip);
    let udp = UdpSocket::bind((ip, 0)).await.unwrap();
    let addr = udp.local_addr().unwrap();
    sys::enable(&socket2::SockRef::from(&udp), Family::V6).unwrap();
    let socket = MdnsSocket {
        udp,
        joined: Mutex::default(),
    };
    socket.join(index, ip).unwrap();

    // The truncated prefix is itself a valid DNS packet.
    let mut oversized = Packet::query("socket.local", 1).to_bytes().unwrap();
    let mut buffer = vec![0; oversized.len()];
    oversized.push(0);
    let valid = Packet::query("socket.local", 2).to_bytes().unwrap();
    for bytes in [&oversized[..], &[0], &valid] {
        socket.send_msg(index, ip, addr, bytes).unwrap();
    }
    let (received, bound, source, packet) =
        timeout(Duration::from_secs(1), socket.receive(&mut buffer))
            .await
            .unwrap()
            .unwrap();
    assert_eq!((received, bound.source(), source), (index, ip, addr));
    assert_eq!(packet.id(), 2);

    socket.leave(index, ip).unwrap();
    assert_eq!(
        socket.send(index, ip, &valid).await.unwrap_err().kind(),
        io::ErrorKind::AddrNotAvailable
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires IPv4 on lo0 and an active Ethernet or Wi-Fi interface"]
async fn one_ipv4_socket_routes_each_multicast_copy_to_its_own_member() {
    use tokio::time::{Duration, timeout};

    let interfaces = netwatcher::list_interfaces().unwrap();
    let member = |prefix: &str| {
        interfaces
            .values()
            .find_map(|interface| {
                let ip = *interface.ipv4_ips().next()?;
                interface
                    .name
                    .starts_with(prefix)
                    .then_some((interface.index, IpAddr::V4(ip)))
            })
            .unwrap()
    };
    let (lo, local) = member("lo");
    let (en, lan) = member("en");
    let socket = MdnsSocket::bind(Family::V4).unwrap();
    // Exercise two real interfaces without transmitting the queries on the LAN.
    socket.udp.set_multicast_ttl_v4(0).unwrap();
    socket.join(lo, local).unwrap();
    socket.join(en, lan).unwrap();
    let packet = Packet::query("interfaces.local", 1234).to_bytes().unwrap();
    assert!(socket.multicast_query(&packet).await.unwrap());
    let received = timeout(Duration::from_secs(1), async {
        let mut received = HashMap::new();
        let mut buffer = vec![0; MAX_PACKET_LEN];
        while received.len() < 2 {
            let (index, bound, source, answer) = socket.receive(&mut buffer).await.unwrap();
            if answer.id() == 1234 {
                assert_eq!(source.ip(), bound.source());
                received.insert(index, bound.source());
            }
        }
        received
    })
    .await
    .unwrap();
    assert_eq!(received, HashMap::from([(lo, local), (en, lan)]));
    socket.leave(en, lan).unwrap();
    assert_eq!(
        socket.send(en, lan, &packet).await.unwrap_err().kind(),
        io::ErrorKind::AddrNotAvailable
    );
    socket.send(lo, local, &packet).await.unwrap();
}
