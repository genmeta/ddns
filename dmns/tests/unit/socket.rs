include!("../../src/socket.rs");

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
                assert_eq!(source.ip(), bound);
                received.insert(index, bound);
            }
        }
        received
    })
    .await
    .unwrap();
    assert_eq!(received, HashMap::from([(lo, local), (en, lan)]));
    socket
        .leave(&mut socket.members.lock().unwrap(), en, lan)
        .unwrap();
    assert_eq!(
        socket.send(en, lan, &packet).await.unwrap_err().kind(),
        io::ErrorKind::AddrNotAvailable
    );
    socket.send(lo, local, &packet).await.unwrap();
}
