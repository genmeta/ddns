use std::{
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::Duration,
};

use ddns::{EndpointAddr, Family, HostId, Resolve};
use dmns::{MdnsBindError, MulticastNameService};
use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};

mod support;
use support::{index, owner};

#[test]
fn binding_requires_a_runtime() {
    assert!(matches!(
        MulticastNameService::with(
            |_, _, _| None,
            Arc::from([]),
            Arc::new(rustls::crypto::ring::default_provider())
        ),
        Err(MdnsBindError::NoRuntime)
    ));
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires permission to bind mDNS UDP sockets")]
async fn no_members_and_invalid_members_do_not_send_queries() {
    let mdns = MulticastNameService::with(
        |_, _, _| None,
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    for ip in [
        "0.0.0.0",
        "::",
        "224.0.0.251",
        "ff02::fb",
        "255.255.255.255",
    ] {
        assert_eq!(
            mdns.join(1, ip.parse().unwrap()).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        mdns.join(0, Ipv4Addr::LOCALHOST.into()).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        mdns.resolve("printer.local", None, None)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NotConnected
    );
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn only_a_matching_leave_removes_the_refreshed_membership() {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let lo = index(ip);
    let mdns = MulticastNameService::with(
        |_, _, _| None,
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    mdns.join(lo, ip).unwrap();
    mdns.join(lo, ip).unwrap();
    mdns.leave(lo, "192.0.2.1".parse().unwrap()).unwrap();
    mdns.leave(lo, Ipv6Addr::LOCALHOST.into()).unwrap();
    mdns.query("refresh.local", Duration::ZERO).await.unwrap();

    mdns.leave(lo, ip).unwrap();
    mdns.leave(lo, ip).unwrap();
    assert_eq!(
        mdns.query("refresh.local", Duration::ZERO)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NotConnected
    );
}

#[tokio::test]
#[ignore = "requires IPv4 and IPv6 multicast on loopback"]
async fn shared_sockets_collect_both_families_and_leave_independently() {
    let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let a = "127.0.0.1:8443".parse().unwrap();
    let b = "[::1]:8444".parse().unwrap();
    let name = "dual.dhttp.net";
    let endpoint = owner(name, "7:test", vec![ClientAuth, ServerAuth]);
    let mdns = MulticastNameService::with(
        move |host, _, ip| {
            (host == name).then(|| crate::support::answer(&endpoint, if ip == v4 { a } else { b }))
        },
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    let id = HostId::new(true, 7u8.into());
    mdns.join(index(v4), v4).unwrap();
    mdns.join(index(v4), v4).unwrap();
    mdns.join(index(v6), v6).unwrap();
    let hosts = mdns.resolve(name, None, None).await.unwrap();
    assert_eq!(hosts[&id].len(), 2);
    assert_eq!(hosts[&id][&Some(v4)].addresses, [a]);
    assert_eq!(hosts[&id][&Some(v6)].addresses, [b]);

    mdns.leave(index(v4), v4).unwrap();
    mdns.leave(index(v4), v4).unwrap();
    let hosts = mdns.resolve(name, None, None).await.unwrap();
    assert_eq!(hosts[&id].len(), 1);
    assert_eq!(hosts[&id][&Some(v6)].addresses, [b]);

    mdns.join(index(v4), v4).unwrap();
    mdns.leave(index(v4), "192.0.2.1".parse().unwrap()).unwrap();
    mdns.leave(index(v6), v6).unwrap();
    let hosts = mdns.resolve(name, None, None).await.unwrap();
    assert_eq!(hosts[&id].len(), 1);
    assert_eq!(hosts[&id][&Some(v4)].addresses, [a]);
}

// A second applicable implementation makes the inferred type ambiguous if the service gains Publish.
#[test]
fn mdns_only_implements_resolve() {
    trait Check<T> {
        fn check() {}
    }
    impl<T: Resolve> Check<()> for T {}
    impl<T: ddns::Publish> Check<u8> for T {}
    <MulticastNameService as Check<_>>::check();
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn callback_reflects_updates_and_withdrawal_on_loopback() {
    let state = Arc::new(Mutex::new(None));
    let records = state.clone();
    let endpoint = owner("alice.dhttp.net", "7:test", vec![ClientAuth]);
    let ip = Ipv4Addr::LOCALHOST.into();
    let mdns = MulticastNameService::with(
        move |host, _, bound| {
            if host != "alice.dhttp.net" || bound != ip {
                return None;
            }
            records
                .lock()
                .unwrap()
                .map(|addr| crate::support::answer(&endpoint, addr))
        },
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    mdns.join(index(ip), ip).unwrap();
    let window = Duration::from_millis(100);
    for port in [8443, 8444] {
        let local = EndpointAddr::direct((Ipv4Addr::LOCALHOST, port).into());
        *state.lock().unwrap() = Some(local);
        let hosts = mdns.query("ALICE.DHTTP.NET.:7", window).await.unwrap();
        let result = &hosts[&HostId::new(false, 7u8.into())][&Some(ip)];
        assert_eq!(result.addresses, [local]);
        assert_eq!(result.expire_at, None);
    }
    assert!(
        mdns.query("alice.dhttp.net:8", window)
            .await
            .unwrap()
            .is_empty()
    );
    *state.lock().unwrap() = None;
    assert!(
        mdns.query("alice.dhttp.net", window)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn same_name_collects_replies_from_multiple_hosts() {
    let ip = Ipv4Addr::LOCALHOST;
    let name = "shared.dhttp.net";
    let responder = |sequence: u8, port| {
        let address = EndpointAddr::direct((ip, port).into());
        let endpoint = owner(
            name,
            &format!("{sequence}:test"),
            vec![ClientAuth, ServerAuth],
        );
        let mdns = MulticastNameService::with(
            move |host, _, _| (host == name).then(|| crate::support::answer(&endpoint, address)),
            Arc::from([]),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .unwrap();
        mdns.join(index(ip.into()), ip.into()).unwrap();
        mdns
    };
    let first = responder(1, 8443);
    let _second = responder(2, 8444);
    let hosts = first.resolve(name, None, None).await.unwrap();
    assert_eq!(hosts.len(), 2);
    for (sequence, port) in [(1u8, 8443), (2, 8444)] {
        let id = HostId::new(true, sequence.into());
        assert_eq!(hosts[&id].len(), 1);
        assert_eq!(
            hosts[&id][&Some(ip.into())].addresses,
            [EndpointAddr::direct((ip, port).into())]
        );
    }
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn repeated_host_replies_keep_one_complete_address_list() {
    let ip = Ipv4Addr::LOCALHOST;
    let name = "repeated.dhttp.net";
    let responder = |port| {
        let address = EndpointAddr::direct((ip, port).into());
        let endpoint = owner(name, "1:test", vec![ClientAuth, ServerAuth]);
        let mdns = MulticastNameService::with(
            move |host, _, _| (host == name).then(|| crate::support::answer(&endpoint, address)),
            Arc::from([]),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .unwrap();
        mdns.join(index(ip.into()), ip.into()).unwrap();
        mdns
    };
    let first = responder(8443);
    let _second = responder(8444);
    let hosts = first.resolve(name, None, None).await.unwrap();
    let addresses = &hosts[&HostId::new(true, 1u8.into())][&Some(ip.into())].addresses;
    assert_eq!(addresses.len(), 1);
    assert!(matches!(addresses[0].addr().port(), 8443 | 8444));
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires permission to bind mDNS UDP sockets")]
async fn rejects_explicit_family_identity_and_invalid_names_before_sending() {
    let mdns = MulticastNameService::with(
        |_, _, _| None,
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    for family in [Family::V4, Family::V6] {
        assert_eq!(
            mdns.resolve("printer.local", Some(family), None)
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    let caller = owner("alice.dhttp.net", "1:test", vec![ClientAuth]);
    assert_eq!(
        mdns.resolve("printer.local", None, Some(caller))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        mdns.resolve("example.com", None, None)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires fe80::1 on lo0"]
async fn ula_and_link_local_share_one_membership_and_leave_independently() {
    let lla: IpAddr = "fe80::1".parse().unwrap();
    let ula: IpAddr = "fd00::1".parse().unwrap();
    let lo = index(lla);
    let name = "dual6.dhttp.net";
    let owner = owner(name, "7:test", vec![ClientAuth, ServerAuth]);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let log = calls.clone();
    let mdns = MulticastNameService::with(
        move |host, ifindex, ip| {
            if host != name {
                return None;
            }
            log.lock().unwrap().push((ifindex, ip));
            let port = if ip == lla { 443 } else { 8443 };
            Some(support::answer(
                &owner,
                EndpointAddr::direct((ip, port).into()),
            ))
        },
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    let id = HostId::new(true, 7u8.into());
    let link_only = MulticastNameService::with(
        |_, _, _| None,
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    link_only.join(lo, lla).unwrap();
    let scoped = EndpointAddr::direct(format!("[fe80::1%{lo}]:443").parse().unwrap());
    let window = Duration::from_millis(100);
    for (first, second) in [(ula, lla), (lla, ula)] {
        mdns.join(lo, first).unwrap();
        mdns.join(lo, second).unwrap();
        calls.lock().unwrap().clear();
        let hosts = mdns.query(name, window).await.unwrap();
        assert_eq!(*calls.lock().unwrap(), [(lo, lla), (lo, ula)]);
        let bindings = &hosts[&id];
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[&Some(lla)].addresses, [scoped]);
        assert_eq!(
            bindings[&Some(ula)].addresses,
            [EndpointAddr::direct((ula, 8443).into())]
        );
        let hosts = link_only.query(name, window).await.unwrap();
        assert_eq!(hosts[&id][&Some(lla)].addresses, [scoped]);
        mdns.leave(lo, ula).unwrap();
        let hosts = mdns.query(name, window).await.unwrap();
        assert_eq!(hosts[&id].len(), 1);
        assert_eq!(hosts[&id][&Some(lla)].addresses, [scoped]);
        mdns.leave(lo, lla).unwrap();
    }
}

#[tokio::test]
#[ignore = "requires IPv6 multicast on loopback"]
async fn ipv6_lookup_uses_the_interface_for_the_supplied_address() {
    let ip = Ipv6Addr::LOCALHOST;
    let expected = "[2001:db8::1]:9443".parse().unwrap();
    let endpoint = owner("printer.local", "0:test", vec![ClientAuth, ServerAuth]);
    let mdns = MulticastNameService::with(
        move |name, _, bound| {
            (name == "printer.local" && bound == ip)
                .then(|| crate::support::answer(&endpoint, expected))
        },
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    mdns.join(index(ip.into()), ip.into()).unwrap();
    let hosts = mdns.resolve("printer.local:443", None, None).await.unwrap();
    let bindings = &hosts[&HostId::new(true, 0u8.into())];
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[&Some(ip.into())].addresses, [expected]);
}

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires ::1 and fe80::1 on lo0"]
async fn rejoin_replaces_the_local_ip_and_ignores_a_delayed_leave() {
    let old = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let new = "fe80::1".parse().unwrap();
    let lo = index(old);
    assert_eq!(lo, index(new));
    let expected = "[::1]:8443".parse().unwrap();
    let endpoint = owner("changed.local", "1:test", vec![ClientAuth, ServerAuth]);
    let mdns = MulticastNameService::with(
        move |host, _, bound| {
            (host == "changed.local" && bound == new)
                .then(|| crate::support::answer(&endpoint, expected))
        },
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    mdns.join(lo, old).unwrap();
    mdns.join(lo, new).unwrap();
    mdns.leave(lo, old).unwrap();
    let hosts = mdns.resolve("changed.local", None, None).await.unwrap();
    let bindings = &hosts[&HostId::new(true, 1u8.into())];
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[&Some(new)].addresses, [expected]);
}

#[tokio::test]
#[cfg_attr(windows, ignore = "requires IPv4 multicast on loopback")]
async fn concurrent_queries_send_once_and_collect_until_their_own_deadlines() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let endpoint = owner("reply.local", "3:test", vec![ClientAuth, ServerAuth]);
    let mdns = MulticastNameService::with(
        move |name, _, bound| {
            if name != "reply.local" && name != "silent.local" {
                return None;
            }
            count.fetch_add(1, Ordering::Relaxed);
            (name == "reply.local").then(|| {
                crate::support::answer(&endpoint, EndpointAddr::direct((bound, 443).into()))
            })
        },
        Arc::from([]),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .unwrap();
    mdns.join(index(ip), ip).unwrap();
    let window = Duration::from_millis(100);
    let start = tokio::time::Instant::now();
    let (first, second) = tokio::join!(
        mdns.query("reply.local", window),
        mdns.query("silent.local", window)
    );
    assert!(start.elapsed() >= window);
    assert_eq!(first.unwrap().len(), 1);
    assert!(second.unwrap().is_empty());
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    mdns.quit();
}
