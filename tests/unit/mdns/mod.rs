use super::*;

#[test]
fn service_name_is_validated_at_construction() {
    for name in [
        "invalid",
        ".local",
        "foo..local",
        "-bad.local",
        "_dhttp.com",
    ] {
        assert!(matches!(
            Mdns::new(name),
            Err(MdnsBindError::InvalidServiceName)
        ));
    }
    assert_eq!(
        Mdns::new("_DHTTP.local").unwrap().service_name(),
        "_DHTTP.local"
    );
}

#[test]
fn interface_publications_override_global_and_can_be_withdrawn() {
    let mdns = Mdns::new("_dhttp.local").unwrap();
    let binding = MdnsBinding::new("device1", "192.0.2.1".parse().unwrap());
    let other = MdnsBinding::new("device2", "192.0.2.2".parse().unwrap());
    let name = "alice.dhttp.net";
    let mapped = "alice._dhttp.local";
    let authority = crate::test_support::authority(name, 2, 0);
    let global = EndpointAddr::direct("192.0.2.100:443".parse().unwrap());
    let local = EndpointAddr::direct("192.0.2.101:443".parse().unwrap());

    mdns.publish(&authority, [global]).unwrap();
    mdns.publish_on(&binding, &authority, [local]).unwrap();
    let stored = |binding| {
        mdns.0
            .published
            .lock()
            .unwrap()
            .get(binding, mapped)
            .map(|(_, records)| records[0].endpoint())
    };
    assert_eq!(stored(&binding), Some(local));
    assert_eq!(stored(&other), Some(global));
    mdns.remove_on(&binding, "ALICE.DHTTP.NET.");
    assert_eq!(stored(&binding), Some(global));
    mdns.publish_on(&binding, &authority, [local]).unwrap();
    mdns.remove_name(name);
    assert_eq!(stored(&binding), None);
    assert_eq!(stored(&other), None);
}

#[test]
fn replace_local_publications_swaps_snapshot_atomically() {
    let mdns = Mdns::new("_dhttp.local").unwrap();
    let first = MdnsBinding::new("device1", "192.0.2.1".parse().unwrap());
    let second = MdnsBinding::new("device2", "192.0.2.2".parse().unwrap());
    let alice = crate::test_support::authority("alice.dhttp.net", 1, 0);
    let bob = crate::test_support::authority("bob.dhttp.net", 1, 0);
    let secondary = crate::test_support::authority("secondary.dhttp.net", 1, 1);
    let addr1 = EndpointAddr::direct("192.0.2.1:443".parse().unwrap());
    let addr2 = EndpointAddr::direct("192.0.2.2:443".parse().unwrap());

    mdns.replace_local_publications([
        (first.clone(), &alice, vec![addr1]),
        (second.clone(), &bob, vec![addr2]),
    ])
    .unwrap();

    let stored = |binding, name| {
        mdns.0
            .published
            .lock()
            .unwrap()
            .get(binding, name)
            .map(|(_, records)| records[0].endpoint())
    };
    assert_eq!(stored(&first, "alice._dhttp.local"), Some(addr1));
    assert_eq!(stored(&second, "bob._dhttp.local"), Some(addr2));

    // Encoding error leaves the existing snapshot intact.
    assert!(
        mdns.replace_local_publications([(first.clone(), &secondary, vec![addr1])])
            .is_err()
    );
    assert_eq!(stored(&first, "alice._dhttp.local"), Some(addr1));
    assert_eq!(stored(&second, "bob._dhttp.local"), Some(addr2));

    // Replacing with a narrower snapshot prunes omitted bindings and names.
    mdns.replace_local_publications([(second.clone(), &alice, vec![addr2])])
        .unwrap();
    assert_eq!(stored(&first, "alice._dhttp.local"), None);
    assert_eq!(stored(&second, "bob._dhttp.local"), None);
    assert_eq!(stored(&second, "alice._dhttp.local"), Some(addr2));

    mdns.replace_local_publications(std::iter::empty::<(
        MdnsBinding,
        &LocalAuthority,
        [EndpointAddr; 0],
    )>())
    .unwrap();
    assert_eq!(stored(&second, "alice._dhttp.local"), None);
}

#[tokio::test]
async fn unsupported_lookup_and_idempotent_shutdown() {
    let mdns = Mdns::new("_dhttp.local").unwrap();
    assert_eq!(
        mdns.lookup_candidates("example.com", EndpointLookup::default())
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    mdns.shutdown().await.unwrap();
    mdns.shutdown().await.unwrap();
    assert!(mdns.advertise("alice.dhttp.net", 1u8.into()).is_none());
    let binding = MdnsBinding::new("device1", "192.0.2.1".parse().unwrap());
    assert!(!mdns.remove(&binding).await.unwrap());
    assert!(matches!(
        mdns.upsert(binding.clone()).await,
        Err(MdnsBindError::Closed)
    ));
    assert!(matches!(
        mdns.sync_bindings([binding.clone(), binding])
            .await
            .as_slice(),
        [MdnsSyncError::Bind {
            source: MdnsBindError::Closed,
            ..
        }]
    ));
}

#[tokio::test(start_paused = true)]
async fn followed_bindings_refresh_advertised_identities_and_leases_withdraw_synchronously() {
    let mdns = Mdns::new("_dhttp.local").unwrap();
    let mapped = "alice._dhttp.local";
    let device = "fake\0device";
    let other_device = "other\0device";
    let binding = MdnsBinding::new(device, "10.0.0.1".parse().unwrap());
    let other = MdnsBinding::new(other_device, binding.ip());
    let v6 = MdnsBinding::new(device, "fe80::1".parse().unwrap());
    let network = |device: &str, address: &str| NetworkBinding {
        device: device.to_owned(),
        address: address.parse().unwrap(),
    };
    let (tx, rx) = watch::channel(Arc::from([
        network(device, "10.0.0.1:8443"),
        network(device, "10.0.0.1:443"),
        network(device, "10.0.0.1:8443"),
        network(other_device, "10.0.0.1:5443"),
        network(device, "[fe80::1%1]:443"),
        network(device, "[fe80::1%2]:443"),
        network(device, "10.0.0.2:0"),
        network(device, "127.0.0.1:443"),
        network(device, "8.8.8.8:443"),
    ]));
    mdns.follow_bindings(rx);
    assert_eq!(mdns.0.state.lock().unwrap().lan_bindings.len(), 3);

    let records = |binding: &MdnsBinding| {
        mdns.0
            .published
            .lock()
            .unwrap()
            .get(binding, mapped)
            .map(|(_, records)| records.clone())
            .unwrap_or_default()
    };
    let endpoints = |binding: &MdnsBinding| {
        records(binding)
            .iter()
            .map(ERecord::endpoint)
            .collect::<Vec<_>>()
    };
    let addr = |address: &str| EndpointAddr::direct(address.parse().unwrap());
    let name = "alice.dhttp.net";
    let old = mdns.advertise(name, 1u8.into()).unwrap();
    assert_eq!(
        endpoints(&binding),
        [addr("10.0.0.1:443"), addr("10.0.0.1:8443")]
    );
    assert_eq!(endpoints(&other), [addr("10.0.0.1:5443")]);
    assert_eq!(endpoints(&v6), [addr("[fe80::1]:443")]);
    assert_eq!(records(&binding)[0].sequence().unwrap().get(), 1);

    let new = mdns.advertise(name, 2u8.into()).unwrap();
    assert_eq!(records(&binding)[0].sequence().unwrap().get(), 2);
    drop(old);
    assert_eq!(records(&binding)[0].sequence().unwrap().get(), 2);

    // These interfaces fail to bind. The refresh must return without the retry delay.
    time::sleep(Duration::from_millis(1)).await;
    time::timeout(Duration::from_millis(1), mdns.rebind())
        .await
        .unwrap();

    tx.send(Arc::from([network(device, "10.0.0.1:9443")]))
        .unwrap();
    time::sleep(Duration::from_millis(1)).await;
    assert_eq!(endpoints(&binding), [addr("10.0.0.1:9443")]);
    assert!(endpoints(&other).is_empty());
    assert!(endpoints(&v6).is_empty());
    assert_eq!(records(&binding)[0].sequence().unwrap().get(), 2);
    drop(new);
    assert!(records(&binding).is_empty());

    mdns.shutdown().await.unwrap();
    assert!(tx.is_closed());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
#[ignore = "requires permission to bind mDNS UDP sockets"]
async fn rebinding_preserves_interface_publications() {
    let mdns = Mdns::new("_rebind-test.local").unwrap();
    let device = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let binding = MdnsBinding::new(device, "127.0.0.1".parse().unwrap());
    let invalid = MdnsBinding::new("invalid device name", "2001:db8::1".parse().unwrap());
    let authority = crate::test_support::authority("alice.dhttp.net", 2, 0);
    let local = EndpointAddr::direct("127.0.0.1:8443".parse().unwrap());
    mdns.publish_on(&binding, &authority, [local]).unwrap();
    assert!(matches!(
        mdns.sync_bindings([binding.clone(), binding.clone(), invalid])
            .await
            .as_slice(),
        [MdnsSyncError::Bind {
            source: MdnsBindError::Bind { .. },
            ..
        }]
    ));
    assert_eq!(mdns.bindings(), std::slice::from_ref(&binding));
    assert!(mdns.remove(&binding).await.unwrap());
    assert!(mdns.bindings().is_empty());
    mdns.upsert(binding.clone()).await.unwrap();
    mdns.rebind().await;
    assert_eq!(mdns.bindings(), std::slice::from_ref(&binding));
    assert_eq!(
        mdns.0
            .published
            .lock()
            .unwrap()
            .get(&binding, "alice._rebind-test.local")
            .unwrap()
            .1[0]
            .endpoint(),
        local
    );
    let candidates = mdns
        .lookup_candidates("alice.dhttp.net:2", EndpointLookup::default())
        .await
        .unwrap();
    assert_eq!(candidates.groups[0].endpoints, [local]);
    assert_eq!(
        candidates.groups[0].sources,
        [Source::Mdns {
            nic_ip: binding.ip()
        }]
    );
    mdns.shutdown().await.unwrap();
    assert!(mdns.bindings().is_empty());
}
