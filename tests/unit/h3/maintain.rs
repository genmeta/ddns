use futures::future;
use tokio::{sync::mpsc, time::Instant};

use super::*;

fn endpoint(port: u16) -> EndpointAddr {
    EndpointAddr::direct(([192, 0, 2, 1], port).into())
}

#[tokio::test(start_paused = true)]
async fn waits_for_nonempty_addresses_and_never_withdraws() {
    let (addresses, rx) = watch::channel(Arc::<[EndpointAddr]>::from([]));
    let (published, mut calls) = mpsc::unbounded_channel();
    let task = tokio::spawn(maintain_with(rx, move |current| {
        published.send(current).unwrap();
        future::ready(Ok(Duration::from_secs(30)))
    }));
    time::advance(Duration::from_secs(60)).await;
    assert!(calls.try_recv().is_err());
    addresses.send(Arc::from([endpoint(443)])).unwrap();
    assert_eq!(&*calls.recv().await.unwrap(), &[endpoint(443)]);
    addresses.send(Arc::from([])).unwrap();
    time::advance(Duration::from_secs(60)).await;
    assert!(calls.try_recv().is_err());
    drop(addresses);
    task.await.unwrap();
    assert!(calls.recv().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn renews_at_half_the_lease_clamped_to_five_and_twenty_seconds() {
    for (lease, interval) in [(2, 5), (30, 15), (60, 20)] {
        let (addresses, rx) = watch::channel(Arc::from([endpoint(443)]));
        let (published, mut calls) = mpsc::unbounded_channel();
        let task = tokio::spawn(maintain_with(rx, move |_| {
            published.send(Instant::now()).unwrap();
            future::ready(Ok(Duration::from_secs(lease)))
        }));
        let first = calls.recv().await.unwrap();
        let interval = Duration::from_secs(interval);
        time::advance(interval - Duration::from_millis(1)).await;
        assert!(calls.try_recv().is_err());
        assert_eq!(calls.recv().await.unwrap() - first, interval);
        drop(addresses);
        task.await.unwrap();
        assert!(calls.recv().await.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn retries_a_failed_publication_after_five_seconds() {
    let (addresses, rx) = watch::channel(Arc::from([endpoint(443)]));
    let (published, mut calls) = mpsc::unbounded_channel();
    let mut result = Err(H3PublishError::InvalidLease);
    let task = tokio::spawn(maintain_with(rx, move |current| {
        published.send((Instant::now(), current)).unwrap();
        future::ready(std::mem::replace(&mut result, Ok(Duration::from_secs(30))))
    }));
    let (first, first_addresses) = calls.recv().await.unwrap();
    let retry = Duration::from_secs(5);
    time::advance(retry - Duration::from_millis(1)).await;
    assert!(calls.try_recv().is_err());
    let (second, second_addresses) = calls.recv().await.unwrap();
    assert_eq!(second - first, retry);
    assert_eq!(first_addresses, second_addresses);
    assert_eq!(
        calls.recv().await.unwrap().0 - second,
        Duration::from_secs(15)
    );
    drop(addresses);
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn address_updates_interrupt_the_renewal_delay() {
    let (addresses, rx) = watch::channel(Arc::from([endpoint(443)]));
    let (published, mut calls) = mpsc::unbounded_channel();
    let task = tokio::spawn(maintain_with(rx, move |current| {
        published.send((Instant::now(), current)).unwrap();
        future::ready(Ok(Duration::from_secs(30)))
    }));
    let (first, first_addresses) = calls.recv().await.unwrap();
    assert_eq!(&*first_addresses, &[endpoint(443)]);
    time::advance(Duration::from_secs(2)).await;
    addresses.send(Arc::from([endpoint(8443)])).unwrap();
    let (second, second_addresses) = calls.recv().await.unwrap();
    assert_eq!(second - first, Duration::from_secs(2));
    assert_eq!(&*second_addresses, &[endpoint(8443)]);
    drop(addresses);
    task.await.unwrap();
    assert!(calls.recv().await.is_none());
}
