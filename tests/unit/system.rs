use std::{io, task::Poll};

use futures::poll;
use qdns::{Record, Source};
use tokio::sync::Notify;

use super::*;

#[derive(Clone, Debug)]
enum Answer {
    Pending,
    Failed,
    Records(&'static [&'static str], Option<Arc<Notify>>),
}

#[derive(Clone, Debug)]
struct FakeResolver {
    v4: Answer,
    v6: Answer,
}

impl fmt::Display for FakeResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("test DNS resolver")
    }
}

impl Resolve for FakeResolver {
    fn lookup<'a>(
        &'a self,
        hostname: &'a str,
        servname: &'a str,
        family: Option<Family>,
    ) -> ResolveFuture<'a> {
        assert_eq!(hostname, "example.test");
        assert_eq!(servname, "https");
        let answer = match family.unwrap() {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        };
        async move {
            match answer {
                Answer::Pending => future::pending().await,
                Answer::Failed => Err(io::ErrorKind::NotFound.into()),
                Answer::Records(records, ready) => {
                    if let Some(ready) = ready {
                        ready.notified().await;
                    }
                    Ok(stream::iter(records.iter().map(|address| record(address))).boxed())
                }
            }
        }
        .boxed()
    }
}

fn record(address: &str) -> Record {
    (
        Source::System,
        EndpointAddr::direct(address.parse().unwrap()),
    )
}

#[tokio::test]
async fn v4_records_do_not_wait_for_v6() {
    for v6 in [Answer::Pending, Answer::Failed] {
        let failed = matches!(v6, Answer::Failed);
        let resolver = FakeResolver {
            v4: Answer::Records(&["192.0.2.1:443"], None),
            v6,
        };
        let mut lookup = lookup_both(resolver, "example.test", "https");
        let Poll::Ready(Ok(mut records)) = poll!(&mut lookup) else {
            panic!("IPv4 lookup should complete immediately");
        };
        assert_eq!(
            poll!(records.next()),
            Poll::Ready(Some(record("192.0.2.1:443")))
        );
        assert_eq!(
            poll!(records.next()),
            if failed {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        );
    }
}

#[tokio::test]
async fn merges_both_families_into_the_returned_stream() {
    let ready = Arc::new(Notify::new());
    let resolver = FakeResolver {
        v4: Answer::Records(&["192.0.2.1:443", "192.0.2.2:443"], None),
        v6: Answer::Records(
            &["[2001:db8::1]:443", "[2001:db8::2]:443"],
            Some(ready.clone()),
        ),
    };
    let mut lookup = lookup_both(resolver, "example.test", "https");
    let Poll::Ready(Ok(mut records)) = poll!(&mut lookup) else {
        panic!("IPv4 lookup should complete immediately");
    };
    assert_eq!(
        poll!(records.next()),
        Poll::Ready(Some(record("192.0.2.1:443")))
    );
    ready.notify_one();
    let mut remaining = records.collect::<Vec<_>>().await;
    remaining.sort_unstable_by_key(|(_, endpoint)| *endpoint);
    assert_eq!(
        remaining,
        [
            record("192.0.2.2:443"),
            record("[2001:db8::1]:443"),
            record("[2001:db8::2]:443")
        ]
    );
}

#[tokio::test]
async fn v4_failure_allows_v6_success_and_two_failures_return_an_error() {
    let resolver = FakeResolver {
        v4: Answer::Failed,
        v6: Answer::Records(&["[2001:db8::1]:443"], None),
    };
    let records = lookup_both(resolver, "example.test", "https")
        .await
        .unwrap();
    assert_eq!(
        records.collect::<Vec<_>>().await,
        [record("[2001:db8::1]:443")]
    );

    let failed = FakeResolver {
        v4: Answer::Failed,
        v6: Answer::Failed,
    };
    assert!(
        matches!(lookup_both(failed, "example.test", "https").await, Err(error) if error.kind() == io::ErrorKind::NotFound)
    );
}

#[tokio::test]
async fn explicit_family_uses_the_system_resolver() {
    let records = SystemDns
        .lookup("127.0.0.1", "8443", Some(Family::V4))
        .await
        .unwrap();
    assert_eq!(
        records.collect::<Vec<_>>().await,
        [record("127.0.0.1:8443")]
    );
    SystemDns.publish(&mut std::iter::empty()).await.unwrap();
}
