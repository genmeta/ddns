use std::{fmt, sync::Arc};

use futures::{FutureExt, StreamExt, future, stream};
use qdns::{EndpointAddr, Family, Publish, PublishFuture, Resolve, ResolveFuture};

#[derive(Debug)]
pub(crate) struct SystemDns;

impl fmt::Display for SystemDns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&qdns::SystemDNS, f)
    }
}

impl Publish for SystemDns {
    fn publish<'a>(&'a self, _: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        future::ready(Ok(())).boxed()
    }
}

impl Resolve for SystemDns {
    fn lookup<'a>(
        &'a self,
        hostname: &'a str,
        servname: &'a str,
        family: Option<Family>,
    ) -> ResolveFuture<'a> {
        match family {
            Some(family) => qdns::SystemDNS.lookup(hostname, servname, Some(family)),
            None => lookup_both(qdns::SystemDNS, hostname, servname),
        }
    }
}

fn lookup_both(
    resolver: impl Resolve + Clone,
    hostname: &str,
    servname: &str,
) -> ResolveFuture<'static> {
    let hostname: Arc<str> = hostname.into();
    let servname: Arc<str> = servname.into();
    let lookup = |family| {
        let resolver = resolver.clone();
        let hostname = hostname.clone();
        let servname = servname.clone();
        async move { resolver.lookup(&hostname, &servname, Some(family)).await }.boxed()
    };
    let v4 = lookup(Family::V4);
    let v6 = lookup(Family::V6);
    async move {
        let (first, remaining) = future::select(v4, v6).await.into_inner();
        let Ok(first) = first else {
            return remaining.await;
        };
        let rest = stream::once(remaining)
            .filter_map(|result| future::ready(result.ok()))
            .flatten();
        Ok(stream::select(first, rest).boxed())
    }
    .boxed()
}

#[cfg(test)]
#[path = "../tests/unit/system.rs"]
mod tests;
