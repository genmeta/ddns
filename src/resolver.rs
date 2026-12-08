use std::{
    fmt, io,
    sync::{Arc, Once},
};

use dhttp::{Scope, Scopes};
use futures::{FutureExt, StreamExt, future, stream};
use qdns::{
    EndpointAddr, Family, NameService, Publish, PublishFuture, Resolve, ResolveFuture, Service,
};

use crate::{
    DHTTP_MDNS_SERVICE_DOMAIN, DHTTP_NAME_SERVICE, H3Resolver, Mdns, h3::InvalidServerOrigin,
    mdns::MdnsBindError, system::SystemDns,
};

pub(crate) static ACTIVE_MDNS: std::sync::Mutex<Option<Mdns>> = std::sync::Mutex::new(None);

#[derive(Debug, snafu::Snafu)]
#[snafu(module)]
#[non_exhaustive]
pub enum ResolverError {
    #[snafu(display("failed to parse DHTTP_NAME_SERVICE"))]
    ServerUrl { source: url::ParseError },
    #[snafu(display("invalid H3 DNS server origin"))]
    H3 { source: InvalidServerOrigin },
    #[snafu(display("failed to watch DHTTP bindings for mDNS"))]
    WatchBindings { source: dhttp::Error },
    #[snafu(display("failed to create the mDNS service"))]
    Mdns { source: MdnsBindError },
    #[snafu(display("an internal DNS resolver is already active"))]
    MdnsAlreadyStarted,
    #[snafu(display("internal DNS resolution requires a Tokio runtime"))]
    Runtime {
        source: tokio::runtime::TryCurrentError,
    },
}

/// Resolves through system DNS and the DHTTP sources selected by the scopes.
#[derive(Debug)]
pub struct Resolver {
    sources: Vec<Arc<dyn Service>>,
    mdns: Option<Mdns>,
}

impl Resolver {
    /// Register the selected sources with the process-wide name service.
    /// Initialize DHTTP on a Tokio runtime before selecting `Scope::Internal`.
    /// Shut down the current internal resolver before creating another one.
    pub fn new(scopes: Scopes) -> Result<Self, ResolverError> {
        let h3 = if scopes.contains(Scope::External) {
            let origin = DHTTP_NAME_SERVICE
                .parse()
                .map_err(|source| ResolverError::ServerUrl { source })?;
            Some(H3Resolver::new(origin).map_err(|source| ResolverError::H3 { source })?)
        } else {
            None
        };

        let mdns = if scopes.contains(Scope::Internal) {
            tokio::runtime::Handle::try_current()
                .map_err(|source| ResolverError::Runtime { source })?;
            let mdns = Mdns::new(DHTTP_MDNS_SERVICE_DOMAIN)
                .map_err(|source| ResolverError::Mdns { source })?;
            let bindings = dhttp::watch_bindings()
                .map_err(|source| ResolverError::WatchBindings { source })?;
            let mut active = ACTIVE_MDNS.lock().unwrap();
            if active.is_some() {
                return Err(ResolverError::MdnsAlreadyStarted);
            }
            mdns.follow_bindings(bindings);
            *active = Some(mdns.clone());
            Some(mdns)
        } else {
            None
        };

        static REGISTER_SYSTEM_DNS: Once = Once::new();
        let system: Arc<dyn Service> = Arc::new(SystemDns);
        REGISTER_SYSTEM_DNS.call_once(|| NameService::add(system.clone()));
        let mut sources = vec![system];

        if let Some(h3) = h3 {
            static REGISTER_H3: Once = Once::new();
            let service: Arc<dyn Service> = Arc::new(h3);
            REGISTER_H3.call_once(|| NameService::add(service.clone()));
            sources.push(service);
        }
        if let Some(mdns) = &mdns {
            static REGISTER_MDNS: Once = Once::new();
            REGISTER_MDNS.call_once(|| NameService::add(Arc::new(ActiveMdns)));
            sources.push(Arc::new(mdns.clone()));
        }
        Ok(Self { sources, mdns })
    }

    /// Queue recreation of the mDNS listeners for the current binding snapshot.
    pub async fn refresh(&self) {
        if let Some(mdns) = &self.mdns {
            mdns.rebind().await;
        }
    }

    /// Close this resolver's mDNS listeners and wait for their tasks to stop.
    pub async fn shutdown(&self) -> io::Result<()> {
        if let Some(mdns) = &self.mdns {
            let result = mdns.shutdown().await;
            {
                let mut active = ACTIVE_MDNS.lock().unwrap();
                if active
                    .as_ref()
                    .is_some_and(|current| mdns.same_instance(current))
                {
                    *active = None;
                }
            }
            result.map_err(io::Error::other)?;
        }
        Ok(())
    }
}

// NameService only supports adding services. Resolve through the active
// instance so a shutdown and restart leave a single mDNS registration.
#[derive(Debug)]
struct ActiveMdns;

impl fmt::Display for ActiveMdns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("mDNS")
    }
}

impl Resolve for ActiveMdns {
    fn lookup<'a>(
        &'a self,
        hostname: &'a str,
        servname: &'a str,
        family: Option<Family>,
    ) -> ResolveFuture<'a> {
        let mdns = ACTIVE_MDNS.lock().unwrap().clone();
        async move {
            let mdns = mdns.ok_or(io::ErrorKind::NotFound)?;
            mdns.lookup(hostname, servname, family).await
        }
        .boxed()
    }
}

impl Publish for ActiveMdns {
    fn publish<'a>(&'a self, _: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        future::ready(Ok(())).boxed()
    }
}

impl fmt::Display for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DDNS resolver ({} sources)", self.sources.len())
    }
}

impl Resolve for Resolver {
    fn lookup<'a>(
        &'a self,
        hostname: &'a str,
        servname: &'a str,
        family: Option<Family>,
    ) -> ResolveFuture<'a> {
        let hostname: Arc<str> = hostname.into();
        let servname: Arc<str> = servname.into();
        let mut pending: stream::FuturesUnordered<_> = self
            .sources
            .iter()
            .cloned()
            .map(|source| {
                let hostname = hostname.clone();
                let servname = servname.clone();
                async move { source.lookup(&hostname, &servname, family).await }
            })
            .collect();
        async move {
            let mut error = io::ErrorKind::NotFound.into();
            while let Some(result) = pending.next().await {
                match result {
                    Ok(first) => {
                        let rest = pending
                            .filter_map(|result| future::ready(result.ok()))
                            .flatten_unordered(None);
                        return Ok(stream::select(first, rest).boxed());
                    }
                    Err(failed) => error = failed,
                }
            }
            Err(error)
        }
        .boxed()
    }
}
