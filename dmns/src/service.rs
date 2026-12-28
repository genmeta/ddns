use std::{
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use dbasis::{Endpoint, EndpointAddr, Family, VarInt};
use ddns::{
    AddrResult, DhttpNameExt, HostId,
    io::{Class, E, Packet, QueryClass, QueryType, RData, ResourceRecord},
};
use tokio::{sync::oneshot, time};

use super::{
    DHTTP_MDNS_SERVICE_DOMAIN, MdnsBindError, MulticastNameExt,
    socket::{MAX_PACKET_LEN, MdnsSocket},
};

const MAX_QUERIES: usize = 32;
type AddrBook = dyn Fn(&str, IpAddr) -> Option<(Arc<Endpoint>, EndpointAddr)> + Send + Sync;

struct Query {
    name: String,
    sequence: Option<VarInt>,
    hosts: HashMap<HostId, AddrResult>,
}

struct Service {
    sock4: MdnsSocket,
    sock6: MdnsSocket,
    addr_book: Box<AddrBook>,
    queries: Mutex<HashMap<u16, Query>>,
}

/// One multicast socket per family, shared by all joined interfaces.
pub struct MulticastNameService {
    service: Arc<Service>,
    shutdown: oneshot::Sender<()>,
}

impl MulticastNameService {
    /// The address book receives the application name and the receiving interface's
    /// local IP. Return None to stay silent, or use `|_, _| None` for lookup only.
    pub fn with(
        addr_book: impl Fn(&str, IpAddr) -> Option<(Arc<Endpoint>, EndpointAddr)>
        + Send
        + Sync
        + 'static,
    ) -> Result<Self, MdnsBindError> {
        if !DHTTP_MDNS_SERVICE_DOMAIN
            .strip_prefix('.')
            .is_some_and(MulticastNameExt::is_mdns_name)
        {
            return Err(MdnsBindError::InvalidServiceName);
        }
        tokio::runtime::Handle::try_current().map_err(|_| MdnsBindError::NoRuntime)?;
        let bind = |family| {
            MdnsSocket::bind(family).map_err(|source| MdnsBindError::Bind { family, source })
        };
        let service = Arc::new(Service {
            sock4: bind(Family::V4)?,
            sock6: bind(Family::V6)?,
            addr_book: Box::new(addr_book),
            queries: Mutex::default(),
        });
        let (shutdown, stopped) = oneshot::channel();
        let receiver = service.clone();
        tokio::spawn(async move {
            // Dropping the sender also wakes an idle receiver or a pending reply.
            tokio::select! {
                biased;
                _ = stopped => {}
                _ = receiver.receive() => {}
            }
        });
        Ok(Self { service, shutdown })
    }

    /// Join or refresh one local IP per interface and family.
    /// Multiple IPv4 interfaces on ESP-IDF require `CONFIG_LWIP_NETBUF_RECVINFO`.
    pub fn join(&self, ifindex: u32, ip: IpAddr) -> io::Result<()> {
        match ip {
            IpAddr::V4(_) => self.service.sock4.join(ifindex, ip),
            IpAddr::V6(_) => self.service.sock6.join(ifindex, ip),
        }
    }

    /// Leave only the matching membership. Ignore late removals for an old IP.
    pub fn leave(&self, ifindex: u32, ip: IpAddr) -> io::Result<()> {
        let socket = match ip {
            IpAddr::V4(_) => &self.service.sock4,
            IpAddr::V6(_) => &self.service.sock6,
        };
        let mut members = socket.members.lock().unwrap();
        socket.leave(&mut members, ifindex, ip)
    }

    /// Send once on every joined interface and collect replies for the full window.
    /// A successful query with no matching replies returns an empty map.
    pub async fn query(
        &self,
        name: &str,
        timeout: Duration,
    ) -> io::Result<HashMap<HostId, AddrResult>> {
        let (host, suffix) = name.split_by_colon();
        let (name, sequence) = if host.is_dhttp_name() {
            (host.local_name(), suffix)
        } else if suffix.is_none_or(|port| port <= u64::from(u16::MAX)) {
            (host.to_ascii_lowercase(), None)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid mDNS port",
            ));
        };
        if !name.is_mdns_name() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid local service name",
            ));
        }
        if self.shutdown.is_closed() {
            return Err(io::ErrorKind::NotConnected.into());
        }

        let service = &self.service;
        let id = {
            let mut queries = service.queries.lock().unwrap();
            if queries.len() >= MAX_QUERIES {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "too many pending mDNS queries",
                ));
            }
            let mut id = rand::random_range(1..=u16::MAX);
            while queries.contains_key(&id) {
                id = id.wrapping_add(1).max(1);
            }
            queries.insert(
                id,
                Query {
                    name: name.clone(),
                    sequence,
                    hosts: HashMap::new(),
                },
            );
            id
        };
        // Also remove the ID if sending fails or the caller cancels this future.
        let mut guard = QueryGuard {
            service,
            id: Some(id),
        };
        let packet = Packet::query(name, id).to_bytes()?;
        match tokio::join!(
            service.sock4.multicast_query(&packet),
            service.sock6.multicast_query(&packet)
        ) {
            (Ok(true), _) | (_, Ok(true)) => {}
            (Err(error), _) | (_, Err(error)) => return Err(error),
            (Ok(false), Ok(false)) => return Err(io::ErrorKind::NotConnected.into()),
        }
        time::sleep(timeout).await;
        let query = service.queries.lock().unwrap().remove(&id).unwrap();
        guard.id = None;
        Ok(query.hosts)
    }

    /// Wake the detached receiver and release both sockets as it exits.
    pub fn quit(self) {
        let _ = self.shutdown.send(());
    }
}

struct QueryGuard<'a> {
    service: &'a Service,
    id: Option<u16>,
}

impl Drop for QueryGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.service.queries.lock().unwrap().remove(&id);
        }
    }
}

impl Service {
    async fn receive(&self) {
        let mut buf4 = vec![0; MAX_PACKET_LEN];
        let mut buf6 = vec![0; MAX_PACKET_LEN];
        loop {
            let (socket, received) = tokio::select! {
                result = self.sock4.receive(&mut buf4) => (&self.sock4, result),
                result = self.sock6.receive(&mut buf6) => (&self.sock6, result),
            };
            let (ifindex, ip, source, packet) = match received {
                Ok(message) => message,
                Err(error) => {
                    tracing::warn!(%error, "mDNS receive failed");
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotConnected
                            | io::ErrorKind::BrokenPipe
                            | io::ErrorKind::InvalidInput
                    ) {
                        return;
                    }
                    time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if packet.is_response() {
                let mut queries = self.queries.lock().unwrap();
                let Some(query) = queries.get_mut(&packet.id()) else {
                    continue;
                };
                let family = if ip.is_ipv4() { Family::V4 } else { Family::V6 };
                for rr in packet.answers {
                    let RData::E(record) = rr.data else { continue };
                    if !rr.name.equal(&query.name)
                        || query.sequence.is_some_and(|seq| seq != record.sequence())
                    {
                        continue;
                    }
                    let id = record.host_id();
                    let mut addresses = record.into_addresses(Some(family));
                    if addresses.is_empty() {
                        continue;
                    }
                    if let Some(index) = addresses
                        .iter()
                        .position(|addr| addr.addr().ip() == source.ip())
                    {
                        addresses.swap(0, index);
                    }
                    query
                        .hosts
                        .entry(id)
                        .or_default()
                        .insert(Some(ip), addresses);
                }
                continue;
            }

            let mut seen = HashSet::new();
            let mut answers = Vec::new();
            for question in &packet.questions {
                if !matches!(question.qclass(), QueryClass::IN | QueryClass::Any)
                    || !matches!(
                        question.qtype(),
                        QueryType::A | QueryType::AAAA | QueryType::E | QueryType::Any
                    )
                {
                    continue;
                }
                let name = question.name().trim_end_matches('.');
                if let Some(host) = name.domain_name()
                    && seen.insert(host.clone())
                    && let Some((owner, addr)) = (self.addr_book)(&host, ip)
                    && addr.addr().is_ipv4() == ip.is_ipv4()
                {
                    let usage = owner.usage();
                    let record = E::new(
                        usage.client_auth && usage.server_auth,
                        owner.sequence(),
                        None,
                        [addr],
                    );
                    let name = name.to_ascii_lowercase();
                    answers.push(ResourceRecord::new(name, Class::IN, 300, RData::E(record)));
                }
            }
            if !answers.is_empty() {
                let result = match Packet::answer_records(packet.id(), answers).to_bytes() {
                    Ok(bytes) => socket.send(ifindex, ip, &bytes).await,
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    tracing::warn!(%ip, %error, "mDNS reply failed");
                }
            }
        }
    }
}
