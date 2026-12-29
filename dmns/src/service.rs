use std::{
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use dbasis::{Family, VarInt};
use ddns::{
    AddrResult, DhttpNameExt, HostId,
    io::{Class, Packet, QueryClass, QueryType, RData, ResourceRecord},
};
use rustls::{client::verify_server_name, crypto::CryptoProvider, server::ParsedCertificate};
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::{sync::oneshot, time};
use x509_parser::{
    extensions::ParsedExtension, oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
    parse_x509_certificate,
};

use super::{
    DHTTP_MDNS_SERVICE_DOMAIN, MdnsBindError, MulticastNameExt,
    socket::{MAX_PACKET_LEN, MdnsSocket},
};

const MAX_QUERIES: usize = 32;
type Answer = dyn Fn(&str, IpAddr) -> Option<ResourceRecord> + Send + Sync;

struct Query {
    name: Arc<str>,
    sequence: Option<VarInt>,
    hosts: HashMap<HostId, AddrResult>,
}

struct Service {
    sock4: MdnsSocket,
    sock6: MdnsSocket,
    answer: Box<Answer>,
    roots: Arc<[CertificateDer<'static>]>,
    provider: Arc<CryptoProvider>,
    queries: Mutex<HashMap<u16, Query>>,
}

/// One multicast socket per family, shared by all joined interfaces.
pub struct MulticastNameService {
    service: Arc<Service>,
    shutdown: oneshot::Sender<()>,
}

impl MulticastNameService {
    /// Answer with a complete E record for the application name and receiving interface's
    /// local IP, or return None to stay silent. Credentials are preserved on the wire.
    /// Signed replies must verify against the supplied trust roots and provider.
    pub fn with(
        answer: impl Fn(&str, IpAddr) -> Option<ResourceRecord> + Send + Sync + 'static,
        roots: Arc<[CertificateDer<'static>]>,
        provider: Arc<CryptoProvider>,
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
            answer: Box::new(answer),
            roots,
            provider,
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

    /// Send once per joined interface and collect replies within one shared deadline.
    /// A successful query with no matching replies returns an empty map.
    pub async fn query(
        &self,
        name: &str,
        timeout: Duration,
    ) -> io::Result<HashMap<HostId, AddrResult>> {
        let deadline = time::Instant::now() + timeout;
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
                    name: Arc::from(name.as_str()),
                    sequence,
                    hosts: HashMap::new(),
                },
            );
            id
        };
        // Also remove the ID if sending fails or the caller cancels this future.
        let guard = QueryGuard {
            service,
            id: Some(id),
        };
        let packet = Packet::query(name, id).to_bytes()?;
        guard
            .collect(deadline, async {
                tokio::join!(
                    service.sock4.multicast_query(&packet),
                    service.sock6.multicast_query(&packet)
                )
            })
            .await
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

impl QueryGuard<'_> {
    async fn collect(
        mut self,
        deadline: time::Instant,
        send: impl Future<Output = (io::Result<bool>, io::Result<bool>)>,
    ) -> io::Result<HashMap<HostId, AddrResult>> {
        let sent = time::timeout_at(deadline, send).await;
        match sent {
            Ok((Ok(true), _) | (_, Ok(true))) => time::sleep_until(deadline).await,
            Ok((Err(error), _) | (_, Err(error))) => return Err(error),
            Ok((Ok(false), Ok(false))) => return Err(io::ErrorKind::NotConnected.into()),
            Err(_) => {} // An interface that did send may already have collected answers.
        }
        let id = self.id.take().unwrap();
        let query = self.service.queries.lock().unwrap().remove(&id).unwrap();
        if sent.is_err() && query.hosts.is_empty() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(query.hosts)
    }
}

impl Drop for QueryGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id {
            self.service.queries.lock().unwrap().remove(&id);
        }
    }
}

impl Service {
    /// Check the certificate against the application name, not its multicast alias.
    fn verified_host(&self, rr: &ResourceRecord) -> Option<HostId> {
        let credential = rr.credential.as_ref()?;
        credential.verify(rr, &self.roots, &self.provider).ok()?;
        let host = rr.name().trim_end_matches('.').domain_name()?;
        let name = ServerName::try_from(host.as_str()).ok()?;
        let leaf = ParsedCertificate::try_from(&credential.cert).ok()?;
        verify_server_name(&leaf, &name).ok()?;

        // Endpoint::subject_id encodes sequence:id or sequence:kind:id in the leaf SKI.
        let (_, cert) = parse_x509_certificate(&credential.cert).ok()?;
        let ext = cert
            .get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
            .ok()??;
        let ParsedExtension::SubjectKeyIdentifier(ski) = ext.parsed_extension() else {
            return None;
        };
        let mut fields = str::from_utf8(ski.0).ok()?.split(':');
        let sequence = VarInt::from_u64(fields.next()?.parse().ok()?).ok()?;
        let second = fields.next()?;
        if fields.next().unwrap_or(second).is_empty() || fields.next().is_some() {
            return None;
        }
        let usage = cert.extended_key_usage().ok()??.value;
        Some(HostId::new(
            usage.client_auth && usage.server_auth,
            sequence,
        ))
    }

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
                let id = packet.id();
                let Some((name, sequence)) = self
                    .queries
                    .lock()
                    .unwrap()
                    .get(&id)
                    .map(|query| (query.name.clone(), query.sequence))
                else {
                    continue;
                };
                let family = if ip.is_ipv4() { Family::V4 } else { Family::V6 };
                for rr in packet.answers {
                    let RData::E(record) = &rr.data else { continue };
                    if rr.cls != Class::IN
                        || !rr.name.equal(&name)
                        || sequence.is_some_and(|seq| seq != record.sequence())
                    {
                        continue;
                    }
                    // Verify the original signed record before taking its addresses, outside the query lock.
                    if rr.credential.is_some() && self.verified_host(&rr) != Some(record.host_id())
                    {
                        continue;
                    }
                    let RData::E(record) = rr.data else {
                        unreachable!()
                    };
                    let host = record.host_id();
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
                    let mut queries = self.queries.lock().unwrap();
                    let Some(query) = queries.get_mut(&id) else {
                        break;
                    };
                    // A cancelled query's numeric ID may already belong to a new query for the same name.
                    if !Arc::ptr_eq(&query.name, &name) {
                        break;
                    }
                    query
                        .hosts
                        .entry(host)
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
                    && let Some(rr) = (self.answer)(&host, ip)
                    && rr.name.equal(name)
                    && rr.cls == Class::IN
                    && let RData::E(record) = &rr.data
                    && !record.addresses().is_empty()
                    && record
                        .addresses()
                        .iter()
                        .all(|addr| addr.addr().is_ipv4() == ip.is_ipv4())
                {
                    answers.push(rr);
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
