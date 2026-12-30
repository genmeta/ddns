use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use dbasis::{AddrFamily, Family, VarInt};
use ddns::{
    AddrByIp, AddrResult, DhttpNameExt, HostId,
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
    socket::{MAX_PACKET_LEN, MdnsSocket, Membership},
};

const MAX_QUERIES: usize = 32;
type Answer = dyn Fn(&str, u32, IpAddr) -> Option<ResourceRecord> + Send + Sync;

struct Query {
    name: Arc<str>,
    sequence: Option<VarInt>,
    hosts: HashMap<HostId, AddrByIp>,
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
    /// Call `answer(name, ifindex, ip)` with the application name, receiving interface
    /// index and local IP. Return a complete E record or None to stay silent.
    /// Credentials are preserved on the wire.
    /// Signed replies must verify against the supplied trust roots and provider.
    pub fn with(
        answer: impl Fn(&str, u32, IpAddr) -> Option<ResourceRecord> + Send + Sync + 'static,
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

    /// Join or refresh a local address. An IPv6 LLA and ULA share one group
    /// membership on the same interface and can be removed independently.
    /// Multiple IPv4 interfaces on ESP-IDF require `CONFIG_LWIP_NETBUF_RECVINFO`.
    pub fn join(&self, ifindex: u32, ip: IpAddr) -> io::Result<()> {
        match ip {
            IpAddr::V4(_) => self.service.sock4.join(ifindex, ip),
            IpAddr::V6(_) => self.service.sock6.join(ifindex, ip),
        }
    }

    /// Leave only the matching membership. Ignore late removals for an old IP.
    pub fn leave(&self, ifindex: u32, ip: IpAddr) -> io::Result<()> {
        match ip {
            IpAddr::V4(_) => self.service.sock4.leave(ifindex, ip),
            IpAddr::V6(_) => self.service.sock6.leave(ifindex, ip),
        }
    }

    /// Send once per joined interface and collect replies within one shared deadline.
    /// A successful query with no matching replies returns an empty map.
    pub async fn query(
        &self,
        name: &str,
        timeout: Duration,
    ) -> io::Result<HashMap<HostId, AddrByIp>> {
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
        let send = async {
            tokio::join!(
                service.sock4.multicast_query(&packet),
                service.sock6.multicast_query(&packet)
            )
        };
        let Ok(sent) = time::timeout_at(deadline, send).await else {
            // One interface may have received replies while another was still sending.
            let hosts = guard.finish();
            if hosts.is_empty() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            return Ok(hosts);
        };
        match sent {
            (Ok(true), _) | (_, Ok(true)) => time::sleep_until(deadline).await,
            (Err(error), _) | (_, Err(error)) => return Err(error),
            (Ok(false), Ok(false)) => return Err(io::ErrorKind::NotConnected.into()),
        }
        Ok(guard.finish())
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
    fn finish(mut self) -> HashMap<HostId, AddrByIp> {
        self.release().unwrap().hosts
    }

    fn release(&mut self) -> Option<Query> {
        let id = self.id.take()?;
        self.service.queries.lock().unwrap().remove(&id)
    }
}

impl Drop for QueryGuard<'_> {
    fn drop(&mut self) {
        self.release();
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
            let (ifindex, member, source, packet) = match received {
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
                self.on_reply(packet, ifindex, member, source);
                continue;
            }

            let ip = member.source();
            let mut answers = self.on_query(&packet, ifindex, ip);
            if let Membership::Double6 { ula, .. } = member {
                answers.extend(self.on_query(&packet, ifindex, ula.into()));
            }
            if answers.is_empty() {
                continue;
            }
            let result = match Packet::answer_records(packet.id(), answers).to_bytes() {
                Ok(bytes) => socket.send(ifindex, ip, &bytes).await,
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                tracing::warn!(%ip, %error, "mDNS reply failed");
            }
        }
    }

    fn on_reply(&self, packet: Packet, ifindex: u32, member: Membership, source: SocketAddr) {
        let id = packet.id();
        let Some((name, sequence)) = self
            .queries
            .lock()
            .unwrap()
            .get(&id)
            .map(|query| (query.name.clone(), query.sequence))
        else {
            return;
        };
        let local_ip = member.source();
        let family = local_ip.family();
        for rr in packet.answers {
            let RData::E(record) = &rr.data else { continue };
            if rr.cls != Class::IN
                || !rr.name.equal(&name)
                || sequence.is_some_and(|seq| seq != record.sequence())
            {
                continue;
            }
            // Verify the original signed record before taking its addresses, outside the query lock.
            if rr.credential.is_some() && self.verified_host(&rr) != Some(record.host_id()) {
                continue;
            }
            let RData::E(record) = rr.data else {
                unreachable!()
            };
            let host = record.host_id();
            let mut addresses = record.filter(Some(family));
            if let Membership::Single(IpAddr::V6(local)) = member {
                // An answer for the other scope must not replace a usable result.
                addresses.retain(|peer| match peer.addr().ip() {
                    IpAddr::V6(ip) if ip.is_unique_local() => local.is_unique_local(),
                    IpAddr::V6(ip) if ip.is_unicast_link_local() => local.is_unicast_link_local(),
                    _ => true,
                });
            }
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
            let bindings = query.hosts.entry(host).or_default();
            if let Membership::Double6 { ula, .. } = member {
                let sites: Vec<_> = addresses
                    .extract_if(
                        ..,
                        |addr| matches!(addr.addr().ip(), IpAddr::V6(ip) if ip.is_unique_local()),
                    )
                    .collect();
                if !sites.is_empty() {
                    bindings.insert(
                        Some(ula.into()),
                        AddrResult {
                            addresses: sites,
                            expire_at: None,
                        },
                    );
                }
            }
            if addresses.is_empty() {
                continue;
            }
            // Zone identifiers are local. Assign them only after verifying the wire record.
            if let IpAddr::V6(ip) = local_ip
                && ip.is_unicast_link_local()
            {
                for addr in &mut addresses {
                    if let ddns::EndpointAddr::Direct {
                        addr: SocketAddr::V6(peer),
                    } = addr
                        && peer.ip().is_unicast_link_local()
                    {
                        peer.set_scope_id(ifindex);
                    }
                }
                // The same local IP may be joined on another link.
                if let Some(previous) = bindings.get(&Some(local_ip)) {
                    addresses.extend(previous.addresses.iter().copied().filter(|ep| {
                        matches!(ep.addr(), SocketAddr::V6(a) if a.ip().is_unicast_link_local() && a.scope_id() != ifindex)
                    }));
                }
            }
            bindings.insert(
                Some(local_ip),
                AddrResult {
                    addresses,
                    expire_at: None,
                },
            );
        }
    }

    fn on_query(&self, packet: &Packet, ifindex: u32, from_ip: IpAddr) -> Vec<ResourceRecord> {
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
                && let Some(rr) = (self.answer)(&host, ifindex, from_ip)
                && rr.name.equal(name)
                && rr.cls == Class::IN
                && let RData::E(record) = &rr.data
                && !record.addresses().is_empty()
                && record
                    .addresses()
                    .iter()
                    .all(|addr| addr.addr().is_ipv4() == from_ip.is_ipv4())
            {
                answers.push(rr);
            }
        }
        answers
    }
}
