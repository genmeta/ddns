//! DHTTP endpoint discovery and publication on local interfaces.

mod interface;
mod socket;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt, io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use dhttp::NetworkBinding;
use dhttp_identity::certificate::CertificateSequence;
use futures::{
    FutureExt, StreamExt, future,
    stream::{self, FuturesUnordered},
};
use qdns::{EndpointAddr, Family, Publish, PublishFuture, Resolve, ResolveFuture, Source};
use qtls::LocalAuthority;
use tokio::{
    sync::{Notify, watch},
    task::JoinHandle,
    time,
};

use self::interface::Interface;
use crate::{
    candidates::{EndpointCandidateGroup, EndpointCandidates, EndpointLookup, select_records},
    name::{parse_mdns_lookup, to_mdns_local_name, valid_mdns_service_name, valid_publisher_name},
    wire::{ERecord, EncodeAuthorityError, encode_authority_endpoints},
};

#[derive(Debug, snafu::Snafu)]
#[non_exhaustive]
pub enum MdnsBindError {
    #[snafu(display("invalid mDNS service name"))]
    InvalidServiceName,
    #[snafu(display("failed to bind mDNS on {binding:?}"))]
    Bind {
        binding: MdnsBinding,
        source: io::Error,
    },
    #[snafu(display("mDNS is shut down"))]
    Closed,
}

#[derive(Debug, snafu::Snafu)]
#[non_exhaustive]
pub enum MdnsPublishError {
    #[snafu(display("invalid DHTTP publisher name"))]
    InvalidName,
    #[snafu(display("failed to encode mDNS records"))]
    Encode { source: EncodeAuthorityError },
}

#[derive(Debug, snafu::Snafu)]
#[non_exhaustive]
pub enum MdnsShutdownError {
    #[snafu(display("mDNS receive task failed"))]
    TaskFailed { source: tokio::task::JoinError },
}

/// A failure synchronizing one binding. Other bindings are still attempted.
#[derive(Debug, snafu::Snafu)]
#[snafu(module)]
#[non_exhaustive]
pub enum MdnsSyncError {
    #[snafu(display("failed to prepare mDNS binding {binding:?}"))]
    Bind {
        binding: MdnsBinding,
        source: MdnsBindError,
    },
    #[snafu(display("failed to retire mDNS binding {binding:?}"))]
    Remove {
        binding: MdnsBinding,
        source: MdnsShutdownError,
    },
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct MdnsBinding {
    device: Arc<str>,
    ip: IpAddr,
}

impl MdnsBinding {
    pub fn new(device: impl Into<Arc<str>>, ip: IpAddr) -> Self {
        Self {
            device: device.into(),
            ip,
        }
    }

    pub fn device(&self) -> &str {
        &self.device
    }
    pub fn ip(&self) -> IpAddr {
        self.ip
    }
    pub fn family(&self) -> Family {
        match self.ip {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }
}

type Hosts = HashMap<String, Vec<ERecord>>;
const BIND_RETRY_DELAY: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Publications {
    global: Hosts,
    local: HashMap<MdnsBinding, Hosts>,
}

impl Publications {
    fn get(&self, binding: &MdnsBinding, name: &str) -> Option<(&String, &Vec<ERecord>)> {
        self.local
            .get(binding)
            .and_then(|hosts| hosts.get_key_value(name))
            .or_else(|| self.global.get_key_value(name))
    }

    fn remove_on(&mut self, binding: &MdnsBinding, name: &str) {
        if let Some(hosts) = self.local.get_mut(binding) {
            hosts.remove(name);
            if hosts.is_empty() {
                self.local.remove(binding);
            }
        }
    }
}

struct Inner {
    service_name: Arc<str>,
    published: Arc<Mutex<Publications>>,
    state: Mutex<State>,
    binding_updates: tokio::sync::Mutex<()>,
    rebind_requested: Arc<Notify>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(follower) = self.state.get_mut().unwrap().follower.take() {
            follower.abort();
        }
    }
}

#[derive(Default)]
struct State {
    closed: bool,
    interfaces: HashMap<MdnsBinding, Interface>,
    follower: Option<JoinHandle<()>>,
    lan_bindings: HashMap<MdnsBinding, Vec<SocketAddr>>,
    advertisements: BTreeMap<u64, (String, CertificateSequence)>,
    next_advertisement_id: u64,
}

#[derive(Clone)]
pub struct Mdns(Arc<Inner>);

#[derive(Debug)]
pub(crate) struct MdnsLease {
    owner: Weak<Inner>,
    id: u64,
}

impl Drop for MdnsLease {
    fn drop(&mut self) {
        if let Some(inner) = self.owner.upgrade() {
            let mdns = Mdns(inner);
            let mut state = mdns.0.state.lock().unwrap();
            if state.advertisements.remove(&self.id).is_some() {
                mdns.refresh_lan_publications(&state);
            }
        }
    }
}

impl Mdns {
    pub fn new(service_name: impl Into<Arc<str>>) -> Result<Self, MdnsBindError> {
        let service_name = service_name.into();
        if !valid_mdns_service_name(&service_name) {
            return Err(MdnsBindError::InvalidServiceName);
        }
        Ok(Self(Arc::new(Inner {
            service_name,
            published: Arc::default(),
            state: Mutex::default(),
            binding_updates: tokio::sync::Mutex::default(),
            rebind_requested: Arc::default(),
        })))
    }

    pub fn service_name(&self) -> &str {
        &self.0.service_name
    }

    pub(crate) fn same_instance(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn bindings(&self) -> Vec<MdnsBinding> {
        self.0
            .state
            .lock()
            .unwrap()
            .interfaces
            .iter()
            .filter(|(_, interface)| !interface.is_finished())
            .map(|(binding, _)| binding.clone())
            .collect()
    }

    /// Advertise the name and sequence validated by Publisher.
    pub(crate) fn advertise(&self, name: &str, sequence: CertificateSequence) -> Option<MdnsLease> {
        let mut state = self.0.state.lock().unwrap();
        if state.closed {
            return None;
        }
        let id = state.next_advertisement_id;
        state.next_advertisement_id = id.checked_add(1).expect("mDNS lease IDs exhausted");
        let name = to_mdns_local_name(self.service_name(), name);
        state.advertisements.insert(id, (name, sequence));
        self.refresh_lan_publications(&state);
        Some(MdnsLease {
            owner: Arc::downgrade(&self.0),
            id,
        })
    }

    fn refresh_lan_publications(&self, state: &State) {
        let local = state
            .lan_bindings
            .iter()
            .filter(|_| !state.advertisements.is_empty())
            .map(|(binding, addresses)| {
                // IDs are ordered so the newest live advertisement wins per name.
                let hosts = state.advertisements.values().map(|(name, sequence)| {
                    let records = addresses
                        .iter()
                        .map(|&address| {
                            let mut record = ERecord::direct(address);
                            record.set_main(true);
                            record.set_sequence(*sequence);
                            record
                        })
                        .collect();
                    (name.clone(), records)
                });
                (binding.clone(), hosts.collect())
            })
            .collect();
        self.0.published.lock().unwrap().local = local;
    }

    pub(crate) fn follow_bindings(&self, mut bindings: watch::Receiver<Arc<[NetworkBinding]>>) {
        let mut state = self.0.state.lock().unwrap();
        if state.closed {
            return;
        }
        if let Some(previous) = state.follower.take() {
            previous.abort();
        }
        state.lan_bindings = lan_bindings(&bindings.borrow());
        self.refresh_lan_publications(&state);
        bindings.mark_changed();
        let owner = Arc::downgrade(&self.0);
        let rebind_requested = self.0.rebind_requested.clone();
        state.follower = Some(tokio::spawn(async move {
            let mut failed = Vec::new();
            let mut retry_at = time::Instant::now();
            loop {
                let rebind_all = tokio::select! {
                    biased;
                    _ = rebind_requested.notified() => true,
                    changed = bindings.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        false
                    }
                    _ = time::sleep_until(retry_at), if !failed.is_empty() => {
                        let Some(inner) = owner.upgrade() else {
                            break;
                        };
                        Mdns(inner).retry_bindings(std::mem::take(&mut failed)).await;
                        continue;
                    }
                };
                let Some(inner) = owner.upgrade() else {
                    break;
                };
                let current = bindings.borrow_and_update().clone();
                failed = Mdns(inner)
                    .sync_network_bindings(&current, rebind_all)
                    .await;
                retry_at = time::Instant::now() + BIND_RETRY_DELAY;
            }
        }));
    }

    async fn sync_network_bindings(
        &self,
        bindings: &[NetworkBinding],
        rebind_all: bool,
    ) -> Vec<MdnsBinding> {
        let bindings = lan_bindings(bindings);
        let _update = self.0.binding_updates.lock().await;
        let desired: Vec<_> = {
            let mut state = self.0.state.lock().unwrap();
            if state.closed {
                return Vec::new();
            }
            if state.lan_bindings != bindings {
                state.lan_bindings = bindings;
                self.refresh_lan_publications(&state);
            }
            state.lan_bindings.keys().cloned().collect()
        };
        failed_bindings(self.apply_bindings(desired, rebind_all).await)
    }

    /// Recreate the listeners for the current binding snapshot.
    /// With a binding follower, queue the rebuild and its delayed retry there.
    pub async fn rebind(&self) {
        {
            let state = self.0.state.lock().unwrap();
            if state.closed {
                return;
            }
            if state.follower.is_some() {
                self.0.rebind_requested.notify_one();
                return;
            }
        }
        let _update = self.0.binding_updates.lock().await;
        let desired: Vec<_> = self
            .0
            .state
            .lock()
            .unwrap()
            .interfaces
            .keys()
            .cloned()
            .collect();
        failed_bindings(self.apply_bindings(desired, true).await);
    }

    async fn retry_bindings(&self, failed: Vec<MdnsBinding>) {
        let _update = self.0.binding_updates.lock().await;
        for binding in failed {
            let still_desired = {
                let state = self.0.state.lock().unwrap();
                !state.closed && state.lan_bindings.contains_key(&binding)
            };
            if still_desired && let Err(error) = self.upsert_interface(&binding) {
                tracing::warn!(?binding, %error, "mDNS binding retry failed");
            }
        }
    }

    /// Apply the caller's complete binding snapshot. Callers that supply
    /// successive snapshots should await each update before sending the next.
    pub async fn sync_bindings(
        &self,
        bindings: impl IntoIterator<Item = MdnsBinding>,
    ) -> Vec<MdnsSyncError> {
        let _update = self.0.binding_updates.lock().await;
        self.apply_bindings(bindings, false).await
    }

    /// Recreate every listener for the caller's complete binding snapshot.
    pub async fn rebind_bindings(
        &self,
        bindings: impl IntoIterator<Item = MdnsBinding>,
    ) -> Vec<MdnsSyncError> {
        let _update = self.0.binding_updates.lock().await;
        self.apply_bindings(bindings, true).await
    }

    async fn apply_bindings(
        &self,
        bindings: impl IntoIterator<Item = MdnsBinding>,
        rebind_all: bool,
    ) -> Vec<MdnsSyncError> {
        let desired: HashSet<_> = bindings.into_iter().collect();
        let obsolete: Vec<_> = self
            .0
            .state
            .lock()
            .unwrap()
            .interfaces
            .extract_if(|binding, _| rebind_all || !desired.contains(binding))
            .collect();
        for (_, interface) in &obsolete {
            interface.abort();
        }

        let mut errors = Vec::new();
        for (binding, interface) in obsolete {
            if let Err(source) = interface.shutdown().await {
                errors.push(MdnsSyncError::Remove {
                    binding,
                    source: MdnsShutdownError::TaskFailed { source },
                });
            }
        }
        for binding in desired {
            if let Err(source) = self.upsert_interface(&binding) {
                errors.push(MdnsSyncError::Bind { binding, source });
            }
        }
        errors
    }

    pub async fn upsert(&self, binding: MdnsBinding) -> Result<(), MdnsBindError> {
        self.upsert_interface(&binding)
    }

    fn upsert_interface(&self, binding: &MdnsBinding) -> Result<(), MdnsBindError> {
        let mut state = self.0.state.lock().unwrap();
        if state.closed {
            return Err(MdnsBindError::Closed);
        }
        if state
            .interfaces
            .get(binding)
            .is_some_and(|interface| !interface.is_finished())
        {
            return Ok(());
        }
        let interface =
            Interface::bind(binding.clone(), self.0.published.clone()).map_err(|source| {
                MdnsBindError::Bind {
                    binding: binding.clone(),
                    source,
                }
            })?;
        state.interfaces.insert(binding.clone(), interface);
        Ok(())
    }

    pub async fn remove(&self, binding: &MdnsBinding) -> Result<bool, MdnsShutdownError> {
        let interface = self.0.state.lock().unwrap().interfaces.remove(binding);
        let Some(interface) = interface else {
            return Ok(false);
        };
        interface
            .shutdown()
            .await
            .map_err(|source| MdnsShutdownError::TaskFailed { source })?;
        Ok(true)
    }

    /// Publish an override that survives removal or recreation of its binding.
    pub fn publish_on(
        &self,
        binding: &MdnsBinding,
        authority: &LocalAuthority,
        endpoints: impl IntoIterator<Item = EndpointAddr>,
    ) -> Result<(), MdnsPublishError> {
        let (name, records) = self.encode_publication(authority, endpoints)?;
        let mut published = self.0.published.lock().unwrap();
        if records.is_empty() {
            published.remove_on(binding, &name);
        } else {
            published
                .local
                .entry(binding.clone())
                .or_default()
                .insert(name, records);
        }
        Ok(())
    }

    pub fn remove_on(&self, binding: &MdnsBinding, name: &str) {
        self.0
            .published
            .lock()
            .unwrap()
            .remove_on(binding, &to_mdns_local_name(self.service_name(), name));
    }

    /// Atomically replace all per-binding publications with the given snapshot.
    /// Entries with an empty endpoint set are omitted. If any entry fails to
    /// encode, existing publications remain unchanged.
    pub fn replace_local_publications<'a, E>(
        &self,
        entries: impl IntoIterator<Item = (MdnsBinding, &'a LocalAuthority, E)>,
    ) -> Result<(), MdnsPublishError>
    where
        E: IntoIterator<Item = EndpointAddr>,
    {
        let mut local = HashMap::<MdnsBinding, Hosts>::new();
        for (binding, authority, endpoints) in entries {
            let (name, records) = self.encode_publication(authority, endpoints)?;
            if !records.is_empty() {
                local.entry(binding).or_default().insert(name, records);
            }
        }
        self.0.published.lock().unwrap().local = local;
        Ok(())
    }

    /// Publish across all current and future bindings. An empty set clears the global entry.
    pub fn publish(
        &self,
        authority: &LocalAuthority,
        endpoints: impl IntoIterator<Item = EndpointAddr>,
    ) -> Result<(), MdnsPublishError> {
        let (name, records) = self.encode_publication(authority, endpoints)?;
        let mut published = self.0.published.lock().unwrap();
        if records.is_empty() {
            published.global.remove(&name);
        } else {
            published.global.insert(name, records);
        }
        Ok(())
    }

    fn encode_publication(
        &self,
        authority: &LocalAuthority,
        endpoints: impl IntoIterator<Item = EndpointAddr>,
    ) -> Result<(String, Vec<ERecord>), MdnsPublishError> {
        let name = authority.name();
        if !valid_publisher_name(name) {
            return Err(MdnsPublishError::InvalidName);
        }
        let records = encode_authority_endpoints(authority, name, endpoints)
            .map_err(|source| MdnsPublishError::Encode { source })?;
        Ok((to_mdns_local_name(self.service_name(), name), records))
    }

    pub fn remove_name(&self, name: &str) {
        let name = to_mdns_local_name(self.service_name(), name);
        let mut published = self.0.published.lock().unwrap();
        published.global.remove(&name);
        published.local.retain(|_, hosts| {
            hosts.remove(&name);
            !hosts.is_empty()
        });
    }

    pub async fn lookup_candidates(
        &self,
        name: &str,
        lookup: EndpointLookup,
    ) -> io::Result<EndpointCandidates> {
        let (lookup, mut pending) = self.queries(name, lookup)?;
        let mut all = EndpointCandidates::default();
        let mut error = io::ErrorKind::NotFound.into();
        while let Some(result) = pending.next().await {
            match result {
                Ok(candidates) => all.merge_groups(candidates),
                Err(failed) => error = failed,
            }
        }
        if all.groups.is_empty() {
            return Err(error);
        }
        all.groups.truncate(lookup.group_limit());
        if let Some(limit) = lookup.record_limit() {
            for group in &mut all.groups {
                group.endpoints.truncate(limit.get());
            }
        }
        Ok(all)
    }

    fn queries(
        &self,
        name: &str,
        lookup: EndpointLookup,
    ) -> io::Result<(
        EndpointLookup,
        FuturesUnordered<impl Future<Output = io::Result<EndpointCandidates>> + use<>>,
    )> {
        let (host, sequence) = parse_mdns_lookup(name).ok_or(io::ErrorKind::NotFound)?;
        let name: Arc<str> = to_mdns_local_name(self.service_name(), host).into();
        let lookup = lookup.with_exact_override(sequence);
        let pending = self
            .0
            .state
            .lock()
            .unwrap()
            .interfaces
            .iter()
            .filter(|(binding, interface)| {
                !interface.is_finished() && lookup.family().is_none_or(|f| binding.family() == f)
            })
            .map(|(binding, interface)| {
                let query = interface.query(name.clone());
                let nic_ip = binding.ip();
                async move {
                    let records = query.await?;
                    let groups: Vec<_> =
                        select_records(records.into_iter().map(|r| ((), r, None)), lookup)
                            .into_iter()
                            .map(|(chain, records)| EndpointCandidateGroup {
                                chain,
                                endpoints: records
                                    .into_iter()
                                    .map(|(_, endpoint)| endpoint)
                                    .collect(),
                                sources: vec![Source::Mdns { nic_ip }],
                            })
                            .collect();
                    if groups.is_empty() {
                        return Err(io::ErrorKind::NotFound.into());
                    }
                    Ok(EndpointCandidates { groups })
                }
            })
            .collect();
        Ok((lookup, pending))
    }

    /// Close the listeners and wait for their receive tasks.
    pub async fn shutdown(&self) -> Result<(), MdnsShutdownError> {
        let _update = self.0.binding_updates.lock().await;
        let follower = {
            let mut state = self.0.state.lock().unwrap();
            state.closed = true;
            state.follower.take()
        };
        if let Some(follower) = follower {
            follower.abort();
            if let Err(error) = follower.await
                && !error.is_cancelled()
            {
                tracing::warn!(%error, "mDNS binding task failed");
            }
        }
        let interfaces = std::mem::take(&mut self.0.state.lock().unwrap().interfaces);
        for interface in interfaces.values() {
            interface.abort();
        }
        let mut failure = None;
        for (_, interface) in interfaces {
            if let Err(source) = interface.shutdown().await {
                failure.get_or_insert(source);
            }
        }
        failure.map_or(Ok(()), |source| {
            Err(MdnsShutdownError::TaskFailed { source })
        })
    }
}

fn lan_bindings(bindings: &[NetworkBinding]) -> HashMap<MdnsBinding, Vec<SocketAddr>> {
    let mut lan = HashMap::<_, Vec<_>>::new();
    for binding in bindings {
        let address = binding.address;
        if address.port() != 0
            && EndpointAddr::direct(address).scope() == Some(dhttp::Scope::Internal)
        {
            lan.entry(MdnsBinding::new(binding.device.as_str(), address.ip()))
                .or_default()
                .push(SocketAddr::new(address.ip(), address.port()));
        }
    }
    for endpoints in lan.values_mut() {
        endpoints.sort_unstable();
        endpoints.dedup();
    }
    lan
}

fn failed_bindings(errors: Vec<MdnsSyncError>) -> Vec<MdnsBinding> {
    let mut failed = Vec::new();
    for error in errors {
        tracing::warn!(%error, "mDNS binding update failed");
        if let MdnsSyncError::Bind {
            binding,
            source: MdnsBindError::Bind { .. },
        } = error
        {
            failed.push(binding);
        }
    }
    failed
}

impl fmt::Debug for Mdns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mdns")
            .field("service_name", &self.service_name())
            .field("bindings", &self.bindings())
            .finish()
    }
}

impl fmt::Display for Mdns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mDNS({})", self.service_name())
    }
}

impl Publish for Mdns {
    fn publish<'a>(&'a self, _: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        future::ready(Ok(())).boxed()
    }
}

impl Resolve for Mdns {
    fn lookup<'a>(
        &'a self,
        hostname: &'a str,
        _: &'a str,
        family: Option<Family>,
    ) -> ResolveFuture<'a> {
        async move {
            let (_, mut pending) =
                self.queries(hostname, EndpointLookup::default().with_family(family))?;
            let mut error = io::ErrorKind::NotFound.into();
            while let Some(result) = pending.next().await {
                match result {
                    Ok(first) => {
                        let rest = pending
                            .filter_map(|answer| {
                                future::ready(
                                    answer.ok().map(EndpointCandidates::into_record_stream),
                                )
                            })
                            .flatten_unordered(None);
                        return Ok(stream::select(first.into_record_stream(), rest).boxed());
                    }
                    Err(failed) => error = failed,
                }
            }
            Err(error)
        }
        .boxed()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/mdns/mod.rs"]
mod tests;
