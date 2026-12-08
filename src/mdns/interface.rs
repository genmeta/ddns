use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    io,
    net::SocketAddr,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use tokio::{sync::mpsc, task::JoinHandle, time};

use super::{MdnsBinding, Publications, socket::MdnsSocket};
use crate::{
    name::dns_name_matches,
    wire::{ERecord, Packet, QueryClass, QueryType, RData},
};

const MAX_QUERIES: usize = 32;
const QUERY_WINDOW: Duration = Duration::from_millis(300);
type Response = (SocketAddr, Packet);
type Queries = Mutex<QueryState>;

#[derive(Default)]
struct QueryState {
    closed: bool,
    pending: HashMap<u16, mpsc::Sender<Response>>,
}

fn close_queries(queries: &Queries) {
    let mut state = queries.lock().unwrap();
    state.closed = true;
    state.pending.clear();
}

pub(super) struct Interface {
    socket: Arc<MdnsSocket>,
    queries: Arc<Queries>,
    task: JoinHandle<()>,
}

impl Interface {
    pub(super) fn bind(
        binding: MdnsBinding,
        publications: Arc<Mutex<Publications>>,
    ) -> io::Result<Self> {
        let socket = Arc::new(MdnsSocket::bind(binding.device(), binding.ip())?);
        let queries = Arc::new(Queries::default());
        let task = tokio::spawn(receive_loop(
            socket.clone(),
            queries.clone(),
            binding,
            publications,
        ));
        Ok(Self {
            socket,
            queries,
            task,
        })
    }

    pub(super) fn query(
        &self,
        name: Arc<str>,
    ) -> impl Future<Output = io::Result<Vec<ERecord>>> + use<> {
        // An idle result stream should not keep a removed interface bound.
        let socket = Arc::downgrade(&self.socket);
        let queries = self.queries.clone();
        async move { query(socket, &queries, &name).await }
    }

    pub(super) fn is_finished(&self) -> bool {
        self.task.is_finished()
    }

    pub(super) fn abort(&self) {
        close_queries(&self.queries);
        self.task.abort();
    }

    pub(super) async fn shutdown(mut self) -> Result<(), tokio::task::JoinError> {
        self.abort();
        match (&mut self.task).await {
            Err(error) if !error.is_cancelled() => Err(error),
            _ => Ok(()),
        }
    }
}

impl Drop for Interface {
    fn drop(&mut self) {
        self.abort();
    }
}

async fn receive_loop(
    socket: Arc<MdnsSocket>,
    queries: Arc<Queries>,
    binding: MdnsBinding,
    publications: Arc<Mutex<Publications>>,
) {
    loop {
        match socket.receive().await {
            Ok((source, packet)) if packet.is_response() => route(&queries, source, packet),
            Ok((_, packet)) => {
                let answer = response_for_query(&packet, &binding, &publications.lock().unwrap());
                if let Some(answer) = answer {
                    let result = match answer.to_bytes() {
                        Ok(bytes) => socket.broadcast(&bytes).await,
                        Err(error) => Err(error),
                    };
                    if let Err(error) = result {
                        tracing::warn!(?binding, %error, "mDNS reply failed");
                    }
                }
            }
            Err(error) => {
                tracing::warn!(?binding, %error, "mDNS receive failed");
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotConnected
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::InvalidInput
                ) {
                    break;
                }
                time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    close_queries(&queries);
}

fn route(queries: &Queries, source: SocketAddr, packet: Packet) {
    if packet.id() != 0
        && let Some(sender) = queries.lock().unwrap().pending.get(&packet.id())
    {
        let _ = sender.try_send((source, packet));
    }
}

fn response_for_query(
    packet: &Packet,
    binding: &MdnsBinding,
    publications: &Publications,
) -> Option<Packet> {
    let mut seen = HashSet::new();
    let matches = packet.questions.iter().filter_map(|question| {
        if matches!(question.qclass(), QueryClass::Unknown(_))
            || matches!(question.qtype(), QueryType::Unknown(_))
        {
            return None;
        }
        let name = question.name().trim_end_matches('.').to_ascii_lowercase();
        let (key, records) = publications.get(binding, &name)?;
        seen.insert(key)
            .then_some((key.as_str(), records.as_slice()))
    });
    let answer = Packet::answer_e_records(packet.id(), matches);
    (!answer.answers.is_empty()).then_some(answer)
}

async fn query(
    socket: Weak<MdnsSocket>,
    registry: &Queries,
    name: &str,
) -> io::Result<Vec<ERecord>> {
    let mut query = PendingQuery::register(registry)?;
    let packet = Packet::query(name, query.id).to_bytes()?;
    for _ in 0..3 {
        let deadline = time::Instant::now() + QUERY_WINDOW;
        let sent = {
            let socket = socket.upgrade().ok_or(io::ErrorKind::NotConnected)?;
            time::timeout_at(deadline, socket.broadcast(&packet)).await
        };
        match sent {
            Ok(result) => result?,
            Err(_) => continue,
        }
        while let Ok(message) = time::timeout_at(deadline, query.rx.recv()).await {
            let (source, answer) = message.ok_or(io::ErrorKind::NotConnected)?;
            let mut records: Vec<_> = answer
                .answers
                .into_iter()
                .filter_map(|rr| match rr.data {
                    RData::E(record) if dns_name_matches(&rr.name, name) => Some(record),
                    _ => None,
                })
                .collect();
            if let Some(index) = records
                .iter()
                .position(|record| record.endpoint().addr().ip() == source.ip())
            {
                records.swap(0, index);
            }
            if !records.is_empty() {
                return Ok(records);
            }
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

struct PendingQuery<'a> {
    id: u16,
    registry: &'a Queries,
    rx: mpsc::Receiver<Response>,
}

impl<'a> PendingQuery<'a> {
    fn register(registry: &'a Queries) -> io::Result<Self> {
        let mut state = registry.lock().unwrap();
        if state.closed {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if state.pending.len() >= MAX_QUERIES {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "too many pending mDNS queries",
            ));
        }
        let start = rand::random_range(1..=u16::MAX);
        for id in (start..=u16::MAX).chain(1..start) {
            if let Entry::Vacant(entry) = state.pending.entry(id) {
                let (tx, rx) = mpsc::channel(MAX_QUERIES);
                entry.insert(tx);
                return Ok(Self { id, registry, rx });
            }
        }
        unreachable!("more query IDs than pending requests")
    }
}

impl Drop for PendingQuery<'_> {
    fn drop(&mut self) {
        self.registry.lock().unwrap().pending.remove(&self.id);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/mdns/interface.rs"]
mod tests;
