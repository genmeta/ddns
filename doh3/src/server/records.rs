use std::{
    collections::HashMap,
    time::{Duration, SystemTime},
};

use ddns::{
    DhttpNameExt, HostId, VarInt,
    io::{Flags, RData, ResourceRecord, be_packet},
};
use dhttp::{CertificateDer, StatusCode};
use qtls::UnixTime;
use tokio::time::Instant;

use super::NameServer;
use crate::{TTL, publisher::Publisher};

pub(super) struct RecordSet {
    modified_at: SystemTime,
    hosts: HashMap<HostId, Lease>,
}

struct Lease {
    record: ResourceRecord,
    published_at: SystemTime,
    expires_at: Instant,
}

pub(crate) struct Answer {
    pub records: Vec<ResourceRecord>,
    pub modified_at: SystemTime,
    pub expires_at: Instant,
}

impl NameServer {
    pub(crate) fn accept(
        &self,
        host: String,
        peer: &CertificateDer<'_>,
        body: &[u8],
        roots: &[CertificateDer<'_>],
    ) -> Result<Duration, StatusCode> {
        let ([], mut packet) = be_packet(body, None).map_err(|_| StatusCode::BAD_REQUEST)? else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let header = packet.header;
        if header.flags != Flags::new().with_response(true)
            || header.questions_count != 0
            || header.answers_count != 1
            || header.nameservers_count != 0
            || header.additional_count != 0
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let record = packet.answers.pop().ok_or(StatusCode::BAD_REQUEST)?;
        let RData::E(data) = record.data() else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if !record.name.equal(&host) || record.credential.as_ref().map(|c| &c.cert) != Some(peer) {
            return Err(StatusCode::FORBIDDEN);
        }
        let publisher = Publisher::from_verified(&record, roots, UnixTime::now().as_secs())
            .ok_or(StatusCode::FORBIDDEN)?;
        let id = publisher.id();
        if id != data.host_id() {
            return Err(StatusCode::FORBIDDEN);
        }

        let mut names = self.names.lock().unwrap();
        let now = Instant::now();
        let wall = SystemTime::now();
        if data.addresses().is_empty() {
            if let Some(set) = names.get_mut(&host) {
                if set.hosts.remove(&id).is_some() {
                    set.modified_at = wall;
                }
                if set.hosts.is_empty() {
                    names.remove(&host);
                }
            }
            return Ok(Duration::ZERO);
        }
        let ttl = Duration::from_secs(record.ttl.min(TTL).into());
        let ttl = ttl.min(
            publisher
                .valid_until()
                .duration_since(wall)
                .unwrap_or_default(),
        );
        if ttl.as_millis() == 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let set = names.entry(host).or_insert_with(|| RecordSet {
            modified_at: wall,
            hosts: HashMap::new(),
        });
        set.modified_at = wall;
        set.hosts.insert(
            id,
            Lease {
                record,
                published_at: wall,
                expires_at: now + ttl,
            },
        );
        Ok(ttl)
    }

    pub(crate) fn answer(&self, host: &str, sequence: Option<VarInt>) -> Option<Answer> {
        let mut names = self.names.lock().unwrap();
        let set = names.get_mut(host)?;
        set.expire(Instant::now(), SystemTime::now());
        if set.hosts.is_empty() {
            names.remove(host);
            return None;
        }
        if let Some(sequence) = sequence {
            // Only primary certificates may publish.
            let lease = set.hosts.get(&HostId::new(true, sequence))?;
            return Some(Answer {
                records: vec![lease.record.clone()],
                modified_at: lease.published_at,
                expires_at: lease.expires_at,
            });
        }
        Some(Answer {
            records: set
                .hosts
                .values()
                .map(|lease| lease.record.clone())
                .collect(),
            modified_at: set.modified_at,
            expires_at: set.hosts.values().map(|lease| lease.expires_at).min()?,
        })
    }

    /// Expire leases and return the number of names removed.
    pub(crate) fn cleanup(&self) -> usize {
        let mut names = self.names.lock().unwrap();
        let before = names.len();
        let now = Instant::now();
        let wall = SystemTime::now();
        names.retain(|_, set| {
            set.expire(now, wall);
            !set.hosts.is_empty()
        });
        before - names.len()
    }
}

impl RecordSet {
    fn expire(&mut self, now: Instant, wall: SystemTime) {
        self.hosts.retain(|_, lease| {
            if lease.expires_at > now {
                return true;
            }
            // Use the actual expiry, even if nobody looked up the name for a while.
            self.modified_at = self.modified_at.max(wall - (now - lease.expires_at));
            false
        });
    }
}
