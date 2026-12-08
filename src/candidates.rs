//! Certificate-chain grouping and selection for DDNS endpoint discovery.

use std::{collections::HashSet, num::NonZeroUsize};

use dhttp_identity::certificate::{CertificateChainKey, CertificateSequence, CertificateUsage};
use qdns::{EndpointAddr, Family, Source};

use crate::wire::ERecord;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointCandidateGroup {
    pub chain: CertificateChainKey,
    pub endpoints: Vec<EndpointAddr>,
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointCandidates {
    pub groups: Vec<EndpointCandidateGroup>,
}

impl EndpointCandidates {
    pub fn merge_groups(&mut self, other: Self) {
        for group in other.groups {
            let existing = match self
                .groups
                .iter_mut()
                .find(|item| item.chain == group.chain)
            {
                Some(existing) => existing,
                None => {
                    self.groups.push(EndpointCandidateGroup {
                        chain: group.chain,
                        endpoints: Vec::new(),
                        sources: Vec::new(),
                    });
                    self.groups.last_mut().expect("group was just inserted")
                }
            };
            for endpoint in group.endpoints {
                if !existing.endpoints.contains(&endpoint) {
                    existing.endpoints.push(endpoint);
                }
            }
            for source in group.sources {
                if !existing.sources.contains(&source) {
                    existing.sources.push(source);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum SequenceQuery {
    #[default]
    Default,
    Exact(CertificateSequence),
    Limit(NonZeroUsize),
    All,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct EndpointLookup {
    sequences: SequenceQuery,
    record_limit: Option<NonZeroUsize>,
    family: Option<Family>,
}

impl EndpointLookup {
    pub(crate) fn with_exact_override(mut self, sequence: Option<CertificateSequence>) -> Self {
        if let Some(sequence) = sequence {
            self.sequences = SequenceQuery::Exact(sequence);
        }
        self
    }

    pub(crate) fn group_limit(&self) -> usize {
        match self.sequences {
            SequenceQuery::Default => 3,
            SequenceQuery::Limit(limit) => limit.get(),
            SequenceQuery::Exact(_) | SequenceQuery::All => usize::MAX,
        }
    }

    #[must_use]
    pub fn exact(sequence: CertificateSequence) -> Self {
        Self {
            sequences: SequenceQuery::Exact(sequence),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn limit(count: NonZeroUsize) -> Self {
        Self {
            sequences: SequenceQuery::Limit(count),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn all() -> Self {
        Self {
            sequences: SequenceQuery::All,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_record_limit(mut self, count: NonZeroUsize) -> Self {
        self.record_limit = Some(count);
        self
    }

    #[must_use]
    pub fn with_family(mut self, family: Option<Family>) -> Self {
        self.family = family;
        self
    }

    #[must_use]
    pub fn sequences(&self) -> SequenceQuery {
        self.sequences
    }

    #[must_use]
    pub fn record_limit(&self) -> Option<NonZeroUsize> {
        self.record_limit
    }

    #[must_use]
    pub fn family(&self) -> Option<Family> {
        self.family
    }
}

pub(crate) fn append_endpoint_lookup_query(url: &mut url::Url, lookup: EndpointLookup) {
    let mut pairs = url.query_pairs_mut();
    match lookup.sequences {
        SequenceQuery::Default => {}
        SequenceQuery::Exact(sequence) => {
            pairs.append_pair("sequence", &sequence.get().to_string());
        }
        SequenceQuery::Limit(limit) => {
            pairs.append_pair("sequence_limit", &limit.get().to_string());
        }
        SequenceQuery::All => {
            pairs.append_pair("sequence_limit", "all");
        }
    }
    if let Some(limit) = lookup.record_limit {
        pairs.append_pair("record_limit", &limit.get().to_string());
    }
}

pub type TaggedGroups<T> = Vec<(CertificateChainKey, Vec<(T, EndpointAddr)>)>;

/// Select primary certificate chains in input order and retain the tag of each
/// selected endpoint. Each record can supply a fallback chain from its publisher.
pub fn select_records<T>(
    records: impl IntoIterator<Item = (T, ERecord, Option<CertificateChainKey>)>,
    lookup: EndpointLookup,
) -> TaggedGroups<T> {
    let mut groups = TaggedGroups::new();
    for (tag, record, fallback) in records {
        let chain = effective_chain_key(&record, fallback);
        let endpoint = record.endpoint();
        if chain.usage() != CertificateUsage::ClientAndServer
            || !lookup.family.is_none_or(|family| match family {
                Family::V4 => endpoint.addr().is_ipv4(),
                Family::V6 => endpoint.addr().is_ipv6(),
            })
            || matches!(lookup.sequences, SequenceQuery::Exact(seq) if chain.sequence() != seq)
        {
            continue;
        }
        if let Some((_, endpoints)) = groups.iter_mut().find(|(key, _)| key == &chain) {
            endpoints.push((tag, endpoint));
        } else {
            groups.push((chain, vec![(tag, endpoint)]));
        }
    }

    groups.truncate(lookup.group_limit());
    for (_, endpoints) in &mut groups {
        let mut seen = HashSet::new();
        endpoints.retain(|(_, addr)| seen.insert(*addr));
        if let Some(limit) = lookup.record_limit {
            endpoints.truncate(limit.get());
        }
    }
    groups
}

fn effective_chain_key(
    record: &ERecord,
    fallback: Option<CertificateChainKey>,
) -> CertificateChainKey {
    if record.is_main() || record.sequence().is_some() {
        return record.certificate_chain_key();
    }
    fallback.unwrap_or_else(|| record.certificate_chain_key())
}

impl EndpointCandidates {
    // Used before combining result sets from different interfaces.
    pub(crate) fn into_record_stream(self) -> qdns::RecordStream {
        Box::pin(futures::stream::iter(self.groups.into_iter().flat_map(
            |group| {
                let source = group
                    .sources
                    .into_iter()
                    .next()
                    .expect("query group has a source");
                group
                    .endpoints
                    .into_iter()
                    .map(move |endpoint| (source.clone(), endpoint))
            },
        )))
    }
}

#[cfg(test)]
#[path = "../tests/unit/candidates.rs"]
mod tests;
