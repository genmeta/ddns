use qdns::Source;

use super::{H3LookupError, LookupDecodeError};
use crate::{
    candidates::{EndpointCandidateGroup, EndpointCandidates, EndpointLookup, select_records},
    name::dns_name_matches,
    wire::{CertVerifier, MAX_RESPONSE_RECORDS, RData, be_multi_response, be_packet},
};

pub(super) fn decode_lookup_response(
    name: &str,
    lookup: EndpointLookup,
    source: Source,
    body: &[u8],
    verifier: &CertVerifier,
) -> Result<EndpointCandidates, H3LookupError> {
    if matches!(body.first_chunk::<4>(), Some(count) if u32::from_be_bytes(*count) as usize > MAX_RESPONSE_RECORDS)
    {
        return Err(H3LookupError::Decode {
            source: LookupDecodeError::TooManyRecords {
                limit: MAX_RESPONSE_RECORDS,
            },
        });
    }
    let Ok(([], multi)) = be_multi_response(body) else {
        return Err(H3LookupError::Decode {
            source: LookupDecodeError::MultiResponse,
        });
    };
    let mut rejected = 0;
    let mut records = Vec::new();
    for response in multi.records {
        if response.signature_fields.is_empty()
            || !verifier.verify(&response.cert, name)
            || !matches!(
                response
                    .signature_fields
                    .verify(&response.dns, &response.cert),
                Ok(true)
            )
        {
            rejected += 1;
            continue;
        }

        let fallback = response.publisher_certificate_chain_key();
        let (remain, packet) =
            be_packet(&response.dns).map_err(|source| H3LookupError::Decode {
                source: LookupDecodeError::ParseRecords {
                    source: source.to_owned(),
                },
            })?;
        if !remain.is_empty() {
            return Err(H3LookupError::Decode {
                source: LookupDecodeError::MultiResponse,
            });
        }
        records.extend(
            packet
                .answers
                .into_iter()
                .filter_map(|answer| match answer.data {
                    RData::E(record) if dns_name_matches(&answer.name, name) => {
                        Some(((), record, fallback.clone()))
                    }
                    _ => None,
                }),
        );
    }
    let groups = select_records(records, lookup);
    if groups.is_empty() {
        return Err(if rejected == 0 {
            H3LookupError::NoRecordFound
        } else {
            H3LookupError::NoUsableRecord
        });
    }
    let groups = groups
        .into_iter()
        .map(|(chain, records)| EndpointCandidateGroup {
            chain,
            endpoints: records.into_iter().map(|((), endpoint)| endpoint).collect(),
            sources: vec![source.clone()],
        })
        .collect();
    Ok(EndpointCandidates { groups })
}

#[cfg(test)]
#[path = "../../tests/unit/h3/decode.rs"]
mod tests;
