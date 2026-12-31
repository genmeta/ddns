use std::{
    collections::HashMap,
    io,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

use ddns::{
    AddrByIp, AddrResult, DhttpNameExt, Endpoint, Family, HostId, Resolve, VarInt,
    io::{RData, be_packet},
};
use dhttp::{ArcH3Endpoint, AsClient, H3Error, H3ErrorCode, StatusCode};
use dquic::RootCerts;
use qtls::{CertificateDer, UnixTime};
use tokio::io::AsyncWriteExt;
use url::Url;

use super::{
    H3NameService,
    util::{Freshness, request_error},
};
use crate::{LOOKUP, MAX_LOOKUP_RESPONSE_BYTES, publisher::Publisher, read_body_limited};

const LOOKUP_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const LOOKUP_REQUEST_ATTEMPTS: usize = 3;

impl Resolve for H3NameService {
    async fn resolve(
        &self,
        servname: &str,
        family: Option<Family>,
        caller: Option<Arc<Endpoint>>,
    ) -> io::Result<HashMap<HostId, AddrByIp>> {
        let (host, sequence) = servname.split_by_colon();
        if !host.is_dhttp_name() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DHTTP name",
            ));
        }
        let host = host.to_ascii_lowercase();
        let mut url = self.url(LOOKUP, &host)?;
        if let Some(sequence) = sequence {
            url.query_pairs_mut()
                .append_pair("sequence", &sequence.to_string());
        }
        let client = caller
            .map(ArcH3Endpoint::from)
            .unwrap_or_else(ArcH3Endpoint::anonymous);
        for attempt in 1..=LOOKUP_REQUEST_ATTEMPTS {
            let result = tokio::time::timeout(LOOKUP_REQUEST_TIMEOUT, request(&url, &client))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            match result {
                Ok(Some((body, freshness))) => {
                    let roots = RootCerts::certificates().map_err(io::Error::other)?;
                    return parse_response(
                        &host,
                        family,
                        sequence,
                        &body,
                        &roots,
                        freshness.as_ref(),
                    );
                }
                Ok(None) => return Ok(HashMap::new()),
                Err(error) if attempt < LOOKUP_REQUEST_ATTEMPTS && should_retry(&error) => {
                    tracing::debug!(attempt, %error, "retrying DDNS lookup");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("the final lookup attempt returns")
    }
}

pub(crate) fn should_retry(error: &io::Error) -> bool {
    if let Some(source) = error
        .get_ref()
        .and_then(|err| err.downcast_ref::<H3Error>())
    {
        return matches!(
            source.code,
            H3ErrorCode::NoError
                | H3ErrorCode::InternalError
                | H3ErrorCode::RequestCancelled
                | H3ErrorCode::RequestIncomplete
        );
    }
    error.get_ref().is_none_or(|err| !err.is::<dhttp::Error>())
        && matches!(
            error.kind(),
            io::ErrorKind::TimedOut
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::NotConnected
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
        )
}

async fn request(
    url: &Url,
    client: &ArcH3Endpoint,
) -> io::Result<Option<(Vec<u8>, Option<Freshness>)>> {
    let (mut request, response) = client.get(url.as_str()).await.map_err(request_error)?;
    let sent = Instant::now();
    request.shutdown().await?;
    response.head_ready().await?;
    match response.status()? {
        StatusCode::OK => {
            let freshness = Freshness::from_headers(
                &response.headers()?,
                sent,
                Instant::now(),
                SystemTime::now(),
            );
            let body = read_body_limited(response, MAX_LOOKUP_RESPONSE_BYTES).await?;
            Ok(Some((body, freshness)))
        }
        StatusCode::NOT_FOUND => Ok(None),
        status => Err(io::Error::other(format!("DDNS lookup returned {status}"))),
    }
}

pub(crate) fn parse_response(
    name: &str,
    family: Option<Family>,
    sequence: Option<VarInt>,
    body: &[u8],
    roots: &[CertificateDer<'_>],
    freshness: Option<&Freshness>,
) -> io::Result<HashMap<HostId, AddrByIp>> {
    // Verify each answer separately so one bad publisher cannot hide the others.
    let Ok(([], packet)) = be_packet(body, None) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DNS packet",
        ));
    };
    if !packet.is_response() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a DNS response",
        ));
    }
    let now = UnixTime::now().as_secs();
    let mut verified = packet.header.answers_count == 0;
    let mut hosts = HashMap::<HostId, AddrByIp>::new();
    for answer in packet.answers {
        let Some(publisher) = Publisher::from_verified(&answer, roots, now) else {
            continue;
        };
        let id = publisher.id();
        verified = true;
        if !answer.name.equal(name) || sequence.is_some_and(|seq| seq != id.sequence()) {
            continue;
        }
        if let RData::E(record) = answer.data {
            let addresses = record.filter(family);
            if !addresses.is_empty() {
                let expire_at =
                    freshness.and_then(|f| f.expire_at(answer.ttl, publisher.valid_until()));
                let result = AddrResult {
                    addresses,
                    expire_at,
                };
                hosts.entry(id).or_default().insert(None, result);
            }
        }
    }
    if !verified {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no valid DDNS publisher signature and host identity",
        ));
    }
    Ok(hosts)
}
