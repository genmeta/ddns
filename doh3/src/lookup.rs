use std::{
    collections::HashMap,
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use ddns::{
    AddrByIp, AddrResult, DhttpNameExt, Endpoint, Family, HostId, Resolve, VarInt,
    io::{RData, ResourceRecord, be_packet},
};
use dhttp::Http3ErrorCode;
use http_body_util::Full;
use qtls::{CertificateDer, UnixTime};
use url::Url;
use x509_parser::{
    certificate::X509Certificate, extensions::ParsedExtension,
    oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
};

use super::{Doh3, ext::EndpointExt, read_body_limited};

const MAX_SIGNATURE_AGE: u64 = 24 * 60 * 60;
const MAX_SIGNATURE_CLOCK_SKEW: u64 = 5 * 60;
const MAX_LOOKUP_RESPONSE_BYTES: usize = 1024 * 1024;
const LOOKUP_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const LOOKUP_REQUEST_ATTEMPTS: usize = 3;

impl Resolve for Doh3 {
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
        let mut url = self.url("/api/v2/lookup", &host);
        if let Some(sequence) = sequence {
            url.query_pairs_mut()
                .append_pair("sequence", &sequence.to_string());
        }
        for attempt in 1..=LOOKUP_REQUEST_ATTEMPTS {
            let result = tokio::time::timeout(
                LOOKUP_REQUEST_TIMEOUT,
                lookup_response(&url, caller.clone()),
            )
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            match result {
                Ok(Some(body)) => {
                    return decode_lookup_response(
                        &host,
                        family,
                        sequence,
                        &body,
                        &self.publisher_roots,
                    );
                }
                Ok(None) => return Ok(HashMap::new()),
                Err(error) if attempt < LOOKUP_REQUEST_ATTEMPTS && is_retryable(&error) => {
                    tracing::debug!(attempt, %error, "retrying DDNS lookup");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("the final lookup attempt returns")
    }
}

fn is_retryable(error: &io::Error) -> bool {
    match error
        .get_ref()
        .and_then(|source| source.downcast_ref::<dhttp::Error>())
    {
        Some(dhttp::Error::Http3(source)) => matches!(
            source.code,
            Http3ErrorCode::NoError
                | Http3ErrorCode::InternalError
                | Http3ErrorCode::RequestCancelled
                | Http3ErrorCode::RequestIncomplete
        ),
        Some(dhttp::Error::Io(_)) | None => matches!(
            error.kind(),
            io::ErrorKind::TimedOut
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::NotConnected
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::UnexpectedEof
        ),
        _ => false,
    }
}

async fn lookup_response(url: &Url, caller: Option<Arc<Endpoint>>) -> io::Result<Option<Bytes>> {
    let request = http::Request::get(url.as_str())
        .body(Full::new(Bytes::new()))
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    let response = caller.send(request).await?;
    match response.status() {
        http::StatusCode::OK => read_body_limited(response.into_body(), MAX_LOOKUP_RESPONSE_BYTES)
            .await
            .map(Some),
        http::StatusCode::NOT_FOUND => Ok(None),
        status => Err(io::Error::other(format!("DDNS lookup returned {status}"))),
    }
}

fn decode_lookup_response(
    name: &str,
    family: Option<Family>,
    sequence: Option<VarInt>,
    body: &[u8],
    roots: &[CertificateDer<'_>],
) -> io::Result<HashMap<HostId, AddrByIp>> {
    let received_at = Instant::now();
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
    let mut verified = packet.answers.is_empty();
    let mut hosts = HashMap::<HostId, AddrByIp>::new();
    for answer in packet.answers {
        let Some(id) = verified_host_id(&answer, roots, now) else {
            continue;
        };
        verified = true;
        if !answer.name.equal(name) || sequence.is_some_and(|seq| seq != id.sequence()) {
            continue;
        }
        if let RData::E(record) = answer.data {
            let addresses = record.filter(family);
            if !addresses.is_empty() {
                let expire_at = match answer.ttl {
                    0 => None,
                    ttl => received_at.checked_add(Duration::from_secs(ttl.into())),
                };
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

fn verified_host_id(
    answer: &ResourceRecord,
    roots: &[CertificateDer<'_>],
    now: u64,
) -> Option<HostId> {
    let credential = answer.credential.as_ref()?;
    let created = u64::from(credential.signed_at);
    if created < now.saturating_sub(MAX_SIGNATURE_AGE)
        || created > now.saturating_add(MAX_SIGNATURE_CLOCK_SKEW)
    {
        return None;
    }
    credential.verify(answer, roots).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&credential.cert).ok()?;
    publisher_host_id(&cert)
}

fn publisher_host_id(cert: &X509Certificate<'_>) -> Option<HostId> {
    let extension = cert
        .get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
        .ok()??;
    let ParsedExtension::SubjectKeyIdentifier(ski) = extension.parsed_extension() else {
        return None;
    };
    // Match Endpoint::subject_id() for both sequence:id and sequence:kind:id.
    let mut fields = str::from_utf8(ski.0).ok()?.split(':');
    let sequence = VarInt::from_u64(fields.next()?.parse().ok()?).ok()?;
    let second = fields.next()?;
    let third = fields.next();
    if fields.next().is_some() || third.unwrap_or(second).is_empty() {
        return None;
    }
    let is_primary = match cert.extended_key_usage().ok()? {
        Some(usage) => usage.value.client_auth && usage.value.server_auth,
        // Legacy certificates without EKU encode the role in sequence:kind:owner_hash.
        None => {
            dhttp::OwnerHash::try_from(third?).ok()?;
            match second {
                "0" => true,
                "1" => false,
                _ => return None,
            }
        }
    };
    Some(HostId::new(is_primary, sequence))
}
