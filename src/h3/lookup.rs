use std::{
    fmt, io,
    sync::{Arc, LazyLock},
    time::Duration,
};

use futures::{FutureExt, future};
use qdns::{
    EndpointAddr, Family, Publish, PublishFuture, RecordStream, Resolve, ResolveFuture, Source,
};
use qtls::CertificateDer;
use url::Url;

use super::{
    H3LookupError, InvalidServerOrigin, ReadBodyError, decode::decode_lookup_response,
    read_body_limited, validate_server_origin,
};
use crate::{
    candidates::{EndpointCandidates, EndpointLookup, append_endpoint_lookup_query},
    name::{dns_name_matches, parse_dhttp_lookup},
    wire::CertVerifier,
};

const MAX_LOOKUP_RESPONSE_BYTES: usize = 1024 * 1024;
const LOOKUP_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const LOOKUP_REQUEST_ATTEMPTS: usize = 3;

/// Resolves DHTTP names using authenticated DNS answers from an HTTP/3 origin.
pub struct H3Resolver {
    server_origin: Url,
    endpoint: dhttp::Endpoint,
    verifier: CertVerifier,
}

impl H3Resolver {
    /// Query anonymously, verifying signed records against the DHTTP root CA.
    /// Initialize DHTTP and register a bootstrap resolver (for example,
    /// `qdns::SystemDNS`) before making requests.
    pub fn new(server_origin: Url) -> Result<Self, InvalidServerOrigin> {
        validate_server_origin(&server_origin)?;
        static VERIFIER: LazyLock<CertVerifier> = LazyLock::new(|| {
            CertVerifier::new([CertificateDer::from(dhttp::DHTTP_ROOT_CA_DER)], [])
                .expect("bundled DHTTP root CA is valid")
        });
        Ok(Self {
            server_origin,
            endpoint: dhttp::Endpoint::anonymous(),
            verifier: VERIFIER.clone(),
        })
    }

    pub async fn lookup(
        &self,
        hostname: &str,
        _servname: &str,
        family: Option<Family>,
    ) -> Result<RecordStream, H3LookupError> {
        self.lookup_candidates(hostname, EndpointLookup::default().with_family(family))
            .await
            .map(EndpointCandidates::into_record_stream)
    }

    pub async fn lookup_candidates(
        &self,
        name: &str,
        requested: EndpointLookup,
    ) -> Result<EndpointCandidates, H3LookupError> {
        let (host, sequence) = parse_dhttp_lookup(name).ok_or(H3LookupError::NoRecordFound)?;
        if self
            .server_origin
            .host_str()
            .is_some_and(|origin| dns_name_matches(origin, host))
        {
            return Err(H3LookupError::NoRecordFound);
        }
        let lookup = requested.with_exact_override(sequence);
        let host = host.to_ascii_lowercase();
        let url = lookup_url(&self.server_origin, &host, lookup);
        let body = lookup_response_with_retry(&self.endpoint, &url).await?;
        let source = Source::Doh {
            url: Arc::from(self.server_origin.origin().ascii_serialization()),
        };
        decode_lookup_response(&host, lookup, source, &body, &self.verifier)
    }
}

impl fmt::Debug for H3Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H3Resolver")
            .field("server_origin", &self.server_origin)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for H3Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "H3 DNS Resolver({})", self.server_origin)
    }
}

impl Publish for H3Resolver {
    fn publish<'a>(&'a self, _: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        future::ready(Ok(())).boxed()
    }
}

impl Resolve for H3Resolver {
    fn lookup<'a>(
        &'a self,
        hostname: &'a str,
        servname: &'a str,
        family: Option<Family>,
    ) -> ResolveFuture<'a> {
        async move {
            self.lookup(hostname, servname, family)
                .await
                .map_err(io::Error::other)
        }
        .boxed()
    }
}

fn lookup_url(server_origin: &Url, name: &str, lookup: EndpointLookup) -> Url {
    let mut url = server_origin
        .join("/api/v2/lookup")
        .expect("fixed lookup path is a valid URL");
    url.query_pairs_mut().append_pair("host", name);
    append_endpoint_lookup_query(&mut url, lookup);
    url
}

async fn lookup_response_with_retry(
    endpoint: &dhttp::Endpoint,
    url: &url::Url,
) -> Result<bytes::Bytes, H3LookupError> {
    for attempt in 1..=LOOKUP_REQUEST_ATTEMPTS {
        match tokio::time::timeout(LOOKUP_REQUEST_TIMEOUT, lookup_response(endpoint, url)).await {
            Ok(Ok(response)) => return Ok(response),
            Ok(Err(error)) if attempt < LOOKUP_REQUEST_ATTEMPTS && is_retryable(&error) => {
                tracing::debug!(attempt, %error, "H3 DNS lookup failed; retrying");
            }
            Ok(Err(error)) => return Err(error),
            Err(_) if attempt < LOOKUP_REQUEST_ATTEMPTS => {
                tracing::debug!(attempt, "H3 DNS lookup timed out; retrying");
            }
            Err(_) => {
                return Err(H3LookupError::Timeout {
                    timeout: LOOKUP_REQUEST_TIMEOUT,
                    attempts: LOOKUP_REQUEST_ATTEMPTS,
                });
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    unreachable!("the final lookup attempt returns")
}

fn is_retryable(error: &H3LookupError) -> bool {
    fn transient_io(error: &io::Error) -> bool {
        matches!(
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

    fn transient_request(error: &dhttp::Error) -> bool {
        match error {
            dhttp::Error::Http3(error) => matches!(
                error.code,
                dhttp::Http3ErrorCode::NoError
                    | dhttp::Http3ErrorCode::InternalError
                    | dhttp::Http3ErrorCode::RequestCancelled
                    | dhttp::Http3ErrorCode::RequestIncomplete
            ),
            dhttp::Error::Io(error) => transient_io(error),
            _ => false,
        }
    }

    match error {
        H3LookupError::Request { source } | H3LookupError::Body { source } => {
            transient_request(source)
        }
        _ => false,
    }
}

async fn lookup_response(
    endpoint: &dhttp::Endpoint,
    url: &url::Url,
) -> Result<bytes::Bytes, H3LookupError> {
    let uri = url.as_str().parse().expect("validated HTTPS URL is a URI");
    let response = endpoint
        .get(uri)
        .await
        .map_err(|source| H3LookupError::Request { source })?;
    tracing::debug!(%url, status = %response.status(), headers = ?response.headers(), "H3 DNS lookup response");
    match response.status() {
        http::StatusCode::OK => {}
        http::StatusCode::NOT_FOUND => return Err(H3LookupError::NoRecordFound),
        status => return Err(H3LookupError::Status { status }),
    }
    read_body_limited(response.into_body(), MAX_LOOKUP_RESPONSE_BYTES)
        .await
        .map_err(|error| match error {
            ReadBodyError::Body(source) => H3LookupError::Body {
                source: dhttp::Error::from(source),
            },
            ReadBodyError::TooLarge => H3LookupError::ResponseTooLarge {
                limit: MAX_LOOKUP_RESPONSE_BYTES,
            },
        })
}

#[cfg(test)]
#[path = "../../tests/unit/h3/lookup.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/h3/roundtrip.rs"]
mod roundtrip;
