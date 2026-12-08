//! Signed DDNS lookup and publication over HTTP/3.

mod decode;
mod lookup;
mod publish;

use std::{fmt, time::Duration};

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
pub use lookup::H3Resolver;
pub use publish::DdnsPublisher;
use url::Url;

const STATUS_BODY_LIMIT: usize = 4096;

#[derive(Debug, snafu::Snafu)]
#[snafu(module)]
#[non_exhaustive]
pub enum BuildPublisherError {
    #[snafu(display("invalid DNS server origin"))]
    Origin { source: InvalidServerOrigin },
    #[snafu(display("publishing requires a named DHTTP endpoint"))]
    IdentityRequired,
    #[snafu(display("invalid DHTTP publisher name"))]
    InvalidName,
}

#[derive(Debug, snafu::Snafu)]
#[snafu(module(invalid_server_origin))]
#[non_exhaustive]
pub enum InvalidServerOrigin {
    #[snafu(display("DNS server origin must use https"))]
    NotHttps,
    #[snafu(display("DNS server origin must include a host"))]
    MissingHost,
    #[snafu(display("DNS server origin must not include credentials"))]
    HasCredentials,
    #[snafu(display("DNS server origin must not include a path, query, or fragment"))]
    HasPathQueryOrFragment,
    #[snafu(display("H3 DNS server origin must be outside dhttp.net"))]
    DhttpOrigin,
}

#[derive(Debug, snafu::Snafu)]
#[snafu(module(lookup_decode_error))]
#[non_exhaustive]
pub enum LookupDecodeError {
    #[snafu(display("multi-response contains more than {limit} records"))]
    TooManyRecords { limit: usize },
    #[snafu(display("invalid multi-record response"))]
    MultiResponse,
    #[snafu(display("failed to parse DNS records from response"))]
    ParseRecords {
        source: nom::Err<nom::error::Error<Vec<u8>>>,
    },
}

#[derive(Debug, snafu::Snafu)]
#[snafu(module(h3_lookup_error))]
#[non_exhaustive]
pub enum H3LookupError {
    #[snafu(display("DHTTP request failed"))]
    Request { source: dhttp::Error },
    #[snafu(display("DHTTP response body failed"))]
    Body { source: dhttp::Error },
    #[snafu(display("H3 DNS lookup timed out after {attempts} attempts of {timeout:?}"))]
    Timeout { timeout: Duration, attempts: usize },
    #[snafu(display("H3 DNS response exceeds {limit} bytes"))]
    ResponseTooLarge { limit: usize },
    #[snafu(display("H3 DNS server returned {status}"))]
    Status { status: http::StatusCode },
    #[snafu(display("failed to decode H3 DNS response"))]
    Decode { source: LookupDecodeError },
    #[snafu(display("no DNS record found"))]
    NoRecordFound,
    #[snafu(display("H3 DNS response contained no usable records"))]
    NoUsableRecord,
}

#[derive(Debug, snafu::Snafu)]
#[snafu(module(h3_publish_error))]
#[non_exhaustive]
pub enum H3PublishError {
    #[snafu(display("H3 DNS publish timed out after {timeout:?}"))]
    Timeout { timeout: Duration },
    #[snafu(display("invalid or missing DHTTP DNS publish lease"))]
    InvalidLease,
    #[snafu(display("failed to build local DHTTP signing authority"))]
    Credentials { source: dhttp::Error },
    #[snafu(display("failed to encode H3 DNS publish packet"))]
    EncodePacket {
        source: crate::wire::EncodeAuthorityError,
    },
    #[snafu(display("H3 DNS publish packet exceeds {limit} bytes"))]
    PacketTooLarge { limit: usize },
    #[snafu(display("failed to sign H3 DNS publish request"))]
    SignRequest {
        source: crate::wire::SignatureFieldsError,
    },
    #[snafu(display("DHTTP request failed"))]
    Request { source: dhttp::Error },
    #[snafu(display("DHTTP response body failed"))]
    Body { source: dhttp::BoxError },
    #[snafu(display("H3 DNS response exceeds {limit} bytes"))]
    ResponseTooLarge { limit: usize },
    #[snafu(display("H3 DNS server returned {status}{message}"))]
    Status {
        status: http::StatusCode,
        message: StatusMessage,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusMessage(String);

impl StatusMessage {
    fn new(message: String) -> Self {
        Self(message)
    }
}

impl fmt::Display for StatusMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            Ok(())
        } else {
            write!(f, ": {}", self.0)
        }
    }
}

fn validate_server_origin(url: &Url) -> Result<(), InvalidServerOrigin> {
    if url.scheme() != "https" {
        return Err(InvalidServerOrigin::NotHttps);
    }
    let host = url.host_str().ok_or(InvalidServerOrigin::MissingHost)?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(InvalidServerOrigin::HasCredentials);
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(InvalidServerOrigin::HasPathQueryOrFragment);
    }
    if crate::name::is_dhttp_host(host) {
        return Err(InvalidServerOrigin::DhttpOrigin);
    }
    Ok(())
}

#[derive(Debug)]
enum ReadBodyError<E> {
    Body(E),
    TooLarge,
}

async fn read_body_limited<B>(mut body: B, limit: usize) -> Result<Bytes, ReadBodyError<B::Error>>
where
    B: http_body::Body<Data = Bytes> + Unpin,
{
    let mut bytes = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(ReadBodyError::Body)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.len() > limit.saturating_sub(bytes.len()) {
            return Err(ReadBodyError::TooLarge);
        }
        bytes.extend_from_slice(&data);
    }
    Ok(bytes.freeze())
}

#[cfg(test)]
#[path = "../../tests/unit/h3/mod.rs"]
mod tests;
