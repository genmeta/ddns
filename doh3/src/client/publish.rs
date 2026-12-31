use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use ddns::{
    DhttpNameExt, E, Endpoint, EndpointAddr, Publish, Signer,
    io::{Class, Packet, RData, ResourceRecord},
};
use dhttp::{AsClient, HeaderValue};
use tokio::io::AsyncWriteExt;
use url::Url;

use super::{H3NameService, service::request_error};
use crate::{CONTENT_TYPE, DNS_PACKET_LIMIT, LEASE, PUBLISH, TTL, read_body_limited};

const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);
const STATUS_BODY_LIMIT: usize = 4096;

#[derive(Debug, snafu::Snafu)]
#[non_exhaustive]
pub enum EncodeAuthorityError {
    #[snafu(display("failed to encode DNS packet"))]
    EncodePacket { source: io::Error },
    #[snafu(display("publisher endpoint has no valid subject identifier"))]
    InvalidSubjectId,
    #[snafu(display("secondary authority cannot publish DNS endpoints"))]
    SecondaryAuthority,
}

impl Publish for H3NameService {
    async fn publish(
        &self,
        addrs: Vec<EndpointAddr>,
        owner: Arc<Endpoint>,
    ) -> io::Result<Duration> {
        let empty = addrs.is_empty();
        let (url, body) = self.publish_request(addrs, &owner)?;
        tokio::time::timeout(PUBLISH_TIMEOUT, async {
            let (mut request, response) = owner.post(url.as_str()).await.map_err(request_error)?;
            request.set_header(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(CONTENT_TYPE),
            );
            request.write_all(&body).await?;
            request.shutdown().await?;
            response.head_ready().await?;
            let status = response.status()?;
            if status != http::StatusCode::OK {
                let body = read_body_limited(response, STATUS_BODY_LIMIT).await?;
                let message = String::from_utf8_lossy(&body);
                return Err(io::Error::other(format!(
                    "DDNS publish returned {status} {}",
                    message.trim()
                )));
            }
            publish_lease(&response.headers()?, empty)
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }
}

impl H3NameService {
    fn publish_request(
        &self,
        addrs: Vec<EndpointAddr>,
        owner: &Arc<Endpoint>,
    ) -> io::Result<(Url, Vec<u8>)> {
        let name = owner.name();
        if !name.is_dhttp_name() {
            return Err(invalid_input("invalid DHTTP publisher name"));
        }
        let usage = owner.usage();
        if !usage.client_auth || !usage.server_auth {
            return Err(invalid_input(EncodeAuthorityError::SecondaryAuthority));
        }
        let (sequence, id) = owner.subject_id();
        if id.is_empty() {
            return Err(invalid_input(EncodeAuthorityError::InvalidSubjectId));
        }
        if addrs.iter().any(|addr| !addr.is_valid()) {
            return Err(invalid_input("invalid DDNS endpoint address"));
        }
        let name = name.to_ascii_lowercase();
        // A withdrawal signs the same record with an empty address list.
        let data = RData::E(E::new(true, sequence, None, addrs));
        let mut record = ResourceRecord::new(name.as_str(), Class::IN, TTL, data);
        let schemes = qtls::default_provider()
            .signature_verification_algorithms
            .supported_schemes();
        let scheme = owner
            .signing_key()
            .choose_scheme(&schemes)
            .ok_or_else(|| invalid_input("unsupported publisher signing key"))?
            .scheme();
        let signer = Signer::new(owner.clone(), scheme);
        record.credential = Some(signer.sign(&record).map_err(invalid_input)?);
        let packet = Packet::answer_records(0, vec![record])
            .to_bytes()
            .map_err(|source| invalid_input(EncodeAuthorityError::EncodePacket { source }))?;
        if packet.len() > DNS_PACKET_LIMIT {
            return Err(invalid_input("DDNS publish packet exceeds 65535 bytes"));
        }
        Ok((self.url(PUBLISH, &name), packet))
    }
}

fn invalid_input(error: impl Into<dhttp::BoxError>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

fn publish_lease(headers: &http::HeaderMap, empty: bool) -> io::Result<Duration> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid or missing DDNS lease");
    let mut values = headers.get_all(LEASE).iter();
    let value = values
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or_else(invalid)?;
    if values.next().is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let millis = value.parse::<u64>().map_err(|_| invalid())?;
    let lease = Duration::from_millis(millis);
    if empty != lease.is_zero() || Instant::now().checked_add(lease).is_none() {
        return Err(invalid());
    }
    Ok(lease)
}
