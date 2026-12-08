use std::{
    fmt, io,
    sync::Arc,
    time::{Duration, Instant},
};

use futures::FutureExt;
use qdns::{EndpointAddr, Publish, PublishFuture};
use tokio::{sync::watch, time};
use url::Url;

use super::{
    BuildPublisherError, H3PublishError, ReadBodyError, STATUS_BODY_LIMIT, StatusMessage,
    read_body_limited, validate_server_origin,
};
use crate::{
    name::valid_publisher_name,
    wire::{
        CONTENT_DIGEST_HEADER, SIGNATURE_HEADER, SIGNATURE_INPUT_HEADER, SignatureFields,
        encode_authority_packet,
    },
};

const PUBLISH_API_PATH: &str = "/api/v2/publish";
const DNS_PACKET_LIMIT: usize = u16::MAX as usize;
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(10);
const MIN_RENEWAL_DELAY: Duration = Duration::from_secs(5);
const MAX_RENEWAL_DELAY: Duration = Duration::from_secs(20);

fn publish_url(server_origin: &url::Url, name: &str) -> url::Url {
    let mut url = server_origin
        .join(PUBLISH_API_PATH)
        .expect("fixed publish path is a valid URL");
    url.query_pairs_mut().append_pair("host", name);
    url
}

/// Publishes the endpoints of one named DHTTP identity.
pub struct DdnsPublisher {
    server_origin: Url,
    endpoint: dhttp::Endpoint,
    name: Arc<str>,
}

impl DdnsPublisher {
    pub fn new(
        server_origin: Url,
        endpoint: &dhttp::Endpoint,
    ) -> Result<Self, BuildPublisherError> {
        validate_server_origin(&server_origin)
            .map_err(|source| BuildPublisherError::Origin { source })?;
        let name = endpoint
            .name()
            .ok_or(BuildPublisherError::IdentityRequired)?;
        if !valid_publisher_name(name) {
            return Err(BuildPublisherError::InvalidName);
        }
        Ok(Self {
            server_origin,
            endpoint: endpoint.clone(),
            name: Arc::from(name),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn server_origin(&self) -> &Url {
        &self.server_origin
    }

    /// Publish and renew the latest nonempty address set until the channel closes.
    pub async fn maintain(&self, addresses: watch::Receiver<Arc<[EndpointAddr]>>) {
        maintain_with(addresses, |current| async move {
            self.publish(current.iter().copied()).await
        })
        .await;
    }

    /// Returns the lease granted by the server. An empty set withdraws the records.
    pub async fn publish(
        &self,
        endpoints: impl IntoIterator<Item = EndpointAddr>,
    ) -> Result<Duration, H3PublishError> {
        let endpoint = &self.endpoint;
        let name = self.name();
        let identity = endpoint
            .local_authority()
            .map_err(|source| H3PublishError::Credentials { source })?
            .expect("publisher endpoint is named");
        let mut endpoints = endpoints.into_iter().peekable();
        let empty = endpoints.peek().is_none();
        let packet = encode_authority_packet(&identity, name, endpoints)
            .map_err(|source| H3PublishError::EncodePacket { source })?;
        if packet.len() > DNS_PACKET_LIMIT {
            return Err(H3PublishError::PacketTooLarge {
                limit: DNS_PACKET_LIMIT,
            });
        }
        let fields = SignatureFields::sign(&packet, &identity)
            .map_err(|source| H3PublishError::SignRequest { source })?;
        let url = publish_url(&self.server_origin, name);
        tokio::time::timeout(PUBLISH_TIMEOUT, async {
            let response = endpoint
                .post(url.as_str().parse().expect("validated HTTPS URL is a URI"))
                .header(
                    http::header::CONTENT_TYPE,
                    http::HeaderValue::from_static("application/octet-stream"),
                )
                .header(
                    http::HeaderName::from_static(CONTENT_DIGEST_HEADER),
                    http::HeaderValue::from_bytes(&fields.content_digest)
                        .expect("encoded digest is a header value"),
                )
                .header(
                    http::HeaderName::from_static(SIGNATURE_INPUT_HEADER),
                    http::HeaderValue::from_bytes(&fields.signature_input)
                        .expect("encoded signature input is a header value"),
                )
                .header(
                    http::HeaderName::from_static(SIGNATURE_HEADER),
                    http::HeaderValue::from_bytes(&fields.signature)
                        .expect("encoded signature is a header value"),
                )
                .bytes(packet)
                .await
                .map_err(|source| H3PublishError::Request { source })?;
            let status = response.status();
            tracing::debug!(?status, headers = ?response.headers(), "H3 DNS publish response");
            if status != http::StatusCode::OK {
                let body = read_body_limited(response.into_body(), STATUS_BODY_LIMIT)
                    .await
                    .map_err(|error| match error {
                        ReadBodyError::Body(source) => H3PublishError::Body { source },
                        ReadBodyError::TooLarge => H3PublishError::ResponseTooLarge {
                            limit: STATUS_BODY_LIMIT,
                        },
                    })?;
                return Err(H3PublishError::Status {
                    status,
                    message: StatusMessage::new(String::from_utf8_lossy(&body).trim().to_owned()),
                });
            }

            publish_lease(response.headers(), empty)
        })
        .await
        .map_err(|_| H3PublishError::Timeout {
            timeout: PUBLISH_TIMEOUT,
        })?
    }
}

async fn maintain_with<Fut>(
    mut addresses: watch::Receiver<Arc<[EndpointAddr]>>,
    mut publish: impl FnMut(Arc<[EndpointAddr]>) -> Fut,
) where
    Fut: Future<Output = Result<Duration, H3PublishError>>,
{
    while addresses.has_changed().is_ok() {
        let current = addresses.borrow_and_update().clone();
        if current.is_empty() {
            if addresses.changed().await.is_err() {
                break;
            }
            continue;
        }

        let delay = match publish(current).await {
            Ok(lease) => (lease / 2).clamp(MIN_RENEWAL_DELAY, MAX_RENEWAL_DELAY),
            Err(error) => {
                tracing::warn!(%error, "DDNS publication failed; retrying");
                MIN_RENEWAL_DELAY
            }
        };
        tokio::select! {
            biased;
            changed = addresses.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            _ = time::sleep(delay) => {}
        }
    }
}

impl fmt::Debug for DdnsPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DdnsPublisher")
            .field("name", &self.name)
            .field("server_origin", &self.server_origin)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for DdnsPublisher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DDNS Publisher({} at {})", self.name, self.server_origin)
    }
}

impl Publish for DdnsPublisher {
    fn publish<'a>(
        &'a self,
        endpoints: &mut dyn Iterator<Item = EndpointAddr>,
    ) -> PublishFuture<'a> {
        let endpoints: Vec<_> = endpoints.collect();
        async move {
            self.publish(endpoints)
                .await
                .map(|_| ())
                .map_err(io::Error::other)
        }
        .boxed()
    }
}

fn publish_lease(
    headers: &http::HeaderMap,
    empty: bool,
) -> Result<std::time::Duration, H3PublishError> {
    let mut values = headers.get_all("dhttp-dns-lease-millis").iter();
    let value = values.next().ok_or(H3PublishError::InvalidLease)?;
    if values.next().is_some() {
        return Err(H3PublishError::InvalidLease);
    }
    let value = value.to_str().map_err(|_| H3PublishError::InvalidLease)?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(H3PublishError::InvalidLease);
    }
    let millis = value
        .parse::<u64>()
        .map_err(|_| H3PublishError::InvalidLease)?;
    if empty != (millis == 0) {
        return Err(H3PublishError::InvalidLease);
    }
    let lease = std::time::Duration::from_millis(millis);
    if Instant::now().checked_add(lease).is_none() {
        return Err(H3PublishError::InvalidLease);
    }
    Ok(lease)
}

#[cfg(test)]
#[path = "../../tests/unit/h3/publish_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/h3/publish_lease_tests.rs"]
mod lease_tests;

#[cfg(test)]
#[path = "../../tests/unit/h3/maintain.rs"]
mod maintain_tests;
