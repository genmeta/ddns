use std::io;

use bytes::{Bytes, BytesMut};
use ddns::util::DHTTP_SUFFIX;
use http_body_util::BodyExt;
use qtls::CertificateDer;
use url::Url;

use super::ext;

/// A DDNS origin. The application initializes dhttp and configures independent
/// bootstrap resolution for the server. Each operation supplies its own identity.
#[derive(Debug, Clone)]
pub struct Doh3 {
    server: Url,
    /// Trust anchors for E record publishers. An empty list trusts no publisher.
    pub publisher_roots: Vec<CertificateDer<'static>>,
}

impl Doh3 {
    pub fn with_server(url: &str) -> Result<Self, BuildError> {
        let server = Url::parse(url).map_err(|source| BuildError::InvalidUrl { source })?;
        if server.scheme() != "https" {
            return Err(BuildError::NotHttps);
        }
        let host = server.host_str().ok_or(BuildError::MissingHost)?;
        if !server.username().is_empty() || server.password().is_some() {
            return Err(BuildError::HasCredentials);
        }
        if server.path() != "/" || server.query().is_some() || server.fragment().is_some() {
            return Err(BuildError::HasPathQueryOrFragment);
        }
        // Avoid recursive resolution across the entire zone, including its apex.
        let host = host.trim_end_matches('.');
        if host == &DHTTP_SUFFIX[1..] || host.ends_with(DHTTP_SUFFIX) {
            return Err(BuildError::DhttpOrigin);
        }
        Ok(Self {
            server,
            publisher_roots: vec![CertificateDer::from(dhttp::DHTTP_ROOT_CA_DER)],
        })
    }

    pub(super) fn url(&self, path: &str, host: &str) -> Url {
        let mut url = self.server.clone();
        url.set_path(path);
        url.query_pairs_mut().append_pair("host", host);
        url
    }
}

#[derive(Debug, snafu::Snafu)]
#[non_exhaustive]
pub enum BuildError {
    #[snafu(display("invalid DNS server URL"))]
    InvalidUrl { source: url::ParseError },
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

pub(super) async fn read_body_limited<B>(mut body: B, limit: usize) -> io::Result<Bytes>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<dhttp::BoxError>,
{
    let mut bytes = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| {
            let error: dhttp::BoxError = error.into();
            match error.downcast::<io::Error>() {
                Ok(error) => *error,
                Err(error) => ext::request_error(error.into()),
            }
        })?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.len() > limit.saturating_sub(bytes.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("DDNS response exceeds {limit} bytes"),
            ));
        }
        bytes.extend_from_slice(&data);
    }
    Ok(bytes.freeze())
}
