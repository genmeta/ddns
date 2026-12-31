use std::io;

use ddns::util::DHTTP_SUFFIX;
use qtls::CertificateDer;
use url::Url;

/// A DDNS origin. The application initializes dhttp once. Each operation supplies its own identity.
#[derive(Debug, Clone)]
pub struct H3NameService {
    server: Url,
    /// Trust anchors for E record publishers. An empty list trusts no publisher.
    pub root_certs: Vec<CertificateDer<'static>>,
}

impl H3NameService {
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
        if host.ends_with('~') || host == &DHTTP_SUFFIX[1..] || host.ends_with(DHTTP_SUFFIX) {
            return Err(BuildError::DhttpOrigin);
        }
        Ok(Self {
            server,
            root_certs: vec![CertificateDer::from(dhttp::DHTTP_ROOT_CA_DER)],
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

pub(super) fn request_error(error: dhttp::Error) -> io::Error {
    match error {
        dhttp::Error::Io(source) => source,
        dhttp::Error::Http3(source) => source.into(),
        dhttp::Error::InvalidRequest(_) => io::Error::new(io::ErrorKind::InvalidInput, error),
        dhttp::Error::NetworkNotInitialized => io::Error::new(io::ErrorKind::NotConnected, error),
        _ => io::Error::other(error),
    }
}
