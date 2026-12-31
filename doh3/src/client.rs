pub(crate) mod cache;
pub(crate) mod error;
pub(crate) mod lookup;
pub(crate) mod publish;

use ddns::util::DHTTP_SUFFIX;
pub use error::{BuildError, EncodeAuthorityError};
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

    fn url(&self, path: &str, host: &str) -> Url {
        let mut url = self.server.clone();
        url.set_path(path);
        url.query_pairs_mut().append_pair("host", host);
        url
    }
}
