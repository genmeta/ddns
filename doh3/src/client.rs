use std::io;

use ddns::DhttpNameExt;
use url::Url;

pub(crate) mod publish;
pub(crate) mod resolve;
pub(crate) mod util;

/// A DDNS origin. The application initializes dhttp once. Each operation supplies its own identity.
#[derive(Debug, Clone)]
pub struct H3NameService {
    server: Url,
}

impl H3NameService {
    pub fn with_server(url: &str) -> Result<Self, url::ParseError> {
        Ok(Self {
            server: Url::parse(url)?,
        })
    }

    fn url(&self, path: &str, host: &str) -> io::Result<Url> {
        let domain = self.server.domain().unwrap_or_default();
        let domain = domain.trim_end_matches('.');
        if domain.ends_with('~')
            || domain.eq_ignore_ascii_case("dhttp.net")
            || domain.is_dhttp_name()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SystemDns cannot resolve dhttp.net, its subdomains or ~ aliases as DNS servers",
            ));
        }
        let mut url = self
            .server
            .join(path)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        url.query_pairs_mut().append_pair("host", host);
        Ok(url)
    }
}
