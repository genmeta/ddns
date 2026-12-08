use dhttp::{Endpoint, Scope, Scopes};
use dhttp_identity::{
    certificate::{CertificateSequence, CertificateUsage},
    identity::{ExtractDhttpSubjectKeyIdentifierError, extract_dhttp_subject_key_identifier},
};

use crate::{
    DHTTP_NAME_SERVICE, DdnsPublisher, h3::BuildPublisherError, mdns::MdnsLease,
    name::valid_publisher_name, resolver::ACTIVE_MDNS,
};

#[derive(Debug, snafu::Snafu)]
#[snafu(module)]
#[non_exhaustive]
pub enum PublishError {
    #[snafu(display("publishing requires a named DHTTP endpoint"))]
    IdentityRequired,
    #[snafu(display("invalid DHTTP publisher name"))]
    InvalidName,
    #[snafu(display("invalid DHTTP publishing credentials"))]
    Credentials { source: dhttp::Error },
    #[snafu(
        display("publishing requires a valid DHTTP subject key identifier"),
        context(false)
    )]
    SubjectKeyIdentifier {
        source: ExtractDhttpSubjectKeyIdentifierError,
    },
    #[snafu(display("publishing requires a primary DHTTP certificate"))]
    SecondaryAuthority,
    #[snafu(display("mDNS is not started. Create a Resolver with Scope::Internal first"))]
    MdnsNotStarted,
    #[snafu(display("failed to parse DHTTP_NAME_SERVICE"), context(false))]
    ServerUrl { source: url::ParseError },
    #[snafu(display("failed to create the H3 DNS publisher"), context(false))]
    H3 { source: BuildPublisherError },
    #[snafu(display("failed to watch DHTTP external addresses"))]
    WatchAddresses { source: dhttp::Error },
    #[snafu(
        display("external DNS publication requires a Tokio runtime"),
        context(false)
    )]
    Runtime {
        source: tokio::runtime::TryCurrentError,
    },
}

/// Keeps one endpoint published for the selected scopes until dropped.
#[must_use]
#[derive(Debug)]
pub struct Publisher {
    mdns: Option<MdnsLease>,
    external: Option<tokio::task::AbortHandle>,
}

impl Publisher {
    /// Validate the endpoint's primary publishing credentials.
    pub fn validate(endpoint: &Endpoint) -> Result<(), PublishError> {
        Self::credentials(endpoint).map(|_| ())
    }

    fn credentials(endpoint: &Endpoint) -> Result<(&str, CertificateSequence), PublishError> {
        let name = endpoint.name().ok_or(PublishError::IdentityRequired)?;
        if !valid_publisher_name(name) {
            return Err(PublishError::InvalidName);
        }
        let authority = endpoint
            .local_authority()
            .map_err(|source| PublishError::Credentials { source })?
            .ok_or(PublishError::IdentityRequired)?;
        let ski = extract_dhttp_subject_key_identifier(authority.certificates())?;
        if ski.chain().usage() != CertificateUsage::ClientAndServer {
            return Err(PublishError::SecondaryAuthority);
        }
        Ok((name, ski.chain().sequence()))
    }

    /// Validate the endpoint's primary credentials, then start publication.
    /// Internal publication requires an active mDNS resolver. External publication
    /// requires DHTTP initialization and a Tokio runtime.
    pub fn new(endpoint: &Endpoint, scopes: Scopes) -> Result<Self, PublishError> {
        let (name, sequence) = Self::credentials(endpoint)?;
        let mdns = if scopes.contains(Scope::Internal) {
            let mdns = ACTIVE_MDNS.lock().unwrap().clone();
            Some(mdns.ok_or(PublishError::MdnsNotStarted)?)
        } else {
            None
        };

        let external = if scopes.contains(Scope::External) {
            let publisher = DdnsPublisher::new(DHTTP_NAME_SERVICE.parse()?, endpoint)?;
            let runtime = tokio::runtime::Handle::try_current()?;
            let addresses = dhttp::watch_addresses(Scope::External.into())
                .map_err(|source| PublishError::WatchAddresses { source })?;
            Some((publisher, runtime, addresses))
        } else {
            None
        };

        let mdns = mdns
            .map(|mdns| {
                mdns.advertise(name, sequence)
                    .ok_or(PublishError::MdnsNotStarted)
            })
            .transpose()?;

        Ok(Self {
            mdns,
            external: external.map(|(publisher, runtime, addresses)| {
                runtime
                    .spawn(async move { publisher.maintain(addresses).await })
                    .abort_handle()
            }),
        })
    }
}

impl Drop for Publisher {
    fn drop(&mut self) {
        if let Some(task) = &self.external {
            task.abort();
        }
        drop(self.mdns.take());
    }
}

#[cfg(test)]
#[path = "../tests/unit/publisher.rs"]
mod tests;
