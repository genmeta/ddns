use std::{io, sync::Arc};

use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, UnixTime},
    server::{WebPkiClientVerifier, danger::ClientCertVerifier},
};
use x509_parser::extensions::GeneralName;

/// CA trust anchors and intermediates for verifying signed DDNS lookup records.
///
/// The lookup response carries only the signer's DER leaf.
#[derive(Clone)]
pub(crate) struct CertVerifier {
    verifier: Arc<dyn ClientCertVerifier>,
    intermediates: Arc<[CertificateDer<'static>]>,
}

impl CertVerifier {
    /// Construct a verifier from caller-supplied DER roots and intermediates.
    pub(crate) fn new(
        roots: impl IntoIterator<Item = CertificateDer<'static>>,
        intermediates: impl IntoIterator<Item = CertificateDer<'static>>,
    ) -> io::Result<Self> {
        let mut store = RootCertStore::empty();
        for root in roots {
            store.add(root).map_err(io::Error::other)?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(store),
            Arc::new(qtls::default_provider()),
        )
        .build()
        .map_err(io::Error::other)?;
        Ok(Self {
            verifier,
            intermediates: intermediates.into_iter().collect(),
        })
    }

    pub(crate) fn verify(&self, cert_der: &[u8], name: &str) -> bool {
        self.verify_at(cert_der, name, UnixTime::now())
    }

    pub(crate) fn verify_at(&self, cert_der: &[u8], name: &str, time: UnixTime) -> bool {
        let Ok(([], cert)) = x509_parser::parse_x509_certificate(cert_der) else {
            return false;
        };
        let name = name.trim_end_matches('.');
        let matches_name = cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .is_some_and(|san| {
                san.value.general_names.iter().any(|entry| {
                    matches!(entry, GeneralName::DNSName(dns) if dns.eq_ignore_ascii_case(name))
                })
            });
        // A publisher uses a TLS client identity, including client-only secondary names.
        matches_name
            && self
                .verifier
                .verify_client_cert(&CertificateDer::from(cert_der), &self.intermediates, time)
                .is_ok()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/wire/verifier.rs"]
mod tests;
