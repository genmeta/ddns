use std::sync::Arc;

use ddns::Endpoint;
use rustls_pki_types::CertificateDer;

pub fn issued_owner(
    leaf: &rcgen::CertificateParams,
    algorithm: &'static rcgen::SignatureAlgorithm,
) -> (Arc<Endpoint>, CertificateDer<'static>) {
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer =
        rcgen::CertifiedIssuer::self_signed(ca, rcgen::KeyPair::generate().unwrap()).unwrap();
    let key = rcgen::KeyPair::generate_for(algorithm).unwrap();
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    let key = rustls::crypto::ring::sign::any_supported_type(&key.into()).unwrap();
    let owner = Endpoint::new(
        "alice.dhttp.net",
        vec![cert.der().clone()],
        key,
        b"test-ocsp".to_vec(),
    );
    (owner, issuer.der().clone())
}
