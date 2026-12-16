use std::sync::Arc;

use ddns::Endpoint;
use qtls::CertificateDer;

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
    let owner = Endpoint::new(
        "alice.dhttp.net",
        vec![cert.der().clone()],
        rustls_pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        b"test-ocsp".to_vec(),
    )
    .unwrap();
    (owner, issuer.der().clone())
}
