use std::sync::Arc;

use ddns::Endpoint;

pub fn leaf_with_ski(name: &str, ski: &str) -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    let mut extension = vec![0x04, ski.len() as u8];
    extension.extend_from_slice(ski.as_bytes());
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 14],
            extension,
        ));
    params
}

pub fn endpoint(name: &str, sequence: u8, kind: u8) -> Arc<Endpoint> {
    let ski = format!("{sequence}:{kind}:{}", "0123456789abcdef".repeat(4));
    let mut usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    if kind == 0 {
        usages.push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    }
    owner(name, &ski, usages)
}

pub fn owner(name: &str, ski: &str, usages: Vec<rcgen::ExtendedKeyUsagePurpose>) -> Arc<Endpoint> {
    let mut params = leaf_with_ski(name, ski);
    params.extended_key_usages = usages;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer =
        rcgen::CertifiedIssuer::self_signed(ca, rcgen::KeyPair::generate().unwrap()).unwrap();
    let cert = params.signed_by(&key, &issuer).unwrap();
    Endpoint::new(
        name,
        vec![cert.der().clone(), issuer.der().clone()],
        qtls::load_private_key(
            rustls_pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap(),
        b"test-ocsp".to_vec(),
    )
}
