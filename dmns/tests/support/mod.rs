use std::sync::Arc;

use ddns::Endpoint;
use rcgen::ExtendedKeyUsagePurpose;

pub(crate) fn owner(name: &str, ski: &str, usages: Vec<ExtendedKeyUsagePurpose>) -> Arc<Endpoint> {
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.extended_key_usages = usages;
    let mut extension = vec![0x04, ski.len() as u8];
    extension.extend_from_slice(ski.as_bytes());
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 14],
            extension,
        ));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.self_signed(&key).unwrap();
    Endpoint::new(
        name,
        vec![cert.der().clone()],
        rustls_pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        b"test-ocsp".to_vec(),
    )
    .unwrap()
}
