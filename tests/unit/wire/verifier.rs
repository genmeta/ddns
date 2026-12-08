use super::*;

#[test]
fn signed_two_and_three_certificate_chains_use_the_requested_roots() {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };

    let ca = |name: &str| {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params
    };
    let root_key = KeyPair::generate().unwrap();
    let root_params = ca("Test DHTTP root");
    let root = root_params.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::from_params(&root_params, &root_key);
    let other_root_key = KeyPair::generate().unwrap();
    let other_root = ca("Other root").self_signed(&other_root_key).unwrap();
    let issuer_key = KeyPair::generate().unwrap();
    let issuer_params = ca("Test DHTTP issuing CA");
    let intermediate = issuer_params.signed_by(&issuer_key, &root_issuer).unwrap();
    let intermediate_issuer = Issuer::from_params(&issuer_params, &issuer_key);

    let name = "chain-test.dhttp.net";
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![name.into()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let direct = params.signed_by(&key, &root_issuer).unwrap();
    let chained = params.signed_by(&key, &intermediate_issuer).unwrap();
    let root_only = CertVerifier::new([root.der().clone()], []).unwrap();
    let full = CertVerifier::new([root.der().clone()], [intermediate.der().clone()]).unwrap();
    let unrelated = CertVerifier::new([other_root.der().clone()], []).unwrap();

    assert!(root_only.verify(direct.der(), name));
    assert!(root_only.verify(direct.der(), "CHAIN-TEST.DHTTP.NET."));
    assert!(full.verify(chained.der(), name));
    assert!(!root_only.verify(chained.der(), name));
    assert!(!full.verify(chained.der(), "different.dhttp.net"));
    assert!(!unrelated.verify(chained.der(), name));
    assert!(CertVerifier::new([], []).is_err());
}
