use super::*;

#[test]
fn qtls_authority_signatures_verify_and_reject_tampering() {
    let authority = crate::test_support::authority("demo.dhttp.net", 0, 0);
    let fields = SignatureFields::sign(b"dns packet", &authority).unwrap();
    let certificate = authority.certificates()[0].as_ref();
    assert!(fields.verify(b"dns packet", certificate).unwrap());
    assert!(matches!(
        fields.verify(b"changed", certificate),
        Err(SignatureFieldsError::DigestMismatch)
    ));
    let other = crate::test_support::authority("other.dhttp.net", 0, 0);
    assert!(
        !fields
            .verify(b"dns packet", other.certificates()[0].as_ref())
            .unwrap()
    );
}

#[test]
fn content_digest_uses_sha256_dictionary_value() {
    let value = content_digest_value(b"dns");
    assert!(value.starts_with("sha-256=:"));
    assert!(value.ends_with(':'));
    verify_content_digest(&value, b"dns").unwrap();
    assert!(matches!(
        verify_content_digest(&value, b"changed"),
        Err(SignatureFieldsError::DigestMismatch)
    ));
}

#[test]
fn signature_input_requires_alg_and_keyid() {
    let input = "dns=(\"content-digest\");created=1;keyid=\"sha256:abc\";alg=\"ed25519\"";
    let parsed = parse_signature_input(input).unwrap();
    assert_eq!(parsed.keyid, "sha256:abc");
    assert_eq!(parsed.alg, "ed25519");

    assert!(parse_signature_input("dns=(\"content-digest\");created=1").is_err());
    assert!(parse_signature_input("dns=(\"date\");created=1;alg=\"ed25519\"").is_err());
}

#[test]
fn alg_names_are_explicitly_mapped() {
    assert_eq!(
        scheme_for_alg_name("ed25519"),
        Some(SignatureScheme::ED25519)
    );
    assert_eq!(
        alg_name_for_scheme(SignatureScheme::ECDSA_NISTP256_SHA256),
        Some("ecdsa-p256-sha256")
    );
    assert_eq!(scheme_for_alg_name("unknown"), None);
}

#[test]
fn signature_input_rejects_duplicate_parameters() {
    let input = signature_input_value(1, "sha256:abc", "ed25519");
    for duplicate in ["created=2", "keyid=\"sha256:def\"", "alg=\"ed25519\""] {
        assert!(parse_signature_input(&format!("{input};{duplicate}")).is_err());
    }
}

#[test]
fn signature_time_window_accounts_for_skew_and_limits_age() {
    let now = 2 * MAX_SIGNATURE_AGE;
    assert!(recent_signature(now - MAX_SIGNATURE_AGE, now));
    assert!(!recent_signature(now - MAX_SIGNATURE_AGE - 1, now));
    assert!(recent_signature(now + MAX_SIGNATURE_CLOCK_SKEW, now));
    assert!(!recent_signature(now + MAX_SIGNATURE_CLOCK_SKEW + 1, now));
}

#[test]
fn verification_rejects_invalid_validity_and_trailing_certificate_bytes() {
    let name = "expired.dhttp.net";
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    let authority = LocalAuthority::new(
        &qtls::default_provider(),
        name.into(),
        vec![cert.der().clone()],
        qtls::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        b"test-ocsp".to_vec(),
    )
    .unwrap();
    let fields = SignatureFields::sign(b"dns", &authority).unwrap();
    assert!(!fields.verify(b"dns", cert.der()).unwrap());

    let authority = crate::test_support::authority("valid.dhttp.net", 0, 0);
    let cert = authority.certificates()[0].as_ref();
    let fields = SignatureFields::sign(b"dns", &authority).unwrap();
    let mut invalid = cert.to_vec();
    invalid.push(0);
    let input = signature_input_value(unix_now_secs(), &keyid_for_cert(&invalid), "ed25519");
    let base = signature_base(&content_digest_value(b"dns"), &input).unwrap();
    let with_trailing_bytes = SignatureFields {
        signature_input: input.into_bytes(),
        signature: signature_value(
            &authority
                .sign(SignatureScheme::ED25519, base.as_bytes())
                .unwrap(),
        )
        .into_bytes(),
        ..fields.clone()
    };
    assert!(!with_trailing_bytes.verify(b"dns", &invalid).unwrap());
    for created in [
        unix_now_secs() - MAX_SIGNATURE_AGE - 10,
        unix_now_secs() + MAX_SIGNATURE_CLOCK_SKEW + 10,
    ] {
        let mut fields = fields.clone();
        let input = signature_input_value(created, &keyid_for_cert(cert), "ed25519");
        let base = signature_base(&content_digest_value(b"dns"), &input).unwrap();
        fields.signature = signature_value(
            &authority
                .sign(SignatureScheme::ED25519, base.as_bytes())
                .unwrap(),
        )
        .into_bytes();
        fields.signature_input = input.into_bytes();
        assert!(!fields.verify(b"dns", cert).unwrap());
    }
}
