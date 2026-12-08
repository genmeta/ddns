use qdns::EndpointAddr;

use super::*;

#[test]
fn only_trusted_signed_answers_are_usable() {
    use crate::wire::{MultiResponse, ResponseRecord, SignatureFields, encode_authority_packet};

    let name = "demo.dhttp.net";
    let (authority, root) = crate::test_support::authority_with_test_ca(name);
    let (_, other_root) = crate::test_support::authority_with_test_ca("other.dhttp.net");
    let cert = authority.certificates()[0].to_vec();
    let verifier = CertVerifier::new([root], []).unwrap();
    let other_verifier = CertVerifier::new([other_root], []).unwrap();
    let endpoint = EndpointAddr::direct("192.0.2.10:4433".parse().unwrap());
    let dns = encode_authority_packet(&authority, name, [endpoint]).unwrap();
    let signature = SignatureFields::sign(&dns, &authority).unwrap();
    let signed = ResponseRecord::new(signature, dns.clone(), cert.clone());
    let unsigned = ResponseRecord::unsigned(dns, cert);
    let check = |record, verifier: &CertVerifier| {
        decode_lookup_response(
            name,
            EndpointLookup::default(),
            Source::Doh {
                url: "https://dns.example".into(),
            },
            &MultiResponse::new([record]).encode(),
            verifier,
        )
    };
    assert!(matches!(
        check(unsigned, &verifier),
        Err(H3LookupError::NoUsableRecord)
    ));
    assert!(matches!(
        check(signed.clone(), &other_verifier),
        Err(H3LookupError::NoUsableRecord)
    ));
    let mut wrong_signature = signed.clone();
    wrong_signature.signature_fields.signature[5] ^= 1;
    assert!(matches!(
        check(wrong_signature, &verifier),
        Err(H3LookupError::NoUsableRecord)
    ));
    let result = check(signed, &verifier).unwrap();
    assert_eq!(result.groups[0].endpoints, [endpoint]);
}
