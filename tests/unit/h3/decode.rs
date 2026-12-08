use qdns::EndpointAddr;

use super::*;

#[test]
fn only_valid_signed_answers_for_the_requested_name_are_usable() {
    use crate::wire::{MultiResponse, ResponseRecord, SignatureFields, encode_authority_packet};

    let name = "demo.dhttp.net";
    let authority = crate::test_support::authority(name, 1, 0);
    let cert = authority.certificates()[0].to_vec();
    let endpoint = EndpointAddr::direct("192.0.2.10:4433".parse().unwrap());
    let dns = encode_authority_packet(&authority, name, [endpoint]).unwrap();
    let signature = SignatureFields::sign(&dns, &authority).unwrap();
    let signed = ResponseRecord::new(signature, dns.clone(), cert.clone());
    let unsigned = ResponseRecord::unsigned(dns, cert);
    let check = |query_name, record| {
        decode_lookup_response(
            query_name,
            EndpointLookup::default(),
            Source::Doh {
                url: "https://dns.example".into(),
            },
            &MultiResponse::new([record]).encode(),
        )
    };
    assert!(matches!(
        check(name, unsigned),
        Err(H3LookupError::NoUsableRecord)
    ));
    assert!(matches!(
        check("other.dhttp.net", signed.clone()),
        Err(H3LookupError::NoRecordFound)
    ));
    let mut wrong_signature = signed.clone();
    wrong_signature.signature_fields.signature[5] ^= 1;
    assert!(matches!(
        check(name, wrong_signature),
        Err(H3LookupError::NoUsableRecord)
    ));
    let result = check(name, signed).unwrap();
    assert_eq!(result.groups[0].endpoints, [endpoint]);
}
