#[test]
fn publisher_chain_key_uses_current_dhttp_certificate_format() {
    let authority = crate::test_support::authority("demo.dhttp.net", 7, 0);
    let record = super::ResponseRecord::unsigned(Vec::new(), authority.certificates()[0].to_vec());
    let chain = record.publisher_certificate_chain_key().unwrap();
    assert_eq!(chain.sequence().get(), 7);
    assert_eq!(chain.usage().kind_flag(), "0");
}

use super::*;

#[test]
fn multi_response_roundtrips() {
    let response = MultiResponse::new([
        ResponseRecord::new(
            SignatureFields {
                content_digest: b"sha-256=:abc:".to_vec(),
                signature_input:
                    b"dns=(\"content-digest\");created=1;keyid=\"sha256:abc\";alg=\"ed25519\""
                        .to_vec(),
                signature: b"dns=:sig:".to_vec(),
            },
            vec![1, 2, 3],
            vec![4, 5],
        ),
        ResponseRecord::unsigned(vec![6, 7, 8, 9], Vec::new()),
    ]);
    let encoded = response.encode();
    let (remain, decoded) = be_multi_response(&encoded).unwrap();
    assert!(remain.is_empty());
    assert_eq!(decoded, response);
}

#[test]
fn encode_records_matches_multi_response_encoding_for_owned_records() {
    let records = [
        ResponseRecord::unsigned(vec![1, 2, 3], vec![4, 5]),
        ResponseRecord::new(
            SignatureFields {
                content_digest: b"sha-256=:abc:".to_vec(),
                signature_input: b"dns=(\"content-digest\")".to_vec(),
                signature: b"dns=:sig:".to_vec(),
            },
            vec![6, 7],
            Vec::new(),
        ),
    ];
    let response = MultiResponse::new(records.clone());

    assert_eq!(MultiResponse::encode_records(records), response.encode());
}

#[test]
fn encode_records_matches_multi_response_encoding_for_borrowed_records() {
    let response = MultiResponse::new([
        ResponseRecord::unsigned(vec![1, 2, 3], vec![4, 5]),
        ResponseRecord::unsigned(vec![6, 7], Vec::new()),
    ]);

    assert_eq!(
        MultiResponse::encode_records(response.records.iter()),
        response.encode()
    );
}

#[test]
fn count_is_checked_against_the_limit_and_available_bytes() {
    let above_limit = u32::try_from(MAX_RESPONSE_RECORDS + 1).unwrap();
    assert!(matches!(
        be_multi_response(&above_limit.to_be_bytes()),
        Err(nom::Err::Failure(_))
    ));
    assert!(matches!(
        be_multi_response(&1u32.to_be_bytes()),
        Err(nom::Err::Incomplete(_))
    ));
}
