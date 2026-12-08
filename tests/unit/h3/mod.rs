use super::*;

#[test]
fn origin_validation_blocks_recursive_and_non_origin_urls() {
    assert!(matches!(
        validate_server_origin(&Url::parse("https://dns.dhttp.net/").unwrap()),
        Err(InvalidServerOrigin::DhttpOrigin)
    ));
    assert!(matches!(
        validate_server_origin(&Url::parse("https://dns.example/api").unwrap()),
        Err(InvalidServerOrigin::HasPathQueryOrFragment)
    ));
    assert!(validate_server_origin(&Url::parse("https://dns.example:4433/").unwrap()).is_ok());
}

#[tokio::test]
async fn bounded_reader_accepts_limit_and_rejects_limit_plus_one() {
    let exact = http_body_util::Full::new(Bytes::from_static(b"1234"));
    assert_eq!(read_body_limited(exact, 4).await.unwrap(), "1234");
    let over = http_body_util::Full::new(Bytes::from_static(b"12345"));
    assert!(matches!(
        read_body_limited(over, 4).await,
        Err(ReadBodyError::TooLarge)
    ));
}
