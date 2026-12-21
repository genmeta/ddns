include!("../../src/service.rs");

#[tokio::test]
async fn bounded_reader_accepts_limit_and_rejects_limit_plus_one() {
    let exact = http_body_util::Full::new(Bytes::from_static(b"1234"));
    assert_eq!(read_body_limited(exact, 4).await.unwrap(), "1234");
    let over = http_body_util::Full::new(Bytes::from_static(b"12345"));
    assert_eq!(
        read_body_limited(over, 4).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}
