include!("../../src/client/service.rs");

use crate::read_body_limited;

#[tokio::test]
async fn bounded_reader_accepts_limit_and_rejects_limit_plus_one() {
    let exact = &b"1234"[..];
    assert_eq!(read_body_limited(exact, 4).await.unwrap(), b"1234");
    let over = &b"12345"[..];
    assert_eq!(
        read_body_limited(over, 4).await.unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}
