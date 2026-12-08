use super::*;
#[test]
fn requires_one_numeric_header_with_matching_clear_semantics() {
    let mut headers = http::HeaderMap::new();
    for empty in [false, true] {
        assert!(matches!(
            publish_lease(&headers, empty),
            Err(H3PublishError::InvalidLease)
        ));
    }
    for value in ["", "-1", "+1", "1.5", "18446744073709551616", "30000,30000"] {
        headers.insert("dhttp-dns-lease-millis", value.parse().unwrap());
        assert!(
            matches!(
                publish_lease(&headers, false),
                Err(H3PublishError::InvalidLease)
            ),
            "{value}"
        );
    }
    headers.insert("dhttp-dns-lease-millis", "30000".parse().unwrap());
    assert_eq!(
        publish_lease(&headers, false).unwrap(),
        std::time::Duration::from_secs(30)
    );
    assert!(matches!(
        publish_lease(&headers, true),
        Err(H3PublishError::InvalidLease)
    ));
    headers.append("dhttp-dns-lease-millis", "30000".parse().unwrap());
    assert!(matches!(
        publish_lease(&headers, false),
        Err(H3PublishError::InvalidLease)
    ));
    headers.insert("dhttp-dns-lease-millis", "0".parse().unwrap());
    assert_eq!(
        publish_lease(&headers, true).unwrap(),
        std::time::Duration::ZERO
    );
    assert!(matches!(
        publish_lease(&headers, false),
        Err(H3PublishError::InvalidLease)
    ));
    headers.insert("dhttp-dns-lease-millis", "1".parse().unwrap());
    assert_eq!(
        publish_lease(&headers, false).unwrap(),
        std::time::Duration::from_millis(1)
    );
}
