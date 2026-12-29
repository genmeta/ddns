use ddns::{E, EndpointAddr, Family};

#[test]
fn filtering_by_family_preserves_address_order_and_duplicates() {
    let first = EndpointAddr::direct(([192, 0, 2, 1], 443).into());
    let other = EndpointAddr::direct(([192, 0, 2, 2], 443).into());
    let v6 = "[2001:db8::1]:443".parse().unwrap();
    let record = E::new(true, 7u8.into(), None, [first, v6, other, first]);

    assert_eq!(record.clone().filter(None), [first, v6, other, first]);
    assert_eq!(
        record.clone().filter(Some(Family::V4)),
        [first, other, first]
    );
    assert_eq!(record.filter(Some(Family::V6)), [v6]);
}

#[test]
fn empty_and_foreign_family_records_have_no_matching_addresses() {
    let empty = E::new(true, 7u8.into(), None, []);
    let v6 = E::new(
        true,
        6u8.into(),
        None,
        ["[2001:db8::1]:443".parse().unwrap()],
    );
    assert!(empty.filter(None).is_empty());
    assert!(v6.filter(Some(Family::V4)).is_empty());
}
