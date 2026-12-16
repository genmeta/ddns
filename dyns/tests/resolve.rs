use ddns::{E, EndpointAddr, Family};

#[test]
fn a_single_record_keeps_distinct_addresses_in_order_for_each_family() {
    let first = EndpointAddr::direct(([192, 0, 2, 1], 443).into());
    let other = EndpointAddr::direct(([192, 0, 2, 2], 443).into());
    let v6 = "[2001:db8::1]:443".parse().unwrap();
    let record = E::new(true, 7u8.into(), None, [first, v6, other, first]);

    assert_eq!(
        record.clone().into_addresses(None).as_slice(),
        &[first, v6, other]
    );
    assert_eq!(
        record.clone().into_addresses(Some(Family::V4)).as_slice(),
        &[first, other]
    );
    assert_eq!(record.into_addresses(Some(Family::V6)).as_slice(), &[v6]);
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
    assert!(empty.into_addresses(None).is_empty());
    assert!(v6.into_addresses(Some(Family::V4)).is_empty());
}
