use super::*;

fn record(last: u8, sequence: u8, primary: bool) -> ERecord {
    let mut record = ERecord::direct(([192, 0, 2, last], 443).into());
    record.set_main(primary);
    record.set_sequence(sequence.into());
    record
}

#[test]
fn group_order_and_sequence_limit_follow_the_wire() {
    let records =
        [(5, 5), (1, 1), (4, 4), (2, 2)].map(|(tag, seq)| (tag, record(tag, seq, true), None));
    for (lookup, expected) in [
        (EndpointLookup::default(), vec![5, 1, 4]),
        (EndpointLookup::exact(2u8.into()), vec![2]),
        (EndpointLookup::limit(2.try_into().unwrap()), vec![5, 1]),
        (EndpointLookup::all(), vec![5, 1, 4, 2]),
    ] {
        let groups = select_records(records.clone(), lookup);
        let seqs: Vec<_> = groups
            .iter()
            .map(|(chain, _)| chain.sequence().get())
            .collect();
        assert_eq!(seqs, expected);
    }
}

#[test]
fn filtering_deduplicates_endpoints_and_keeps_selected_tags() {
    let fallback = record(2, 1, true).certificate_chain_key();
    let secondary = record(3, 2, false);
    let ipv6 = ERecord::direct("[2001:db8::1]:443".parse().unwrap());
    let groups = select_records(
        [
            (20, ipv6, Some(record(1, 7, true).certificate_chain_key())),
            (10, record(1, 1, true), None),
            (9, record(1, 1, true), None),
            (8, record(2, 0, false), Some(fallback.clone())),
            (7, record(3, 1, true), None),
            (1, secondary, Some(fallback)),
        ],
        EndpointLookup::default()
            .with_exact_override(None)
            .with_family(Some(Family::V4))
            .with_record_limit(2.try_into().unwrap()),
    );
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].1,
        vec![
            (10, record(1, 1, true).endpoint()),
            (8, record(2, 0, false).endpoint())
        ]
    );
}

#[test]
fn merging_groups_deduplicates_addresses_and_sources() {
    let record = record(1, 3, true);
    let source = Source::Mdns {
        nic_ip: "192.0.2.100".parse().unwrap(),
    };
    let mut candidates = EndpointCandidates::default();
    let group = EndpointCandidateGroup {
        chain: record.certificate_chain_key(),
        endpoints: vec![record.endpoint()],
        sources: vec![source],
    };
    candidates.merge_groups(EndpointCandidates {
        groups: vec![group.clone(), group.clone()],
    });
    assert_eq!(candidates.groups, [group]);
}
