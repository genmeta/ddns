use super::*;
use crate::wire::Question;

#[test]
fn response_routing_and_cancellation_are_isolated_by_id() {
    let registry = Queries::default();
    let mut first = PendingQuery::register(&registry).unwrap();
    let mut second = PendingQuery::register(&registry).unwrap();
    assert_ne!(first.id, 0);
    assert_ne!(second.id, 0);
    assert_ne!(first.id, second.id);
    let source = "127.0.0.1:5353".parse().unwrap();
    route(&registry, source, Packet::answer_records(0, vec![]));
    route(&registry, source, Packet::answer_records(second.id, vec![]));
    assert!(first.rx.try_recv().is_err());
    let (actual, packet) = second.rx.try_recv().unwrap();
    assert_eq!(actual, source);
    assert_eq!(packet.id(), second.id);

    let id = first.id;
    drop(first);
    assert!(!registry.lock().unwrap().pending.contains_key(&id));
    drop(second);
    assert!(registry.lock().unwrap().pending.is_empty());
}

#[test]
fn response_matches_exact_names_and_deduplicates_questions() {
    let binding = MdnsBinding::new("local", "192.0.2.1".parse().unwrap());
    let records = vec![ERecord::direct("192.0.2.10:443".parse().unwrap())];
    let publications = Publications {
        global: HashMap::from([("alice._dhttp.local".into(), records.clone())]),
        local: HashMap::new(),
    };
    for unmatched in [
        ".",
        "other.alice._dhttp.local",
        "alice.local",
        "alice._dhttp.local.invalid",
    ] {
        assert!(
            response_for_query(&Packet::query(unmatched, 7), &binding, &publications).is_none()
        );
    }
    let mut query = Packet::query("Alice._DHTTP.Local.", 42);
    query.questions.push(Question {
        name: "alice._dhttp.local".into(),
        ..query.questions[0].clone()
    });
    let answer = response_for_query(&query, &binding, &publications).unwrap();
    assert!(answer.is_response());
    assert_eq!(answer.id(), 42);
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(answer.answers[0].data(), &RData::E(records[0].clone()));
}

#[test]
fn closing_interface_disconnects_waiters_and_prevents_new_registrations() {
    let registry = Queries::default();
    let mut pending = PendingQuery::register(&registry).unwrap();
    close_queries(&registry);
    assert!(matches!(
        pending.rx.try_recv(),
        Err(mpsc::error::TryRecvError::Disconnected)
    ));
    assert_eq!(
        PendingQuery::register(&registry).err().unwrap().kind(),
        io::ErrorKind::NotConnected
    );
}
