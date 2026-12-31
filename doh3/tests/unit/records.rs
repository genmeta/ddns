use std::{sync::Arc, time::Duration};

use ddns::{
    E, Endpoint, EndpointAddr, Signer,
    io::{Class, Packet, RData, ResourceRecord},
};
use dhttp::{CertificateDer, StatusCode};
use tokio::time::{Instant, advance};

use crate::{H3NameService, NameServer, support::endpoint};

const NAME: &str = "demo.dhttp.net";

fn roots_for(owners: &[&Endpoint]) -> Vec<CertificateDer<'static>> {
    owners
        .iter()
        .map(|owner| owner.cert_chain()[1].clone())
        .collect()
}

fn signed(owner: &Arc<Endpoint>, sequence: u8, ttl: u32, addresses: &[&str]) -> ResourceRecord {
    let addresses = addresses
        .iter()
        .map(|addr| addr.parse::<EndpointAddr>().unwrap());
    let data = RData::E(E::new(true, sequence.into(), None, addresses));
    let mut rr = ResourceRecord::new(NAME, Class::IN, ttl, data);
    rr.credential = Some(
        Signer::new(owner.clone(), qtls::SignatureScheme::ED25519)
            .sign(&rr)
            .unwrap(),
    );
    rr
}

fn submit(
    server: &NameServer,
    roots: &[CertificateDer<'_>],
    owner: &Endpoint,
    rr: ResourceRecord,
) -> Result<Duration, StatusCode> {
    let body = Packet::answer_records(0, vec![rr]).to_bytes().unwrap();
    server.accept(NAME.into(), &owner.cert_chain()[0], &body, roots)
}

#[tokio::test(start_paused = true)]
async fn shortest_selected_lease_bounds_the_answer_without_modifying_signed_records() {
    let first = endpoint(NAME, 1, 0);
    let second = endpoint(NAME, 2, 0);
    let server = NameServer::default();
    let roots = roots_for(&[&first, &second]);
    let original = signed(&first, 1, 300, &["192.0.2.1:443"]);
    submit(&server, &roots, &first, original).unwrap();
    advance(Duration::from_secs(180)).await;
    let later = signed(&second, 2, 600, &["192.0.2.2:443"]);
    assert_eq!(
        submit(&server, &roots, &second, later).unwrap(),
        Duration::from_secs(300)
    );
    advance(Duration::from_secs(100)).await;
    let all = server.answer(NAME, None).unwrap();
    assert_eq!(all.expires_at - Instant::now(), Duration::from_secs(20));
    assert_eq!(all.records.len(), 2);
    for record in &all.records {
        record
            .credential
            .as_ref()
            .unwrap()
            .verify(record, &roots, &qtls::default_provider())
            .unwrap();
    }
    let one = server.answer(NAME, Some(2u8.into())).unwrap();
    assert_eq!(one.expires_at - Instant::now(), Duration::from_secs(200));
    assert_eq!(one.modified_at, all.modified_at);
    assert_eq!(one.records[0].ttl, 600);
    advance(Duration::from_secs(20)).await;
    assert!(server.answer(NAME, Some(1u8.into())).is_none());
    let remaining = server.answer(NAME, None).unwrap();
    assert_eq!(remaining.records.len(), 1);
    assert_eq!(remaining.expires_at, one.expires_at);
    assert!(remaining.modified_at >= all.modified_at);
    advance(Duration::from_secs(180)).await;
    server.cleanup();
    assert!(server.names.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn replacement_resets_one_lease_and_expiry_cannot_remove_its_successor() {
    let owner = endpoint(NAME, 7, 0);
    let server = NameServer::default();
    let roots = &owner.cert_chain()[1..];
    submit(
        &server,
        roots,
        &owner,
        signed(&owner, 7, 10, &["192.0.2.1:443"]),
    )
    .unwrap();
    advance(Duration::from_secs(8)).await;
    submit(
        &server,
        roots,
        &owner,
        signed(&owner, 7, 20, &["192.0.2.2:443"]),
    )
    .unwrap();
    advance(Duration::from_secs(2)).await;
    server.cleanup();
    let answer = server.answer(NAME, None).unwrap();
    assert_eq!(answer.records.len(), 1);
    assert_eq!(answer.expires_at - Instant::now(), Duration::from_secs(18));
    let RData::E(data) = answer.records[0].data() else {
        panic!()
    };
    assert_eq!(
        data.addresses(),
        &["192.0.2.2:443".parse::<EndpointAddr>().unwrap()]
    );
    assert_eq!(
        submit(&server, roots, &owner, signed(&owner, 7, 0, &[])).unwrap(),
        Duration::ZERO
    );
    assert!(server.answer(NAME, None).is_none());
}

#[test]
fn server_rejects_unauthorized_publishers_for_updates_and_withdrawals() {
    use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};

    let client = H3NameService::with_server("https://dns.example").unwrap();
    let addr = EndpointAddr::direct("192.0.2.1:443".parse().unwrap());
    let ski = format!("1:0:{}", "0123456789abcdef".repeat(4));
    for owner in [
        crate::support::owner(NAME, &ski, vec![ClientAuth]),
        crate::support::owner(NAME, &ski, vec![ServerAuth]),
        crate::support::owner(NAME, &ski, vec![]),
        crate::support::owner(NAME, "invalid", vec![ClientAuth, ServerAuth]),
    ] {
        let server = NameServer::default();
        let roots = &owner.cert_chain()[1..];
        for addrs in [vec![addr], vec![]] {
            let (_, body) = client.publish_request(addrs, &owner).unwrap();
            assert_eq!(
                server.accept(NAME.into(), &owner.cert_chain()[0], &body, roots),
                Err(StatusCode::FORBIDDEN)
            );
        }
    }
}

#[test]
fn rejected_publications_leave_the_previous_record_intact() {
    let owner = endpoint(NAME, 1, 0);
    let other = endpoint(NAME, 2, 0);
    let secondary = endpoint(NAME, 1, 1);
    let wrong_name = endpoint("wrong.dhttp.net", 1, 0);
    let server = NameServer::default();
    let roots = roots_for(&[&owner, &secondary, &wrong_name]);
    let original = signed(&owner, 1, 30, &["192.0.2.10:443"]);
    submit(&server, &roots, &owner, original.clone()).unwrap();
    let mut unsigned = original.clone();
    unsigned.credential = None;
    let mut tampered = original.clone();
    tampered.ttl += 1;
    for rr in [
        unsigned,
        tampered,
        signed(&owner, 1, 0, &["192.0.2.10:443"]),
        signed(&owner, 1, 30, &["192.0.2.10:0"]),
        signed(&owner, 2, 30, &[]),
        signed(&other, 2, 30, &[]),
    ] {
        assert!(submit(&server, &roots, &owner, rr).is_err());
    }
    for signer in [&secondary, &other, &wrong_name] {
        let rr = signed(signer, 1, 30, &[]);
        assert_eq!(
            submit(&server, &roots, signer, rr),
            Err(StatusCode::FORBIDDEN)
        );
    }
    let mut trailing = Packet::answer_records(0, vec![original.clone()])
        .to_bytes()
        .unwrap();
    trailing.push(0);
    let extra = Packet::answer_records(0, vec![original.clone(), original.clone()])
        .to_bytes()
        .unwrap();
    for body in [trailing, extra, vec![]] {
        assert_eq!(
            server.accept(NAME.into(), &owner.cert_chain()[0], &body, &roots),
            Err(StatusCode::BAD_REQUEST)
        );
    }
    let answer = server.answer(NAME, None).unwrap();
    assert_eq!(answer.records.len(), 1);
    assert_eq!(answer.records[0].credential, original.credential);
}
