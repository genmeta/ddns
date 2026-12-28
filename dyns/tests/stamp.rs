use std::io;

use ddns::{
    E, Signer,
    io::{Class, Packet, RData, ResourceRecord, WritePacket, be_name, be_packet, be_record},
};
use rustls::{SignatureScheme, crypto::ring};
use rustls_pki_types::CertificateDer;

mod support;

fn signer() -> (Signer, CertificateDer<'static>) {
    let (owner, root) =
        support::issued_owner(&rcgen::CertificateParams::default(), &rcgen::PKCS_ED25519);
    (Signer::new(owner, SignatureScheme::ED25519), root)
}

fn packet() -> Packet {
    let record = E::new(true, 7u8.into(), None, ["192.0.2.1:443".parse().unwrap()]);
    Packet::answer_e_records(1, [("alice.dhttp.net", &[record][..])])
}

fn signed(packet: &mut Packet, signer: Signer) -> Vec<u8> {
    for record in packet
        .answers
        .iter_mut()
        .chain(&mut packet.nameservers)
        .chain(&mut packet.additional)
    {
        if matches!(record.data, RData::E(_)) {
            record.credential = Some(signer.sign(record).unwrap());
        }
    }
    packet.to_bytes().unwrap()
}

#[test]
fn verification_uses_the_callers_provider() {
    let (signer, root) = signer();
    let roots = [root];
    let mut packet = packet();
    let wire = signed(&mut packet, signer);
    let record = &packet.answers[0];
    let credential = record.credential.as_ref().unwrap();
    let mut provider = ring::default_provider();
    credential.verify(record, &roots, &provider).unwrap();
    assert!(be_packet(&wire, Some((&roots, &provider))).is_ok());

    provider.signature_verification_algorithms.mapping = &[];
    let error = credential.verify(record, &roots, &provider).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(be_packet(&wire, Some((&roots, &provider))).is_err());
}

#[test]
fn forwarding_preserves_the_original_credential_without_a_signer() {
    let provider = ring::default_provider();
    let (signer, root) = signer();
    let e = E::new(
        true,
        7u8.into(),
        None,
        ["192.0.2.1:443".parse().unwrap(); 256],
    );
    let mut packet = Packet::answer_e_records(1, [("alice.dhttp.net", &[e][..])]);
    let wire = signed(&mut packet, signer);
    let (_, mut forwarded) = be_packet(&wire, None).unwrap();
    assert_eq!(
        forwarded.answers[0].credential,
        packet.answers[0].credential
    );
    assert_eq!(forwarded.to_bytes().unwrap(), wire);
    drop(wire);

    let rr = &mut forwarded.answers[0];
    let credential: ddns::Credential = rr.credential.take().unwrap();
    credential
        .verify(rr, std::slice::from_ref(&root), &provider)
        .unwrap();
    rr.ttl += 1;
    assert!(
        credential
            .verify(rr, std::slice::from_ref(&root), &provider)
            .is_err()
    );
    rr.ttl -= 1;
    rr.credential = Some(credential);

    forwarded.header.id = 9;
    forwarded.questions = Packet::query("alice.dhttp.net", 9).questions;
    let bytes = forwarded.to_bytes().unwrap();
    let (rest, verified) = be_packet(&bytes, Some((&[root], &provider))).unwrap();
    assert!(rest.is_empty());
    assert_eq!(verified.to_bytes().unwrap(), bytes);
}

#[test]
fn ecdsa_signatures_are_delimited_by_their_encoded_length() {
    let provider = ring::default_provider();
    let (owner, root) = support::issued_owner(
        &rcgen::CertificateParams::default(),
        &rcgen::PKCS_ECDSA_P256_SHA256,
    );
    let signature = Signer::new(owner, SignatureScheme::ECDSA_NISTP256_SHA256);
    let mut packet = packet();
    packet.answers.push(packet.answers[0].clone());
    packet.answers[1].ttl = 120;
    let mut wire = signed(&mut packet, signature);
    wire.push(42);
    let (rest, decoded) = be_packet(&wire, Some((&[root], &provider))).unwrap();
    assert_eq!(rest, [42]);
    assert_eq!(decoded.to_bytes().unwrap(), wire[..wire.len() - 1]);
}

#[test]
fn signature_covers_the_owner_name_type_class_and_ttl() {
    let provider = ring::default_provider();
    let (signature, root) = signer();
    let wire = signed(&mut packet(), signature);
    let roots = [root];
    let (fields, _) = be_name(&wire[12..], &wire).unwrap();
    let at = wire.len() - fields.len();
    assert!(be_packet(&wire, Some((&roots, &provider))).is_ok());
    for (field, offset, mask) in [
        ("name", 13, 1),
        ("class", at + 3, 2),
        ("cache-flush", at + 2, 0x80),
        ("ttl", at + 7, 1),
    ] {
        let mut changed = wire.clone();
        changed[offset] ^= mask;
        assert!(be_packet(&changed, None).is_ok(), "{field}");
        assert!(
            be_packet(&changed, Some((&roots, &provider))).is_err(),
            "{field}"
        );
    }
}

#[test]
fn signed_records_reject_encodings_that_cannot_be_forwarded_losslessly() {
    let provider = ring::default_provider();
    let (signer, root) = signer();
    let wire = signed(&mut packet(), signer);
    let (fields, _) = be_name(&wire[12..], &wire).unwrap();
    let at = wire.len() - fields.len();
    let roots = [root];
    for (field, offset, mask) in [
        ("type alias", at + 1, 1), // Both 266 and 267 decode as E.
        ("reserved flag", at + 10, 0x80),
        ("reserved address bit", at + 12, 4),
    ] {
        let mut changed = wire.clone();
        changed[offset] ^= mask;
        assert!(
            be_packet(&changed, Some((&roots, &provider))).is_err(),
            "{field}"
        );
        assert!(be_packet(&changed, None).is_err(), "{field}");
    }
    // Re-encoding would shorten a two-byte address count or sequence.
    for offset in [1, 9] {
        let mut wide = wire.clone();
        wide.insert(at + 10 + offset, 0x40);
        let rdlen = (wide.len() - at - 10) as u16;
        wide[at + 8..at + 10].copy_from_slice(&rdlen.to_be_bytes());
        assert!(be_packet(&wide, Some((&roots, &provider))).is_err());
        assert!(be_packet(&wide, None).is_err());
    }

    let mut changed = wire;
    changed[13] = b'.';
    assert!(be_packet(&changed, None).is_err());
}

#[test]
fn verification_is_explicit_and_never_falls_back_to_unsigned() {
    let provider = ring::default_provider();
    let (signature, root) = signer();
    let (_, other) = signer();
    let roots = [other, root];
    let mut packet = packet();
    let plain = packet.to_bytes().unwrap();
    let (_, unsigned) = be_packet(&plain, None).unwrap();
    assert!(unsigned.answers[0].credential.is_none());
    assert_eq!(unsigned.to_bytes().unwrap(), plain);
    assert!(be_packet(&plain, Some((&roots, &provider))).is_err());
    let wire = signed(&mut packet, signature);
    assert!(be_packet(&wire, Some((&[], &provider))).is_err());
    assert!(be_packet(&wire, Some((&roots[..1], &provider))).is_err());
    let ([], verified) = be_packet(&wire, Some((&roots, &provider))).unwrap() else {
        panic!("unexpected trailing bytes");
    };
    assert_eq!(verified.answers[0].credential, packet.answers[0].credential);
    assert_eq!(verified.to_bytes().unwrap(), wire);

    let (fields, _) = be_name(&wire[12..], &wire).unwrap();
    let address = wire.len() - fields.len() + 10 + 5;
    let signed_len = wire.len() - 2 - 64;
    // Address, scheme, signing time and signature.
    for index in [address, signed_len - 6, signed_len - 1, wire.len() - 1] {
        let mut changed = wire.clone();
        changed[index] ^= 0x80;
        assert!(be_packet(&changed, None).is_ok());
        assert!(
            be_packet(&changed, Some((&roots, &provider))).is_err(),
            "byte {index}"
        );
    }
}

#[test]
fn compression_binds_the_expanded_name_and_survives_repacking() {
    let provider = ring::default_provider();
    let (signature, root) = signer();
    let roots = [root];
    let mut packet = packet();
    packet.questions = Packet::query("alice.dhttp.net", 1).questions;
    let mut buf = vec![0xaa; 0x4000];
    let start = buf.len();
    packet.answers[0].credential = Some(signature.sign(&packet.answers[0]).unwrap());
    buf.put_packet(&packet).unwrap();
    let wire = &mut buf[start..];
    let (fields, _) = be_name(&wire[12..], wire).unwrap();
    let answer = wire.len() - fields.len() + 4;
    assert_eq!(&wire[answer..answer + 2], &[0xc0, 12]);
    let (_, decoded) = be_packet(wire, Some((&roots, &provider))).unwrap();
    assert_eq!(decoded.to_bytes().unwrap(), wire);

    // Move the answer into a different packet with the name written in full.
    let mut repacked = wire[..12].to_vec();
    repacked[0] ^= 1;
    repacked[5] = 0;
    repacked.extend_from_slice(&wire[12..answer - 4]);
    repacked.extend_from_slice(&wire[answer + 2..]);
    let (_, decoded) = be_packet(&repacked, Some((&roots, &provider))).unwrap();
    assert_eq!(decoded.to_bytes().unwrap(), repacked);

    // A different question moves alice.dhttp.net from offset 12 to 16.
    let mut forwarded = wire[..12].to_vec();
    forwarded.extend_from_slice(b"\x03bob");
    forwarded.extend_from_slice(&wire[12..]);
    assert!(be_packet(&forwarded, Some((&roots, &provider))).is_err());
    forwarded[answer + 4 + 1] = 16;
    let (_, decoded) = be_packet(&forwarded, Some((&roots, &provider))).unwrap();
    assert_eq!(decoded.to_bytes().unwrap(), forwarded);

    // Changing only the target of the pointer must fail verification.
    wire[13] ^= 1;
    assert!(be_packet(wire, Some((&roots, &provider))).is_err());
}

#[test]
fn signed_suffix_compression_preserves_following_record_offsets() {
    let provider = ring::default_provider();
    let (signature, root) = signer();
    let mut packet = packet();
    packet.questions = Packet::query("bob.dhttp.net", 1).questions;
    let mut next = packet.answers[0].clone();
    next.name = "other.example".into();
    packet.answers.extend([next.clone(), next]);

    let wire = signed(&mut packet, signature);
    let (fields, _) = be_name(&wire[12..], &wire).unwrap();
    let first = &fields[4..];
    assert!(first.starts_with(b"\x05alice\xc0\x10"));
    let (second, _) = be_record(first, &wire, None).unwrap();
    let (third, _) = be_record(second, &wire, None).unwrap();
    let offset = (wire.len() - second.len()) as u16;
    assert!(third.starts_with(&(0xc000 | offset).to_be_bytes()));
    let (_, decoded) = be_packet(&wire, Some((&[root], &provider))).unwrap();
    assert_eq!(decoded.to_bytes().unwrap(), wire);
}

#[test]
fn records_from_different_publishers_verify_independently() {
    let provider = ring::default_provider();
    let (first, first_root) = signer();
    let (second, second_root) = signer();
    let mut packet = packet();
    let mut combined = signed(&mut packet, first);
    let second_at = combined.len();
    packet.answers[0].ttl = 120;
    let second_wire = signed(&mut packet, second);
    combined.extend_from_slice(&second_wire[12..]);
    combined[7] = 2;
    let roots = [first_root, second_root];
    let (_, mut decoded) = be_packet(&combined, Some((&roots, &provider))).unwrap();
    assert_eq!(decoded.answers.len(), 2);
    decoded.answers.reverse();
    let forwarded = decoded.to_bytes().unwrap();
    let (_, verified) = be_packet(&forwarded, Some((&roots, &provider))).unwrap();
    assert_eq!(verified.to_bytes().unwrap(), forwarded);
    let (a, b) = decoded.answers.split_at_mut(1);
    std::mem::swap(&mut a[0].credential, &mut b[0].credential);
    assert!(be_packet(&decoded.to_bytes().unwrap(), Some((&roots, &provider))).is_err());
    let (rest, record) =
        be_record(&combined[12..], &combined, Some((&roots[..1], &provider))).unwrap();
    assert_eq!(record.unwrap().ttl(), 300);
    assert_eq!(rest, &combined[second_at..]);
    assert!(be_record(rest, &combined, Some((&roots[..1], &provider))).is_err());
    let ([], record) = be_record(rest, &combined, Some((&roots[1..], &provider))).unwrap() else {
        panic!("unexpected trailing bytes");
    };
    let record = record.unwrap();
    assert_eq!(record.ttl(), 120);
    assert_eq!(record.credential, packet.answers[0].credential);
    combined[second_at - 1] ^= 1;
    assert!(be_packet(&combined, Some((&roots, &provider))).is_err());
    assert!(be_record(&combined[second_at..], &combined, Some((&roots, &provider))).is_ok());
}

#[test]
fn only_e_records_are_signed_in_all_packet_sections() {
    let provider = ring::default_provider();
    let (signature, root) = signer();
    let mut packet = packet();
    let plain = ResourceRecord::new(
        "alice.dhttp.net",
        Class::IN,
        300,
        RData::A("192.0.2.1".parse().unwrap()),
    );
    packet.answers.push(plain.clone());
    packet.nameservers = packet.answers.clone();
    packet.additional = packet.answers.clone();
    let wire = signed(&mut packet, signature.clone());
    let (_, decoded) = be_packet(&wire, Some((&[root], &provider))).unwrap();
    for section in [&decoded.answers, &decoded.nameservers, &decoded.additional] {
        assert!(section[0].credential.is_some());
        assert!(section[1].credential.is_none());
    }
    assert_eq!(decoded.to_bytes().unwrap(), wire);

    assert!(signature.sign(&plain).is_err());
    let credential = packet.answers[0].credential.take().unwrap();
    assert!(credential.verify(&plain, &[], &provider).is_err());
    let mut only_a = Packet::answer_records(1, vec![plain]);
    let mut wire = only_a.to_bytes().unwrap();
    assert!(be_packet(&wire, Some((&[], &provider))).is_ok());
    let original = wire.clone();
    only_a.answers[0].credential = Some(credential);
    assert_eq!(
        wire.put_packet(&only_a).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(wire, original);
}

#[test]
fn skipping_verification_still_checks_framing_and_der() {
    let (signature, _) = signer();
    let mut wire = signed(&mut packet(), signature);
    let (fields, _) = be_name(&wire[12..], &wire).unwrap();
    let start = wire.len() - fields.len() + 10;
    let (trailer, _) = ddns::io::be_e(&wire[start..]).unwrap();
    let cert = wire.len() - trailer.len() + 2;
    for end in 0..wire.len() {
        assert!(be_packet(&wire[..end], None).is_err(), "truncated at {end}");
    }
    let mut malformed = wire.clone();
    malformed[cert] = 0;
    assert!(be_packet(&malformed, None).is_err());
    let mut empty = wire.clone();
    empty.truncate(empty.len() - 64);
    empty.last_chunk_mut::<2>().unwrap().fill(0);
    let len = (empty.len() - start) as u16;
    empty[start - 2..start].copy_from_slice(&len.to_be_bytes());
    assert!(be_packet(&empty, None).is_err());

    wire.push(42);
    assert_eq!(be_packet(&wire, None).unwrap().0, &[42]);
    let len = (wire.len() - start) as u16;
    wire[start - 2..start].copy_from_slice(&len.to_be_bytes());
    assert!(be_packet(&wire, None).is_err());
}

#[test]
fn issuing_a_credential_requires_a_supported_scheme_and_matching_key() {
    let (signature, _) = signer();
    let owner = signature.owner();
    let packet = packet();
    let record = &packet.answers[0];

    let unsupported = Signer::new(owner.clone(), SignatureScheme::ECDSA_NISTP256_SHA256);
    let error = unsupported.sign(record).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let key = rustls::crypto::ring::sign::any_supported_type(&key.into()).unwrap();
    for certs in [vec![], owner.cert_chain().to_vec()] {
        let owner = ddns::Endpoint::new(owner.name(), certs, key.clone(), owner.ocsp().to_vec());
        let invalid = Signer::new(owner, signature.schema());
        let error = invalid.sign(record).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
