use std::{net::IpAddr, sync::Arc};

use ddns::{
    E, Endpoint, EndpointAddr,
    io::{Class, RData, ResourceRecord},
};
use dmns::MulticastNameExt;
use rcgen::ExtendedKeyUsagePurpose;

pub(crate) fn index(ip: IpAddr) -> u32 {
    netwatcher::list_interfaces()
        .unwrap()
        .into_values()
        .find(|interface| interface.ips.iter().any(|entry| entry.ip == ip))
        .unwrap()
        .index
}

pub(crate) fn owner(name: &str, ski: &str, usages: Vec<ExtendedKeyUsagePurpose>) -> Arc<Endpoint> {
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.extended_key_usages = usages;
    let mut extension = vec![0x04, ski.len() as u8];
    extension.extend_from_slice(ski.as_bytes());
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 14],
            extension,
        ));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let key = rustls::crypto::ring::sign::any_supported_type(&key.into()).unwrap();
    Endpoint::new(name, vec![cert.der().clone()], key, b"test-ocsp".to_vec())
}

pub(crate) fn answer(endpoint: &Endpoint, addr: EndpointAddr) -> ResourceRecord {
    let usage = endpoint.usage();
    let record = E::new(
        usage.client_auth && usage.server_auth,
        endpoint.sequence(),
        None,
        [addr],
    );
    ResourceRecord::new(
        endpoint.name().local_name(),
        Class::IN,
        300,
        RData::E(record),
    )
}
