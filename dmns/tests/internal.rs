mod support;

// Compile private query and socket code alongside their tests.
#[allow(
    dead_code,
    reason = "The live socket paths are covered by tests/mdns.rs"
)]
mod unit {
    use dmns::{DHTTP_MDNS_SERVICE_DOMAIN, MdnsBindError, MulticastNameExt};

    mod name;
    mod service;
    mod socket;
}
