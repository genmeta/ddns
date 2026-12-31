# Changelog

## doh3 0.1.0 - Unreleased

### Added

- `H3NameService` resolves, publishes and withdraws signed E records over HTTP/3.
  Set `DHTTP_BOOTSTRAP_URL` before building with `dhttp` 0.9.
- `NameServer::mount` serves records from memory and limits HTTP cache lifetimes
  to the earliest lease expiry in each answer.

## dyns 0.12.0 - 2026-12-30

### Changed

- The `ddns` library now re-exports types from `dbasis` 2.0.x and requires
  Rust 1.100 or later.

### Added

- `DhttpNameExt::full_name` and `short_name` validate and normalize bare names,
  shorthand and full DHTTP names to forms such as `alice.dhttp.net` and `alice~`.

## dmns 0.3.0 - 2026-12-30

### Changed

- Use `dyns` 0.12.0 and `dbasis` 2.0.x. The minimum Rust version is 1.100.
- The callback passed to `MulticastNameService::with` now takes
  `(name, ifindex, ip)`. Use the interface index to distinguish identical
  link-local addresses on different interfaces.
- An interface's IPv6 link-local and unique-local addresses share one multicast
  membership. A single reply can include E records for both addresses.
  Direct link-local results carry the receiving interface's scope ID.

## dyns 0.11.0 - 2026-12-29

### Changed

- `Resolve::resolve` now returns `io::Result<HashMap<HostId, AddrByIp>>`.
  Each local IP maps to an `AddrResult` with `addresses: Vec<EndpointAddr>`
  and `expire_at: Option<Instant>`. A deadline of `None` means use the list
  once. This replaces the `Addresses` alias and the old `AddrResult` map.
- Replace `E::into_addresses(family)` with `E::filter(family)`. Matching
  addresses retain their original order and duplicates.
- For DHTTP names, `SystemDns` changed its error kind from `NotFound` to
  `Unsupported`.
- `DhttpNameExt::split_by_colon` recognizes suffixes on bracketed IPv6
  addresses and leaves bare IPv6 addresses intact.

## dmns 0.2.0 - 2026-12-29

### Changed

- Use `MulticastNameService::with(answer, roots, provider)`. The callback
  returns a complete E `ResourceRecord` with its multicast name and optional
  credential, or `None` to stay silent.
- Signed replies must pass verification against the supplied roots, application
  name and host identity. Unsigned replies remain valid discovery hints.
- `query` and `resolve` use `AddrByIp` from `dyns` 0.11.0. Read addresses from
  `hosts[&id][&Some(ip)].addresses`. Multicast results always have
  `expire_at: None`.
- Sending and collecting replies share one deadline (300 ms for `resolve`).
  If sending times out, the query returns any replies already collected or
  `ErrorKind::TimedOut` if none arrived.

## dyns 0.10.0 - 2026-12-28

### Changed

- `dyns` uses `dbasis` 1.0.0 for endpoint identities, addresses and variable-length
  integers. The `ddns` library still exports `Endpoint`,
  `EndpointAddr`, `Family` and `VarInt`.
- `Endpoint::new` accepts a loaded signing key and returns `Arc<Endpoint>`.
- Pass a `&CryptoProvider` as the last argument to `Credential::verify`.
  Use `Some((roots, provider))` with `be_packet` and `be_record` to verify E
  records, or `None` to decode without verification.

## dmns 0.1.0 - 2026-12-28

### Added

- Dual-stack multicast discovery using `dyns` 0.10.0 and `dbasis` 1.0.0.
  Call `join(ifindex, ip)` to add or refresh a local address.

## [0.9.0] - 2026-12-10

### Changed

- Use the scoped resolver and binding lifecycle with DHTTP 0.8.0.
- Route named H3 publication authorization through the DDNS origin.
- Resolve DHTTP, qdns 0.9.1 and qtls 0.2.1 from crates.io.

## [0.8.0] - 2026-10-12

### Changed

- Adapt resolvers and publishers to the current QUIC identity and discovery APIs.
- Maintain mDNS interface resources and report H3 lookup responses and failures.
- Use published dhttp 0.7.0, dhttp-home 0.6.0 and QUIC dependencies.

- Keep the reqwest HTTP client on standard rustls while QUIC uses qrustls.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `dyns` | 0.7.2 | 0.8.0 |


## [0.7.2] - 2026-08-19

### Changed

- Align the production DHTTP bootstrap constants shared by resolver and
  publisher integrations.

### Dependencies

- Release manifests continue to target `dquic` v0.7.1 and `h3x` v0.6.1.

## [0.7.1] - 2026-08-11

### Fixed

- Share mDNS binding lifecycles across resolver users and constrain multicast
  queries to the requested service and address family.
- Preserve service and address-family lookup semantics through HTTP and H3
  resolvers.

### Dependencies

- Release manifests target `dquic` v0.7.1 and `h3x` v0.6.1.
