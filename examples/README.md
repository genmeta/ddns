# dyns examples

Run these commands from the `ddns/` repository. The package is named `dyns` and
keeps the Rust library name `ddns`.

## DNS-over-H3 query

```bash
cargo run --example query -- \
  --host sky.lee.dhttp.net
```

`--server-origin` defaults to the build-time `DHTTP_NAME_SERVICE`
(`https://ddns.genmeta.net`). The example registers System DNS for bootstrap
and calls `dhttp::init().await`. The resolver sends `GET /api/v2/lookup` through
an anonymous DHTTP endpoint, verifies signed records against the DHTTP root CA,
and prints the decoded endpoints.

Applications can register `Arc<H3Resolver>` built with `H3Resolver::new(origin)`
using `qdns::NameService::add`. Register `qdns::SystemDNS` to resolve the DNS server
hostname. Use `--host alice.smith.dhttp.net:1` for an exact certificate sequence,
or call `H3Resolver::lookup_candidates` with an `EndpointLookup` to select groups in Rust.

## DNS-over-H3 publish

```bash
cargo run --example publish -- \
  --identity alice.smith.dhttp.net \
  --addr 192.0.2.10:4433,192.0.2.11:4433
```

The example constructs a `DdnsPublisher` from the named DHTTP endpoint, using
its identity name as the publication target. It posts a signed DNS packet to
`/api/v2/publish` and prints the lease granted by the server. Omit `--addr` to
withdraw the records and receive a zero lease.

In Rust, pass endpoints to `DdnsPublisher::publish` after initializing DHTTP.
The publisher reads the endpoint's current identity credentials at each call,
which also picks up OCSP staple replacements.
Use `DdnsPublisher::maintain` with a watch receiver to publish address changes
and renew leases automatically.

## mDNS query

```bash
cargo run --example mdns_query -- \
  --ip 192.168.5.156 \
  --device en0 \
  --host sky.lee.dhttp.net
```

Use an address and interface present on the local machine. The service name
defaults to `DHTTP_MDNS_SERVICE_DOMAIN`.


In Rust, create a `Mdns` and call `upsert` or `sync_bindings` with one or more
`MdnsBinding` values. For a scoped publication, pass a binding, a
`qtls::LocalAuthority`, and its LAN endpoints to `publish_on`. The global
`publish` method accepts the authority and endpoints. Use `remove_name` to
withdraw all publications for that name.
