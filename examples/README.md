# DDNS examples

Run the examples from the workspace root. Import `ddns::Resolve` for queries and
`ddns::Publish` for publication. The core package is named `dyns`.

## [DNS over H3 query](../doh3/examples/query.rs)

```bash
cargo run -p doh3 --example query -- --host sky.lee.dhttp.net
```

Both HTTP/3 examples [initialize dhttp](../doh3/examples/support/network.rs)
and register system DNS for the origin. `--server-origin` defaults to the
build-time `DHTTP_NAME_SERVICE` or `https://ddns.genmeta.net`. The origin must
be an HTTPS URL outside `dhttp.net` with no credentials, path, query or fragment.

`resolve(servname, None, None)` sends an anonymous GET to `/api/v2/lookup`.
Pass `Some(caller.clone())` for a named request. Use a name such as
`alice.smith.dhttp.net:7` for an exact certificate sequence.
Both query examples print the primary flag, certificate sequence and address
for each result. A shared address can appear under more than one host.

## [DNS over H3 publish](../doh3/examples/publish.rs)

```bash
cargo run -p doh3 --example publish -- \
  --identity alice.smith.dhttp.net \
  --addr 192.0.2.10:4433,192.0.2.11:4433
```

The example loads the named endpoint from `$DHTTP_HOME/<profile>/ssl` or
`~/.dhttp/<profile>/ssl`. It signs a complete snapshot, sends it to
`/api/v2/publish` and prints the lease. The application handles renewal.
**Omitting `--addr` withdraws the records** and requests a zero lease.

## [mDNS query](../dmns/examples/mdns_query.rs)

```bash
cargo run -p dmns --example mdns_query -- \
  --ip 192.168.5.156 \
  --host sky.lee.dhttp.net
```

Use a local IP. The address family follows that IP. For IPv6 the address must
identify one local interface. The service domain defaults to `_dhttp.local`
and can be set at build time with `DHTTP_MDNS_SERVICE_DOMAIN`.

To answer queries, supply a fast callback that looks up a lowercase application
name in your own state. Return `None` to stay silent. For a primary endpoint
listening on `local_addr` with certificate sequence 7, use the following code.

```rust
use ddns::{E, EndpointAddr, HostId, Resolve};
use dmns::Mdns;

let record = E::new(true, 7u8.into(), None, [EndpointAddr::direct(local_addr)]);
let mdns = Mdns::with(local_addr.ip(), move |name| {
    (name == "alice.smith.dhttp.net").then(|| record.clone())
})?;
let hosts = mdns.resolve("alice.smith.dhttp.net:7", None, None).await?;
let primary = hosts.get(&HostId::new(true, 7u8.into()));
```
