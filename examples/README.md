# DDNS examples

Run the examples from the workspace root. Import `ddns::Resolve` for queries and
`ddns::Publish` for publication. The core package is named `dyns`.
Run the [mDNS example](#mdns-query) with `dmns`. The HTTP/3 examples depend on
the pending `doh3` migration.

## [DNS over H3 query](../doh3/examples/query.rs)

```bash
cargo run -p doh3 --example query -- --host sky.lee.dhttp.net
```

Both HTTP/3 examples [initialize dhttp](../doh3/examples/support/network.rs)
and register system DNS for the origin. `--server-origin` defaults to the
build-time `DHTTP_NAME_SERVICE` or `https://ddns.genmeta.net`. The origin must
be an HTTPS URL outside `dhttp.net` with no credentials, path, query or fragment.

`resolve(servname, None, None)` sends an anonymous GET to `/api/v2/lookup`.
The server returns one DNS packet containing individually signed E records.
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
`~/.dhttp/<profile>/ssl`. It signs one E resource record, sends the DNS packet to
`/api/v2/publish` and prints the lease. The application handles renewal.
**Omitting `--addr` withdraws the records** with a signed empty address list and requests a zero lease.

## [mDNS query](../dmns/examples/mdns_query.rs)

```bash
cargo run -p dmns --example mdns_query -- \
  --ip 192.168.5.156 \
  --host sky.lee.dhttp.net
```

The example looks up the unique interface for `--ip` once and joins that
address family. The application manages later interface changes with
`join(ifindex, ip)` and `leave(ifindex, ip)`. The service suffix defaults to
`._dhttp.local`. Include the leading dot when setting `DHTTP_MDNS_SERVICE_DOMAIN`
at build time.

The callback receives the lowercase application name, receiving interface index
and local IP. This example uses a prebuilt E `ResourceRecord` named `record` for
a primary endpoint with certificate sequence 7 listening at `local_addr`.

```rust
use std::time::Duration;
use ddns::HostId;
use dmns::MulticastNameService;

let mdns = MulticastNameService::with(
    move |name, index, ip| {
        (name == "alice.smith.dhttp.net" && index == ifindex && ip == local_addr.ip())
            .then(|| record.clone())
    },
    roots,
    provider,
)?;
mdns.join(ifindex, local_addr.ip())?;
let hosts = mdns.query("alice.smith.dhttp.net:7", Duration::from_millis(500)).await?;
let primary = hosts
    .get(&HostId::new(true, 7u8.into()))
    .and_then(|bindings| bindings.get(&Some(local_addr.ip())));
mdns.leave(ifindex, local_addr.ip())?;
mdns.quit();
```
