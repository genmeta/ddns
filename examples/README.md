# DDNS examples

Run the examples from the workspace root. Import `ddns::Resolve` for queries and
`ddns::Publish` for publication. The core package is named `dyns`.
Run the [mDNS example](#mdns-query) with `dmns`. Set dhttp's STUN bootstrap
address before building any HTTP/3 example.

```bash
export DHTTP_BOOTSTRAP_URL=https://bootstrap.genmeta.net:20002
```

## [DNS over H3 query](../doh3/examples/query.rs)

```bash
cargo run -p doh3 --example query -- --host sky.lee.dhttp.net
```

The HTTP/3 clients [initialize dhttp](../doh3/examples/support/network.rs)
once. The origin uses the built-in system resolver. `--server-origin` defaults to the
build-time `DHTTP_NAME_SERVICE` or `https://ddns.genmeta.net`. Use an HTTPS URL
outside `dhttp.net` without credentials. The client replaces any path, query
and fragment with the API path and request parameters.

`resolve(servname, None, None)` sends an anonymous GET to `/api/v3/lookup`.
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
`/api/v3/publish` and prints the lease. The application handles renewal.
**Omitting `--addr` withdraws the records** with a signed empty address list and requests a zero lease.

## [DNS over H3 server](../doh3/examples/server.rs)

Use a PEM certificate chain for the ordinary DNS name and its PEM private
key. For this loopback example the client must trust the issuer of the
`localhost` certificate. Pass `--server-origin https://localhost:4433` to
the query and publish examples.

```bash
cargo run -p doh3 --example server -- \
  --host localhost --bind 127.0.0.1:4433 \
  --cert fullchain.pem --key privkey.pem
```

To share a server with other routes, add both handlers to the same router
before calling `serve`. The application owns the socket and listener.

```rust
use dhttp::{AsServer, Router, Scope};

let mut router = Router::default();
doh3::NameServer::default().mount(&mut router)?;
origin.serve(router);
origin.listen(Scope::Loopback).await?;
```

Each publication replaces one host's signed record and grants up to 300 seconds.
The server keeps these leases in memory. Restarting it clears all records.
Queries return the original signatures and TTLs. `Cache-Control` and `Expires`
limit reuse to the earliest expiry in the answer. `Last-Modified` tracks
changes to the requested records and `Date` marks response generation.
The client returns the resulting deadline in `AddrResult::expire_at`.

To exercise both ends with a temporary CA, OpenSSL and loopback UDP, run
`cargo test -p doh3 --test roundtrip -- --ignored`.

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
