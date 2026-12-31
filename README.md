<p align="center">
  <a href="https://github.com/genmeta/ddns" title="DDns">
    <img src="https://media.dhttp.net/img/ddns/ddns-logo-lockup.svg" width="600" alt="DDns">
  </a>
</p>
<p align="center">
  <a href="https://crates.io/crates/dyns"><img src="https://img.shields.io/crates/v/dyns?label=crates.io" alt="Crates.io"></a>
  <a href="https://docs.rs/dyns"><img src="https://img.shields.io/docsrs/dyns?label=docs.rs" alt="Docs.rs"></a>
  <a href="https://github.com/genmeta/ddns/actions/workflows/publish-crates.yml"><img src="https://img.shields.io/github/actions/workflow/status/genmeta/ddns/publish-crates.yml?label=CI" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
  <a href="https://docs.dhttp.net/en/docs/protocol/ddns"><img src="https://img.shields.io/badge/docs-dhttp.net-ff9900.svg" alt="Documentation"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.100%2B-dea584.svg" alt="Rust"></a>
</p>

**English** | [简体中文](README_CN.md)

## Motivation

Domain names make excellent host identifiers: they are easy to read and allow hosts to be accessed globally.
**Unfortunately, only servers get to have domain names!**

### Why Can't Clients Have Names?

The DNS protocol plays the essential role of resolving domain names to IP addresses, which requires a host to have a routable IP address.
Because a DNS response contains only IP addresses, the host must also control the port on which it listens. In particular, when multiple hosts provide a web service under one domain name, they must all listen on the same port—443.

Clients, by contrast, mostly reside in private networks such as home Wi-Fi and mobile cellular networks. Their IP addresses are routable only within their local networks and cannot be routed across a wide-area network. They remain hidden from the public Internet, which cannot route packets directly to them.
Even when a private host accesses the Internet through NAT, it uses a NATed public IP address. That public IP address always changes, and, more importantly, the private host cannot control the public port mapped by NAPT. Multiple private hosts also cannot share the same public port through NAPT—for example, they cannot all listen on port 443 of the same public IP address.

For these reasons, **even if a private host has a domain name, that name has very limited scope**.
From another perspective, domain names have become exclusive to servers, and the DNS protocol serves only servers. As in the class divisions of early human societies, **servers are the named aristocracy, while clients are nameless commoners**.

## E Records

It is well known that the IP address of a private endpoint is not routable over a wide-area network.
What is less often recognized is that assigning each private endpoint a public endpoint as its authorized intermediary—an “agent”—makes every endpoint globally reachable.

The E record (Endpoint Address Record) follows this approach by assigning a public endpoint to a private endpoint as its intermediary “agent.”
It also includes the port in the network address, so a private endpoint no longer needs to worry about being unable to listen on public port 443. It can listen on any available port, and the peer can use the port in the E record to send datagrams that are ultimately routed to it.
Routing a datagram to the intermediary “agent” is equivalent to routing it to the private endpoint. As long as the datagram identifies the private endpoint as its final destination, the intermediary “agent” only needs to forward it there.

```rust
// Each address in an E record uses this dbasis type.
pub enum EndpointAddr {
    Direct {
        addr: SocketAddr,
    },
    Mediate {
        agent: SocketAddr,
        outer: SocketAddr,
    },
}
```

### Differences from A/AAAA Records

| | A/AAAA records | E records |
| --- | --- | --- |
| Resolution result | IP address | IP + port |
| Private networks | Not applicable | Applicable through `EndpointAddr::Mediate` |
| Multiple records per name | No way to indicate that records belong to the same endpoint | Records grouped by device id |
| Update method | Configured by an administrator | Published and updated autonomously by the endpoint itself |

A/AAAA records remain suitable for cloud hosts, while **E records apply to all endpoints**.
E records provide candidate addresses, and the connection layer still verifies actual reachability. [DQuic](https://github.com/genmeta/dquic) can use these addresses to establish peer-to-peer and multipath connections. E records currently use RRTYPE `266`, which has not yet been assigned by IANA.

> [!TIP]
>
> - **Self-reporting**: An endpoint discovers and publishes its own EndpointAddr values, then immediately announces updates when its network changes. When they are published through DoH (DNS over HTTP), the resolver also validates the legitimacy of the name and the correctness of the record-content signature.
> - **Multiple addresses on one device**: A phone can be connected to both a home Wi-Fi network and a mobile cellular network, each of which may support dual-stack IPv4 and IPv6. It can therefore have multiple EndpointAddr values, associated as a group by device id. This is particularly important for QUIC multipath transport.
> - **Multiple devices under one name**: The same name can identify multiple endpoints. For example, one domain name may correspond to a group of servers, with each independent server distinguished by a different device id.

### Namespace Isolation

To avoid conflicts with conventional DNS domain names, all DHttp names are registered under the `dhttp.net` subdomain.

<p align="center">
  <img src="https://media.dhttp.net/img/dhttp-namespace.jpg" width="720" alt="Namespace">
</p>

For convenience, `.dhttp.net` can be replaced with `~`. For example:

- **home domain**: `.home.dhttp.net`, abbreviated as `.home~`
- **robot domain**: `.robot.dhttp.net`, abbreviated as `.robot~`
- **service domain**: `.svc.dhttp.net`, abbreviated as `.svc~`
- **car domain**: `.car.dhttp.net`, abbreviated as `.car~`

## DNS Resolution

Each package has its own release cycle. All three use `dbasis` 2.0.x
for endpoint identities and addresses.

| Rust library | Cargo package | API |
| --- | --- | --- |
| `ddns` | `dyns` | `E`, `io::Packet`, `Resolve`, `Publish` and address selection |
| `dmns` | `dmns` | `MulticastNameService::with(answer, roots, provider)` resolves and answers local queries |
| `doh3` | `doh3` | `H3NameService::with_server(url)` resolves and publishes signed records. `NameServer::mount` serves them from memory over HTTP/3 |

In a Tokio runtime, create one mDNS service and join each local interface
using its system index and IP address. For HTTP/3, set `DHTTP_BOOTSTRAP_URL`
[before building](examples/README.md) and [initialize dhttp](doh3/examples/support/network.rs)
once. Ordinary HTTPS origins such as `ddns.genmeta.net` use `SystemDns`.

```rust
use ddns::{Publish, Resolve};
use dmns::MulticastNameService;
use doh3::H3NameService;

let servname = "alice.smith.dhttp.net";
let mdns = MulticastNameService::with(|_, _, _| None, roots, provider)?;
mdns.join(ifindex, ip)?;
let lan = mdns.resolve(servname, None, None).await?;

let doh3 = H3NameService::with_server("https://ddns.genmeta.net")?;
let anonymous = doh3.resolve(servname, None, None).await?;
let named = doh3.resolve(servname, family, Some(caller.clone())).await?;
let lease = doh3.publish(addrs, owner.clone()).await?;
doh3.publish(Vec::new(), owner).await?;
```

`Resolve::resolve` returns `io::Result<HashMap<HostId, AddrByIp>>`. Each `HostId`
combines the certificate's primary flag and sequence. `AddrByIp` is a
`HashMap<Option<IpAddr>, AddrResult>` that groups the host's results by local IP.
mDNS uses `Some(ip)` for the receiving interface’s local IP. DoH3 and `SystemDns`
use `None` for unrestricted results.

Each `AddrResult` contains `addresses: Vec<EndpointAddr>` and a cache deadline
for the whole list, `expire_at: Option<Instant>`. `None` means the result is
for this lookup only. `SystemDns` and mDNS always return `None`. DoH3 limits each
record to its signed TTL and the HTTP freshness lifetime, accounting for response
age and transit time. Zero or missing cache lifetimes yield `None`.

A successful H3 lookup with no matching address returns an empty collection.
A timeout returns `TimedOut`. Malformed responses and failed verification of
every signature return `InvalidData`.

`MulticastNameService` shares one IPv4 and one IPv6 socket across all interfaces. The application
calls `join(ifindex, ip)` on link up or address change and `leave(ifindex, ip)`
on removal. An interface can register one IPv4 address and both an IPv6 link-local
address (LLA) and a unique local address (ULA). The two IPv6 addresses share one
multicast membership and can leave independently. A late `leave` for an old IP
leaves its replacement active. On ESP-IDF, multiple IPv4 interfaces require
`CONFIG_LWIP_NETBUF_RECVINFO=y`. IPv6 replies need a source scope ID on lwIP.

Pass `None` for both family and caller to query all joined interfaces.
`resolve` allows 300 ms in total for sending and collecting replies.
Use `query(name, timeout)` to choose a different total duration. A completed
send with no matching replies yields an empty map. Call `quit()` or drop the
service to stop listening.

The callback `answer(name, ifindex, ip)` receives the lowercase application name,
the receiving interface index and its local IP. The index distinguishes identical
link-local addresses on different links.
For example, `alice.smith._dhttp.local` maps to `alice.smith.dhttp.net`.
With both an LLA and a ULA, the service calls the callback once per address and
sends the records in one reply.
Return an E `ResourceRecord` with its final multicast name and optional
credential, or `None` for silence. The receiver verifies signed records against
the supplied roots and provider before accepting their addresses and host IDs.
Unsigned records remain discovery hints.

`H3NameService` and `NameServer` verify E records using the same process-wide roots
as HTTP/3, read from `dquic::RootCerts::certificates()`. By default, `dhttp::init()`
loads the embedded DHTTP root and system roots. To supply a custom trust store,
call `dquic::RootCerts::set(roots)` before initialization.
The [origin](doh3/examples/server.rs) authorizes publisher names and
returns one DNS response containing the original signed E records. The resolver
verifies each `ResourceRecord.credential` and derives the `HostId` from its leaf
certificate. `caller` and `owner` are shared `Arc<ddns::Endpoint>` values.
A primary owner signs one E record with the complete address list. The
application renews the lease or withdraws by signing an E record with an
empty address list. The signer must match the H3 client certificate. When
rotating credentials under the same name, call
`dhttp::ArcH3Endpoint::from(old_owner).dismiss()` before using the new identity.

<p align="center">
  <img src="https://media.dhttp.net/img/ddns/ddns-e-record-en.jpg" width="720" alt="DDns resolves one name to E records and Endpoint Addresses for multiple endpoints">
</p>

`alice.smith~` can correspond to multiple endpoints, such as a phone and a computer, and each endpoint can have a different number of E records.
An `E` record groups `EndpointAddr` values under one primary flag, certificate sequence and optional three-value workload.
The address count uses a QUIC `VarInt`. Counts of 64 or more require the updated format on both ends. The entire RDATA must fit in 65,535 bytes.
Each E record contains one host's complete address list. The resolver keeps the last record with matching addresses for each `(HostId, bound)` pair.
A query for `alice.smith.dhttp.net:1` selects sequence 1 and keeps primary and secondary hosts separate. See the [DDns protocol](https://docs.dhttp.net/en/docs/protocol/ddns) for the `~` naming rules.

## Quick Start

After installing Rust and Git, clone the repository and run the mDNS example:

```bash
git clone https://github.com/genmeta/ddns.git
cd ddns
cargo run -p dmns --example mdns_query -- \
  --ip YOUR_LOCAL_IP \
  --host alice.smith.dhttp.net
```

Replace `YOUR_LOCAL_IP` with a local interface address. The example binds to that interface, queries the specified host, and prints the discovered endpoints.

For other query, publication, and Rust API examples, see [Examples and command reference](examples/README.md).

## Contributing

Bug reports, protocol discussions, documentation improvements, and code contributions are welcome. Before changing the E record format or resolution protocol, please discuss its compatibility implications in [GitHub Issues](https://github.com/genmeta/ddns/issues) first.
