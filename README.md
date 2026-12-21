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
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.88%2B-dea584.svg" alt="Rust"></a>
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
// Each address in an E record uses this qbase type.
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

The workspace separates DNS records from the two network services.

| Rust library | Cargo package | API |
| --- | --- | --- |
| `ddns` | `dyns` | `E`, `io::Packet`, `Resolve`, `Publish` and address selection |
| `dmns` | `dmns` | `Mdns::with(ip, query)` resolves and answers local queries |
| `doh3` | `doh3` | `Doh3::with_server(url)` resolves and publishes signed records over HTTP/3 |

In a Tokio runtime, supply a local IP and a map of names to E records for
mDNS. For HTTP/3, [initialize dhttp](doh3/examples/support/network.rs) once
and configure independent DNS resolution for the server.

```rust
use ddns::{Publish, Resolve};
use dmns::Mdns;
use doh3::Doh3;

let servname = "alice.smith.dhttp.net";
let mdns = Mdns::with(ip, move |name| records.get(name).cloned())?;
let lan = mdns.resolve(servname, None, None).await?;

let doh3 = Doh3::with_server("https://ddns.genmeta.net")?;
let anonymous = doh3.resolve(servname, None, None).await?;
let named = doh3.resolve(servname, family, Some(caller.clone())).await?;
let lease = doh3.publish(addrs, owner.clone()).await?;
doh3.publish(Vec::new(), owner).await?;
```

`Resolve::resolve` returns `io::Result<HashMap<HostId, AddrResult>>`. Each `HostId`
combines the certificate's primary flag and sequence. Each `AddrResult` dereferences
to its `addresses` field, a `SmallVec<[EndpointAddr; 4]>` with the ports from the records.
For mDNS, `bound` is `Some(ip)` with the local interface IP passed to `Mdns::with`.
For DoH3, `bound` is `None`.
A successful H3 lookup with no matching address returns an empty collection.
A timeout returns `TimedOut`. Malformed responses and failed verification of
every signature return `InvalidData`.

`Mdns` requires `None` for both family and caller. It uses the bound IP's family
and maps `alice.smith._dhttp.local` to `alice.smith.dhttp.net` before calling the
application. A callback can return a current record or `None` to stay silent.
Set the primary flag and certificate sequence on each record. The resolver
collects replies from multiple hosts during the same 300 ms query window.
For queries only, pass `|_| None`. Drop the instance to stop listening.

`Doh3` stores only the HTTPS origin. dhttp handles encryption and connection
reuse. The origin authorizes publisher names. The resolver derives each `HostId`
from the leaf certificate used to verify the signature in `doh3::wire::MultiResponse`. `caller` and `owner`
are shared `Arc<ddns::Endpoint>` values. A primary owner signs a complete
snapshot on each publication. The application renews the lease or explicitly
withdraws with an empty list. When a certificate changes under the same name,
dhttp 0.8 may reuse a connection authenticated with the previous certificate.

<p align="center">
  <img src="https://media.dhttp.net/img/ddns/ddns-e-record-en.jpg" width="720" alt="DDns resolves one name to E records and Endpoint Addresses for multiple endpoints">
</p>

`alice.smith~` can correspond to multiple endpoints, such as a phone and a computer, and each endpoint can have a different number of E records.
An `E` record groups `EndpointAddr` values under one primary flag, certificate sequence and optional three-value workload.
The address count uses a QUIC `VarInt`. Counts of 64 or more require the updated format on both ends. The entire RDATA must fit in 65,535 bytes.
Each E record contains one host's complete address list. If a `HostId` appears more than once, the resolver uses the last record with matching addresses.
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
