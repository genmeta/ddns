<p align="center">
  <a href="https://github.com/genmeta/ddns" title="DDns">
    <img src="https://media.dhttp.net/img/ddns/ddns-logo-lockup.svg" width="600" alt="DDns">
  </a>
</p>
<p align="center">
  <a href="https://crates.io/crates/dyns"><img src="https://img.shields.io/crates/v/dyns?label=crates.io" alt="Crates.io"></a>
  <a href="https://www.apache.org/licenses/LICENSE-2.0"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License"></a>
  <a href="https://docs.dhttp.net/zh/docs/protocol/ddns"><img src="https://img.shields.io/badge/docs-dhttp.net-ff9900.svg" alt="Documentation"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.100%2B-dea584.svg" alt="Rust"></a>
</p>

[English](README.md) | **简体中文**

## 动机

域名是非常好的主机标识，不仅易读，而且可在全球范内接受访问。
**遗憾的是，只有服务端才配拥有域名！**

### 为什么客户端不能拥有？

DNS 协议起着解析域名到 IP 地址的重要作用，这就要求主机得有路由可达的 IP 地址；
又因为 DNS 的解析结果仅包含 IP 地址，这又要求主机要能自己控制监听的端口，尤其是 Web 服务多台主机共用一个域名时，它们必须全部都得监听相同的 443 端口。

反观客户端，大多位于 Wi-Fi 家庭网络、移动网络等私网中，只有自己所在的局域网内路由可达的 IP 地址，
该地址完全不具备广域网路由可达的能力，隐藏在公网中，公网的数据包也没法主动路由到此。
即便进一步来讲，私网主机访问因特网，总是会有一个经 NAT 转换的公网 IP 地址，
一来该公网 IP 地址经常变化；二来，私网主机更大的麻烦是无法妥善控制 NAPT 映射的公网端口，
多个私网主机想经 NAPT 映射到公网 IP 下的相同端口（比如，都想监听公网 IP 下的 443 端口）更不可能。

以上这些原因，导致**私网主机即便有域名，作用范围也十分有限**。
从另一角度看，域名成了服务端的专属，DNS 协议也只服务于服务端，
一如早期人类社会阶级的存在，**服务端是有名有姓的贵族，客户端则成了籍籍无名之辈**。

## E 记录

众所周知，私网端点的 IP 地址在广域网上路由不可达；
但少有人想到，只要给每个私网端点配一个公网端点作为其授权中介“代理”，
就能让任何一个端点都拥有了全球路由可达的能力。

E 记录（Endpoint Address 记录）就是采用这个思路，为私网端点配备公网端点作为中介“代理“；
再加上网络地址的端口信息，让私网端点不用为在公网上监听不到 443 端口而发愁，
随机监听任意端口，对端都能通过 E 记录里的端口发送数据报文最终路由到此。 
数据报文路由给中介“代理“，就如同路由给私网端点，
只要数据报文写明最终目标地址是私网端点，中介“代理“只需简单地转发给目标地址即可。

```rust
// E 记录中的每个地址都使用这个 dbasis 类型。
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

### 与 A/AAAA 记录的区别

| | A/AAAA 记录 | E 记录 |
| --- | --- | --- |
| 解析结果 | IP 地址 | IP + 端口 |
| 私有网络 | 不适用 | 适用，通过 `EndpointAddr::Mediate` |
| 单机多地址 | 无关联 | 可关联 |
| 更新方式 | 由管理员配置 | 由端点自主发布和更新 |

A/AAAA 记录仍适用于云主机，**E 记录则普适于所有端点**。
E 记录提供候选地址，实际可达性仍由连接层验证；[DQuic](https://github.com/genmeta/dquic) 可使用这些地址建立点到点和多路径连接。E 记录当前使用尚未由 IANA 分配的 RRTYPE `266`。

> [!TIP]
>
> - **自主上报**：端点自行探测并发布自己的 EndpointAddr，网络变化时立刻通告更新。通过 DoH(DNS over HTTP) 发布时，解析服务还会校验名字合法性和记录内容签名正确性。
> - **单机多地址**：一台手机可以同时拥有 Wi-Fi 家庭网络和移动蜂窝网络，每个网络又都支持 IPv4、IPv6 双栈，因此它可以拥有多条 EndpointAddr，按设备编号关联为一组。这对多路径传输的 QUIC 协议而言十分重要。
> - **一名多设备**: 同一个名字下也可以有多个端点，比如一个域名对应一组服务器，每台独立的服务器通过不同编号来区分。


### 名字空间上的隔离性

为了避免与传统 DNS 域名冲突，DHttp 名字都注册在 `dhttp.net` 子域下，

<p align="center">
  <img src="https://media.dhttp.net/img/dhttp-namespace.jpg" width="720" alt="名字空间">
</p>

为了简便，`.dhttp.net` 可以用 `~` 替代，比如：

- **home 域**：`.home.dhttp.net`，简写 `.home~`
- **robot 域**：`.robot.dhttp.net`，简写 `.robot~`
- **service 域**：`.svc.dhttp.net`，简写 `.svc~`
- **car 域**：`.car.dhttp.net`，简写 `.car~`

> 传统的 DNS 域名不会以现实生活中的姓氏结尾，因为姓氏多、维护成本高昂，一个姓氏就要一个机构，不够灵活。
> 但在 DDns 中，姓氏可以出现在名字尾域，更贴近现实。


## DNS 解析

三个包独立发版，共用 `dbasis` 2.0.x 的端点与地址类型。

| Rust 库 | Cargo 包 | 对外能力 |
| --- | --- | --- |
| `ddns` | `dyns` | `E`、`io::Packet`、`Resolve`、`Publish` 和地址筛选 |
| `dmns` | `dmns` | `MulticastNameService::with(answer, roots, provider)` 负责局域网查询与应答 |
| `doh3` | `doh3` | `H3NameService::with_server(url)` 通过 HTTP/3 查询和发布签名记录，`NameServer::mount` 挂载内存服务端 |

在 Tokio 运行时中创建一个 mDNS 实例，传入查询记录的闭包，再按系统网卡索引和本地 IP 加入组播。
使用 HTTP/3 时，[构建前设置](examples/README.md) `DHTTP_BOOTSTRAP_URL`，应用启动时[初始化 dhttp](doh3/examples/support/network.rs) 一次。
普通 HTTPS 服务域名（如 `ddns.genmeta.net`）由 `SystemDns` 解析。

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

`Resolve::resolve` 返回 `io::Result<HashMap<HostId, AddrByIp>>`。主证书标记和证书序号共同组成 `HostId`。
`AddrByIp` 是 `HashMap<Option<IpAddr>, AddrResult>`，按本地 IP 对该主机的解析结果分组。
mDNS 使用 `Some(ip)` 作为键，`ip` 是收到应答的网卡在该地址族下登记的本地 IP。DoH3 和 `SystemDns` 使用 `None`，表示不限制本地出口。

每个 `AddrResult` 包含地址列表 `addresses: Vec<EndpointAddr>` 和整组地址的过期时间 `expire_at: Option<Instant>`。
`expire_at` 为 `None` 表示结果仅供本次查询使用，不应缓存。`SystemDns` 和 mDNS 始终返回 `None`。
DoH3 取签名 TTL 和 HTTP 缓存期限的较小值，再扣除响应年龄和传输耗时。时长为零或缺少可靠缓存期限时返回 `None`。

H3 查询成功但无匹配项时返回空集合，超时返回 `TimedOut`，
报文损坏或全部签名验证失败返回 `InvalidData`。

`MulticastNameService` 的所有网卡共享一个 IPv4 和一个 IPv6 套接字。应用在网卡上线或地址变化时调用
`join(ifindex, ip)`，地址移除时调用 `leave(ifindex, ip)`。每张网卡可登记一个 IPv4 地址，
还可同时登记一个 IPv6 链路本地地址（LLA）和一个唯一本地地址（ULA）。这两个 IPv6 地址
共用一次组播入组，可独立移除。迟到的旧 IP 退出事件不影响新地址。ESP-IDF 使用多张 IPv4 网卡须启用
`CONFIG_LWIP_NETBUF_RECVINFO=y`。lwIP 上的 IPv6 应答需要源地址带有作用域索引。

`resolve` 的 `family` 与 `caller` 都必须传 `None`，发送与收集共用 300 毫秒。
`query(name, timeout)` 可指定总时长。成功发送后没有匹配应答就返回空表。
调用 `quit()` 或释放实例即可停止监听。

收到 `alice.smith._dhttp.local` 时，应答闭包 `answer(name, ifindex, ip)` 依次接收
`alice.smith.dhttp.net`、入接口索引和本地 IP。接口索引可区分不同链路上相同的 LLA。
LLA 和 ULA 共存时，服务为每个地址调用一次闭包，将返回的记录合并到一个应答包中。
返回包含最终组播名称及可选签名的 E 记录 `ResourceRecord`，或返回 `None` 保持静默。
接收端用传入的根证书和 provider 验证签名与身份后再提取地址。无签名记录仍可用于发现。

`H3NameService` 和 `NameServer` 通过 `dquic::RootCerts::certificates()` 读取与 HTTP/3 共用的全局根证书来验证 E 记录。
`dhttp::init()` 默认加载内置的 DHTTP 根证书和系统根证书。如需自定义信任范围，在初始化前调用 `dquic::RootCerts::set(roots)`。
[服务端](doh3/examples/server.rs)校验发布者对域名的权限，将各发布者签好的 E 记录合并到一份 DNS 应答中。
查询端逐条验证 `ResourceRecord.credential`，并从各自的叶证书提取 `HostId`。
`caller` 和 `owner` 均为 `Arc<ddns::Endpoint>`。持有主证书的 `owner` 将完整地址列表签成一条 E 记录。
应用根据返回的租期续租，传入空列表时签发一条地址数为零的 E 记录以撤回发布。
上报的签名证书须与 H3 客户端证书一致。同名换证时，先调用 `dhttp::ArcH3Endpoint::from(old_owner).dismiss()` 注销旧身份。

<p align="center">
  <img src="https://media.dhttp.net/img/ddns/ddns-e-record.jpg" width="720" alt="DDns 将一个名字解析为多个端点各自的 E 记录与 Endpoint Address">
</p>

`alice.smith~` 可对应手机、电脑等多个端点，每个端点也可拥有数量不同的 E 记录。
每条 `E` 记录中的多个 `EndpointAddr` 共用主证书标记、证书序号和可选的三项负载。
地址数量使用 QUIC `VarInt` 编码。达到 64 个地址时，收发双方都需要支持新格式。整条记录的 RDATA 最多为 65,535 字节。
一条 E 记录包含一个主机的完整地址列表。解析器为每个 `(HostId, bound)` 组合分别保留最后一条有匹配地址的记录。
查询 `alice.smith.dhttp.net:1` 时只选序号 1，主、副证书仍对应不同的主机。`~` 的命名规则参阅 [DDns 协议文档](https://docs.dhttp.net/zh/docs/protocol/ddns)。

## 快速开始

安装 Rust 和 Git 后，克隆仓库并运行 mDNS 示例：

```bash
git clone https://github.com/genmeta/ddns.git
cd ddns
cargo run -p dmns --example mdns_query -- \
  --ip YOUR_LOCAL_IP \
  --host alice.smith.dhttp.net
```

将 `YOUR_LOCAL_IP` 替换为本机的网卡地址。该示例会绑定该接口，查询指定主机，并打印发现的端点地址。

其他查询、发布和 Rust API 示例参阅 [示例与命令说明](examples/README.md)。

## 参与贡献

欢迎提交 Bug 报告、协议讨论、文档改进和代码贡献。涉及 E 记录格式或解析协议的变更，请先通过 [GitHub Issues](https://github.com/genmeta/ddns/issues) 讨论兼容性影响。
