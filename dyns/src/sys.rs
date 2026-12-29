use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use dbasis::net::AddrFamily;
#[cfg(not(windows))]
use libc::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCK_DGRAM, addrinfo as AddrInfo, freeaddrinfo, getaddrinfo,
    sockaddr_in as SockAddrIn, sockaddr_in6 as SockAddrIn6,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{
    ADDRINFOA as AddrInfo, AF_INET, AF_INET6, AF_UNSPEC, SOCK_DGRAM, SOCKADDR_IN as SockAddrIn,
    SOCKADDR_IN6 as SockAddrIn6, WSAStartup, freeaddrinfo, getaddrinfo,
};

use crate::{
    AddrByIp, AddrResult, Endpoint, EndpointAddr, Family, HostId, Resolve, util::DHTTP_SUFFIX,
};

/// Resolve `host`, `host:port` or `[IPv6]:port` through the system resolver.
/// The port defaults to 443. Bare IPv6 addresses never include a port.
/// All addresses share the synthetic primary host ID with sequence zero.
/// The caller identity is unused. DHTTP names require a DHTTP resolver.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDns;

impl Resolve for SystemDns {
    async fn resolve(
        &self,
        servname: &str,
        family: Option<Family>,
        _caller: Option<Arc<Endpoint>>,
    ) -> io::Result<HashMap<HostId, AddrByIp>> {
        let (host, port) = split_by_colon(servname)?;
        let addresses = if let Ok(ip) = host.parse::<IpAddr>() {
            if family.is_some_and(|family| family != ip.family()) {
                return Ok(HashMap::new());
            }
            vec![EndpointAddr::direct(SocketAddr::new(ip, port))]
        } else {
            let host = host.to_owned();
            tokio::task::spawn_blocking(move || lookup(&host, port, family))
                .await
                .map_err(io::Error::other)??
        };
        if addresses.is_empty() {
            return Ok(HashMap::new());
        }
        let result = AddrResult {
            addresses,
            expire_at: None,
        };
        Ok(HashMap::from([(
            HostId::new(true, 0u8.into()),
            AddrByIp::from([(None, result)]),
        )]))
    }
}

pub fn split_by_colon(name: &str) -> io::Result<(&str, u16)> {
    let (host, port) = match name.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') || host.ends_with(']') => (host, port),
        _ => (name, "443"),
    };
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    // Reject DHTTP sequences before interpreting the suffix as a u16 port.
    let domain = host.trim_end_matches('.').to_ascii_lowercase();
    if domain == "dhttp.net" || domain.ends_with(DHTTP_SUFFIX) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DHTTP names require a DHTTP resolver",
        ));
    }
    let port = port.trim_ascii_start();
    if host.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let port = port.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
    Ok((host, port))
}

#[cfg(windows)]
fn init_winsock() -> io::Result<()> {
    use std::{mem::MaybeUninit, sync::OnceLock};

    // Keep one Winsock 2.2 reference for the lifetime of the process.
    static STARTUP: OnceLock<i32> = OnceLock::new();
    let error = *STARTUP.get_or_init(|| {
        let mut data = MaybeUninit::uninit();
        // SAFETY: WSAStartup initializes the supplied WSADATA storage.
        unsafe { WSAStartup(0x0202, data.as_mut_ptr()) }
    });
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    Ok(())
}

fn lookup(host: &str, port: u16, family: Option<Family>) -> io::Result<Vec<EndpointAddr>> {
    use std::{
        ffi::CString,
        net::{Ipv4Addr, SocketAddrV6},
        ptr,
    };

    let host = CString::new(host)?;
    #[cfg(windows)]
    init_winsock()?;
    let mut addresses = Vec::new();
    // Pass the family to the resolver so a single-family query needn't wait for both.
    // SAFETY: The hints are zero-initialized and the host lives through getaddrinfo.
    // Each ai_family identifies the sockaddr layout, valid until freeaddrinfo.
    unsafe {
        let mut hints: AddrInfo = std::mem::zeroed();
        let family = match family {
            None => AF_UNSPEC,
            Some(Family::V4) => AF_INET,
            Some(Family::V6) => AF_INET6,
        };
        #[cfg(windows)]
        let family = i32::from(family);
        hints.ai_family = family;
        hints.ai_socktype = SOCK_DGRAM;
        let mut head = ptr::null_mut();
        let error = getaddrinfo(host.as_ptr().cast(), ptr::null(), &hints, &mut head);
        if error != 0 {
            #[cfg(windows)]
            return Err(io::Error::from_raw_os_error(error));
            #[cfg(target_os = "espidf")]
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("getaddrinfo failed ({error})"),
            ));
            #[cfg(not(any(windows, target_os = "espidf")))]
            {
                if error == libc::EAI_SYSTEM {
                    return Err(io::Error::last_os_error());
                }
                let detail = std::ffi::CStr::from_ptr(libc::gai_strerror(error)).to_string_lossy();
                return Err(io::Error::other(format!(
                    "failed to lookup address information: {detail}"
                )));
            }
        }
        let mut cursor = head;
        while let Some(record) = cursor.as_ref() {
            cursor = record.ai_next;
            let family = record.ai_family;
            #[cfg(windows)]
            let family = family as u16;
            let addr = match family {
                AF_INET => {
                    let addr = &*record.ai_addr.cast::<SockAddrIn>();
                    #[cfg(not(windows))]
                    let ip = addr.sin_addr.s_addr;
                    #[cfg(windows)]
                    let ip = addr.sin_addr.S_un.S_addr;
                    SocketAddr::new(Ipv4Addr::from(ip.to_ne_bytes()).into(), port)
                }
                AF_INET6 => {
                    let addr = &*record.ai_addr.cast::<SockAddrIn6>();
                    #[cfg(not(windows))]
                    let (ip, scope) = (addr.sin6_addr.s6_addr, addr.sin6_scope_id);
                    #[cfg(windows)]
                    let (ip, scope) = (addr.sin6_addr.u.Byte, addr.Anonymous.sin6_scope_id);
                    SocketAddrV6::new(ip.into(), port, addr.sin6_flowinfo, scope).into()
                }
                _ => continue,
            };
            let addr = EndpointAddr::direct(addr);
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        }
        freeaddrinfo(head);
    }
    Ok(addresses)
}
