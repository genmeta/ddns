use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    sync::Mutex,
};

use dbasis::Family;
use ddns::io::{Packet, be_packet};
use socket2::{Domain, Socket, Type};
use tokio::{io::Interest, net::UdpSocket};

#[cfg(target_os = "espidf")]
#[path = "socket/espidf.rs"]
mod sys;
#[cfg(all(unix, not(target_os = "espidf")))]
#[path = "socket/unix.rs"]
mod sys;
#[cfg(windows)]
#[path = "socket/windows.rs"]
mod sys;

const PORT: u16 = 5353;
const MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MULTICAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
pub(super) const MAX_PACKET_LEN: usize = 9000;

// One multicast membership per interface, even when both IPv6 bindings answer.
#[derive(Clone, Copy)]
pub(super) enum Membership {
    Single(IpAddr),
    Double6 { lla: Ipv6Addr, ula: Ipv6Addr },
}

impl Membership {
    pub(super) fn source(&self) -> IpAddr {
        match *self {
            Self::Single(ip) => ip,
            Self::Double6 { lla, .. } => lla.into(),
        }
    }

    fn pair_with(self, ip: IpAddr) -> Option<Self> {
        let IpAddr::V6(next) = ip else { return None };
        match self {
            Self::Single(IpAddr::V6(lla)) | Self::Double6 { lla, .. }
                if lla.is_unicast_link_local() && next.is_unique_local() =>
            {
                Some(Self::Double6 { lla, ula: next })
            }
            Self::Single(IpAddr::V6(ula)) | Self::Double6 { ula, .. }
                if ula.is_unique_local() && next.is_unicast_link_local() =>
            {
                Some(Self::Double6 { lla: next, ula })
            }
            _ => None,
        }
    }
}

pub(super) struct MdnsSocket {
    udp: UdpSocket,
    joined: Mutex<HashMap<u32, Membership>>,
    #[cfg(windows)]
    recv_msg: sys::RecvMsg,
}

impl MdnsSocket {
    pub(super) fn bind(family: Family) -> io::Result<Self> {
        let bind = match family {
            Family::V4 => SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT)),
            Family::V6 => SocketAddr::from((Ipv6Addr::UNSPECIFIED, PORT)),
        };
        let socket = Socket::new(Domain::for_address(bind), Type::DGRAM, None)?;
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        #[cfg(not(any(windows, target_os = "espidf")))]
        socket.set_reuse_port(true)?;
        match family {
            Family::V4 => {
                #[cfg(target_os = "linux")]
                socket.set_multicast_all_v4(false)?;
                socket.set_multicast_loop_v4(true)?;
            }
            Family::V6 => {
                socket.set_only_v6(true)?;
                socket.set_multicast_loop_v6(true)?;
            }
        }
        #[cfg(unix)]
        sys::enable(&socket, family)?;
        #[cfg(windows)]
        let recv_msg = sys::enable(&socket, family)?;
        socket.bind(&bind.into())?;
        Ok(Self {
            udp: UdpSocket::from_std(socket.into())?,
            joined: Mutex::new(HashMap::new()),
            #[cfg(windows)]
            recv_msg,
        })
    }

    pub(super) fn join(&self, ifindex: u32, ip: IpAddr) -> io::Result<()> {
        if ifindex == 0 || ip.is_unspecified() || ip.is_multicast() || ip == Ipv4Addr::BROADCAST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mDNS requires an interface index and a local unicast IP",
            ));
        }
        let mut joined = self.joined.lock().unwrap();
        #[cfg(target_os = "espidf")]
        sys::prepare_join(&self.udp, &joined, ifindex, ip)?;
        if let Some(member) = joined.get_mut(&ifindex) {
            if let Some(pair) = member.pair_with(ip) {
                *member = pair;
                return Ok(());
            }
            // Refresh a single membership even if a link returned with the same index.
            self.leave_group(ifindex, member.source())?;
            joined.remove(&ifindex);
        }
        self.membership(ifindex, ip, true)?;
        joined.insert(ifindex, Membership::Single(ip));
        Ok(())
    }

    pub(super) fn leave(&self, ifindex: u32, ip: IpAddr) -> io::Result<()> {
        let mut joined = self.joined.lock().unwrap();
        let Some(member) = joined.get_mut(&ifindex) else {
            return Ok(());
        };
        match *member {
            Membership::Double6 { lla, ula } if ip == lla => {
                *member = Membership::Single(ula.into())
            }
            Membership::Double6 { lla, ula } if ip == ula => {
                *member = Membership::Single(lla.into())
            }
            Membership::Single(bound) if ip == bound => {
                self.leave_group(ifindex, ip)?;
                joined.remove(&ifindex);
            }
            _ => {}
        }
        Ok(())
    }

    fn leave_group(&self, ifindex: u32, ip: IpAddr) -> io::Result<()> {
        // The kernel may have dropped the membership when the interface went away.
        match self.membership(ifindex, ip, false) {
            Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => {}
            #[cfg(unix)]
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)) => {}
            other => other?,
        }
        Ok(())
    }

    fn membership(&self, ifindex: u32, ip: IpAddr, join: bool) -> io::Result<()> {
        match ip {
            IpAddr::V6(_) if join => self.udp.join_multicast_v6(&MULTICAST_V6, ifindex),
            IpAddr::V6(_) => self.udp.leave_multicast_v6(&MULTICAST_V6, ifindex),
            #[cfg(target_vendor = "apple")]
            IpAddr::V4(_) => self.membership_v4(ifindex, join),
            #[cfg(target_os = "espidf")]
            IpAddr::V4(ip) => {
                if join {
                    self.udp.join_multicast_v4(MULTICAST_V4, ip)
                } else {
                    self.udp.leave_multicast_v4(MULTICAST_V4, ip)
                }
            }
            #[cfg(not(any(target_vendor = "apple", target_os = "espidf")))]
            IpAddr::V4(_) => {
                let interface = socket2::InterfaceIndexOrAddress::Index(ifindex);
                let socket = socket2::SockRef::from(&self.udp);
                if join {
                    socket.join_multicast_v4_n(&MULTICAST_V4, &interface)
                } else {
                    socket.leave_multicast_v4_n(&MULTICAST_V4, &interface)
                }
            }
        }
    }

    pub(super) async fn receive(
        &self,
        buffer: &mut [u8],
    ) -> io::Result<(u32, Membership, SocketAddr, Packet)> {
        loop {
            let received = self
                .udp
                .async_io(Interest::READABLE, || self.recv(buffer))
                .await?;
            let Some((size, ifindex, source)) = received else {
                continue;
            };
            let Some(member) = self.joined.lock().unwrap().get(&ifindex).copied() else {
                continue;
            };
            if let Ok(([], packet)) = be_packet(&buffer[..size], None) {
                return Ok((ifindex, member, source, packet));
            }
        }
    }

    pub(super) async fn send(&self, ifindex: u32, ip: IpAddr, packet: &[u8]) -> io::Result<()> {
        let destination = match ip {
            IpAddr::V4(_) => SocketAddr::from((MULTICAST_V4, PORT)),
            IpAddr::V6(_) => SocketAddrV6::new(MULTICAST_V6, PORT, 0, ifindex).into(),
        };
        self.udp
            .async_io(Interest::WRITABLE, || {
                // Check again after waiting for readiness. Serialize any per-socket
                // multicast options with the nonblocking send, never across await.
                let joined = self.joined.lock().unwrap();
                if joined.get(&ifindex).map(Membership::source) != Some(ip) {
                    return Err(io::ErrorKind::AddrNotAvailable.into());
                }
                self.send_msg(ifindex, ip, destination, packet)
            })
            .await
    }

    pub(super) async fn multicast_query(&self, packet: &[u8]) -> io::Result<bool> {
        let joined = self.joined.lock().unwrap().clone();
        let mut result = Ok(false);
        for (ifindex, member) in joined {
            match self.send(ifindex, member.source(), packet).await {
                Ok(()) => result = Ok(true),
                Err(error) if !matches!(result, Ok(true)) => result = Err(error),
                Err(_) => {}
            }
        }
        result
    }
}
