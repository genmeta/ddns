use std::{
    ffi::CString,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    num::NonZeroU32,
};

use socket2::{Domain, Socket, Type};
use tokio::net::UdpSocket;

use crate::wire::{Packet, be_packet};

const PORT: u16 = 5353;
const MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MULTICAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
const MAX_PACKET_LEN: usize = 9000;

pub(super) struct MdnsSocket {
    udp: UdpSocket,
    multicast: SocketAddr,
}

impl MdnsSocket {
    pub(super) fn bind(device: &str, ip: IpAddr) -> io::Result<Self> {
        let unspecified = match ip {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let bind = SocketAddr::new(unspecified, PORT);
        let socket = Socket::new(Domain::for_address(bind), Type::DGRAM, None)?;
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        #[cfg(not(target_os = "windows"))]
        socket.set_reuse_port(true)?;
        socket.bind(&bind.into())?;
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        socket.bind_device(Some(device.as_bytes()))?;

        let multicast = match ip {
            IpAddr::V4(ip) => {
                #[cfg(target_vendor = "apple")]
                socket.bind_device_by_index_v4(Some(if_nametoindex(device)?))?;
                socket.set_multicast_loop_v4(true)?;
                socket.join_multicast_v4(&MULTICAST_V4, &ip)?;
                socket.set_multicast_if_v4(&ip)?;
                SocketAddr::from((MULTICAST_V4, PORT))
            }
            IpAddr::V6(_) => {
                let index = if_nametoindex(device)?;
                #[cfg(target_vendor = "apple")]
                socket.bind_device_by_index_v6(Some(index))?;
                socket.set_multicast_loop_v6(true)?;
                socket.join_multicast_v6(&MULTICAST_V6, index.get())?;
                socket.set_multicast_if_v6(index.get())?;
                SocketAddrV6::new(MULTICAST_V6, PORT, 0, index.get()).into()
            }
        };
        Ok(Self {
            udp: UdpSocket::from_std(socket.into())?,
            multicast,
        })
    }

    pub(super) async fn receive(&self) -> io::Result<(SocketAddr, Packet)> {
        let mut buffer = [0u8; MAX_PACKET_LEN + 1];
        loop {
            let received = self.udp.recv_from(&mut buffer).await;
            // Winsock reports WSAEMSGSIZE when a datagram is truncated.
            #[cfg(windows)]
            if matches!(&received, Err(err) if err.raw_os_error() == Some(10040)) {
                continue;
            }
            let (size, source) = received?;
            if size <= MAX_PACKET_LEN
                && let Ok(([], packet)) = be_packet(&buffer[..size])
            {
                return Ok((source, packet));
            }
        }
    }

    pub(super) async fn broadcast(&self, packet: &[u8]) -> io::Result<()> {
        self.udp.send_to(packet, self.multicast).await?;
        Ok(())
    }
}

fn if_nametoindex(name: &str) -> io::Result<NonZeroU32> {
    let name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    #[cfg(windows)]
    use if_nametoindex_raw as name_to_index;
    #[cfg(unix)]
    use libc::if_nametoindex as name_to_index;

    // SAFETY: name is a NUL-terminated string and lives through the call.
    let index = unsafe { name_to_index(name.as_ptr()) };
    NonZeroU32::new(index).ok_or_else(io::Error::last_os_error)
}

#[cfg(windows)]
#[link(name = "iphlpapi")]
unsafe extern "system" {
    #[link_name = "if_nametoindex"]
    fn if_nametoindex_raw(name: *const libc::c_char) -> u32;
}
