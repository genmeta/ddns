use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
};

use dbasis::Family;
use esp_idf_sys as idf;
use socket2::{SockAddr, SockRef, Socket};
use tokio::net::UdpSocket;

use super::MdnsSocket;

const RECV_INFO: bool = idf::LWIP_NETBUF_RECVINFO != 0;

pub(super) fn enable(socket: &Socket, family: Family) -> io::Result<()> {
    if family == Family::V4 && RECV_INFO {
        let yes = 1i32;
        // SAFETY: lwIP reads one integer during this synchronous call.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                idf::IP_PKTINFO as _,
                (&raw const yes).cast(),
                size_of_val(&yes) as _,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub(super) fn prepare_join(
    udp: &UdpSocket,
    joined: &HashMap<u32, super::Membership>,
    ifindex: u32,
    ip: IpAddr,
) -> io::Result<()> {
    // lwIP asserts that an IPv6 membership index fits in a netif index.
    if ifindex > u8::MAX.into() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if ip.is_ipv6() || RECV_INFO {
        return Ok(());
    }
    // Without IP_PKTINFO, restrict delivery to the sole IPv4 member.
    if !joined.is_empty() && !joined.contains_key(&ifindex) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "multiple IPv4 interfaces require CONFIG_LWIP_NETBUF_RECVINFO",
        ));
    }
    let mut req = idf::ifreq::default();
    // SAFETY: ifr_name holds an lwIP interface name including its terminator.
    // The initialized request lives until setsockopt returns.
    unsafe {
        if idf::lwip_if_indextoname(ifindex, req.ifr_name.as_mut_ptr()).is_null() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        if libc::setsockopt(
            udp.as_raw_fd(),
            libc::SOL_SOCKET,
            idf::SO_BINDTODEVICE as _,
            (&raw const req).cast(),
            size_of_val(&req) as _,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

// lwIP emits only IPv4 IP_PKTINFO. Both fields are aligned to a word.
#[repr(C)]
struct Control {
    header: libc::cmsghdr,
    info: idf::in_pktinfo,
}

impl MdnsSocket {
    pub(super) fn recv(&self, buffer: &mut [u8]) -> io::Result<Option<(usize, u32, SocketAddr)>> {
        let mut data = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        // SAFETY: the C structures contain only integers and pointers. All
        // writable buffers remain live through the nonblocking recvmsg.
        let mut control: Control = unsafe { std::mem::zeroed() };
        let ((size, flags, len), source) = unsafe {
            SockAddr::try_init(|addr, addr_len| {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_name = addr.cast();
                msg.msg_namelen = *addr_len;
                msg.msg_iov = &mut data;
                msg.msg_iovlen = 1;
                msg.msg_control = (&raw mut control).cast();
                msg.msg_controllen = size_of::<Control>() as _;
                let n = libc::recvmsg(self.udp.as_raw_fd(), &mut msg, 0);
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                *addr_len = msg.msg_namelen;
                Ok((n as usize, msg.msg_flags, msg.msg_controllen as usize))
            })
        }?;
        if size > buffer.len() || flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Ok(None);
        }
        let Some(source) = source.as_socket() else {
            return Ok(None);
        };
        let ifindex = match source {
            SocketAddr::V4(_) if !RECV_INFO => self.joined.lock().unwrap().keys().next().copied(),
            SocketAddr::V4(_)
                if len == size_of::<Control>()
                    && control.header.cmsg_len as usize == len
                    && control.header.cmsg_level == libc::IPPROTO_IP
                    && control.header.cmsg_type == idf::IP_PKTINFO as i32 =>
            {
                Some(control.info.ipi_ifindex)
            }
            // lwIP reports the incoming zone for link-local IPv6 sources.
            SocketAddr::V6(addr) if addr.scope_id() != 0 => Some(addr.scope_id()),
            _ => None,
        };
        Ok(ifindex.map(|index| (size, index, source)))
    }

    pub(super) fn send_msg(
        &self,
        ifindex: u32,
        ip: IpAddr,
        dst: SocketAddr,
        packet: &[u8],
    ) -> io::Result<()> {
        // lwIP ignores ancillary data on send. The caller holds `joined` across both calls.
        let socket = SockRef::from(&self.udp);
        match ip {
            IpAddr::V4(ip) => socket.set_multicast_if_v4(&ip)?,
            IpAddr::V6(_) => socket.set_multicast_if_v6(ifindex)?,
        }
        socket.send_to(packet, &dst.into())?;
        Ok(())
    }
}
