use std::{
    io::{self, IoSlice, IoSliceMut},
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
};

use dbasis::Family;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use socket2::Socket;

use super::MdnsSocket;

pub(super) fn enable(socket: &Socket, family: Family) -> io::Result<()> {
    match family {
        Family::V4 => setsockopt(socket, sockopt::Ipv4PacketInfo, &true)?,
        Family::V6 => setsockopt(socket, sockopt::Ipv6RecvPacketInfo, &true)?,
    }
    Ok(())
}

impl MdnsSocket {
    #[cfg(target_vendor = "apple")]
    pub(super) fn membership_v4(&self, ifindex: u32, join: bool) -> io::Result<()> {
        // Darwin's IP_ADD_MEMBERSHIP uses the address field even for ip_mreqn.
        // RFC 3678 also lets us leave by index after the address disappears.
        let group = socket2::SockAddr::from(SocketAddr::from((super::MULTICAST_V4, 0)));
        let option = if join {
            libc::MCAST_JOIN_GROUP
        } else {
            libc::MCAST_LEAVE_GROUP
        };
        // SAFETY: group_req is zero-initializable. Copy the IPv4 sockaddr into
        // its packed storage as bytes, without creating an unaligned reference.
        unsafe {
            let mut req: libc::group_req = std::mem::zeroed();
            req.gr_interface = ifindex;
            std::ptr::copy_nonoverlapping(
                group.as_ptr().cast::<u8>(),
                (&raw mut req.gr_group).cast(),
                group.len() as usize,
            );
            let rc = libc::setsockopt(
                self.udp.as_raw_fd(),
                libc::IPPROTO_IP,
                option,
                (&raw const req).cast(),
                size_of_val(&req) as _,
            );
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    pub(super) fn recv(&self, buffer: &mut [u8]) -> io::Result<Option<(usize, u32, SocketAddr)>> {
        let mut control = nix::cmsg_space!(libc::in_pktinfo, libc::in6_pktinfo);
        let mut data = [IoSliceMut::new(buffer)];
        let message = recvmsg::<SockaddrStorage>(
            self.udp.as_raw_fd(),
            &mut data,
            Some(&mut control),
            MsgFlags::empty(),
        )?;
        if message
            .flags
            .intersects(MsgFlags::MSG_TRUNC | MsgFlags::MSG_CTRUNC)
        {
            return Ok(None);
        }
        let Some(source) = message.address else {
            return Ok(None);
        };
        let source = if let Some(addr) = source.as_sockaddr_in() {
            SocketAddr::from(*addr)
        } else if let Some(addr) = source.as_sockaddr_in6() {
            SocketAddr::from(*addr)
        } else {
            return Ok(None);
        };
        Ok(message.cmsgs()?.find_map(|message_info| {
            let ifindex = match message_info {
                ControlMessageOwned::Ipv4PacketInfo(info) => info.ipi_ifindex as _,
                ControlMessageOwned::Ipv6PacketInfo(info) => info.ipi6_ifindex as _,
                _ => return None,
            };
            Some((message.bytes, ifindex, source))
        }))
    }

    pub(super) fn send_msg(
        &self,
        ifindex: u32,
        ip: IpAddr,
        dst: SocketAddr,
        packet: &[u8],
    ) -> io::Result<()> {
        let v4;
        let v6;
        let info = match ip {
            IpAddr::V4(ip) => {
                // Darwin also consults IP_MULTICAST_IF when routing multicast.
                #[cfg(target_vendor = "apple")]
                socket2::SockRef::from(&self.udp).set_multicast_if_v4(&ip)?;
                v4 = libc::in_pktinfo {
                    ipi_ifindex: ifindex as _,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                ControlMessage::Ipv4PacketInfo(&v4)
            }
            IpAddr::V6(ip) => {
                v6 = libc::in6_pktinfo {
                    ipi6_ifindex: ifindex as _,
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                };
                ControlMessage::Ipv6PacketInfo(&v6)
            }
        };
        sendmsg(
            self.udp.as_raw_fd(),
            &[IoSlice::new(packet)],
            &[info],
            MsgFlags::empty(),
            Some(&SockaddrStorage::from(dst)),
        )?;
        Ok(())
    }
}
