use std::{
    io,
    net::{IpAddr, SocketAddr},
    os::windows::io::AsRawSocket,
    ptr,
};

use dbasis::Family;
use socket2::{SockAddr, Socket};
use windows_sys::Win32::Networking::WinSock as ws;

use super::MdnsSocket;

pub(super) type RecvMsg = ws::LPFN_WSARECVMSG;

fn check(rc: i32) -> io::Result<()> {
    if rc == ws::SOCKET_ERROR {
        // SAFETY: read the error on the thread that made the Winsock call.
        return Err(io::Error::from_raw_os_error(unsafe {
            ws::WSAGetLastError()
        }));
    }
    Ok(())
}

pub(super) fn enable(socket: &Socket, family: Family) -> io::Result<RecvMsg> {
    let handle = socket.as_raw_socket() as ws::SOCKET;
    let (level, option) = match family {
        Family::V4 => (ws::IPPROTO_IP, ws::IP_PKTINFO),
        Family::V6 => (ws::IPPROTO_IPV6, ws::IPV6_PKTINFO),
    };
    let mut recv: RecvMsg = None;
    let mut len = 0;
    let guid = ws::WSAID_WSARECVMSG;
    // SAFETY: the option, GUID and function pointer storage live through these
    // synchronous calls. Resolve the extension for this socket's provider.
    unsafe {
        check(ws::setsockopt(
            handle,
            level,
            option,
            1i32.to_ne_bytes().as_ptr(),
            4,
        ))?;
        check(ws::WSAIoctl(
            handle,
            ws::SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast(),
            size_of_val(&guid) as u32,
            (&raw mut recv).cast(),
            size_of_val(&recv) as u32,
            &mut len,
            ptr::null_mut(),
            None,
        ))?;
    }
    if recv.is_none() || len as usize != size_of::<RecvMsg>() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(recv)
}

// Only PKTINFO is enabled. Both payloads follow one naturally aligned header.
#[repr(C)]
union Info {
    v4: ws::IN_PKTINFO,
    v6: ws::IN6_PKTINFO,
}

#[repr(C)]
struct Control {
    header: ws::CMSGHDR,
    info: Info,
}

impl MdnsSocket {
    pub(super) fn recv(&self, buffer: &mut [u8]) -> io::Result<Option<(usize, u32, SocketAddr)>> {
        let mut data = ws::WSABUF {
            len: buffer.len() as u32,
            buf: buffer.as_mut_ptr(),
        };
        let mut control = Control {
            header: ws::CMSGHDR::default(),
            info: Info {
                v6: ws::IN6_PKTINFO::default(),
            },
        };
        let mut msg = ws::WSAMSG {
            lpBuffers: &mut data,
            dwBufferCount: 1,
            Control: ws::WSABUF {
                buf: (&raw mut control).cast(),
                len: size_of::<Control>() as u32,
            },
            ..Default::default()
        };
        let mut size = 0;
        // SAFETY: all buffers are writable for the stated lengths. The synchronous
        // call fills the source sockaddr and its length on success.
        let result = unsafe {
            SockAddr::try_init(|addr, len| {
                msg.name = addr.cast();
                msg.namelen = *len;
                check(self.recv_msg.unwrap()(
                    self.udp.as_raw_socket() as _,
                    &mut msg,
                    &mut size,
                    ptr::null_mut(),
                    None,
                ))?;
                *len = msg.namelen;
                Ok(())
            })
        };
        let source = match result {
            Err(e) if e.raw_os_error() == Some(ws::WSAEMSGSIZE) => return Ok(None),
            other => other?.1,
        };
        let header = control.header;
        if msg.dwFlags & (ws::MSG_TRUNC | ws::MSG_CTRUNC) != 0
            || header.cmsg_len > msg.Control.len as usize
        {
            return Ok(None);
        }
        // SAFETY: validate the type and payload length before reading the union.
        let ifindex = match (header.cmsg_level, header.cmsg_type) {
            (ws::IPPROTO_IP, ws::IP_PKTINFO)
                if header.cmsg_len == size_of::<ws::CMSGHDR>() + size_of::<ws::IN_PKTINFO>() =>
            unsafe { control.info.v4.ipi_ifindex },
            (ws::IPPROTO_IPV6, ws::IPV6_PKTINFO)
                if header.cmsg_len == size_of::<ws::CMSGHDR>() + size_of::<ws::IN6_PKTINFO>() =>
            unsafe { control.info.v6.ipi6_ifindex },
            _ => return Ok(None),
        };
        Ok(source
            .as_socket()
            .map(|source| (size as usize, ifindex, source)))
    }

    pub(super) fn send_msg(
        &self,
        ifindex: u32,
        ip: IpAddr,
        dst: SocketAddr,
        packet: &[u8],
    ) -> io::Result<()> {
        let (level, kind, len, info) = match ip {
            IpAddr::V4(ip) => {
                let mut v4 = ws::IN_PKTINFO {
                    ipi_ifindex: ifindex,
                    ..Default::default()
                };
                v4.ipi_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
                (
                    ws::IPPROTO_IP,
                    ws::IP_PKTINFO,
                    size_of_val(&v4),
                    Info { v4 },
                )
            }
            IpAddr::V6(ip) => {
                let mut v6 = ws::IN6_PKTINFO {
                    ipi6_ifindex: ifindex,
                    ..Default::default()
                };
                v6.ipi6_addr.u.Byte = ip.octets();
                (
                    ws::IPPROTO_IPV6,
                    ws::IPV6_PKTINFO,
                    size_of_val(&v6),
                    Info { v6 },
                )
            }
        };
        let mut control = Control {
            header: ws::CMSGHDR {
                cmsg_len: size_of::<ws::CMSGHDR>() + len,
                cmsg_level: level,
                cmsg_type: kind,
            },
            info,
        };
        let dst = SockAddr::from(dst);
        let mut data = ws::WSABUF {
            len: packet.len() as u32,
            buf: packet.as_ptr().cast_mut(),
        };
        let msg = ws::WSAMSG {
            name: dst.as_ptr().cast_mut().cast(),
            namelen: dst.len(),
            lpBuffers: &mut data,
            dwBufferCount: 1,
            Control: ws::WSABUF {
                buf: (&raw mut control).cast(),
                len: control
                    .header
                    .cmsg_len
                    .next_multiple_of(align_of::<ws::CMSGHDR>()) as u32,
            },
            dwFlags: 0,
        };
        // SAFETY: the destination, packet and aligned control message remain
        // valid through the synchronous send. Winsock only reads these buffers.
        unsafe {
            check(ws::WSASendMsg(
                self.udp.as_raw_socket() as _,
                &msg,
                0,
                &mut 0,
                ptr::null_mut(),
                None,
            ))
        }
    }
}
