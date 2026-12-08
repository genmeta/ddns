use std::{
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr},
};

use bytes::BufMut;
use nom::{
    IResult, Parser,
    bytes::streaming::take,
    combinator::map,
    error::{Error, ErrorKind},
    number::streaming::{be_u16, be_u32, be_u128},
};

pub use super::endpoint;
use super::{
    endpoint::{ERecord, be_endpoint_compat},
    name::{Name, NameCompression, be_name, put_name},
};
pub mod ptr;
pub mod srv;
pub mod txt;

pub use ptr::{Ptr, be_ptr};
pub use srv::{Srv, be_srv};
pub use txt::Txt;

/// DNS record class. The high bit of the mDNS CLASS field is separate.
#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
#[repr(u16)]
pub enum Class {
    IN = 1,
    CS = 2,
    CH = 3,
    HS = 4,
}

impl TryFrom<u16> for Class {
    type Error = u16;

    fn try_from(code: u16) -> Result<Self, Self::Error> {
        match code & 0x7fff {
            1 => Ok(Self::IN),
            2 => Ok(Self::CS),
            3 => Ok(Self::CH),
            4 => Ok(Self::HS),
            _ => Err(code),
        }
    }
}

impl From<Class> for u16 {
    fn from(class: Class) -> Self {
        class as u16
    }
}

#[derive(Debug, PartialEq, Eq, Hash, Clone, Copy)]
#[repr(u16)]
pub enum Type {
    A = 1,
    Ns = 2,
    Cname = 5,
    Ptr = 12,
    Txt = 16,
    AAAA = 28,
    Srv = 33,
    E = 266,
}

impl TryFrom<u16> for Type {
    type Error = u16;

    fn try_from(code: u16) -> Result<Self, Self::Error> {
        match code {
            1 => Ok(Self::A),
            2 => Ok(Self::Ns),
            5 => Ok(Self::Cname),
            12 => Ok(Self::Ptr),
            16 => Ok(Self::Txt),
            28 => Ok(Self::AAAA),
            33 => Ok(Self::Srv),
            266..=269 => Ok(Self::E),
            _ => Err(code),
        }
    }
}

impl From<Type> for u16 {
    fn from(typ: Type) -> Self {
        typ as u16
    }
}

#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    Ns(Name),
    CName(Name),
    Ptr(Ptr),
    Txt(Txt),
    Srv(Srv),
    E(ERecord),
}

impl fmt::Display for RData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::A(ip) => write!(f, "{ip}"),
            Self::AAAA(ip) => write!(f, "{ip}"),
            Self::Ns(name) | Self::CName(name) => f.write_str(name),
            Self::Ptr(ptr) => f.write_str(ptr.name()),
            Self::Txt(txt) => write!(f, "{txt:?}"),
            Self::Srv(srv) => write!(f, "{srv}"),
            Self::E(record) => write!(f, "{record}"),
        }
    }
}

/// DNS resource record layout in network byte order (RFC 1035).
///
/// ```text
/// +------------+---------+---------+---------+----------+----------------+
/// | NAME       | TYPE    | CLASS   | TTL     | RDLENGTH | RDATA          |
/// | DNS name   | 16 bits | 16 bits | 32 bits | 16 bits  | RDLENGTH bytes |
/// +------------+---------+---------+---------+----------+----------------+
/// ```
///
/// In mDNS, the high bit of CLASS carries the cache-flush flag.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct ResourceRecord {
    pub name: Name,
    pub multicast_unique: bool,
    pub cls: Class,
    pub ttl: u32,
    pub data: RData,
}

impl ResourceRecord {
    pub fn new(name: impl Into<Name>, cls: Class, ttl: u32, data: RData) -> Self {
        Self {
            name: name.into(),
            multicast_unique: false,
            cls,
            ttl,
            data,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn cls(&self) -> Class {
        self.cls
    }
    pub fn ttl(&self) -> u32 {
        self.ttl
    }
    pub fn data(&self) -> &RData {
        &self.data
    }
    pub fn typ(&self) -> Type {
        match self.data {
            RData::A(_) => Type::A,
            RData::AAAA(_) => Type::AAAA,
            RData::Ns(_) => Type::Ns,
            RData::CName(_) => Type::Cname,
            RData::Ptr(_) => Type::Ptr,
            RData::Txt(_) => Type::Txt,
            RData::Srv(_) => Type::Srv,
            RData::E(_) => Type::E,
        }
    }

    pub(super) fn write(&self, buf: &mut Vec<u8>, ctx: &mut NameCompression) -> io::Result<()> {
        put_name(buf, &self.name, ctx)?;
        buf.put_u16(self.typ().into());
        buf.put_u16(u16::from(self.cls) | if self.multicast_unique { 0x8000 } else { 0 });
        buf.put_u32(self.ttl);
        let length_at = buf.len();
        buf.put_u16(0);
        match &self.data {
            RData::A(ip) => buf.put_slice(&ip.octets()),
            RData::AAAA(ip) => buf.put_slice(&ip.octets()),
            RData::Ns(name) | RData::CName(name) => {
                put_name(buf, name, ctx)?;
            }
            RData::Ptr(ptr) => {
                put_name(buf, ptr.name(), ctx)?;
            }
            RData::Txt(txt) => buf.put_slice(txt),
            RData::Srv(srv) => srv.write(buf)?,
            RData::E(record) => record.write(buf),
        }
        let len = u16::try_from(buf.len() - length_at - 2).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "DNS RDATA exceeds 65535 bytes")
        })?;
        buf[length_at..length_at + 2].copy_from_slice(&len.to_be_bytes());
        Ok(())
    }
}

/// Decode one RR, consuming unsupported types and classes without interpreting their RDATA.
pub fn be_record<'a>(
    input: &'a [u8],
    origin: &'a [u8],
) -> IResult<&'a [u8], Option<ResourceRecord>> {
    let (remain, name) = be_name(input, origin)?;
    let (remain, typ) = be_u16(remain)?;
    let (remain, cls) = be_u16(remain)?;
    let (remain, ttl) = be_u32(remain)?;
    let (remain, rdlen) = be_u16(remain)?;
    let (remain, bytes) = take(rdlen)(remain)?;
    let multicast_unique = cls & 0x8000 != 0;
    let (Ok(typ), Ok(cls)) = (Type::try_from(typ), Class::try_from(cls)) else {
        return Ok((remain, None));
    };
    let (tail, data) = match typ {
        Type::A => map(be_u32, |ip| RData::A(ip.into())).parse(bytes),
        Type::AAAA => map(be_u128, |ip| RData::AAAA(ip.into())).parse(bytes),
        Type::Ns => map(|data| be_name(data, origin), RData::Ns).parse(bytes),
        Type::Cname => map(|data| be_name(data, origin), RData::CName).parse(bytes),
        Type::Ptr => map(|data| be_ptr(data, origin), RData::Ptr).parse(bytes),
        Type::Txt => Ok((&[][..], RData::Txt(Txt::new(bytes.to_vec())))),
        Type::Srv => map(|data| be_srv(data, origin), RData::Srv).parse(bytes),
        Type::E => be_endpoint_compat(bytes, rdlen).map(|(tail, record)| (tail, RData::E(record))),
    }?;
    if !tail.is_empty() {
        return Err(nom::Err::Error(Error::new(tail, ErrorKind::Eof)));
    }
    Ok((
        remain,
        Some(ResourceRecord {
            name,
            multicast_unique,
            cls,
            ttl,
            data,
        }),
    ))
}

#[cfg(test)]
#[path = "../../../tests/unit/core/parser/record.rs"]
mod tests;
