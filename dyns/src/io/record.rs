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
use rustls::crypto::CryptoProvider;
use rustls_pki_types::CertificateDer;

use super::{
    name::{Name, be_labels, be_name, validated_name},
    packet::PacketWriter,
};
use crate::{Credential, stamp::be_credential};

pub mod e;
pub mod ptr;
pub mod srv;
pub mod txt;

pub use e::{E, WriteE, be_e};
pub use ptr::{Ptr, be_ptr};
pub use srv::{Srv, WriteSrv, be_srv};
pub use txt::{Txt, WriteTxt};

const FLAG_SIGNATURE: u8 = 0x01;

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

#[derive(Debug, Clone)]
pub enum RData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    Ns(Name),
    CName(Name),
    Ptr(Ptr),
    Txt(Txt),
    Srv(Srv),
    E(E),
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
#[derive(Debug, Clone)]
pub struct ResourceRecord {
    pub name: Name,
    pub multicast_unique: bool,
    pub cls: Class,
    pub ttl: u32,
    pub data: RData,
    /// Publisher credential of an E record. Its presence alone does not imply trust.
    pub credential: Option<Credential>,
}

impl ResourceRecord {
    pub fn new(name: impl Into<Name>, cls: Class, ttl: u32, data: RData) -> Self {
        Self {
            name: name.into(),
            multicast_unique: false,
            cls,
            ttl,
            data,
            credential: None,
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

    /// Sign the full name and RDATA through signed_at, independent of packet compression.
    pub(crate) fn signing_buffer(&self, credential: &Credential) -> io::Result<Vec<u8>> {
        let name = validated_name(&self.name)?;
        let mut buf = Vec::with_capacity(name.len() + credential.cert.as_ref().len() + 32);
        for label in name.split_terminator('.') {
            buf.put_u8(label.len() as u8);
            buf.put_slice(label.as_bytes());
        }
        buf.put_u8(0);
        let length_at = self.put_header(&mut buf);
        self.put_signed_rdata(&mut buf, credential)?;
        put_rdlength(&mut buf, length_at)?;
        Ok(buf)
    }

    fn put_header(&self, buf: &mut Vec<u8>) -> usize {
        buf.put_u16(self.typ().into());
        buf.put_u16(u16::from(self.cls) | if self.multicast_unique { 0x8000 } else { 0 });
        buf.put_u32(self.ttl);
        let length_at = buf.len();
        buf.put_u16(0);
        length_at
    }

    fn put_signed_rdata(&self, buf: &mut Vec<u8>, credential: &Credential) -> io::Result<()> {
        let RData::E(e) = &self.data else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "only E records can carry credentials",
            ));
        };
        let flags_at = buf.len();
        buf.put_e(e)?;
        buf[flags_at] |= FLAG_SIGNATURE;
        credential.put_metadata(buf);
        Ok(())
    }
}

fn put_rdlength(buf: &mut [u8], length_at: usize) -> io::Result<()> {
    let len = u16::try_from(buf.len() - length_at - 2).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "DNS RDATA exceeds 65535 bytes")
    })?;
    buf[length_at..length_at + 2].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

impl PacketWriter<'_> {
    pub(super) fn put_record(&mut self, record: &ResourceRecord) -> io::Result<()> {
        self.put_name(&record.name)?;
        let length_at = record.put_header(self.buf);
        if let Some(credential) = &record.credential {
            record.put_signed_rdata(self.buf, credential)?;
            credential.put_signature(self.buf);
        } else {
            self.put_rdata(&record.data)?;
        }
        put_rdlength(self.buf, length_at)
    }

    fn put_rdata(&mut self, data: &RData) -> io::Result<()> {
        match data {
            RData::A(ip) => self.buf.put_slice(&ip.octets()),
            RData::AAAA(ip) => self.buf.put_slice(&ip.octets()),
            RData::Ns(name) | RData::CName(name) => {
                self.put_name(name)?;
            }
            RData::Ptr(ptr) => {
                self.put_name(ptr.name())?;
            }
            RData::Txt(txt) => self.buf.put_txt(txt),
            RData::Srv(srv) => self.buf.put_srv(srv)?,
            RData::E(record) => self.buf.put_e(record)?,
        }
        Ok(())
    }
}

/// Decode one RR and retain any E credential, even when verification is skipped.
/// With `Some((roots, provider))`, each E record must carry a valid signature.
/// Other types are unauthenticated.
/// Signed records must round-trip without changing the signed bytes. Compression may change.
/// Verification checks direct issuance by a supplied root and current client-auth usage.
/// Publisher authorization for the name and signature age are separate policy checks.
pub fn be_record<'a>(
    input: &'a [u8],
    origin: &'a [u8],
    verification: Option<(&[CertificateDer<'_>], &CryptoProvider)>,
) -> IResult<&'a [u8], Option<ResourceRecord>> {
    let (remain, name) = be_name(input, origin)?;
    let (remain, wire_type) = be_u16(remain)?;
    let (remain, cls) = be_u16(remain)?;
    let (remain, ttl) = be_u32(remain)?;
    let (remain, rdlen) = be_u16(remain)?;
    let (remain, bytes) = take(rdlen)(remain)?;
    let multicast_unique = cls & 0x8000 != 0;
    let (Ok(typ), Ok(cls)) = (Type::try_from(wire_type), Class::try_from(cls)) else {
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
        Type::E => map(be_e, RData::E).parse(bytes),
    }?;
    let mut record = ResourceRecord {
        name,
        multicast_unique,
        cls,
        ttl,
        data,
        credential: None,
    };
    let invalid = || nom::Err::Failure(Error::new(input, ErrorKind::Verify));
    let tail = if typ == Type::E && bytes[0] & FLAG_SIGNATURE != 0 {
        let (rest, credential) = be_credential(tail)?;
        // Never turn a different wire type or a lossy label into a valid signed record.
        let mut lossless = wire_type == u16::from(Type::E);
        be_labels(input, origin, |label| {
            lossless &= !label.contains(&b'.') && str::from_utf8(label).is_ok();
        })?;
        if !lossless {
            return Err(invalid());
        }
        record.credential = Some(credential);
        rest
    } else {
        tail
    };
    if !tail.is_empty() {
        return Err(nom::Err::Error(Error::new(tail, ErrorKind::Eof)));
    }
    if typ == Type::E
        && let Some((roots, provider)) = verification
    {
        let credential = record.credential.as_ref().ok_or_else(invalid)?;
        credential
            .verify(&record, roots, provider)
            .map_err(|_| invalid())?;
    }
    Ok((remain, Some(record)))
}
