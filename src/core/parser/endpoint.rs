use std::{
    fmt,
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use bytes::BufMut;
use dhttp_identity::{
    certificate::{CertificateChainKey, CertificateSequence, CertificateUsage},
    identity::{ExtractDhttpSubjectKeyIdentifierError, extract_dhttp_subject_key_identifier},
};
use nom::{
    IResult,
    bytes::streaming::take,
    error::{Error, ErrorKind},
    number::streaming::{be_u8, be_u16, be_u32, be_u128},
};
use qdns::EndpointAddr as QdnsEndpointAddr;
use qtls::LocalAuthority;
use snafu::Snafu;

use super::packet::Packet;

const FLAG_FAMILY: u8 = 0x80;
const FLAG_MAIN: u8 = 0x40;
const FLAG_CLUSTERED: u8 = 0x20;
const FLAG_NAT: u8 = 0x10;
const FLAG_LOAD: u8 = 0x08;
const FLAG_SIGNED: u8 = 0x01;

/// An endpoint address and its publication metadata (DNS RR type 266).
///
/// ```text
/// +--------+-----------+------------+------------+--------+----------------------+
/// | flags  | sequence? | primary    | agent?     | load?  | old signature?       |
/// | u8     | QUIC int  | port + IP  | port + IP  | f32 BE | u16 + varint + bytes  |
/// +--------+-----------+------------+------------+--------+----------------------+
/// ```
///
/// Flags from bit 7 to bit 0 are FAMILY, MAIN, CLUSTERED, NAT, LOAD, two
/// reserved bits, and the historical SIGNED flag. FAMILY selects 4 or 16
/// IP octets, CLUSTERED includes the sequence, and NAT includes the agent.
/// Each port is a big-endian u16. A historical signature contains a u16
/// scheme, a QUIC variable-length integer byte count, and the signature bytes.
/// The decoder skips this tail. New records use the unsigned wire layout.
///
/// Legacy records have no flags. RDATA lengths 6, 12, 18, and 36 encode
/// a direct or mediated IPv4 or IPv6 address.
#[derive(Debug, Clone)]
pub struct ERecord {
    addr: QdnsEndpointAddr,
    main: bool,
    sequence: Option<CertificateSequence>,
    load: Option<f32>,
}

/// Compatibility name for an E-record address and its metadata.
pub type EndpointAddr = ERecord;

impl ERecord {
    pub fn direct(addr: SocketAddr) -> Self {
        Self::new(QdnsEndpointAddr::Direct { addr })
    }

    pub fn mediate(agent: SocketAddr, outer: SocketAddr) -> Result<Self, EndpointFamilyMismatch> {
        Self::from_endpoint(QdnsEndpointAddr::Mediate { agent, outer })
    }

    pub fn from_endpoint(addr: QdnsEndpointAddr) -> Result<Self, EndpointFamilyMismatch> {
        if let QdnsEndpointAddr::Mediate { agent, outer } = addr
            && agent.is_ipv4() != outer.is_ipv4()
        {
            return Err(EndpointFamilyMismatch);
        }
        Ok(Self::new(addr))
    }

    fn new(addr: QdnsEndpointAddr) -> Self {
        Self {
            addr,
            main: false,
            sequence: None,
            load: None,
        }
    }

    pub fn endpoint(&self) -> QdnsEndpointAddr {
        self.addr
    }
    pub fn is_main(&self) -> bool {
        self.main
    }
    pub fn set_main(&mut self, main: bool) {
        self.main = main;
    }
    pub fn sequence(&self) -> Option<CertificateSequence> {
        self.sequence
    }
    pub fn normalized_sequence(&self) -> CertificateSequence {
        self.sequence.unwrap_or_else(|| 0u8.into())
    }
    pub fn set_sequence(&mut self, sequence: CertificateSequence) {
        self.sequence = (sequence.get() != 0).then_some(sequence);
    }
    pub fn load(&self) -> Option<f32> {
        self.load
    }
    pub fn set_load(&mut self, load: Option<f32>) {
        self.load = load;
    }
    pub fn certificate_chain_key(&self) -> CertificateChainKey {
        let usage = if self.main {
            CertificateUsage::ClientAndServer
        } else {
            CertificateUsage::ClientOnly
        };
        CertificateChainKey::new(self.normalized_sequence(), usage)
    }

    pub(super) fn write(&self, buf: &mut Vec<u8>) {
        let primary = self.addr.addr();
        let mut flags = 0;
        for (enabled, flag) in [
            (primary.is_ipv6(), FLAG_FAMILY),
            (self.main, FLAG_MAIN),
            (self.sequence.is_some(), FLAG_CLUSTERED),
            (
                matches!(self.addr, QdnsEndpointAddr::Mediate { .. }),
                FLAG_NAT,
            ),
            (self.load.is_some(), FLAG_LOAD),
        ] {
            if enabled {
                flags |= flag;
            }
        }
        buf.put_u8(flags);
        if let Some(sequence) = self.sequence {
            put_varint(buf, u64::from(sequence.get()));
        }
        put_addr(buf, primary);
        if let QdnsEndpointAddr::Mediate { agent, .. } = self.addr {
            put_addr(buf, agent);
        }
        if let Some(load) = self.load {
            buf.put_u32(load.to_bits());
        }
    }
}

impl PartialEq for ERecord {
    fn eq(&self, other: &Self) -> bool {
        self.addr == other.addr
            && self.main == other.main
            && self.sequence == other.sequence
            && self.load.map(f32::to_bits) == other.load.map(f32::to_bits)
    }
}

impl Eq for ERecord {}

impl Hash for ERecord {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr.hash(state);
        self.main.hash(state);
        self.sequence.hash(state);
        self.load.map(f32::to_bits).hash(state);
    }
}

impl fmt::Display for ERecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.addr {
            QdnsEndpointAddr::Direct { addr } => write!(f, "{addr}"),
            QdnsEndpointAddr::Mediate { agent, outer } => write!(f, "{outer}-{agent}"),
        }
    }
}

#[derive(Debug, Snafu)]
#[snafu(display("endpoint agent and outer address families differ"))]
pub struct EndpointFamilyMismatch;

#[derive(Debug, Snafu)]
#[non_exhaustive]
pub enum EncodeAuthorityError {
    #[snafu(display("failed to encode DNS packet"))]
    EncodePacket { source: std::io::Error },
    #[snafu(display("publisher authority name does not match DNS name"))]
    AuthorityNameMismatch,
    #[snafu(display("publisher authority has no valid DHTTP subject key identifier"))]
    DhttpSubjectKeyIdentifier {
        source: ExtractDhttpSubjectKeyIdentifierError,
    },
    #[snafu(display("failed to encode endpoint address"))]
    EncodeEndpoint { source: EndpointFamilyMismatch },
    #[snafu(display("secondary authority cannot publish DNS endpoints"))]
    SecondaryAuthority,
}

pub fn encode_authority_endpoints(
    authority: &LocalAuthority,
    name: &str,
    endpoints: impl IntoIterator<Item = QdnsEndpointAddr>,
) -> Result<Vec<ERecord>, EncodeAuthorityError> {
    if authority.name() != name {
        return Err(EncodeAuthorityError::AuthorityNameMismatch);
    }
    let ski = extract_dhttp_subject_key_identifier(authority.certificates())
        .map_err(|source| EncodeAuthorityError::DhttpSubjectKeyIdentifier { source })?;
    let chain = ski.chain();
    endpoints
        .into_iter()
        .map(|addr| {
            if chain.usage() != CertificateUsage::ClientAndServer {
                return Err(EncodeAuthorityError::SecondaryAuthority);
            }
            let mut record = ERecord::from_endpoint(addr)
                .map_err(|source| EncodeAuthorityError::EncodeEndpoint { source })?;
            record.set_main(true);
            record.set_sequence(chain.sequence());
            Ok(record)
        })
        .collect()
}

pub fn encode_authority_packet(
    authority: &LocalAuthority,
    name: &str,
    endpoints: impl IntoIterator<Item = QdnsEndpointAddr>,
) -> Result<Vec<u8>, EncodeAuthorityError> {
    let records = encode_authority_endpoints(authority, name, endpoints)?;
    Packet::answer_e_records(0, [(name, records.as_slice())])
        .to_bytes()
        .map_err(|source| EncodeAuthorityError::EncodePacket { source })
}

pub(super) fn be_endpoint_compat(input: &[u8], rdlen: u16) -> IResult<&[u8], ERecord> {
    let modern = be_endpoint(input);
    if matches!(modern, Ok(([], _))) || !matches!(rdlen, 6 | 12 | 18 | 36) {
        return modern;
    }

    // Modern RDATA can also have a legacy length. Prefer a complete modern parse.
    let family = if matches!(rdlen, 18 | 36) {
        FLAG_FAMILY
    } else {
        0
    };
    let nat = if matches!(rdlen, 12 | 36) {
        FLAG_NAT
    } else {
        0
    };
    let (remain, addr) = be_endpoint_addr(input, family | nat)?;
    Ok((remain, ERecord::new(addr)))
}

fn be_endpoint(input: &[u8]) -> IResult<&[u8], ERecord> {
    let (remain, flags) = be_u8(input)?;
    let (remain, sequence) = if flags & FLAG_CLUSTERED != 0 {
        let (remain, sequence) = be_varint(remain)?;
        let sequence = CertificateSequence::try_from(sequence)
            .map_err(|_| nom::Err::Failure(Error::new(remain, ErrorKind::TooLarge)))?;
        (remain, Some(sequence))
    } else {
        (remain, None)
    };
    let (remain, addr) = be_endpoint_addr(remain, flags)?;
    let (mut remain, load) = if flags & FLAG_LOAD != 0 {
        let (remain, load) = be_u32(remain)?;
        (remain, Some(f32::from_bits(load)))
    } else {
        (remain, None)
    };
    if flags & FLAG_SIGNED != 0 {
        let (tail, _) = be_u16(remain)?;
        let (tail, len) = be_varint(tail)?;
        let len = usize::try_from(len)
            .map_err(|_| nom::Err::Failure(Error::new(tail, ErrorKind::TooLarge)))?;
        (remain, _) = take(len)(tail)?;
    }
    Ok((
        remain,
        ERecord {
            addr,
            main: flags & FLAG_MAIN != 0,
            sequence,
            load,
        },
    ))
}

fn be_endpoint_addr(input: &[u8], flags: u8) -> IResult<&[u8], QdnsEndpointAddr> {
    let ipv6 = flags & FLAG_FAMILY != 0;
    let (remain, outer) = be_addr(input, ipv6)?;
    if flags & FLAG_NAT != 0 {
        let (remain, agent) = be_addr(remain, ipv6)?;
        Ok((remain, QdnsEndpointAddr::Mediate { agent, outer }))
    } else {
        Ok((remain, QdnsEndpointAddr::Direct { addr: outer }))
    }
}

fn be_addr(input: &[u8], ipv6: bool) -> IResult<&[u8], SocketAddr> {
    let (remain, port) = be_u16(input)?;
    let (remain, ip) = if ipv6 {
        let (remain, ip) = be_u128(remain)?;
        (remain, IpAddr::V6(Ipv6Addr::from(ip)))
    } else {
        let (remain, ip) = be_u32(remain)?;
        (remain, IpAddr::V4(Ipv4Addr::from(ip)))
    };
    Ok((remain, SocketAddr::new(ip, port)))
}

fn put_addr(buf: &mut Vec<u8>, addr: SocketAddr) {
    buf.put_u16(addr.port());
    match addr.ip() {
        IpAddr::V4(ip) => buf.put_slice(&ip.octets()),
        IpAddr::V6(ip) => buf.put_slice(&ip.octets()),
    }
}

fn be_varint(input: &[u8]) -> IResult<&[u8], u64> {
    let (remain, first) = be_u8(input)?;
    let len = 1 << (first >> 6);
    let (remain, rest) = take(len - 1usize)(remain)?;
    let value = rest.iter().fold(u64::from(first & 0x3f), |value, &b| {
        (value << 8) | u64::from(b)
    });
    Ok((remain, value))
}

const fn varint_len(value: u64) -> usize {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

fn put_varint(buf: &mut Vec<u8>, value: u64) {
    let len = varint_len(value);
    let mut bytes = value.to_be_bytes();
    bytes[8 - len] |= (len.trailing_zeros() as u8) << 6;
    buf.put_slice(&bytes[8 - len..]);
}

#[cfg(test)]
#[path = "../../../tests/unit/core/parser/endpoint.rs"]
mod tests;
