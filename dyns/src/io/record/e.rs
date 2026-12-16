use std::{collections::HashSet, fmt, io};

use bytes::BufMut;
use nom::{
    IResult,
    error::{Error, ErrorKind},
    number::streaming::{be_f32, be_u8},
};
use qbase::{
    net::{
        AddrFamily,
        addr::{Kind, WriteEndpointAddr, be_endpoint_addr},
    },
    varint::{WriteVarInt, be_varint},
};

use super::FLAG_SIGNATURE;
use crate::{Addresses, EndpointAddr, Family, HostId, VarInt};

const FLAG_PRIMARY: u8 = 0x40;
const FLAG_CLUSTER: u8 = 0x20;
const FLAG_LOAD: u8 = 0x08;

/// E resource data (DNS type 266). All addresses share the owner's metadata.
///
/// ```text
/// flags  count   [address descriptor + EndpointAddr]  sequence?  workload?
/// u8     VarInt  repeated count times                 VarInt     3 × f32
/// ```
///
/// Each descriptor encodes IPv6 in bit 1 and mediation in bit 0. A mediated
/// address carries the agent first, followed by the outer address. Both use
/// the same address family. Each socket address starts with its big-endian port.
#[derive(Debug, Clone)]
pub struct E {
    host_id: HostId,
    addresses: Vec<EndpointAddr>,
    workload: Option<[f32; 3]>,
}

impl E {
    pub fn new(
        is_primary: bool,
        sequence: VarInt,
        workload: Option<[f32; 3]>,
        addresses: impl IntoIterator<Item = EndpointAddr>,
    ) -> Self {
        Self {
            host_id: HostId::new(is_primary, sequence),
            addresses: addresses.into_iter().collect(),
            workload,
        }
    }

    pub fn host_id(&self) -> HostId {
        self.host_id
    }

    pub fn set_host_id(&mut self, host_id: HostId) {
        self.host_id = host_id;
    }

    pub fn is_primary(&self) -> bool {
        self.host_id.is_primary()
    }

    pub fn set_primary(&mut self, primary: bool) {
        self.set_host_id(HostId::new(primary, self.sequence()));
    }

    pub fn sequence(&self) -> VarInt {
        self.host_id.sequence()
    }

    pub fn workload(&self) -> Option<[f32; 3]> {
        self.workload
    }

    pub fn set_workload(&mut self, workload: [f32; 3]) {
        self.workload = Some(workload);
    }

    pub fn addresses(&self) -> &Vec<EndpointAddr> {
        &self.addresses
    }

    /// Take this host's matching addresses in order of first occurrence.
    pub fn into_addresses(mut self, family: Option<Family>) -> Addresses {
        let mut seen = HashSet::new();
        self.addresses.retain(|addr| {
            family.is_none_or(|family| addr.family() == family) && seen.insert(*addr)
        });
        Addresses::from_vec(self.addresses)
    }
}

/// Append E resource data without the resource record header.
pub trait WriteE: BufMut {
    fn put_e(&mut self, record: &E) -> io::Result<()>;
}

impl<T: BufMut> WriteE for T {
    fn put_e(&mut self, record: &E) -> io::Result<()> {
        let count = VarInt::try_from(record.addresses.len()).map_err(io::Error::other)?;
        let mut flags = 0;
        if record.is_primary() {
            flags |= FLAG_PRIMARY;
        }
        if record.sequence() != 0 {
            flags |= FLAG_CLUSTER;
        }
        if record.workload.is_some() {
            flags |= FLAG_LOAD;
        }
        self.put_u8(flags);
        self.put_varint(&count);
        for &address in &record.addresses {
            self.put_u8((address.family() as u8) << 1 | address.kind() as u8);
            self.put_endpoint_addr(address);
        }
        if record.sequence() != 0 {
            self.put_varint(&record.sequence());
        }
        if let Some(workload) = record.workload {
            for value in workload {
                self.put_f32(value);
            }
        }
        Ok(())
    }
}

/// Decode the E body. Any signature trailer belongs to the enclosing resource record.
pub fn be_e(input: &[u8]) -> IResult<&[u8], E> {
    let (input, flags) = be_u8(input)?;
    // A signed body must retain every bit when the record is forwarded.
    let signed = flags & FLAG_SIGNATURE != 0;
    if signed && flags & !(FLAG_PRIMARY | FLAG_CLUSTER | FLAG_LOAD | FLAG_SIGNATURE) != 0 {
        return Err(nom::Err::Error(Error::new(input, ErrorKind::Verify)));
    }
    let (tail, count) = be_varint(input)?;
    if signed && count.encoding_size() != input.len() - tail.len() {
        return Err(nom::Err::Error(Error::new(input, ErrorKind::Verify)));
    }
    let mut input = tail;
    let mut addresses = Vec::new();
    for _ in 0..count.into_u64() {
        let (tail, descriptor) = be_u8(input)?;
        if signed && descriptor & !0b11 != 0 {
            return Err(nom::Err::Error(Error::new(input, ErrorKind::Verify)));
        }
        let family = Family::from(descriptor & 0b10);
        let kind = Kind::from(descriptor & 0b01);
        let (tail, address) = be_endpoint_addr(tail, family, kind)?;
        addresses.push(address);
        input = tail;
    }
    let (input, sequence) = if flags & FLAG_CLUSTER != 0 {
        let (tail, sequence) = be_varint(input)?;
        if signed && (sequence == 0 || sequence.encoding_size() != input.len() - tail.len()) {
            return Err(nom::Err::Error(Error::new(input, ErrorKind::Verify)));
        }
        (tail, sequence)
    } else {
        (input, VarInt::default())
    };
    let (input, workload) = if flags & FLAG_LOAD != 0 {
        let (input, first) = be_f32(input)?;
        let (input, second) = be_f32(input)?;
        let (input, third) = be_f32(input)?;
        (input, Some([first, second, third]))
    } else {
        (input, None)
    };
    Ok((
        input,
        E {
            host_id: HostId::new(flags & FLAG_PRIMARY != 0, sequence),
            addresses,
            workload,
        },
    ))
}

impl fmt::Display for E {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, address) in self.addresses.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{address}")?;
        }
        Ok(())
    }
}
