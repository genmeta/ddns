use bitfield_struct::bitfield;
use bytes::BufMut;
use nom::number::streaming::be_u16;

/// DNS header, twelve bytes in network order (RFC 1035).
///
/// ```text
///                                      16 bits
///                 +-----------------------------------------------+
///                 |                      ID                       |
///                 +-----------------------------------------------+
///                 |                     FLAGS                     |
///                 +-----------------------------------------------+
///                 |                    QDCOUNT                    |
///                 +-----------------------------------------------+
///                 |                    ANCOUNT                    |
///                 +-----------------------------------------------+
///                 |                    NSCOUNT                    |
///                 +-----------------------------------------------+
///                 |                    ARCOUNT                    |
///                 +-----------------------------------------------+
/// ```
#[derive(Debug, Clone, Default)]
pub struct Header {
    pub id: u16,
    pub flags: Flags,
    pub questions_count: u16,
    pub answers_count: u16,
    pub nameservers_count: u16,
    pub additional_count: u16,
}

/// Header flags from the most significant bit to the least significant bit.
///
/// ```text
///  0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
/// +--+-----------+--+--+--+--+--+--+--+-----------+
/// |QR|  Opcode   |AA|TC|RD|RA|Z |AD|CD|   RCODE   |
/// +--+-----------+--+--+--+--+--+--+--+-----------+
/// ```
#[bitfield(u16, order = Msb)]
#[derive(PartialEq, Eq)]
pub struct Flags {
    pub response: bool,
    #[bits(4)]
    pub opcode: Opcode,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub zero: bool,
    pub authenticated_data: bool,
    pub checking_disabled: bool,
    #[bits(4)]
    pub response_code: ResponseCode,
}

/// The OPCODE value according to RFC 1035
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[repr(u16)]
pub enum Opcode {
    /// Normal query
    StandardQuery = 0,
    /// Inverse query (query a name by IP)
    InverseQuery = 1,
    /// Server status request
    ServerStatusRequest = 2,
    /// Reserved opcode for future use
    Reserved(u8),
}

impl Opcode {
    const fn into_bits(self) -> u8 {
        match self {
            Self::StandardQuery => 0,
            Self::InverseQuery => 1,
            Self::ServerStatusRequest => 2,
            Self::Reserved(value) => value,
        }
    }

    const fn from_bits(value: u8) -> Self {
        match value {
            0 => Self::StandardQuery,
            1 => Self::InverseQuery,
            2 => Self::ServerStatusRequest,
            _ => Self::Reserved(value),
        }
    }
}

// The RCODE value according to RFC 1035
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[repr(u16)]
pub enum ResponseCode {
    NoError = 0,
    FormatError = 1,
    ServerFailure = 2,
    NameError = 3,
    NotImplemented = 4,
    Refused = 5,
    Reserved(u8),
}

impl ResponseCode {
    const fn into_bits(self) -> u8 {
        match self {
            Self::NoError => 0,
            Self::FormatError => 1,
            Self::ServerFailure => 2,
            Self::NameError => 3,
            Self::NotImplemented => 4,
            Self::Refused => 5,
            Self::Reserved(value) => value,
        }
    }

    const fn from_bits(value: u8) -> Self {
        match value {
            0 => Self::NoError,
            1 => Self::FormatError,
            2 => Self::ServerFailure,
            3 => Self::NameError,
            4 => Self::NotImplemented,
            5 => Self::Refused,
            _ => Self::Reserved(value),
        }
    }
}

pub fn be_header(input: &[u8]) -> nom::IResult<&[u8], Header> {
    let (remain, id) = be_u16(input)?;
    let (remain, flags) = be_u16(remain)?;
    let flags = Flags::from(flags);
    let (remain, questions) = be_u16(remain)?;
    let (remain, answers) = be_u16(remain)?;
    let (remain, nameservers) = be_u16(remain)?;
    let (remain, additional) = be_u16(remain)?;
    Ok((
        remain,
        Header {
            id,
            flags,
            questions_count: questions,
            answers_count: answers,
            nameservers_count: nameservers,
            additional_count: additional,
        },
    ))
}

pub trait WriteHeader {
    fn put_header(&mut self, header: &Header);
}

impl<T: BufMut> WriteHeader for T {
    fn put_header(&mut self, header: &Header) {
        self.put_u16(header.id);
        self.put_u16(header.flags.into());
        self.put_u16(header.questions_count);
        self.put_u16(header.answers_count);
        self.put_u16(header.nameservers_count);
        self.put_u16(header.additional_count);
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/core/parser/header.rs"]
mod tests;
