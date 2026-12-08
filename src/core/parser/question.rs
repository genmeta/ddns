use std::io;

use bytes::BufMut;
use nom::{IResult, number::streaming::be_u16};

use super::name::{Name, NameCompression, be_name, put_name};

/// DNS question layout (RFC 1035).
///
/// ```text
/// +-----------------+---------+---------+
/// | QNAME           | QTYPE   | QCLASS  |
/// | DNS name        | 16 bits | 16 bits |
/// +-----------------+---------+---------+
/// ```
///
/// In mDNS the high bit of QCLASS requests a unicast response.
#[derive(Debug, Clone)]
pub struct Question {
    pub name: Name,
    pub prefer_unicast: bool,
    pub qtype: QueryType,
    pub qclass: QueryClass,
}

impl Question {
    pub(super) fn write(&self, buf: &mut Vec<u8>, ctx: &mut NameCompression) -> io::Result<()> {
        put_name(buf, self.name(), ctx)?;
        buf.put_u16(self.qtype.into());
        buf.put_u16(u16::from(self.qclass) & 0x7fff | if self.prefer_unicast { 0x8000 } else { 0 });
        Ok(())
    }

    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn prefer_unicast(&self) -> bool {
        self.prefer_unicast
    }
    pub fn qtype(&self) -> QueryType {
        self.qtype
    }
    pub fn qclass(&self) -> QueryClass {
        self.qclass
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum QueryType {
    A,
    AAAA,
    Cname,
    Ptr,
    Txt,
    Srv,
    Any,
    E,
    /// Legacy IPv6 endpoint query (267).
    E6,
    /// Legacy mediated IPv4 endpoint query (268).
    EE,
    /// Legacy mediated IPv6 endpoint query (269).
    EE6,
    Unknown(u16),
}

impl From<u16> for QueryType {
    fn from(code: u16) -> Self {
        match code {
            1 => Self::A,
            5 => Self::Cname,
            12 => Self::Ptr,
            16 => Self::Txt,
            28 => Self::AAAA,
            33 => Self::Srv,
            255 => Self::Any,
            266 => Self::E,
            267 => Self::E6,
            268 => Self::EE,
            269 => Self::EE6,
            _ => Self::Unknown(code),
        }
    }
}

impl From<QueryType> for u16 {
    fn from(typ: QueryType) -> Self {
        match typ {
            QueryType::A => 1,
            QueryType::Cname => 5,
            QueryType::Ptr => 12,
            QueryType::Txt => 16,
            QueryType::AAAA => 28,
            QueryType::Srv => 33,
            QueryType::Any => 255,
            QueryType::E => 266,
            QueryType::E6 => 267,
            QueryType::EE => 268,
            QueryType::EE6 => 269,
            QueryType::Unknown(code) => code,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum QueryClass {
    IN,
    CS,
    CH,
    HS,
    Any,
    Unknown(u16),
}

impl From<u16> for QueryClass {
    fn from(code: u16) -> Self {
        match code {
            1 => Self::IN,
            2 => Self::CS,
            3 => Self::CH,
            4 => Self::HS,
            255 => Self::Any,
            _ => Self::Unknown(code),
        }
    }
}

impl From<QueryClass> for u16 {
    fn from(class: QueryClass) -> Self {
        match class {
            QueryClass::IN => 1,
            QueryClass::CS => 2,
            QueryClass::CH => 3,
            QueryClass::HS => 4,
            QueryClass::Any => 255,
            QueryClass::Unknown(code) => code,
        }
    }
}

pub fn be_question<'a>(input: &'a [u8], origin: &'a [u8]) -> IResult<&'a [u8], Question> {
    let (remain, name) = be_name(input, origin)?;
    let (remain, qtype) = be_u16(remain)?;
    let (remain, qclass) = be_u16(remain)?;
    Ok((
        remain,
        Question {
            name,
            prefer_unicast: qclass & 0x8000 != 0,
            qtype: qtype.into(),
            qclass: (qclass & 0x7fff).into(),
        },
    ))
}

#[cfg(test)]
#[path = "../../../tests/unit/core/parser/question.rs"]
mod tests;
