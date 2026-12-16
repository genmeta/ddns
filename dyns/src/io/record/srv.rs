use std::{fmt, io};

use bytes::BufMut;
use nom::{IResult, number::streaming::be_u16};

use crate::io::name::{Name, be_name, validated_name};

/// SRV resource data in wire order (RFC 2782).
///
/// ```text
/// +----------+----------+----------+--------------------+
/// | Priority | Weight   | Port     | Target             |
/// | 16 bits  | 16 bits  | 16 bits  | DNS name           |
/// +----------+----------+----------+--------------------+
/// ```
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Srv {
    priority: u16,
    weight: u16,
    port: u16,
    target: Name,
}

impl Srv {
    pub fn new(priority: u16, weight: u16, port: u16, target: Name) -> Self {
        Self {
            priority,
            weight,
            port,
            target,
        }
    }

    pub fn priority(&self) -> u16 {
        self.priority
    }

    pub fn weight(&self) -> u16 {
        self.weight
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn target(&self) -> &Name {
        &self.target
    }
}

/// Append SRV resource data with an uncompressed target name.
pub trait WriteSrv: BufMut {
    fn put_srv(&mut self, srv: &Srv) -> io::Result<()>;
}

impl<T: BufMut> WriteSrv for T {
    fn put_srv(&mut self, srv: &Srv) -> io::Result<()> {
        let target = validated_name(&srv.target)?;
        self.put_u16(srv.priority);
        self.put_u16(srv.weight);
        self.put_u16(srv.port);
        for label in target.split_terminator('.') {
            self.put_u8(label.len() as u8);
            self.put_slice(label.as_bytes());
        }
        self.put_u8(0);
        Ok(())
    }
}

impl fmt::Display for Srv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.priority, self.weight, self.port, self.target
        )
    }
}

/// Decode an SRV record, including target compression used by mDNS peers.
pub fn be_srv<'a>(input: &'a [u8], origin: &'a [u8]) -> IResult<&'a [u8], Srv> {
    let (remain, priority) = be_u16(input)?;
    let (remain, weight) = be_u16(remain)?;
    let (remain, port) = be_u16(remain)?;
    let (remain, target) = be_name(remain, origin)?;
    Ok((remain, Srv::new(priority, weight, port, target)))
}
