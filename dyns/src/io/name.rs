use std::{collections::HashMap, io};

use bytes::BufMut;
use nom::{IResult, bytes::streaming::take, number::streaming::be_u8};

use super::packet::PacketWriter;

/// DNS name expanded into its dotted form. The wire encoding is a sequence of
/// length-prefixed labels followed by a zero octet or a compression pointer.
///
/// ```text
/// Label:   00LLLLLL [L label bytes]
/// Root:    00000000
/// Pointer: 11OOOOOO OOOOOOOO  (14-bit offset from the start of the packet)
/// ```
pub type Name = String;

pub(crate) const MAX_WIRE_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const MAX_POINTERS: usize = 16;

pub fn be_name<'a>(input: &'a [u8], origin: &'a [u8]) -> IResult<&'a [u8], Name> {
    let mut labels = Vec::new();
    let (remain, ()) = be_labels(input, origin, |label| {
        labels.push(String::from_utf8_lossy(label).into_owned());
    })?;
    let name = if labels.is_empty() {
        ".".to_owned()
    } else {
        labels.join(".")
    };
    Ok((remain, name))
}

/// Visit expanded labels without losing their boundaries or original octets.
pub(crate) fn be_labels<'a>(
    mut input: &'a [u8],
    origin: &'a [u8],
    mut visit: impl FnMut(&[u8]),
) -> IResult<&'a [u8], ()> {
    let mut wire_len = 1; // The expanded name includes the root label.
    let mut after_pointer = None;
    let mut visited = [0; MAX_POINTERS];
    let mut jumps = 0;
    loop {
        let (remain, len) = be_u8(input)?;
        if len == 0 {
            return Ok((after_pointer.unwrap_or(remain), ()));
        }
        if len & 0xc0 == 0xc0 {
            let (remain, low) = be_u8(remain)?;
            let offset = usize::from(u16::from_be_bytes([len & 0x3f, low]));
            if jumps == MAX_POINTERS || offset >= origin.len() || visited[..jumps].contains(&offset)
            {
                return Err(invalid_name(input));
            }
            visited[jumps] = offset;
            jumps += 1;
            after_pointer.get_or_insert(remain);
            input = &origin[offset..];
            continue;
        }

        let len = usize::from(len);
        wire_len += 1 + len;
        if len > MAX_LABEL_LEN || wire_len > MAX_WIRE_NAME_LEN {
            return Err(invalid_name(input));
        }
        let (remain, label) = take(len)(remain)?;
        visit(label);
        input = remain;
    }
}

fn invalid_name(input: &[u8]) -> nom::Err<nom::error::Error<&[u8]>> {
    nom::Err::Error(nom::error::Error::new(input, nom::error::ErrorKind::Verify))
}

/// Offsets of fully encoded suffixes in the current packet.
#[derive(Debug, Default)]
pub struct NameCompression {
    suffix_offsets: HashMap<String, u16>,
}

impl NameCompression {
    pub fn new() -> Self {
        Self::default()
    }
}

pub(super) fn validated_name(name: &str) -> io::Result<&str> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        return Ok(trimmed);
    }

    if trimmed.len() > MAX_WIRE_NAME_LEN - 2
        || trimmed
            .split('.')
            .any(|label| label.is_empty() || label.len() > MAX_LABEL_LEN)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS name length or label",
        ));
    }

    Ok(trimmed)
}

/// Append a name to a DNS packet that starts at byte zero of `buf`.
pub fn put_name(buf: &mut Vec<u8>, name: &str, ctx: &mut NameCompression) -> io::Result<usize> {
    put_name_at(buf, name, ctx, 0)
}

impl PacketWriter<'_> {
    pub(super) fn put_name(&mut self, name: &str) -> io::Result<usize> {
        put_name_at(self.buf, name, &mut self.compression, self.start)
    }
}

fn put_name_at(
    buf: &mut Vec<u8>,
    name: &str,
    ctx: &mut NameCompression,
    packet_start: usize,
) -> io::Result<usize> {
    let start_len = buf.len();
    let trimmed = validated_name(name)?;
    let mut suffix = trimmed;
    let mut written_suffixes = Vec::new();
    for label in trimmed.split_terminator('.') {
        if let Some(offset) = ctx.suffix_offsets.get(suffix).copied() {
            buf.put_u16(0xc000 | offset);
            return Ok(buf.len() - start_len);
        }

        let offset = buf.len() - packet_start;
        if offset <= 0x3fff {
            written_suffixes.push((suffix, offset as u16));
        }
        buf.put_u8(label.len() as u8);
        buf.put_slice(label.as_bytes());
        suffix = suffix.get(label.len() + 1..).unwrap_or("");
    }

    buf.put_u8(0);
    // Only point at fully encoded suffixes, so encoding never builds pointer chains.
    for (suffix, offset) in written_suffixes {
        ctx.suffix_offsets
            .entry(suffix.to_owned())
            .or_insert(offset);
    }
    Ok(buf.len() - start_len)
}
