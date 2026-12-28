use std::{fmt, io};

use nom::{
    IResult,
    error::{Error, ErrorKind},
};
use rustls::crypto::CryptoProvider;
use rustls_pki_types::CertificateDer;

use super::{
    header::{Flags, Header, WriteHeader, be_header},
    name::NameCompression,
    question::{QueryClass, QueryType, Question, be_question},
    record::{Class, E, RData, ResourceRecord, be_record},
};

/// DNS message sections in wire order.
///
/// ```text
/// +---------------------------------------+
/// | Header                    (12 bytes)  |
/// | Questions                 (QDCOUNT)   |
/// | Answer records            (ANCOUNT)   |
/// | Authority records         (NSCOUNT)   |
/// | Additional records        (ARCOUNT)   |
/// +---------------------------------------+
/// ```
#[derive(Debug, Clone, Default)]
pub struct Packet {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<ResourceRecord>,
    pub nameservers: Vec<ResourceRecord>,
    pub additional: Vec<ResourceRecord>,
}

impl Packet {
    pub fn id(&self) -> u16 {
        self.header.id
    }
    pub fn is_query(&self) -> bool {
        !self.is_response()
    }
    pub fn is_response(&self) -> bool {
        self.header.flags.response()
    }

    pub fn query(name: impl Into<String>, id: u16) -> Self {
        Self {
            header: Header {
                id,
                questions_count: 1,
                ..Header::default()
            },
            // DHTTP mDNS peers historically query with QTYPE=A and answer with E records.
            questions: vec![Question {
                name: name.into(),
                qtype: QueryType::A,
                qclass: QueryClass::IN,
                prefer_unicast: false,
            }],
            ..Self::default()
        }
    }

    pub fn answer_e_records<'a>(
        id: u16,
        records: impl IntoIterator<Item = (&'a str, &'a [E])>,
    ) -> Self {
        let answers = records
            .into_iter()
            .flat_map(|(name, records)| {
                records
                    .iter()
                    .cloned()
                    .map(move |record| ResourceRecord::new(name, Class::IN, 300, RData::E(record)))
            })
            .collect();
        Self::answer_records(id, answers)
    }

    pub fn answer_records(id: u16, answers: Vec<ResourceRecord>) -> Self {
        Self {
            header: Header {
                id,
                flags: Flags::new().with_response(true),
                answers_count: u16::try_from(answers.len()).unwrap_or(u16::MAX),
                ..Header::default()
            },
            answers,
            ..Self::default()
        }
    }

    /// Encode the packet, preserving each E record's credential.
    pub fn to_bytes(&self) -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        buf.put_packet(self)?;
        Ok(buf)
    }
}

/// Append an independent DNS packet, preserving existing bytes on error.
pub trait WritePacket {
    /// Write existing credentials without signing or refreshing them.
    fn put_packet(&mut self, packet: &Packet) -> io::Result<()>;
}

impl WritePacket for Vec<u8> {
    fn put_packet(&mut self, packet: &Packet) -> io::Result<()> {
        let start = self.len();
        let mut writer = PacketWriter {
            buf: self,
            start,
            compression: NameCompression::new(),
        };
        let result = writer.put_packet(packet);
        if result.is_err() {
            self.truncate(start);
        }
        result
    }
}

pub(super) struct PacketWriter<'a> {
    pub(super) buf: &'a mut Vec<u8>,
    pub(super) start: usize,
    pub(super) compression: NameCompression,
}

impl PacketWriter<'_> {
    fn put_packet(&mut self, packet: &Packet) -> io::Result<()> {
        self.buf.put_header(&Header {
            id: packet.id(),
            flags: packet.header.flags,
            questions_count: section_count(packet.questions.len())?,
            answers_count: section_count(packet.answers.len())?,
            nameservers_count: section_count(packet.nameservers.len())?,
            additional_count: section_count(packet.additional.len())?,
        });
        for question in &packet.questions {
            self.put_question(question)?;
        }
        for record in packet
            .answers
            .iter()
            .chain(&packet.nameservers)
            .chain(&packet.additional)
        {
            self.put_record(record)?;
        }
        Ok(())
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "DNS packet ID={} QR={} AA={} RCODE={:?}",
            self.id(),
            self.is_response(),
            self.header.flags.authoritative(),
            self.header.flags.response_code(),
        )?;
        if !self.questions.is_empty() {
            writeln!(f, "  Questions:")?;
            for question in &self.questions {
                writeln!(
                    f,
                    "    {} {:?} {:?}",
                    question.name(),
                    question.qclass(),
                    question.qtype()
                )?;
            }
        }
        for (section, records) in [
            ("Answers", &self.answers),
            ("Authority", &self.nameservers),
            ("Additional", &self.additional),
        ] {
            if !records.is_empty() {
                writeln!(f, "  {section}:")?;
                for record in records {
                    writeln!(
                        f,
                        "    {} {} {:?} {:?} {}",
                        record.name(),
                        record.ttl(),
                        record.cls(),
                        record.typ(),
                        record.data()
                    )?;
                }
            }
        }
        Ok(())
    }
}

fn section_count(len: usize) -> io::Result<u16> {
    u16::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS length exceeds 65535"))
}

/// Decode a DNS packet with the E record verification policy of [`be_record`].
pub fn be_packet<'a>(
    input: &'a [u8],
    verification: Option<(&[CertificateDer<'_>], &CryptoProvider)>,
) -> IResult<&'a [u8], Packet> {
    let (mut remain, header) = be_header(input)?;
    validate_section_counts(remain, &header)?;

    let mut questions = Vec::new();
    for _ in 0..header.questions_count {
        let (tail, question) = be_question(remain, input)?;
        remain = tail;
        questions.push(question);
    }
    let mut parse_records = |count| {
        let mut records = Vec::new();
        for _ in 0..count {
            let (tail, record) = be_record(remain, input, verification)?;
            remain = tail;
            records.extend(record);
        }
        Ok(records)
    };
    let answers = parse_records(header.answers_count)?;
    let nameservers = parse_records(header.nameservers_count)?;
    let additional = parse_records(header.additional_count)?;
    Ok((
        remain,
        Packet {
            header,
            questions,
            answers,
            nameservers,
            additional,
        },
    ))
}

const MIN_QUESTION_WIRE_LEN: usize = 5;
const MIN_RESOURCE_RECORD_WIRE_LEN: usize = 11;

fn validate_section_counts<'a>(
    input: &'a [u8],
    header: &Header,
) -> Result<(), nom::Err<Error<&'a [u8]>>> {
    let records: usize = [
        header.answers_count,
        header.nameservers_count,
        header.additional_count,
    ]
    .into_iter()
    .map(usize::from)
    .sum();
    let minimum = usize::from(header.questions_count) * MIN_QUESTION_WIRE_LEN
        + records * MIN_RESOURCE_RECORD_WIRE_LEN;
    if minimum > input.len() {
        return Err(nom::Err::Failure(Error::new(input, ErrorKind::Verify)));
    }
    Ok(())
}
