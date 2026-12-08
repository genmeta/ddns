use std::{fmt, io};

use nom::{
    IResult,
    error::{Error, ErrorKind},
};

use super::{
    endpoint::ERecord,
    header::{Flags, Header, WriteHeader, be_header},
    name::NameCompression,
    question::{QueryClass, QueryType, Question, be_question},
    record::{Class, RData, ResourceRecord, be_record},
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
        records: impl IntoIterator<Item = (&'a str, &'a [ERecord])>,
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

    pub fn to_bytes(&self) -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        buf.put_header(&Header {
            id: self.id(),
            flags: self.header.flags,
            questions_count: section_count(self.questions.len())?,
            answers_count: section_count(self.answers.len())?,
            nameservers_count: section_count(self.nameservers.len())?,
            additional_count: section_count(self.additional.len())?,
        });
        let mut ctx = NameCompression::default();
        for question in &self.questions {
            question.write(&mut buf, &mut ctx)?;
        }
        for record in self
            .answers
            .iter()
            .chain(&self.nameservers)
            .chain(&self.additional)
        {
            record.write(&mut buf, &mut ctx)?;
        }
        Ok(buf)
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

pub fn be_packet(input: &[u8]) -> IResult<&[u8], Packet> {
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
            let (tail, record) = be_record(remain, input)?;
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

#[cfg(test)]
#[path = "../../../tests/unit/core/parser/packet.rs"]
mod tests;
