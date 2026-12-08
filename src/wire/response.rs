//! DDNS lookup response. A big-endian u32 count precedes the records. Each
//! record contains five fields in this order: content digest, signature input,
//! signature, DNS packet, and DER leaf. Each field has a big-endian u32 length.
//!
//! ```text
//! u32 count
//!   repeated count times:
//!     u32 len + content-digest bytes
//!     u32 len + signature-input bytes
//!     u32 len + signature bytes
//!     u32 len + DNS packet bytes
//!     u32 len + DER leaf certificate bytes
//! ```

use std::borrow::Borrow;

use bytes::BufMut;
use dhttp_identity::certificate::CertificateChainKey;
use nom::{IResult, bytes::streaming::take, number::streaming::be_u32};
use qtls::CertificateDer;

use super::signature::SignatureFields;

pub(crate) const MAX_RESPONSE_RECORDS: usize = 256;
const MIN_RECORD_BYTES: usize = 5 * size_of::<u32>();

/// One DNS + certificate pair inside a [`MultiResponse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseRecord {
    /// RFC 9421/9530-style publisher signature fields. The wire format permits
    /// empty fields, which DDNS resolvers reject during lookup.
    pub signature_fields: SignatureFields,
    /// Serialised DNS packet bytes.
    pub dns: Vec<u8>,
    /// DER-encoded leaf certificate of the publisher, or empty when unavailable.
    pub cert: Vec<u8>,
}

impl ResponseRecord {
    pub fn new(signature_fields: SignatureFields, dns: Vec<u8>, cert: Vec<u8>) -> Self {
        Self {
            signature_fields,
            dns,
            cert,
        }
    }

    pub fn unsigned(dns: Vec<u8>, cert: Vec<u8>) -> Self {
        Self::new(SignatureFields::empty(), dns, cert)
    }

    /// SHA-256 fingerprint of the publisher certificate as lowercase hex.
    /// Returns `None` when the cert field is empty.
    pub fn cert_fingerprint_hex(&self) -> Option<String> {
        (!self.cert.is_empty()).then(|| super::signature::cert_fingerprint_hex(&self.cert))
    }

    pub fn publisher_certificate_chain_key(&self) -> Option<CertificateChainKey> {
        if self.cert.is_empty() {
            return None;
        }

        let cert = CertificateDer::from(self.cert.as_slice());
        dhttp_identity::identity::extract_dhttp_subject_key_identifier(std::slice::from_ref(&cert))
            .ok()
            .map(|ski| ski.chain().clone())
    }
}

/// HTTP response body carrying zero or more DNS records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiResponse {
    pub records: Vec<ResponseRecord>,
}

impl MultiResponse {
    pub fn new(iter: impl IntoIterator<Item = ResponseRecord>) -> Self {
        Self {
            records: iter.into_iter().collect(),
        }
    }

    pub fn encoding_size(&self) -> usize {
        4 + self
            .records
            .iter()
            .map(|record| {
                4 + record.signature_fields.content_digest.len()
                    + 4
                    + record.signature_fields.signature_input.len()
                    + 4
                    + record.signature_fields.signature.len()
                    + 4
                    + record.dns.len()
                    + 4
                    + record.cert.len()
            })
            .sum::<usize>()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.encoding_size());
        buf.put_multi_response(self);
        buf
    }

    pub fn encode_records<I, R>(records: I) -> Vec<u8>
    where
        I: IntoIterator<Item = R>,
        R: Borrow<ResponseRecord>,
    {
        let mut buf = Vec::new();
        buf.put_u32(0);

        let mut count = 0u32;
        for record in records {
            count = count
                .checked_add(1)
                .expect("multi response record count exceeds u32 range");
            put_response_record(&mut buf, record.borrow());
        }

        buf[..4].copy_from_slice(&count.to_be_bytes());
        buf
    }
}

pub trait WriteMultiResponse {
    fn put_multi_response(&mut self, response: &MultiResponse);
}

impl<B: BufMut> WriteMultiResponse for B {
    fn put_multi_response(&mut self, response: &MultiResponse) {
        let count = u32::try_from(response.records.len())
            .expect("multi response record count exceeds u32 range");
        self.put_u32(count);
        for record in &response.records {
            put_response_record(self, record);
        }
    }
}

fn put_response_record<B: BufMut>(buf: &mut B, record: &ResponseRecord) {
    put_field(buf, &record.signature_fields.content_digest);
    put_field(buf, &record.signature_fields.signature_input);
    put_field(buf, &record.signature_fields.signature);
    put_field(buf, &record.dns);
    put_field(buf, &record.cert);
}

fn put_field<B: BufMut>(buf: &mut B, value: &[u8]) {
    let len = u32::try_from(value.len()).expect("multi response field exceeds u32 range");
    buf.put_u32(len);
    buf.put_slice(value);
}

pub fn be_multi_response(input: &[u8]) -> IResult<&[u8], MultiResponse> {
    let (mut input, count) = be_u32(input)?;
    let count = count as usize;
    if count > MAX_RESPONSE_RECORDS {
        return Err(nom::Err::Failure(nom::error::Error::new(
            input,
            nom::error::ErrorKind::Verify,
        )));
    }
    if count > input.len() / MIN_RECORD_BYTES {
        return Err(nom::Err::Incomplete(nom::Needed::new(
            count * MIN_RECORD_BYTES - input.len(),
        )));
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let (rest, content_digest) = be_field(input)?;
        let (rest, signature_input) = be_field(rest)?;
        let (rest, signature) = be_field(rest)?;
        let (rest, dns) = be_field(rest)?;
        let (rest, cert) = be_field(rest)?;
        records.push(ResponseRecord::new(
            SignatureFields {
                content_digest,
                signature_input,
                signature,
            },
            dns,
            cert,
        ));
        input = rest;
    }
    Ok((input, MultiResponse { records }))
}

fn be_field(input: &[u8]) -> IResult<&[u8], Vec<u8>> {
    let (input, len) = be_u32(input)?;
    let (input, value) = take(len as usize)(input)?;
    Ok((input, value.to_vec()))
}

#[cfg(test)]
#[path = "../../tests/unit/wire/response.rs"]
mod tests;
