//! Signing credentials and signature trailers for E resource records.

use std::{io, sync::Arc};

use bytes::{BufMut, Bytes};
use nom::{
    IResult, Parser,
    combinator::verify,
    multi::length_data,
    number::streaming::{be_u16, be_u32},
};
use rustls::{SignatureScheme, crypto::CryptoProvider};
use rustls_pki_types::{CertificateDer, UnixTime};
use webpki::{EndEntityCert, KeyUsage, anchor_from_trusted_cert};
use x509_parser::parse_x509_certificate;

use crate::{Endpoint, io::ResourceRecord};

/// The publishing endpoint and the exact scheme to use for each E resource record.
#[derive(Debug, Clone)]
pub struct Signer {
    owner: Arc<Endpoint>,
    scheme: SignatureScheme,
}

impl Signer {
    pub fn new(owner: Arc<Endpoint>, scheme: SignatureScheme) -> Self {
        Self { owner, scheme }
    }

    pub fn owner(&self) -> &Arc<Endpoint> {
        &self.owner
    }

    pub fn schema(&self) -> SignatureScheme {
        self.scheme
    }

    /// Issue a credential for one E record, ignoring any previous credential.
    pub fn sign(&self, record: &ResourceRecord) -> io::Result<Credential> {
        let cert = self.owner.leaf_cert().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing or invalid leaf certificate",
            )
        })?;
        let key = self.owner.signing_key();
        if key.public_key().as_deref() != Some(cert.public_key().raw) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "signing key does not match the leaf certificate",
            ));
        }
        let signer = key.choose_scheme(&[self.scheme]).ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "unsupported signature scheme")
        })?;
        let mut credential = Credential {
            cert: self.owner.cert_chain()[0].clone(),
            schema: self.scheme,
            signed_at: u32::try_from(UnixTime::now().as_secs())
                .map_err(|_| io::Error::other("signing time exceeds u32 Unix seconds"))?,
            signature: Bytes::new(),
        };
        let message = record.signing_buffer(&credential)?;
        credential.signature = signer.sign(&message).map_err(io::Error::other)?.into();
        Ok(credential)
    }
}

/// An owned E record signature that can be verified or forwarded independently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub cert: CertificateDer<'static>,
    pub schema: SignatureScheme,
    pub signed_at: u32,
    pub signature: Bytes,
}

impl Credential {
    /// Verify the issuer, client-auth usage and signature against this E record.
    pub fn verify(
        &self,
        record: &ResourceRecord,
        roots: &[CertificateDer<'_>],
        provider: &CryptoProvider,
    ) -> io::Result<()> {
        let message = record.signing_buffer(self)?;
        let cert = EndEntityCert::try_from(&self.cert)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid leaf certificate"))?;
        let algorithms = provider.signature_verification_algorithms;
        let (_, verifiers) = algorithms
            .mapping
            .iter()
            .find(|(id, _)| *id == self.schema)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "unsupported signature scheme")
            })?;
        let anchors: Vec<_> = roots
            .iter()
            .filter_map(|root| anchor_from_trusted_cert(root).ok())
            .collect();
        cert.verify_for_usage(
            algorithms.all,
            &anchors,
            &[],
            UnixTime::now(),
            KeyUsage::client_auth(),
            None,
            None,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "untrusted signing certificate"))?;
        if !verifiers.iter().any(|algorithm| {
            cert.verify_signature(*algorithm, &message, &self.signature)
                .is_ok()
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid E record signature",
            ));
        }
        Ok(())
    }

    pub(crate) fn put_metadata(&self, buf: &mut impl BufMut) {
        buf.put_u16(self.cert.len() as u16);
        buf.put_slice(&self.cert);
        buf.put_u16(self.schema.into());
        buf.put_u32(self.signed_at);
    }

    pub(crate) fn put_signature(&self, buf: &mut impl BufMut) {
        buf.put_u16(self.signature.len() as u16);
        buf.put_slice(&self.signature);
    }
}

pub(crate) fn be_credential(input: &[u8]) -> IResult<&[u8], Credential> {
    let (input, cert) = verify(length_data(be_u16), |der: &[u8]| {
        matches!(parse_x509_certificate(der), Ok(([], _)))
    })
    .parse(input)?;
    let (input, schema) = be_u16(input)?;
    let (input, signed_at) = be_u32(input)?;
    let (tail, signature) = verify(length_data(be_u16), |s: &[u8]| !s.is_empty()).parse(input)?;
    Ok((
        tail,
        Credential {
            cert: CertificateDer::from(cert.to_vec()),
            schema: schema.into(),
            signed_at,
            signature: Bytes::copy_from_slice(signature),
        },
    ))
}
