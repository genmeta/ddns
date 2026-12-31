//! Lookup and publication of individually signed E records over HTTP/3 through dhttp.

pub(crate) mod client;
mod server;

use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub use client::{BuildError, EncodeAuthorityError, H3NameService};
use ddns::{
    HostId, VarInt,
    io::{Class, RData, ResourceRecord},
};
use qtls::{CertificateDer, ServerName};
use rustls::{client::verify_server_name, server::ParsedCertificate};
pub use server::NameServer;
use tokio::io::{AsyncRead, AsyncReadExt};
use x509_parser::{
    certificate::X509Certificate, extensions::ParsedExtension,
    oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
};

pub(crate) const PUBLISH: &str = "/api/v2/publish";
pub(crate) const LOOKUP: &str = "/api/v2/lookup";
pub(crate) const LEASE: &str = "dhttp-dns-lease-millis";
pub(crate) const CONTENT_TYPE: &str = "application/octet-stream";
pub(crate) const TTL: u32 = 300;
pub(crate) const DNS_PACKET_LIMIT: usize = u16::MAX as usize;
pub(crate) const MAX_LOOKUP_RESPONSE_BYTES: usize = 1024 * 1024;

pub(crate) const MAX_SIGNATURE_AGE: u64 = 24 * 60 * 60;
pub(crate) const MAX_SIGNATURE_CLOCK_SKEW: u64 = 5 * 60;

pub(crate) async fn read_body_limited(
    body: impl AsyncRead + Unpin,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    body.take(limit as u64 + 1).read_to_end(&mut bytes).await?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DDNS body exceeds {limit} bytes"),
        ));
    }
    Ok(bytes)
}

pub(crate) struct Publisher {
    pub id: HostId,
    pub valid_until: SystemTime,
    pub can_publish: bool,
}

/// Verify the signed name independently of the H3 connection forwarding it.
pub(crate) fn verified_publisher(
    record: &ResourceRecord,
    roots: &[CertificateDer<'_>],
    now: u64,
) -> Option<Publisher> {
    let RData::E(data) = record.data() else {
        return None;
    };
    if record.cls != Class::IN
        || record.multicast_unique
        || data.addresses().iter().any(|addr| !addr.is_valid())
    {
        return None;
    }
    let credential = record.credential.as_ref()?;
    let created = u64::from(credential.signed_at);
    if created < now.saturating_sub(MAX_SIGNATURE_AGE)
        || created > now.saturating_add(MAX_SIGNATURE_CLOCK_SKEW)
    {
        return None;
    }
    credential
        .verify(record, roots, &qtls::default_provider())
        .ok()?;
    let name = ServerName::try_from(record.name()).ok()?;
    let leaf = ParsedCertificate::try_from(&credential.cert).ok()?;
    verify_server_name(&leaf, &name).ok()?;
    let (_, cert) = x509_parser::parse_x509_certificate(&credential.cert).ok()?;
    let (id, can_publish) = publisher_identity(&cert)?;
    let expires = u64::try_from(cert.validity().not_after.timestamp()).ok()?;
    Some(Publisher {
        id,
        valid_until: UNIX_EPOCH + Duration::from_secs(expires.min(created + MAX_SIGNATURE_AGE)),
        can_publish,
    })
}

pub(crate) fn publisher_identity(cert: &X509Certificate<'_>) -> Option<(HostId, bool)> {
    let extension = cert
        .get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
        .ok()??;
    let ParsedExtension::SubjectKeyIdentifier(ski) = extension.parsed_extension() else {
        return None;
    };
    // Match Endpoint::subject_id() for both sequence:id and sequence:kind:id.
    let mut fields = str::from_utf8(ski.0).ok()?.split(':');
    let sequence = VarInt::from_u64(fields.next()?.parse().ok()?).ok()?;
    let second = fields.next()?;
    let third = fields.next();
    if fields.next().is_some() || third.unwrap_or(second).is_empty() {
        return None;
    }
    let usage = cert.extended_key_usage().ok()?;
    let is_primary = match &usage {
        Some(usage) => usage.value.client_auth && usage.value.server_auth,
        // Legacy certificates without EKU encode the role in sequence:kind:owner_hash.
        None => {
            let hash = third?;
            if hash.len() != 64
                || !hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return None;
            }
            match second {
                "0" => true,
                "1" => false,
                _ => return None,
            }
        }
    };
    // Legacy identities without explicit EKU remain readable only.
    Some((
        HostId::new(is_primary, sequence),
        is_primary && usage.is_some(),
    ))
}
