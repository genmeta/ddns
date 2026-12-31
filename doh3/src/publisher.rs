use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ddns::{
    HostId, VarInt,
    io::{Class, RData, ResourceRecord},
};
use qtls::{CertificateDer, ServerName};
use rustls::{client::verify_server_name, server::ParsedCertificate};
use x509_parser::{
    certificate::X509Certificate, extensions::ParsedExtension,
    oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER,
};

pub(crate) const MAX_SIGNATURE_AGE: u64 = 24 * 60 * 60;
pub(crate) const MAX_SIGNATURE_CLOCK_SKEW: u64 = 5 * 60;

pub(crate) struct Publisher {
    id: HostId,
    valid_until: SystemTime,
}

impl Publisher {
    /// Verify the signed name independently of the H3 connection forwarding it.
    pub fn from_verified(
        record: &ResourceRecord,
        roots: &[CertificateDer<'_>],
        now: u64,
    ) -> Option<Self> {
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
        // Credential::verify already requires ClientAuth when EKU is present.
        let usage = cert.extended_key_usage().ok()??;
        if !usage.value.server_auth {
            return None;
        }
        let expires = u64::try_from(cert.validity().not_after.timestamp()).ok()?;
        Some(Self {
            id: Self::identity(&cert)?,
            valid_until: UNIX_EPOCH + Duration::from_secs(expires.min(created + MAX_SIGNATURE_AGE)),
        })
    }

    pub fn identity(cert: &X509Certificate<'_>) -> Option<HostId> {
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
        Some(HostId::new(true, sequence))
    }

    pub fn id(&self) -> HostId {
        self.id
    }

    pub fn valid_until(&self) -> SystemTime {
        self.valid_until
    }
}
