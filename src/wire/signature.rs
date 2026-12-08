use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use qtls::{LocalAuthority, SignError as AuthoritySignError, SignatureScheme};
use ring::digest::{SHA256, digest};
use rustls::pki_types::SubjectPublicKeyInfoDer;
use snafu::Snafu;
use x509_parser::{
    oid_registry::{
        OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_PKCS1_RSAENCRYPTION,
        OID_SIG_ED25519,
    },
    prelude::FromDer,
    x509::SubjectPublicKeyInfo,
};

pub const CONTENT_DIGEST_HEADER: &str = "content-digest";
pub const SIGNATURE_INPUT_HEADER: &str = "signature-input";
pub const SIGNATURE_HEADER: &str = "signature";
pub const SIGNATURE_LABEL: &str = "dns";

const DIGEST_PREFIX: &str = "sha-256=:";
const SIGNATURE_PREFIX: &str = "dns=:";
const SIGNATURE_INPUT_PREFIX: &str = "dns=(\"content-digest\")";
const MAX_SIGNATURE_AGE: u64 = 24 * 60 * 60;
const MAX_SIGNATURE_CLOCK_SKEW: u64 = 5 * 60;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignatureFields {
    pub content_digest: Vec<u8>,
    pub signature_input: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSignatureInput<'a> {
    signature_params: &'a str,
    alg: &'a str,
    keyid: &'a str,
    created: u64,
}

#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum SignatureFieldsError {
    #[snafu(display("missing publisher certificate"))]
    MissingCertificate,
    #[snafu(display("unsupported signature scheme {scheme:?}"))]
    UnsupportedScheme { scheme: SignatureScheme },
    #[snafu(display("unsupported signature algorithm {alg}"))]
    UnsupportedAlgorithm { alg: String },
    #[snafu(display("invalid {field} field"))]
    InvalidField { field: &'static str },
    #[snafu(display("invalid signature field utf-8"))]
    InvalidUtf8 { source: std::str::Utf8Error },
    #[snafu(display("invalid base64"))]
    InvalidBase64 { source: base64::DecodeError },
    #[snafu(display("content digest mismatch"))]
    DigestMismatch,
    #[snafu(display("failed to sign DNS packet"))]
    Sign { source: AuthoritySignError },
    #[snafu(display("invalid certificate: {details}"))]
    InvalidCertificate { details: String },
}

impl SignatureFields {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.content_digest.is_empty()
            && self.signature_input.is_empty()
            && self.signature.is_empty()
    }

    pub fn sign(
        dns_bytes: &[u8],
        authority: &LocalAuthority,
    ) -> Result<Self, SignatureFieldsError> {
        let cert = authority
            .certificates()
            .first()
            .ok_or(SignatureFieldsError::MissingCertificate)?;
        let keyid = keyid_for_cert(cert.as_ref());
        let content_digest = content_digest_value(dns_bytes);
        let created = unix_now_secs();

        let scheme = canonical_scheme_for_spki(authority.public_key().clone()).ok_or(
            SignatureFieldsError::UnsupportedScheme {
                scheme: SignatureScheme::Unknown(0),
            },
        )?;
        let alg = alg_name_for_scheme(scheme)
            .ok_or(SignatureFieldsError::UnsupportedScheme { scheme })?;
        let signature_input = signature_input_value(created, &keyid, alg);
        let signature_base = signature_base(&content_digest, &signature_input)?;
        let signature = authority
            .sign(scheme, signature_base.as_bytes())
            .map_err(|source| SignatureFieldsError::Sign { source })?;
        let signature = signature_value(&signature);

        Ok(Self {
            content_digest: content_digest.into_bytes(),
            signature_input: signature_input.into_bytes(),
            signature: signature.into_bytes(),
        })
    }

    pub fn verify(&self, dns_bytes: &[u8], cert_der: &[u8]) -> Result<bool, SignatureFieldsError> {
        if self.is_empty() {
            return Ok(false);
        }

        let content_digest = field_str(&self.content_digest)?;
        verify_content_digest(content_digest, dns_bytes)?;

        let signature_input = field_str(&self.signature_input)?;
        let parsed_input = parse_signature_input(signature_input)?;
        if !recent_signature(parsed_input.created, unix_now_secs()) {
            return Ok(false);
        }
        let expected_keyid = keyid_for_cert(cert_der);
        if parsed_input.keyid != expected_keyid {
            return Ok(false);
        }

        let scheme = scheme_for_alg_name(parsed_input.alg).ok_or_else(|| {
            SignatureFieldsError::UnsupportedAlgorithm {
                alg: parsed_input.alg.to_string(),
            }
        })?;
        let signature = parse_signature(field_str(&self.signature)?)?;
        let signature_base = signature_base(content_digest, signature_input)?;

        let (remain, cert) = x509_parser::parse_x509_certificate(cert_der).map_err(|e| {
            SignatureFieldsError::InvalidCertificate {
                details: e.to_string(),
            }
        })?;
        if !remain.is_empty() || !cert.validity().is_valid() {
            return Ok(false);
        }
        let spki = SubjectPublicKeyInfoDer::from(cert.tbs_certificate.subject_pki.raw);
        Ok(verify_spki(
            spki,
            scheme,
            signature_base.as_bytes(),
            &signature,
        ))
    }
}

pub fn content_digest_value(dns_bytes: &[u8]) -> String {
    let digest = digest(&SHA256, dns_bytes);
    let b64 = base64::engine::general_purpose::STANDARD.encode(digest.as_ref());
    format!("{DIGEST_PREFIX}{b64}:")
}

pub fn cert_fingerprint_hex(cert_der: &[u8]) -> String {
    digest(&SHA256, cert_der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn keyid_for_cert(cert_der: &[u8]) -> String {
    format!("sha256:{}", cert_fingerprint_hex(cert_der))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn signature_input_value(created: u64, keyid: &str, alg: &str) -> String {
    format!(
        "{SIGNATURE_LABEL}=(\"content-digest\");created={created};keyid=\"{keyid}\";alg=\"{alg}\""
    )
}

fn signature_value(signature: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(signature);
    format!("{SIGNATURE_PREFIX}{b64}:")
}

fn signature_base(
    content_digest: &str,
    signature_input: &str,
) -> Result<String, SignatureFieldsError> {
    let parsed = parse_signature_input(signature_input)?;
    Ok(format!(
        "\"content-digest\": {content_digest}\n\"@signature-params\": {}",
        parsed.signature_params
    ))
}

fn field_str(field: &[u8]) -> Result<&str, SignatureFieldsError> {
    std::str::from_utf8(field).map_err(|source| SignatureFieldsError::InvalidUtf8 { source })
}

fn verify_content_digest(
    content_digest: &str,
    dns_bytes: &[u8],
) -> Result<(), SignatureFieldsError> {
    let encoded = content_digest
        .strip_prefix(DIGEST_PREFIX)
        .and_then(|rest| rest.strip_suffix(':'))
        .ok_or(SignatureFieldsError::InvalidField {
            field: CONTENT_DIGEST_HEADER,
        })?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|source| SignatureFieldsError::InvalidBase64 { source })?;
    if decoded.as_slice() != digest(&SHA256, dns_bytes).as_ref() {
        return Err(SignatureFieldsError::DigestMismatch);
    }
    Ok(())
}

fn parse_signature(input: &str) -> Result<Vec<u8>, SignatureFieldsError> {
    let encoded = input
        .strip_prefix(SIGNATURE_PREFIX)
        .and_then(|rest| rest.strip_suffix(':'))
        .ok_or(SignatureFieldsError::InvalidField {
            field: SIGNATURE_HEADER,
        })?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|source| SignatureFieldsError::InvalidBase64 { source })
}

fn parse_signature_input(input: &str) -> Result<ParsedSignatureInput<'_>, SignatureFieldsError> {
    if !input.starts_with(SIGNATURE_INPUT_PREFIX) {
        return Err(SignatureFieldsError::InvalidField {
            field: SIGNATURE_INPUT_HEADER,
        });
    }

    let signature_params =
        input
            .strip_prefix("dns=")
            .ok_or(SignatureFieldsError::InvalidField {
                field: SIGNATURE_INPUT_HEADER,
            })?;
    let params = signature_params
        .strip_prefix("(\"content-digest\")")
        .ok_or(SignatureFieldsError::InvalidField {
            field: SIGNATURE_INPUT_HEADER,
        })?;

    let mut created = None;
    let mut keyid = None;
    let mut alg = None;

    let invalid = || SignatureFieldsError::InvalidField {
        field: SIGNATURE_INPUT_HEADER,
    };
    let params = params.strip_prefix(';').ok_or_else(invalid)?;
    for param in params.split(';') {
        let (name, value) = param.split_once('=').ok_or_else(invalid)?;
        match name {
            "created" if created.is_none() && value.bytes().all(|byte| byte.is_ascii_digit()) => {
                created = Some(value.parse::<u64>().map_err(|_| invalid())?);
            }
            "keyid" if keyid.is_none() => keyid = Some(unquote(value).ok_or_else(invalid)?),
            "alg" if alg.is_none() => alg = Some(unquote(value).ok_or_else(invalid)?),
            _ => return Err(invalid()),
        }
    }
    let created = created.ok_or_else(invalid)?;

    let keyid = keyid.ok_or(SignatureFieldsError::InvalidField {
        field: SIGNATURE_INPUT_HEADER,
    })?;
    let alg = alg.ok_or(SignatureFieldsError::InvalidField {
        field: SIGNATURE_INPUT_HEADER,
    })?;

    Ok(ParsedSignatureInput {
        signature_params,
        alg,
        keyid,
        created,
    })
}

fn recent_signature(created: u64, now: u64) -> bool {
    created >= now.saturating_sub(MAX_SIGNATURE_AGE)
        && created <= now.saturating_add(MAX_SIGNATURE_CLOCK_SKEW)
}

fn unquote(value: &str) -> Option<&str> {
    value.strip_prefix('"')?.strip_suffix('"')
}

fn alg_name_for_scheme(scheme: SignatureScheme) -> Option<&'static str> {
    match scheme {
        SignatureScheme::ED25519 => Some("ed25519"),
        SignatureScheme::ECDSA_NISTP256_SHA256 => Some("ecdsa-p256-sha256"),
        SignatureScheme::ECDSA_NISTP384_SHA384 => Some("ecdsa-p384-sha384"),
        SignatureScheme::RSA_PSS_SHA256 => Some("rsa-pss-sha256"),
        SignatureScheme::RSA_PSS_SHA384 => Some("rsa-pss-sha384"),
        SignatureScheme::RSA_PSS_SHA512 => Some("rsa-pss-sha512"),
        SignatureScheme::RSA_PKCS1_SHA256 => Some("rsa-v1_5-sha256"),
        SignatureScheme::RSA_PKCS1_SHA384 => Some("rsa-v1_5-sha384"),
        SignatureScheme::RSA_PKCS1_SHA512 => Some("rsa-v1_5-sha512"),
        _ => None,
    }
}

fn scheme_for_alg_name(alg: &str) -> Option<SignatureScheme> {
    match alg {
        "ed25519" => Some(SignatureScheme::ED25519),
        "ecdsa-p256-sha256" => Some(SignatureScheme::ECDSA_NISTP256_SHA256),
        "ecdsa-p384-sha384" => Some(SignatureScheme::ECDSA_NISTP384_SHA384),
        "rsa-pss-sha256" => Some(SignatureScheme::RSA_PSS_SHA256),
        "rsa-pss-sha384" => Some(SignatureScheme::RSA_PSS_SHA384),
        "rsa-pss-sha512" => Some(SignatureScheme::RSA_PSS_SHA512),
        "rsa-v1_5-sha256" => Some(SignatureScheme::RSA_PKCS1_SHA256),
        "rsa-v1_5-sha384" => Some(SignatureScheme::RSA_PKCS1_SHA384),
        "rsa-v1_5-sha512" => Some(SignatureScheme::RSA_PKCS1_SHA512),
        _ => None,
    }
}

fn canonical_scheme_for_spki(spki: SubjectPublicKeyInfoDer<'_>) -> Option<SignatureScheme> {
    let Ok(([], spki)) = SubjectPublicKeyInfo::from_der(spki.as_ref()) else {
        return None;
    };

    if spki.algorithm.algorithm == OID_SIG_ED25519 {
        return Some(SignatureScheme::ED25519);
    }

    if spki.algorithm.algorithm == OID_PKCS1_RSAENCRYPTION {
        return Some(SignatureScheme::RSA_PSS_SHA512);
    }

    if spki.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY {
        return None;
    }

    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok())?;

    if curve == OID_EC_P256 {
        Some(SignatureScheme::ECDSA_NISTP256_SHA256)
    } else if curve == OID_NIST_EC_P384 {
        Some(SignatureScheme::ECDSA_NISTP384_SHA384)
    } else {
        None
    }
}

fn verify_spki(
    spki: SubjectPublicKeyInfoDer,
    scheme: SignatureScheme,
    data: &[u8],
    signature: &[u8],
) -> bool {
    let algorithm: &'static dyn ring::signature::VerificationAlgorithm = match scheme {
        SignatureScheme::ECDSA_NISTP384_SHA384 => &ring::signature::ECDSA_P384_SHA384_ASN1,
        SignatureScheme::ECDSA_NISTP256_SHA256 => &ring::signature::ECDSA_P256_SHA256_ASN1,
        SignatureScheme::ED25519 => &ring::signature::ED25519,
        SignatureScheme::RSA_PKCS1_SHA256 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384 => &ring::signature::RSA_PKCS1_2048_8192_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512 => &ring::signature::RSA_PKCS1_2048_8192_SHA512,
        SignatureScheme::RSA_PSS_SHA256 => &ring::signature::RSA_PSS_2048_8192_SHA256,
        SignatureScheme::RSA_PSS_SHA384 => &ring::signature::RSA_PSS_2048_8192_SHA384,
        SignatureScheme::RSA_PSS_SHA512 => &ring::signature::RSA_PSS_2048_8192_SHA512,
        _ => return false,
    };

    let public_key = match SubjectPublicKeyInfo::from_der(spki.as_ref()) {
        Ok(([], spki)) => spki.subject_public_key,
        _ => return false,
    };

    ring::signature::UnparsedPublicKey::new(algorithm, public_key)
        .verify(data, signature)
        .is_ok()
}

#[cfg(test)]
#[path = "../../tests/unit/wire/signature.rs"]
mod tests;
