use dhttp_identity::{certificate::CertificateSequence, name::DhttpName};
use rustls::pki_types::DnsName;

pub(crate) fn is_dhttp_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    let suffix = DhttpName::SUFFIX;
    host.eq_ignore_ascii_case(&suffix[1..])
        || host
            .len()
            .checked_sub(suffix.len())
            .is_some_and(|start| host.as_bytes()[start..].eq_ignore_ascii_case(suffix.as_bytes()))
}

pub(crate) fn parse_dhttp_lookup(input: &str) -> Option<(&str, Option<CertificateSequence>)> {
    let (host, sequence) = match input.rsplit_once(':') {
        Some((host, suffix))
            if !host.contains(':')
                && !suffix.is_empty()
                && suffix.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            (
                host,
                Some(CertificateSequence::try_from(suffix.parse::<u64>().ok()?).ok()?),
            )
        }
        Some(_) => return None,
        None => (input, None),
    };
    DnsName::try_from(host).ok()?;
    is_dhttp_host(host).then_some((host.strip_suffix('.').unwrap_or(host), sequence))
}

pub(crate) fn parse_mdns_lookup(input: &str) -> Option<(&str, Option<CertificateSequence>)> {
    if let Some(parts) = parse_dhttp_lookup(input) {
        return Some(parts);
    }
    if input.starts_with('[') {
        return None;
    }
    let (host, port) = qdns::split_name_port(input);
    DnsName::try_from(host).ok()?;
    let host = host.strip_suffix('.').unwrap_or(host);
    (port.is_none_or(|port| port.bytes().all(|byte| byte.is_ascii_digit()))
        && has_local_suffix(host))
    .then_some((host, None))
}

fn has_local_suffix(name: &str) -> bool {
    name.len()
        .checked_sub(".local".len())
        .is_some_and(|start| start > 0 && name.as_bytes()[start..].eq_ignore_ascii_case(b".local"))
}

pub(crate) fn valid_mdns_service_name(name: &str) -> bool {
    name.len() <= 253 && has_local_suffix(name) && DnsName::try_from(name).is_ok()
}

pub(crate) fn valid_publisher_name(name: &str) -> bool {
    DhttpName::validate(name.as_bytes()).is_ok()
        && name
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
}

pub(crate) fn to_mdns_local_name(service_name: &str, name: &str) -> String {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if let Some(prefix) = name.strip_suffix(DhttpName::SUFFIX) {
        format!("{prefix}.{}", service_name.to_ascii_lowercase())
    } else {
        name
    }
}

pub(crate) fn dns_name_matches(left: &str, right: &str) -> bool {
    left.trim_end_matches('.')
        .eq_ignore_ascii_case(right.trim_end_matches('.'))
}

#[cfg(test)]
#[path = "../tests/unit/name.rs"]
mod tests;
