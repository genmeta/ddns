use std::net::Ipv6Addr;

use rustls_pki_types::DnsName;

use crate::VarInt;

pub const DHTTP_SUFFIX: &str = ".dhttp.net";

/// DHTTP service names, lookup sequences and DNS name comparisons.
pub trait DhttpNameExt: AsRef<str> {
    /// Check for a valid host below dhttp.net, ignoring case but rejecting a trailing dot.
    fn is_dhttp_name(&self) -> bool {
        let host = self.as_ref();
        host.len() > DHTTP_SUFFIX.len()
            && host.as_bytes()[host.len() - DHTTP_SUFFIX.len()..]
                .eq_ignore_ascii_case(DHTTP_SUFFIX.as_bytes())
            && !host.contains('_')
            && DnsName::try_from(host).is_ok()
    }

    /// Expand a bare name, shorthand or full DHTTP name to lowercase, e.g. `alice.dhttp.net`.
    fn full_name(&self) -> Option<String> {
        let input = self.as_ref();
        let mut name = input
            .strip_suffix('~')
            .unwrap_or(input)
            .to_ascii_lowercase();
        if !name.ends_with(DHTTP_SUFFIX) {
            name.push_str(DHTTP_SUFFIX);
        }
        name.is_dhttp_name().then_some(name)
    }

    /// Return the validated lowercase shorthand, e.g. `alice~`.
    fn short_name(&self) -> Option<String> {
        let mut name = self.full_name()?;
        name.replace_range(name.len() - DHTTP_SUFFIX.len().., "~");
        Some(name)
    }

    /// Split off a decimal VarInt and strip the final DNS dot or IPv6 brackets.
    /// Bare IPv6 addresses have no suffix. Callers decide whether a suffix is a valid port.
    /// Leave malformed suffixes in the name so callers can reject them.
    fn split_by_colon(&self) -> (&str, Option<VarInt>) {
        let input = self.as_ref();
        let (host, sequence) = if let Some((host, suffix)) = input.rsplit_once(':')
            && suffix.bytes().all(|byte| byte.is_ascii_digit())
            && let Ok(value) = suffix.parse::<u64>()
            && let Ok(sequence) = VarInt::try_from(value)
        {
            (host, Some(sequence))
        } else {
            (input, None)
        };
        match host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            Some(ip) if ip.parse::<Ipv6Addr>().is_ok() => (ip, sequence),
            None if !host.contains(':') => (host.strip_suffix('.').unwrap_or(host), sequence),
            _ => (input, None),
        }
    }

    /// Compare whole DNS names, ignoring ASCII case and trailing dots.
    fn equal(&self, other: &str) -> bool {
        self.as_ref()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(other.trim_end_matches('.'))
    }
}

impl DhttpNameExt for str {}
impl DhttpNameExt for &str {}
