use rustls_pki_types::DnsName;

use crate::VarInt;

pub const DHTTP_SUFFIX: &str = ".dhttp.net";

/// DHTTP service names, lookup sequences and DNS name comparisons.
pub trait DhttpNameExt: AsRef<str> {
    /// Check for a valid host below dhttp.net, ignoring case but rejecting a trailing dot.
    fn is_dhttp(&self) -> bool {
        let host = self.as_ref();
        host.len() > DHTTP_SUFFIX.len()
            && host.as_bytes()[host.len() - DHTTP_SUFFIX.len()..]
                .eq_ignore_ascii_case(DHTTP_SUFFIX.as_bytes())
            && !host.contains('_')
            && DnsName::try_from(host).is_ok()
    }

    /// Parse a lookup name and optional certificate sequence, stripping the final DNS dot.
    fn parse_dhttp_lookup(&self) -> Option<(&str, Option<VarInt>)> {
        let input = self.as_ref();
        let (host, sequence) = match input.split_once(':') {
            Some((host, suffix)) if suffix.bytes().all(|byte| byte.is_ascii_digit()) => {
                let value = suffix.parse::<u64>().ok()?;
                (host, Some(VarInt::try_from(value).ok()?))
            }
            Some(_) => return None,
            None => (input, None),
        };
        let host = host.strip_suffix('.').unwrap_or(host);
        host.is_dhttp().then_some((host, sequence))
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
