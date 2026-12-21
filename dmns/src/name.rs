use ddns::util::DHTTP_SUFFIX;
use rustls_pki_types::DnsName;

use crate::DHTTP_MDNS_SERVICE_DOMAIN;

/// Validation and conversion between DHTTP domains and local mDNS names.
pub trait MulticastNameExt: AsRef<str> {
    /// Check for a valid local DNS name without a trailing dot.
    fn is_mdns_name(&self) -> bool {
        let name = self.as_ref();
        name.len() <= 253
            && name.rsplit_once('.').is_some_and(|(host, suffix)| {
                !host.is_empty() && suffix.eq_ignore_ascii_case("local")
            })
            && DnsName::try_from(name).is_ok()
    }

    /// Normalize a host and map DHTTP domains to the configured mDNS domain.
    fn local_name(&self) -> String {
        let name = self.as_ref().trim_end_matches('.');
        replace_suffix(name, DHTTP_SUFFIX, DHTTP_MDNS_SERVICE_DOMAIN)
    }

    /// Map a valid mDNS name back to the domain used by the address book.
    fn domain_name(&self) -> Option<String> {
        self.is_mdns_name()
            .then(|| replace_suffix(self.as_ref(), DHTTP_MDNS_SERVICE_DOMAIN, DHTTP_SUFFIX))
    }
}

impl MulticastNameExt for str {}
impl MulticastNameExt for &str {}

fn replace_suffix(name: &str, from: &str, to: &str) -> String {
    let mut name = name.to_owned();
    let start = name.len().saturating_sub(from.len());
    if start > 0 && name.as_bytes()[start..].eq_ignore_ascii_case(from.as_bytes()) {
        name.replace_range(start.., to);
    }
    name.make_ascii_lowercase();
    name
}
