mod bootstrap;
mod name;
mod publisher;
mod resolver;
mod system;

pub mod candidates;
pub mod core;
pub mod h3;
pub mod mdns;
pub mod wire;

pub use bootstrap::{DHTTP_BOOTSTRAP_URL, DHTTP_MDNS_SERVICE_DOMAIN, DHTTP_NAME_SERVICE};
pub use h3::{DdnsPublisher, H3Resolver};
pub use mdns::{Mdns, MdnsBinding};
pub use publisher::{PublishError, Publisher};
pub use resolver::{Resolver, ResolverError};

#[cfg(test)]
#[path = "../tests/common/authority.rs"]
mod test_support;
