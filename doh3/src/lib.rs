//! Lookup and publication of individually signed E records over HTTP/3 through dhttp.

mod ext;
mod lookup;
mod publish;
mod service;

pub use publish::EncodeAuthorityError;
use service::read_body_limited;
pub use service::{BuildError, Doh3};
