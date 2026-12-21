use std::{io, sync::Arc};

use bytes::Bytes;
use ddns::Endpoint;
use http_body_util::Full;

/// Adapt shared qbase endpoints to dhttp without owning network or connection state.
pub(crate) trait EndpointExt: Into<dhttp::Endpoint> + Sized {
    async fn send(
        self,
        request: http::Request<Full<Bytes>>,
    ) -> io::Result<http::Response<dhttp::Body>> {
        self.into().send(request).await.map_err(request_error)
    }
}

impl EndpointExt for Arc<Endpoint> {}
impl EndpointExt for Option<Arc<Endpoint>> {}

pub(crate) fn request_error(error: dhttp::Error) -> io::Error {
    let kind = match &error {
        dhttp::Error::Io(source) => source.kind(),
        dhttp::Error::InvalidRequest(_) => io::ErrorKind::InvalidInput,
        dhttp::Error::NetworkNotInitialized => io::ErrorKind::NotConnected,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}
