use std::io;

#[derive(Debug, snafu::Snafu)]
#[non_exhaustive]
pub enum BuildError {
    #[snafu(display("invalid DNS server URL"))]
    InvalidUrl { source: url::ParseError },
    #[snafu(display("DNS server origin must use https"))]
    NotHttps,
    #[snafu(display("DNS server origin must include a host"))]
    MissingHost,
    #[snafu(display("DNS server origin must not include credentials"))]
    HasCredentials,
    #[snafu(display("DNS server origin must not include a path, query, or fragment"))]
    HasPathQueryOrFragment,
    #[snafu(display("H3 DNS server origin must be outside dhttp.net"))]
    DhttpOrigin,
}

#[derive(Debug, snafu::Snafu)]
#[non_exhaustive]
pub enum EncodeAuthorityError {
    #[snafu(display("failed to encode DNS packet"))]
    EncodePacket { source: io::Error },
    #[snafu(display("publisher endpoint has no valid subject identifier"))]
    InvalidSubjectId,
    #[snafu(display("secondary authority cannot publish DNS endpoints"))]
    SecondaryAuthority,
}

pub(super) fn invalid_input(error: impl Into<dhttp::BoxError>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

pub(crate) fn request_error(error: dhttp::Error) -> io::Error {
    match error {
        dhttp::Error::Io(source) => source,
        dhttp::Error::Http3(source) => source.into(),
        dhttp::Error::InvalidRequest(_) => io::Error::new(io::ErrorKind::InvalidInput, error),
        dhttp::Error::NetworkNotInitialized => io::Error::new(io::ErrorKind::NotConnected, error),
        _ => io::Error::other(error),
    }
}
