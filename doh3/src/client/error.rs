use std::io;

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
