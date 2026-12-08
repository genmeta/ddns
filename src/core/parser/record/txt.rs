use std::ops::Deref;

/// TXT RDATA bytes, including the length octet before each character string.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Txt {
    bytes: Vec<u8>,
}

impl Txt {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }
}

impl Deref for Txt {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}
