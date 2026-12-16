use std::ops::Deref;

use bytes::BufMut;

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

/// Append TXT resource data, including its character-string length octets.
pub trait WriteTxt: BufMut {
    fn put_txt(&mut self, txt: &Txt);
}

impl<T: BufMut> WriteTxt for T {
    fn put_txt(&mut self, txt: &Txt) {
        self.put_slice(txt);
    }
}
