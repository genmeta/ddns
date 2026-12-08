use nom::IResult;

use crate::core::parser::name::{Name, be_name};

/// A PTR target encoded as a DNS name.
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Ptr(Name);

impl Ptr {
    pub fn new(name: impl Into<Name>) -> Self {
        Self(name.into())
    }

    pub fn name(&self) -> &Name {
        &self.0
    }
}

pub fn be_ptr<'a>(input: &'a [u8], origin: &'a [u8]) -> IResult<&'a [u8], Ptr> {
    be_name(input, origin).map(|(remain, name)| (remain, Ptr(name)))
}
