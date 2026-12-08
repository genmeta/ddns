//! DDNS packet encoding and publisher signatures.

mod response;
mod signature;
mod verifier;

pub(crate) use response::MAX_RESPONSE_RECORDS;
pub use response::{MultiResponse, ResponseRecord, WriteMultiResponse, be_multi_response};
pub use signature::*;
pub(crate) use verifier::CertVerifier;

pub use crate::core::{
    parser,
    parser::{
        Class, ERecord, EncodeAuthorityError, EndpointFamilyMismatch, Flags, Header, Name,
        NameCompression, Opcode, Packet, Ptr, QueryClass, QueryType, Question, RData,
        ResourceRecord, ResponseCode, Srv, Txt, Type, WriteHeader, be_header, be_name, be_packet,
        be_ptr, be_question, be_record, be_srv, encode_authority_endpoints,
        encode_authority_packet, put_name,
    },
};
