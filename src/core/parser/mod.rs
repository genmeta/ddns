//! DNS packet sections and DDNS endpoint records.

pub mod endpoint;
pub mod header;
pub mod name;
pub mod packet;
pub mod question;
pub mod record;

pub use endpoint::{
    ERecord, EncodeAuthorityError, EndpointFamilyMismatch, encode_authority_endpoints,
    encode_authority_packet,
};
pub use header::{Flags, Header, Opcode, ResponseCode, WriteHeader, be_header};
pub use name::{Name, NameCompression, be_name, put_name};
pub use packet::{Packet, be_packet};
pub use question::{QueryClass, QueryType, Question, be_question};
pub use record::{Class, Ptr, RData, ResourceRecord, Srv, Txt, Type, be_ptr, be_record, be_srv};
