//! DNS packet sections and DDNS endpoint records.

pub mod header;
pub mod name;
pub mod packet;
pub mod question;
pub mod record;

pub use header::{Flags, Header, Opcode, ResponseCode, WriteHeader, be_header};
pub use name::{Name, NameCompression, be_name, put_name};
pub use packet::{Packet, WritePacket, be_packet};
pub use question::{QueryClass, QueryType, Question, be_question};
pub use record::{
    Class, E, Ptr, RData, ResourceRecord, Srv, Txt, Type, WriteE, WriteSrv, WriteTxt, be_e, be_ptr,
    be_record, be_srv,
};

pub use crate::stamp::{Credential, Signer};
