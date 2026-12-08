//! DNS packet and endpoint record parsing.

pub mod parser;

/// Compatibility name for a DNS packet.
pub type MdnsPacket = parser::Packet;
/// Compatibility name for an E-record address and metadata.
pub type MdnsEndpoint = parser::ERecord;
