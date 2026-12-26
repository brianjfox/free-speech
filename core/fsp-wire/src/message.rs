//! The data carried by each command (Appendix G.6 to G.8).
//!
//! A [`Message`] is what a payload, or a run of fragments, holds once it is
//! reassembled. DATA is included for completeness, but code that forwards
//! stream data works on payloads directly and never builds one.

use alloc::string::String;
use alloc::vec::Vec;

use crate::WireError;
use crate::cell::KeyType;
use crate::codec::{Reader, Wire, put_var_bytes};
use crate::command::Command;
use crate::hostname::HostName;
use crate::link::SignedDescription;
use crate::medallion::{ContinuityStatement, Medallion};
use crate::services::ServiceDescriptor;
use crate::table::SignedTable;
use crate::ticket::{TICKET_LEN, Ticket};

/// Most commitments one COMMIT carries.
pub const COMMIT_MAX: usize = 31;
/// Length of a sealed ticket: a ticket and the `secretbox` authenticator.
pub const SEALED_TICKET_LEN: usize = TICKET_LEN + 16;
/// Largest message a receiver need accept. A routing table of 255 entries
/// with two Medallions is the largest thing the protocol defines.
pub const MESSAGE_MAX: usize = 40 * 1024;

/// Where EXTEND should take the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// The Market link to this member of the seller's routing table.
    Address([u8; 32]),
    /// A service link the customer has had the seller open.
    Link(u16),
}

/// What a link asked for with ACCEPT is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    /// A service link for one customer's chain.
    Service = 0,
    /// A Market link between forced connections.
    Market = 1,
}

/// Why a stream ended. The values are provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EndReason {
    /// The stream finished normally.
    Done = 0,
    /// The proxy's policy does not allow the name or port.
    Refused = 1,
    /// The name did not resolve.
    NotFound = 2,
    /// The name resolved to an address that is not public.
    NotPublic = 3,
    /// The connection could not be made, or broke.
    Failed = 4,
    /// The other end broke the stream protocol.
    Protocol = 5,
}

impl TryFrom<u8> for EndReason {
    type Error = WireError;

    fn try_from(v: u8) -> Result<Self, WireError> {
        Ok(match v {
            0 => Self::Done,
            1 => Self::Refused,
            2 => Self::NotFound,
            3 => Self::NotPublic,
            4 => Self::Failed,
            5 => Self::Protocol,
            _ => return Err(WireError::InvalidValue),
        })
    }
}

/// Why a command failed. The values are provisional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    /// The command was malformed.
    Malformed = 1,
    /// The route is not in credit.
    Unpaid = 2,
    /// The seller does not offer what was asked.
    Unsupported = 3,
    /// The target of EXTEND is not known to the seller.
    NoSuchTarget = 4,
    /// The route already has a far side.
    AlreadyExtended = 5,
    /// The far seller did not answer, or refused.
    ExtendFailed = 6,
    /// The ticket was not acceptable.
    BadTicket = 7,
    /// The seller is out of some resource.
    Busy = 8,
}

impl TryFrom<u8> for ErrorCode {
    type Error = WireError;

    fn try_from(v: u8) -> Result<Self, WireError> {
        Ok(match v {
            1 => Self::Malformed,
            2 => Self::Unpaid,
            3 => Self::Unsupported,
            4 => Self::NoSuchTarget,
            5 => Self::AlreadyExtended,
            6 => Self::ExtendFailed,
            7 => Self::BadTicket,
            8 => Self::Busy,
            _ => return Err(WireError::InvalidValue),
        })
    }
}

/// A command and its data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Message {
    /// DUMMY.
    Dummy,
    /// SERVICES_GET.
    ServicesGet,
    /// SERVICES.
    Services(ServiceDescriptor),
    /// TABLE_GET.
    TableGet,
    /// TABLE.
    Table {
        /// The seller's founding Medallion.
        founding: Medallion,
        /// The seller's Medallion for the current cycle.
        current: Medallion,
        /// The seller's signed routing table.
        table: SignedTable,
        /// The seller's relay price, in base units per gibibyte.
        relay_price: u64,
    },
    /// MEDALLION_GET.
    MedallionGet,
    /// MEDALLION.
    Medallion {
        /// The seller's founding Medallion.
        founding: Medallion,
        /// The seller's Medallion for the current cycle.
        current: Medallion,
        /// The seller's continuity statement.
        continuity: ContinuityStatement,
    },
    /// EXTEND.
    Extend {
        /// Protocol version offered to the far seller.
        version: u8,
        /// Which of the far seller's keys is being authenticated.
        key_type: KeyType,
        /// Where to extend to.
        target: Target,
        /// The customer's ephemeral X25519 public key.
        x: [u8; 32],
    },
    /// EXTENDED.
    Extended {
        /// The far seller's ephemeral X25519 public key.
        y: [u8; 32],
        /// Proof that the far seller derived the same secret.
        confirm: [u8; 32],
    },
    /// OFFER_GET.
    OfferGet {
        /// The customer's name for the link to be made.
        handle: u16,
        /// The Medallion key of the seller to link to.
        peer: [u8; 32],
    },
    /// OFFER.
    Offer {
        /// The handle from OFFER_GET.
        handle: u16,
        /// The seller's signed description for the new link.
        description: SignedDescription,
    },
    /// ACCEPT.
    Accept {
        /// What the link is for.
        purpose: Purpose,
        /// The other seller's signed description.
        description: SignedDescription,
    },
    /// ANSWER.
    Answer(SignedDescription),
    /// ANSWER_PUT.
    AnswerPut {
        /// The handle from OFFER_GET.
        handle: u16,
        /// The far seller's signed description.
        description: SignedDescription,
    },
    /// LINKED.
    Linked {
        /// The handle from OFFER_GET.
        handle: u16,
        /// Zero if the link formed. Other values are not yet assigned.
        status: u8,
    },
    /// BURN.
    Burn {
        /// Cells per second.
        rate: u32,
        /// Profile. 0 is a constant rate.
        profile: u8,
    },
    /// TICKET.
    Ticket(Ticket),
    /// COMMIT.
    Commit(Vec<[u8; 32]>),
    /// RATCHET_PUT.
    RatchetPut(Vec<u8>),
    /// PROBE.
    Probe([u8; 8]),
    /// PROBED.
    Probed([u8; 8]),
    /// BEGIN.
    Begin {
        /// TCP port.
        port: u16,
        /// Host name, in the required form.
        host: String,
    },
    /// CONNECTED.
    Connected,
    /// DATA.
    Data(Vec<u8>),
    /// END.
    End(EndReason),
    /// WINDOW.
    Window(u16),
    /// ERROR.
    Error {
        /// Code of the command that failed.
        command: u8,
        /// Why.
        code: ErrorCode,
    },
}

impl Message {
    /// The command that carries this message.
    pub fn command(&self) -> Command {
        match self {
            Self::Dummy => Command::Dummy,
            Self::ServicesGet => Command::ServicesGet,
            Self::Services(_) => Command::Services,
            Self::TableGet => Command::TableGet,
            Self::Table { .. } => Command::Table,
            Self::MedallionGet => Command::MedallionGet,
            Self::Medallion { .. } => Command::Medallion,
            Self::Extend { .. } => Command::Extend,
            Self::Extended { .. } => Command::Extended,
            Self::OfferGet { .. } => Command::OfferGet,
            Self::Offer { .. } => Command::Offer,
            Self::Accept { .. } => Command::Accept,
            Self::Answer(_) => Command::Answer,
            Self::AnswerPut { .. } => Command::AnswerPut,
            Self::Linked { .. } => Command::Linked,
            Self::Burn { .. } => Command::Burn,
            Self::Ticket(_) => Command::Ticket,
            Self::Commit(_) => Command::Commit,
            Self::RatchetPut(_) => Command::RatchetPut,
            Self::Probe(_) => Command::Probe,
            Self::Probed(_) => Command::Probed,
            Self::Begin { .. } => Command::Begin,
            Self::Connected => Command::Connected,
            Self::Data(_) => Command::Data,
            Self::End(_) => Command::End,
            Self::Window(_) => Command::Window,
            Self::Error { .. } => Command::Error,
        }
    }

    /// Encodes the message's data, without the command.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        match self {
            Self::Dummy
            | Self::ServicesGet
            | Self::TableGet
            | Self::MedallionGet
            | Self::Connected => {}
            Self::Services(d) => d.write(&mut out)?,
            Self::Table {
                founding,
                current,
                table,
                relay_price,
            } => {
                founding.write(&mut out)?;
                current.write(&mut out)?;
                table.write(&mut out)?;
                out.extend_from_slice(&relay_price.to_le_bytes());
            }
            Self::Medallion {
                founding,
                current,
                continuity,
            } => {
                founding.write(&mut out)?;
                current.write(&mut out)?;
                continuity.write(&mut out)?;
            }
            Self::Extend {
                version,
                key_type,
                target,
                x,
            } => {
                out.push(*version);
                out.push(*key_type as u8);
                match target {
                    Target::Address(a) => {
                        out.push(0);
                        out.extend_from_slice(a);
                    }
                    Target::Link(handle) => {
                        out.push(1);
                        out.extend_from_slice(&handle.to_le_bytes());
                    }
                }
                out.extend_from_slice(x);
            }
            Self::Extended { y, confirm } => {
                out.extend_from_slice(y);
                out.extend_from_slice(confirm);
            }
            Self::OfferGet { handle, peer } => {
                out.extend_from_slice(&handle.to_le_bytes());
                out.extend_from_slice(peer);
            }
            Self::Offer {
                handle,
                description,
            }
            | Self::AnswerPut {
                handle,
                description,
            } => {
                out.extend_from_slice(&handle.to_le_bytes());
                description.write(&mut out)?;
            }
            Self::Accept {
                purpose,
                description,
            } => {
                out.push(*purpose as u8);
                description.write(&mut out)?;
            }
            Self::Answer(description) => description.write(&mut out)?,
            Self::Linked { handle, status } => {
                out.extend_from_slice(&handle.to_le_bytes());
                out.push(*status);
            }
            Self::Burn { rate, profile } => {
                out.extend_from_slice(&rate.to_le_bytes());
                out.push(*profile);
            }
            Self::Ticket(t) => out.extend_from_slice(&t.encode()),
            Self::Commit(commitments) => {
                if commitments.len() > COMMIT_MAX {
                    return Err(WireError::TooLong);
                }
                out.push(commitments.len() as u8);
                for c in commitments {
                    out.extend_from_slice(c);
                }
            }
            Self::RatchetPut(sealed) => {
                if sealed.len() != SEALED_TICKET_LEN {
                    return Err(WireError::InvalidValue);
                }
                put_var_bytes(&mut out, sealed)?;
            }
            Self::Probe(bytes) | Self::Probed(bytes) => out.extend_from_slice(bytes),
            Self::Begin { port, host } => {
                HostName::parse(host.as_bytes())?;
                out.extend_from_slice(&port.to_le_bytes());
                put_var_bytes(&mut out, host.as_bytes())?;
            }
            Self::Data(bytes) => out.extend_from_slice(bytes),
            Self::End(reason) => out.push(*reason as u8),
            Self::Window(credit) => out.extend_from_slice(&credit.to_le_bytes()),
            Self::Error { command, code } => {
                out.push(*command);
                out.push(*code as u8);
            }
        }
        if out.len() > MESSAGE_MAX {
            return Err(WireError::MessageTooLarge);
        }
        Ok(out)
    }

    /// Decodes the data carried by `command`. The data must hold exactly
    /// one message.
    pub fn decode(command: Command, data: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(data);
        let message = match command {
            Command::Dummy => Self::Dummy,
            Command::ServicesGet => Self::ServicesGet,
            Command::TableGet => Self::TableGet,
            Command::MedallionGet => Self::MedallionGet,
            Command::Connected => Self::Connected,
            Command::Services => Self::Services(ServiceDescriptor::read(&mut r)?),
            Command::Table => Self::Table {
                founding: Medallion::read(&mut r)?,
                current: Medallion::read(&mut r)?,
                table: SignedTable::read(&mut r)?,
                relay_price: r.u64()?,
            },
            Command::Medallion => Self::Medallion {
                founding: Medallion::read(&mut r)?,
                current: Medallion::read(&mut r)?,
                continuity: ContinuityStatement::read(&mut r)?,
            },
            Command::Extend => Self::Extend {
                version: r.u8()?,
                key_type: KeyType::try_from(r.u8()?)?,
                target: match r.u8()? {
                    0 => Target::Address(r.array()?),
                    1 => Target::Link(r.u16()?),
                    _ => return Err(WireError::InvalidValue),
                },
                x: r.array()?,
            },
            Command::Extended => Self::Extended {
                y: r.array()?,
                confirm: r.array()?,
            },
            Command::OfferGet => Self::OfferGet {
                handle: r.u16()?,
                peer: r.array()?,
            },
            Command::Offer => Self::Offer {
                handle: r.u16()?,
                description: SignedDescription::read(&mut r)?,
            },
            Command::Accept => Self::Accept {
                purpose: match r.u8()? {
                    0 => Purpose::Service,
                    1 => Purpose::Market,
                    _ => return Err(WireError::InvalidValue),
                },
                description: SignedDescription::read(&mut r)?,
            },
            Command::Answer => Self::Answer(SignedDescription::read(&mut r)?),
            Command::AnswerPut => Self::AnswerPut {
                handle: r.u16()?,
                description: SignedDescription::read(&mut r)?,
            },
            Command::Linked => Self::Linked {
                handle: r.u16()?,
                status: r.u8()?,
            },
            Command::Burn => Self::Burn {
                rate: r.u32()?,
                profile: r.u8()?,
            },
            Command::Ticket => Self::Ticket(Ticket::decode(&r.array()?)),
            Command::Commit => {
                let count = r.u8()? as usize;
                if count > COMMIT_MAX {
                    return Err(WireError::TooLong);
                }
                let mut commitments = Vec::with_capacity(count);
                for _ in 0..count {
                    commitments.push(r.array()?);
                }
                Self::Commit(commitments)
            }
            Command::RatchetPut => {
                let sealed = r.var_bytes()?;
                if sealed.len() != SEALED_TICKET_LEN {
                    return Err(WireError::InvalidValue);
                }
                Self::RatchetPut(sealed.to_vec())
            }
            Command::Probe => Self::Probe(r.array()?),
            Command::Probed => Self::Probed(r.array()?),
            Command::Begin => {
                let port = r.u16()?;
                let host = HostName::parse(r.var_bytes()?)?;
                Self::Begin {
                    port,
                    host: String::from(host.as_str()),
                }
            }
            Command::Data => {
                let bytes = r.rest().to_vec();
                r = Reader::new(&[]);
                Self::Data(bytes)
            }
            Command::End => Self::End(EndReason::try_from(r.u8()?)?),
            Command::Window => Self::Window(r.u16()?),
            Command::Error => Self::Error {
                command: r.u8()?,
                code: ErrorCode::try_from(r.u8()?)?,
            },
        };
        r.finish()?;
        Ok(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn medallion(tag: u8) -> Medallion {
        Medallion {
            cycle: tag as u64,
            block_hash: [tag; 32],
            public_key: [1; 32],
            signature: [2; 64],
            solution: alloc::vec![tag; 20],
        }
    }

    fn table() -> SignedTable {
        use crate::table::TableEntry;
        SignedTable {
            owner_key: [1; 32],
            founding_cycle: 3,
            issue_cycle: 4,
            entries: alloc::vec![
                TableEntry {
                    address: [5; 32],
                    key: [6; 32]
                };
                4
            ],
            owner_signature: [7; 64],
            entry_signatures: alloc::vec![[8; 64]; 4],
        }
    }

    fn all() -> Vec<Message> {
        let description = crate::link::tests::sample();
        alloc::vec![
            Message::Dummy,
            Message::ServicesGet,
            Message::Services(crate::services::tests::sample()),
            Message::TableGet,
            Message::Table {
                founding: medallion(1),
                current: medallion(2),
                table: table(),
                relay_price: 55,
            },
            Message::MedallionGet,
            Message::Medallion {
                founding: medallion(1),
                current: medallion(2),
                continuity: ContinuityStatement {
                    by_continuity: [3; 64],
                    by_medallion: [4; 64],
                },
            },
            Message::Extend {
                version: 1,
                key_type: KeyType::Medallion,
                target: Target::Address([9; 32]),
                x: [8; 32],
            },
            Message::Extend {
                version: 1,
                key_type: KeyType::Continuity,
                target: Target::Link(7),
                x: [8; 32],
            },
            Message::Extended {
                y: [1; 32],
                confirm: [2; 32],
            },
            Message::OfferGet {
                handle: 3,
                peer: [4; 32],
            },
            Message::Offer {
                handle: 3,
                description: description.clone(),
            },
            Message::Accept {
                purpose: Purpose::Market,
                description: description.clone(),
            },
            Message::Answer(description.clone()),
            Message::AnswerPut {
                handle: 3,
                description,
            },
            Message::Linked {
                handle: 3,
                status: 0,
            },
            Message::Burn {
                rate: 100,
                profile: 0,
            },
            Message::Ticket(Ticket::decode(&[0x42; TICKET_LEN])),
            Message::Commit(alloc::vec![[1; 32]; COMMIT_MAX]),
            Message::Commit(alloc::vec![]),
            Message::RatchetPut(alloc::vec![7; SEALED_TICKET_LEN]),
            Message::Probe([1, 2, 3, 4, 5, 6, 7, 8]),
            Message::Probed([1, 2, 3, 4, 5, 6, 7, 8]),
            Message::Begin {
                port: 443,
                host: "example.com".to_string(),
            },
            Message::Connected,
            Message::Data(alloc::vec![1, 2, 3]),
            Message::End(EndReason::NotPublic),
            Message::Window(256),
            Message::Error {
                command: Command::Extend.code(),
                code: ErrorCode::Unpaid,
            },
        ]
    }

    #[test]
    fn every_message_round_trips() {
        let mut seen = [false; 256];
        for m in all() {
            let data = m.encode().unwrap();
            assert_eq!(Message::decode(m.command(), &data).unwrap(), m, "{m:?}");
            seen[m.command().code() as usize] = true;
        }
        for c in crate::command::ALL {
            assert!(seen[c.code() as usize], "no sample for {c:?}");
        }
    }

    #[test]
    fn truncated_and_extended_data_is_refused() {
        for m in all() {
            let data = m.encode().unwrap();
            if m.command() == Command::Data {
                continue;
            }
            let mut long = data.clone();
            long.push(0);
            assert!(Message::decode(m.command(), &long).is_err(), "{m:?}");
            if !data.is_empty() {
                assert!(
                    Message::decode(m.command(), &data[..data.len() - 1]).is_err(),
                    "{m:?}"
                );
            }
        }
    }

    #[test]
    fn commit_fits_one_payload_and_ticket_too() {
        let commit = Message::Commit(alloc::vec![[0; 32]; COMMIT_MAX]);
        assert!(commit.encode().unwrap().len() <= crate::payload::PAYLOAD_DATA_MAX);
        let put = Message::RatchetPut(alloc::vec![0; SEALED_TICKET_LEN]);
        assert!(put.encode().unwrap().len() <= crate::payload::PAYLOAD_DATA_MAX);
    }

    #[test]
    fn field_rules() {
        assert_eq!(
            Message::Commit(alloc::vec![[0; 32]; COMMIT_MAX + 1]).encode(),
            Err(WireError::TooLong)
        );
        assert_eq!(
            Message::RatchetPut(alloc::vec![0; 10]).encode(),
            Err(WireError::InvalidValue)
        );
        assert_eq!(
            Message::Begin {
                port: 443,
                host: "127.0.0.1".to_string()
            }
            .encode(),
            Err(WireError::BadHostName)
        );
        // BEGIN with an address literal on the wire.
        let mut data = alloc::vec![0xBB, 0x01, 9, 0];
        data.extend_from_slice(b"127.0.0.1");
        assert_eq!(
            Message::decode(Command::Begin, &data),
            Err(WireError::BadHostName)
        );
        assert_eq!(
            Message::decode(Command::End, &[99]),
            Err(WireError::InvalidValue)
        );
        assert_eq!(
            Message::decode(Command::Extend, &[1, 1, 2, 0, 0]),
            Err(WireError::InvalidValue)
        );
    }
}
