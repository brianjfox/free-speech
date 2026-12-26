//! Link control between Peddlers (Appendix G.10).
//!
//! Two Peddlers joined by a Market link exchange CONTROL cells on route 0.
//! A message may be longer than a cell, so it travels as fragments:
//!
//! ```text
//! type (u8) | more (u8: 1 if another fragment follows) | length (u16) | data
//! ```
//!
//! The fragments of one message are sent together and in order, which a
//! link preserves. Nothing here is encrypted beyond the link itself.

use alloc::vec::Vec;

use crate::WireError;
use crate::cell::{CELL_BODY_LEN, CONTROL_ROUTE, Cell, CellKind};
use crate::codec::{Reader, Wire};
use crate::contact::{CONTACT_LEN, ContactRecord};
use crate::medallion::Medallion;
use crate::table::SignedTable;

/// Bytes of a message one fragment carries.
pub const FRAGMENT_MAX: usize = CELL_BODY_LEN - 4;
/// Longest control message accepted.
pub const CONTROL_MAX: usize = 40_960;

/// A message between two Peddlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    /// The sender's Medallion for the present cycle. Sent each cycle.
    Medallion(Medallion),
    /// A request that the receiver, which the table lists, sign it.
    Join {
        /// The sender's founding Medallion.
        founding: Medallion,
        /// Its Medallion for the present cycle.
        current: Medallion,
        /// The table it proposes, signed by it as owner.
        table: SignedTable,
        /// The sender's contact record, if it is directly reachable.
        contact: Option<ContactRecord>,
    },
    /// The receiver's signature over a proposed table.
    JoinSigned {
        /// The digest that was signed, to say which proposal this is.
        digest: [u8; 32],
        /// The signature.
        signature: [u8; 64],
    },
    /// Notice of the sender's position and table.
    Table {
        /// The sender's founding Medallion.
        founding: Medallion,
        /// Its Medallion for the present cycle.
        current: Medallion,
        /// Its table.
        table: SignedTable,
        /// The sender's contact record, if it is directly reachable.
        contact: Option<ContactRecord>,
    },
    /// The sender's position is ending.
    Leave,
}

impl Control {
    fn code(&self) -> u8 {
        match self {
            Self::Medallion(_) => 1,
            Self::Join { .. } => 2,
            Self::JoinSigned { .. } => 3,
            Self::Table { .. } => 4,
            Self::Leave => 5,
        }
    }

    fn data(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        match self {
            Self::Medallion(m) => m.write(&mut out)?,
            Self::Join {
                founding,
                current,
                table,
                contact,
            }
            | Self::Table {
                founding,
                current,
                table,
                contact,
            } => {
                founding.write(&mut out)?;
                current.write(&mut out)?;
                table.write(&mut out)?;
                // As in a service descriptor: a length, which is zero
                // when there is no record.
                match contact {
                    Some(record) => {
                        out.extend_from_slice(&(CONTACT_LEN as u16).to_le_bytes());
                        out.extend_from_slice(&record.encode());
                    }
                    None => out.extend_from_slice(&0u16.to_le_bytes()),
                }
            }
            Self::JoinSigned { digest, signature } => {
                out.extend_from_slice(digest);
                out.extend_from_slice(signature);
            }
            Self::Leave => {}
        }
        if out.len() > CONTROL_MAX {
            return Err(WireError::TooLong);
        }
        Ok(out)
    }

    fn parse(code: u8, data: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(data);
        let message = match code {
            1 => Self::Medallion(Medallion::read(&mut r)?),
            2 | 4 => {
                let founding = Medallion::read(&mut r)?;
                let current = Medallion::read(&mut r)?;
                let table = SignedTable::read(&mut r)?;
                let contact = match r.u16()? as usize {
                    0 => None,
                    CONTACT_LEN => Some(ContactRecord::decode(&r.array()?)?),
                    _ => return Err(WireError::InvalidValue),
                };
                if code == 2 {
                    Self::Join {
                        founding,
                        current,
                        table,
                        contact,
                    }
                } else {
                    Self::Table {
                        founding,
                        current,
                        table,
                        contact,
                    }
                }
            }
            3 => Self::JoinSigned {
                digest: r.array()?,
                signature: r.array()?,
            },
            5 => Self::Leave,
            _ => return Err(WireError::InvalidValue),
        };
        r.finish()?;
        Ok(message)
    }

    /// The cells that carry this message.
    pub fn cells(&self) -> Result<Vec<Cell>, WireError> {
        let data = self.data()?;
        let mut chunks: Vec<&[u8]> = data.chunks(FRAGMENT_MAX).collect();
        if chunks.is_empty() {
            chunks.push(&[]);
        }
        let last = chunks.len() - 1;
        Ok(chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| {
                let mut body = [0u8; CELL_BODY_LEN];
                body[0] = self.code();
                body[1] = (i != last) as u8;
                body[2..4].copy_from_slice(&(chunk.len() as u16).to_le_bytes());
                body[4..4 + chunk.len()].copy_from_slice(chunk);
                Cell::new(CONTROL_ROUTE, CellKind::Control, body)
            })
            .collect())
    }
}

/// Puts the fragments arriving on one link back together.
#[derive(Debug, Default)]
pub struct Assembler {
    code: u8,
    data: Vec<u8>,
}

impl Assembler {
    /// Takes the body of one CONTROL cell. Returns a message when its
    /// last fragment arrives. An error discards the message in progress.
    pub fn push(&mut self, body: &[u8; CELL_BODY_LEN]) -> Result<Option<Control>, WireError> {
        let len = u16::from_le_bytes([body[2], body[3]]) as usize;
        let wrong = len > FRAGMENT_MAX
            || body[1] > 1
            || (!self.data.is_empty() && body[0] != self.code)
            || self.data.len() + len > CONTROL_MAX;
        if wrong {
            self.data.clear();
            return Err(WireError::InvalidValue);
        }
        self.code = body[0];
        self.data.extend_from_slice(&body[4..4 + len]);
        if body[1] == 1 {
            return Ok(None);
        }
        let data = core::mem::take(&mut self.data);
        Control::parse(self.code, &data).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::TableEntry;

    fn medallion(fill: u8) -> Medallion {
        Medallion {
            cycle: 9,
            block_hash: [fill; 32],
            public_key: [fill ^ 1; 32],
            signature: [fill ^ 2; 64],
            solution: alloc::vec![fill; 72],
        }
    }

    fn round_trip(message: &Control) -> usize {
        let cells = message.cells().unwrap();
        let mut assembler = Assembler::default();
        let mut out = None;
        for cell in &cells {
            assert!(out.is_none());
            assert_eq!(cell.route, CONTROL_ROUTE);
            out = assembler.push(&cell.body).unwrap();
        }
        assert_eq!(out.as_ref(), Some(message));
        cells.len()
    }

    #[test]
    fn messages_survive_the_trip_whole_or_in_fragments() {
        assert_eq!(round_trip(&Control::Leave), 1);
        assert_eq!(round_trip(&Control::Medallion(medallion(3))), 1);
        assert_eq!(
            round_trip(&Control::JoinSigned {
                digest: [4; 32],
                signature: [5; 64]
            }),
            1
        );
        // A table of thirty entries does not fit a cell.
        let table = SignedTable {
            owner_key: [1; 32],
            founding_cycle: 9,
            issue_cycle: 10,
            entries: (0..30)
                .map(|i| TableEntry {
                    address: [i; 32],
                    key: [i + 100; 32],
                })
                .collect(),
            owner_signature: [7; 64],
            entry_signatures: alloc::vec![[8; 64]; 30],
        };
        let join = Control::Join {
            founding: medallion(1),
            current: medallion(2),
            table: table.clone(),
            contact: None,
        };
        assert!(round_trip(&join) > 1);
        let notice = Control::Table {
            founding: medallion(1),
            current: medallion(2),
            table,
            contact: Some(ContactRecord {
                continuity_key: [1; 32],
                address: [2; 16],
                port: 47600,
                fingerprint: [3; 32],
                knock: [4; 16],
                issued: 5,
                signature: [6; 64],
            }),
        };
        assert!(round_trip(&notice) > 1);
    }

    #[test]
    fn a_fragment_of_another_message_is_an_error() {
        let big = Control::Medallion(Medallion {
            solution: alloc::vec![1; 2000],
            ..medallion(1)
        });
        let cells = big.cells().unwrap();
        assert!(cells.len() > 1);
        let mut assembler = Assembler::default();
        assert_eq!(assembler.push(&cells[0].body), Ok(None));
        let other = Control::Leave.cells().unwrap();
        assert!(assembler.push(&other[0].body).is_err());
        // And the assembler starts clean afterward.
        assert_eq!(assembler.push(&other[0].body), Ok(Some(Control::Leave)));
    }

    #[test]
    fn nonsense_is_refused() {
        let mut body = [0u8; CELL_BODY_LEN];
        body[0] = 77;
        assert!(Assembler::default().push(&body).is_err());
        body[0] = 1;
        body[2..4].copy_from_slice(&2000u16.to_le_bytes());
        assert!(Assembler::default().push(&body).is_err());
    }
}
