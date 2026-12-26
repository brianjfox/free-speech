//! Command codes carried in relay-cell payloads (Appendix G.6 to G.8).

use crate::WireError;

/// A command.
///
/// Codes below `0x80` travel away from the customer and codes from `0x80`
/// toward it, except for the few that travel in either direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    /// Dummy Data. Discarded by whoever it is addressed to.
    Dummy = 0x00,
    /// Asks for the seller's service descriptor (List Services).
    ServicesGet = 0x01,
    /// Asks for the seller's Medallions, routing table, and relay price.
    TableGet = 0x02,
    /// Asks for the seller's Medallions and continuity statement.
    MedallionGet = 0x03,
    /// Extends the route to a further seller.
    Extend = 0x04,
    /// Asks the seller for a signed link description for a new link.
    OfferGet = 0x05,
    /// Delivers another seller's signed link description, asking for one in
    /// return.
    Accept = 0x06,
    /// Delivers the far seller's signed link description.
    AnswerPut = 0x07,
    /// Burn at Rate.
    Burn = 0x08,
    /// Delivers a ticket to the seller it is addressed to.
    Ticket = 0x09,
    /// Ratchet Ticket: a sealed ticket for the seller before this one.
    RatchetPut = 0x0A,
    /// Asks the seller to prove the route still reaches it.
    Probe = 0x0B,
    /// Initial Web Connection: opens a stream to a named host.
    Begin = 0x10,
    /// Stream data. Either direction.
    Data = 0x11,
    /// Ends a stream. Either direction.
    End = 0x12,
    /// Grants stream credit. Either direction.
    Window = 0x13,
    /// The seller's service descriptor.
    Services = 0x81,
    /// The seller's Medallions, routing table, and relay price.
    Table = 0x82,
    /// The seller's Medallions and continuity statement.
    Medallion = 0x83,
    /// The far seller's half of a session handshake.
    Extended = 0x84,
    /// A signed link description for a new link.
    Offer = 0x85,
    /// The signed link description given in answer to one delivered.
    Answer = 0x86,
    /// Reports whether a new link formed.
    Linked = 0x87,
    /// A batch of ticket commitments.
    Commit = 0x89,
    /// Answer to a probe.
    Probed = 0x8B,
    /// A stream is connected.
    Connected = 0x90,
    /// A command failed.
    Error = 0xFF,
}

/// Every command this version defines.
pub const ALL: [Command; 27] = [
    Command::Dummy,
    Command::ServicesGet,
    Command::TableGet,
    Command::MedallionGet,
    Command::Extend,
    Command::OfferGet,
    Command::Accept,
    Command::AnswerPut,
    Command::Burn,
    Command::Ticket,
    Command::RatchetPut,
    Command::Probe,
    Command::Begin,
    Command::Data,
    Command::End,
    Command::Window,
    Command::Services,
    Command::Table,
    Command::Medallion,
    Command::Extended,
    Command::Offer,
    Command::Answer,
    Command::Linked,
    Command::Commit,
    Command::Probed,
    Command::Connected,
    Command::Error,
];

/// Which way a command travels on a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the customer toward a seller.
    AwayFromCustomer,
    /// From a seller toward the customer.
    TowardCustomer,
    /// Either.
    Either,
}

impl Command {
    /// The command's code.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Which way the command travels.
    pub fn direction(self) -> Direction {
        match self {
            Self::Dummy | Self::Data | Self::End | Self::Window => Direction::Either,
            c if c.code() >= 0x80 => Direction::TowardCustomer,
            _ => Direction::AwayFromCustomer,
        }
    }
}

impl TryFrom<u8> for Command {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, WireError> {
        ALL.iter()
            .copied()
            .find(|c| c.code() == value)
            .ok_or(WireError::UnknownCommand(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_round_trips_and_no_other_decodes() {
        let mut known = 0;
        for byte in 0..=u8::MAX {
            match Command::try_from(byte) {
                Ok(command) => {
                    assert_eq!(command.code(), byte);
                    known += 1;
                }
                Err(e) => assert_eq!(e, WireError::UnknownCommand(byte)),
            }
        }
        assert_eq!(known, ALL.len());
    }

    #[test]
    fn codes_match_the_whitepaper_tables() {
        assert_eq!(Command::Dummy.code(), 0x00);
        assert_eq!(Command::Extend.code(), 0x04);
        assert_eq!(Command::Extended.code(), 0x84);
        assert_eq!(Command::Ticket.code(), 0x09);
        assert_eq!(Command::Commit.code(), 0x89);
        assert_eq!(Command::RatchetPut.code(), 0x0A);
        assert_eq!(Command::Probe.code(), 0x0B);
        assert_eq!(Command::Probed.code(), 0x8B);
        assert_eq!(Command::Begin.code(), 0x10);
        assert_eq!(Command::Connected.code(), 0x90);
        assert_eq!(Command::Window.code(), 0x13);
        assert_eq!(Command::Error.code(), 0xFF);
    }

    #[test]
    fn directions() {
        assert_eq!(Command::Data.direction(), Direction::Either);
        assert_eq!(Command::Dummy.direction(), Direction::Either);
        assert_eq!(Command::Begin.direction(), Direction::AwayFromCustomer);
        assert_eq!(Command::Commit.direction(), Direction::TowardCustomer);
        assert_eq!(Command::Error.direction(), Direction::TowardCustomer);
    }
}
