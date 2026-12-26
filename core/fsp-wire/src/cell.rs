//! Cells: the fixed-size unit sent on every link (Appendix G.3).

use crate::WireError;

/// Length of every cell on every link.
pub const CELL_LEN: usize = 1024;
/// Length of a cell's header: route number and kind.
pub const CELL_HEADER_LEN: usize = 5;
/// Length of a cell's body.
pub const CELL_BODY_LEN: usize = CELL_LEN - CELL_HEADER_LEN;

/// The route number reserved for link control between Peddlers.
pub const CONTROL_ROUTE: u32 = 0;

/// What a cell carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CellKind {
    /// Ignored. Fills a link that is being held at a fixed rate.
    Pad = 0,
    /// Begins a session on a new route.
    Open = 1,
    /// Completes a session handshake.
    Opened = 2,
    /// Layered ciphertext.
    Relay = 3,
    /// An encrypted ticket passed one link toward the customer.
    Ratchet = 4,
    /// Ends the route in both directions.
    Close = 5,
    /// Link control between Peddlers, on route 0 only.
    Control = 6,
}

impl TryFrom<u8> for CellKind {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, WireError> {
        Ok(match value {
            0 => Self::Pad,
            1 => Self::Open,
            2 => Self::Opened,
            3 => Self::Relay,
            4 => Self::Ratchet,
            5 => Self::Close,
            6 => Self::Control,
            other => return Err(WireError::UnknownCellKind(other)),
        })
    }
}

/// One cell.
#[derive(Clone, PartialEq, Eq)]
pub struct Cell {
    /// Identifies a route on this link.
    pub route: u32,
    /// What the body holds.
    pub kind: CellKind,
    /// The body, whose meaning depends on `kind`.
    pub body: [u8; CELL_BODY_LEN],
}

impl core::fmt::Debug for Cell {
    // The body is ciphertext or key material. It is never worth printing and
    // must not reach a log.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cell")
            .field("route", &self.route)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Cell {
    /// Builds a cell.
    pub fn new(route: u32, kind: CellKind, body: [u8; CELL_BODY_LEN]) -> Self {
        Self { route, kind, body }
    }

    /// A padding cell.
    pub fn pad() -> Self {
        Self::new(CONTROL_ROUTE, CellKind::Pad, [0; CELL_BODY_LEN])
    }

    /// Encodes the cell.
    pub fn encode(&self) -> [u8; CELL_LEN] {
        let mut out = [0u8; CELL_LEN];
        out[0..4].copy_from_slice(&self.route.to_le_bytes());
        out[4] = self.kind as u8;
        out[CELL_HEADER_LEN..].copy_from_slice(&self.body);
        out
    }

    /// Decodes a cell.
    pub fn decode(bytes: &[u8; CELL_LEN]) -> Result<Self, WireError> {
        let route = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let kind = CellKind::try_from(bytes[4])?;
        let mut body = [0u8; CELL_BODY_LEN];
        body.copy_from_slice(&bytes[CELL_HEADER_LEN..]);
        Ok(Self { route, kind, body })
    }
}

/// Which of a seller's keys a session is authenticated against
/// (Appendix G.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyType {
    /// The seller's Medallion key, for a seller found through the Market.
    Medallion = 1,
    /// The seller's continuity key, for a seller reached from a contact
    /// record.
    Continuity = 2,
}

impl TryFrom<u8> for KeyType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, WireError> {
        match value {
            1 => Ok(Self::Medallion),
            2 => Ok(Self::Continuity),
            other => Err(WireError::UnknownKeyType(other)),
        }
    }
}

/// Unused bytes of a cell body are zero when sent and are checked when
/// received, so that each body has one encoding and the unused space cannot
/// carry anything.
fn require_zero(bytes: &[u8]) -> Result<(), WireError> {
    if bytes.iter().all(|&b| b == 0) {
        Ok(())
    } else {
        Err(WireError::NonZeroPadding)
    }
}

/// Body of an OPEN cell: the customer's half of the session handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Open {
    /// Protocol version offered.
    pub version: u8,
    /// Which of the seller's keys the customer is authenticating.
    pub key_type: KeyType,
    /// The customer's ephemeral X25519 public key.
    pub x: [u8; 32],
}

impl Open {
    /// Encodes the body. The unused remainder is zero.
    pub fn encode(&self) -> [u8; CELL_BODY_LEN] {
        let mut out = [0u8; CELL_BODY_LEN];
        out[0] = self.version;
        out[1] = self.key_type as u8;
        out[2..34].copy_from_slice(&self.x);
        out
    }

    /// Decodes the body. The unused remainder must be zero.
    pub fn decode(body: &[u8; CELL_BODY_LEN]) -> Result<Self, WireError> {
        require_zero(&body[34..])?;
        let mut x = [0u8; 32];
        x.copy_from_slice(&body[2..34]);
        Ok(Self {
            version: body[0],
            key_type: KeyType::try_from(body[1])?,
            x,
        })
    }
}

/// Body of an OPENED cell: the seller's half of the session handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    /// The seller's ephemeral X25519 public key.
    pub y: [u8; 32],
    /// Proof that the seller derived the same secret.
    pub confirm: [u8; 32],
}

impl Opened {
    /// Encodes the body. The unused remainder is zero.
    pub fn encode(&self) -> [u8; CELL_BODY_LEN] {
        let mut out = [0u8; CELL_BODY_LEN];
        out[0..32].copy_from_slice(&self.y);
        out[32..64].copy_from_slice(&self.confirm);
        out
    }

    /// Decodes the body. The unused remainder must be zero.
    pub fn decode(body: &[u8; CELL_BODY_LEN]) -> Result<Self, WireError> {
        require_zero(&body[64..])?;
        let mut y = [0u8; 32];
        let mut confirm = [0u8; 32];
        y.copy_from_slice(&body[0..32]);
        confirm.copy_from_slice(&body[32..64]);
        Ok(Self { y, confirm })
    }
}

/// Largest sealed ticket a RATCHET cell can carry.
pub const RATCHET_MAX: usize = CELL_BODY_LEN - 2;

/// Body of a RATCHET cell: a sealed ticket on its way one link toward the
/// customer (Appendix G.7).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ratchet<'a> {
    /// The sealed ticket, opaque to the seller passing it along.
    pub sealed: &'a [u8],
}

impl<'a> Ratchet<'a> {
    /// Encodes the body.
    pub fn encode(&self) -> Result<[u8; CELL_BODY_LEN], WireError> {
        if self.sealed.len() > RATCHET_MAX {
            return Err(WireError::TooLong);
        }
        let mut out = [0u8; CELL_BODY_LEN];
        out[0..2].copy_from_slice(&(self.sealed.len() as u16).to_le_bytes());
        out[2..2 + self.sealed.len()].copy_from_slice(self.sealed);
        Ok(out)
    }

    /// Decodes the body. The unused remainder must be zero.
    pub fn decode(body: &'a [u8; CELL_BODY_LEN]) -> Result<Self, WireError> {
        let len = u16::from_le_bytes([body[0], body[1]]) as usize;
        if len > RATCHET_MAX {
            return Err(WireError::LengthOutOfRange);
        }
        require_zero(&body[2 + len..])?;
        Ok(Self {
            sealed: &body[2..2 + len],
        })
    }
}

/// Body of a CLOSE cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Close {
    /// Why the route is being closed. Values are not yet assigned.
    pub reason: u8,
}

impl Close {
    /// Encodes the body. The unused remainder is zero.
    pub fn encode(&self) -> [u8; CELL_BODY_LEN] {
        let mut out = [0u8; CELL_BODY_LEN];
        out[0] = self.reason;
        out
    }

    /// Decodes the body. The unused remainder must be zero.
    pub fn decode(body: &[u8; CELL_BODY_LEN]) -> Result<Self, WireError> {
        require_zero(&body[1..])?;
        Ok(Self { reason: body[0] })
    }
}

/// Which end of a link may assign a given route number (Appendix G.3).
///
/// The node that opened the link chooses odd numbers and the other node even
/// ones. Route 0 belongs to neither.
pub fn route_belongs_to_link_opener(route: u32) -> Option<bool> {
    match route {
        CONTROL_ROUTE => None,
        r => Some(r % 2 == 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_those_of_the_whitepaper() {
        assert_eq!(CELL_LEN, 1024);
        assert_eq!(CELL_BODY_LEN, 1019);
    }

    #[test]
    fn cell_round_trips() {
        let mut body = [0u8; CELL_BODY_LEN];
        for (i, b) in body.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let cell = Cell::new(0x0403_0201, CellKind::Relay, body);
        let bytes = cell.encode();
        assert_eq!(&bytes[..5], &[1, 2, 3, 4, 3]);
        assert_eq!(Cell::decode(&bytes).unwrap(), cell);
    }

    #[test]
    fn unknown_kind_is_rejected() {
        let mut bytes = Cell::pad().encode();
        bytes[4] = 7;
        assert_eq!(Cell::decode(&bytes), Err(WireError::UnknownCellKind(7)));
    }

    #[test]
    fn open_round_trips() {
        let open = Open {
            version: crate::PROTOCOL_VERSION,
            key_type: KeyType::Continuity,
            x: [9; 32],
        };
        assert_eq!(Open::decode(&open.encode()).unwrap(), open);
    }

    #[test]
    fn open_rejects_unknown_key_type() {
        let mut body = Open {
            version: 1,
            key_type: KeyType::Medallion,
            x: [0; 32],
        }
        .encode();
        body[1] = 3;
        assert_eq!(Open::decode(&body), Err(WireError::UnknownKeyType(3)));
    }

    #[test]
    fn opened_round_trips() {
        let opened = Opened {
            y: [1; 32],
            confirm: [2; 32],
        };
        assert_eq!(Opened::decode(&opened.encode()).unwrap(), opened);
    }

    #[test]
    fn unused_body_bytes_must_be_zero() {
        let last = CELL_BODY_LEN - 1;

        let mut body = Open {
            version: 1,
            key_type: KeyType::Medallion,
            x: [7; 32],
        }
        .encode();
        body[34] = 1;
        assert_eq!(Open::decode(&body), Err(WireError::NonZeroPadding));

        let mut body = Opened {
            y: [1; 32],
            confirm: [2; 32],
        }
        .encode();
        body[last] = 1;
        assert_eq!(Opened::decode(&body), Err(WireError::NonZeroPadding));

        let mut body = Ratchet { sealed: &[9; 10] }.encode().unwrap();
        body[12] = 1;
        assert_eq!(
            Ratchet::decode(&body).map(|_| ()),
            Err(WireError::NonZeroPadding)
        );

        let mut body = Close { reason: 3 }.encode();
        assert_eq!(Close::decode(&body), Ok(Close { reason: 3 }));
        body[1] = 1;
        assert_eq!(Close::decode(&body), Err(WireError::NonZeroPadding));
    }

    #[test]
    fn ratchet_round_trips_and_bounds_its_length() {
        let sealed = [7u8; 272];
        let body = Ratchet { sealed: &sealed }.encode().unwrap();
        assert_eq!(Ratchet::decode(&body).unwrap().sealed, &sealed[..]);

        let too_long = [0u8; RATCHET_MAX + 1];
        assert_eq!(
            Ratchet { sealed: &too_long }.encode(),
            Err(WireError::TooLong)
        );

        let mut bad = [0u8; CELL_BODY_LEN];
        bad[0..2].copy_from_slice(&((RATCHET_MAX + 1) as u16).to_le_bytes());
        assert!(matches!(
            Ratchet::decode(&bad),
            Err(WireError::LengthOutOfRange)
        ));
    }

    #[test]
    fn route_parity() {
        assert_eq!(route_belongs_to_link_opener(0), None);
        assert_eq!(route_belongs_to_link_opener(1), Some(true));
        assert_eq!(route_belongs_to_link_opener(2), Some(false));
    }

    #[test]
    fn debug_output_omits_the_body() {
        extern crate std;
        let cell = Cell::new(5, CellKind::Relay, [0xAB; CELL_BODY_LEN]);
        let text = std::format!("{cell:?}");
        assert!(!text.contains("171") && !text.to_lowercase().contains("ab,"));
    }
}
