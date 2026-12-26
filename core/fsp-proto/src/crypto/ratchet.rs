//! Sealing tickets for the Ratchet Ticket (Appendix G.7).
//!
//! A ticket for one seller is carried to the seller after it and comes
//! back across the link between them. It is sealed under the ratchet key
//! of the seller being paid, so the seller that passes it along cannot
//! read it.

use crypto_secretbox::aead::{AeadInPlace, KeyInit};
use crypto_secretbox::{Tag, XSalsa20Poly1305};
use fsp_wire::message::SEALED_TICKET_LEN;
use fsp_wire::ticket::{TICKET_LEN, Ticket};

use super::CryptoError;

const TAG_LEN: usize = SEALED_TICKET_LEN - TICKET_LEN;

/// One end's ratchet key for a session, with its counter.
///
/// The customer seals and the seller opens. Each counts the tickets that
/// pass, and the two counts must agree: a sealed ticket that is lost,
/// repeated, or reordered does not open.
pub struct Ratchet {
    cipher: XSalsa20Poly1305,
    counter: u64,
}

impl core::fmt::Debug for Ratchet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ratchet(..)")
    }
}

impl Ratchet {
    /// Creates the state for a session's ratchet key.
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: XSalsa20Poly1305::new(key.into()),
            counter: 0,
        }
    }

    fn nonce(&self) -> crypto_secretbox::Nonce {
        let mut nonce = [0u8; 24];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        nonce.into()
    }

    /// Seals a ticket and counts it.
    pub fn seal(&mut self, ticket: &Ticket) -> [u8; SEALED_TICKET_LEN] {
        let mut out = [0u8; SEALED_TICKET_LEN];
        out[TAG_LEN..].copy_from_slice(&ticket.encode());
        let tag = self
            .cipher
            .encrypt_in_place_detached(&self.nonce(), &[], &mut out[TAG_LEN..])
            .expect("a ticket is within the length secretbox accepts");
        out[..TAG_LEN].copy_from_slice(&tag);
        self.counter += 1;
        out
    }

    /// Opens a sealed ticket. The count advances only if it opens, so one
    /// bad delivery does not make every later one fail.
    pub fn open(&mut self, sealed: &[u8]) -> Result<Ticket, CryptoError> {
        let sealed: &[u8; SEALED_TICKET_LEN] =
            sealed.try_into().map_err(|_| CryptoError::NotAuthentic)?;
        let mut plain = [0u8; TICKET_LEN];
        plain.copy_from_slice(&sealed[TAG_LEN..]);
        let tag = Tag::clone_from_slice(&sealed[..TAG_LEN]);
        self.cipher
            .decrypt_in_place_detached(&self.nonce(), &[], &mut plain, &tag)
            .map_err(|_| CryptoError::NotAuthentic)?;
        self.counter += 1;
        Ok(Ticket::decode(&plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(n: u8) -> Ticket {
        Ticket::decode(&[n; TICKET_LEN])
    }

    #[test]
    fn tickets_open_in_order() {
        let mut customer = Ratchet::new(&[7; 32]);
        let mut seller = Ratchet::new(&[7; 32]);
        for n in 0..10 {
            let sealed = customer.seal(&ticket(n));
            assert_eq!(seller.open(&sealed).unwrap(), ticket(n));
        }
    }

    #[test]
    fn the_carrier_cannot_read_change_or_replay_a_ticket() {
        let mut customer = Ratchet::new(&[7; 32]);
        let mut seller = Ratchet::new(&[7; 32]);
        let sealed = customer.seal(&ticket(0x55));
        assert!(!sealed.windows(8).any(|w| w == [0x55; 8]));

        let mut changed = sealed;
        changed[100] ^= 1;
        assert_eq!(seller.open(&changed), Err(CryptoError::NotAuthentic));
        // The failure did not advance the count.
        assert!(seller.open(&sealed).is_ok());
        assert_eq!(seller.open(&sealed), Err(CryptoError::NotAuthentic));

        let mut other = Ratchet::new(&[8; 32]);
        assert!(other.open(&sealed).is_err());
        assert!(seller.open(&sealed[..100]).is_err());
    }
}
