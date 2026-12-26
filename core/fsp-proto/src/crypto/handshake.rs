//! The session handshake (Appendix G.4).
//!
//! The handshake authenticates the seller to the customer and tells the
//! seller nothing about the customer.
//!
//! ```text
//! Customer:  generate ephemeral X25519 pair (x, X)
//!            send     version, key type, X
//! Seller:    generate ephemeral X25519 pair (y, Y)
//!            secret  = h("FSP1/handshake" || DH(y, X) || DH(b, X) || B || X || Y)
//!            confirm = h("FSP1/confirm" || secret)
//!            send     Y, confirm
//! Customer:  secret  = h("FSP1/handshake" || DH(x, Y) || DH(x, B) || B || X || Y)
//!            check    confirm
//! ```

use fsp_wire::hash::{Sha2, Sha256};
use fsp_wire::tags;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::CryptoError;
use super::keys::{is_zero, x25519, x25519_public, x25519_public_from_ed25519};

/// The five keys of a session.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    /// Layer removed by the seller from every cell going away from the
    /// customer.
    pub forward_transit: [u8; 32],
    /// Seals cells addressed to the seller.
    pub forward_end: [u8; 32],
    /// Layer added by the seller to every cell going toward the customer.
    pub backward_transit: [u8; 32],
    /// Seals cells originated by the seller.
    pub backward_end: [u8; 32],
    /// Seals tickets delivered to the seller through its successor.
    pub ratchet: [u8; 32],
}

impl core::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionKeys(..)")
    }
}

impl SessionKeys {
    fn derive(secret: &[u8; 32]) -> Self {
        let key = |i: u8| Sha2::hashv(&[tags::KEY, secret, &[i]]);
        Self {
            forward_transit: key(1),
            forward_end: key(2),
            backward_transit: key(3),
            backward_end: key(4),
            ratchet: key(5),
        }
    }
}

fn secret(
    dh_ephemeral: &[u8; 32],
    dh_static: &[u8; 32],
    b_pub: &[u8; 32],
    x_pub: &[u8; 32],
    y_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    // Both results are checked before either outcome is reported.
    if is_zero(dh_ephemeral) | is_zero(dh_static) {
        return Err(CryptoError::ZeroSharedSecret);
    }
    Ok(Zeroizing::new(Sha2::hashv(&[
        tags::HANDSHAKE,
        dh_ephemeral,
        dh_static,
        b_pub,
        x_pub,
        y_pub,
    ])))
}

fn confirmation(secret: &[u8; 32]) -> [u8; 32] {
    Sha2::hashv(&[tags::CONFIRM, secret])
}

/// The customer's half of a handshake in progress.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CustomerHandshake {
    x: [u8; 32],
    x_pub: [u8; 32],
    b_pub: [u8; 32],
}

impl CustomerHandshake {
    /// Begins a handshake with the seller whose Ed25519 key, Medallion or
    /// continuity, is `seller_key`.
    ///
    /// `ephemeral` must be 32 fresh random bytes, used for nothing else.
    pub fn start(seller_key: &[u8; 32], ephemeral: [u8; 32]) -> Result<Self, CryptoError> {
        let b_pub = x25519_public_from_ed25519(seller_key)?;
        let x_pub = x25519_public(&ephemeral);
        Ok(Self {
            x: ephemeral,
            x_pub,
            b_pub,
        })
    }

    /// The value X to send.
    pub fn public(&self) -> [u8; 32] {
        self.x_pub
    }

    /// Completes the handshake with the seller's reply. The ephemeral
    /// secret is erased when `self` is dropped here.
    pub fn finish(self, y_pub: &[u8; 32], confirm: &[u8; 32]) -> Result<SessionKeys, CryptoError> {
        let dh_ephemeral = Zeroizing::new(x25519(&self.x, y_pub));
        let dh_static = Zeroizing::new(x25519(&self.x, &self.b_pub));
        let secret = secret(&dh_ephemeral, &dh_static, &self.b_pub, &self.x_pub, y_pub)?;
        let expected = confirmation(&secret);
        // Constant time: the difference is accumulated over every byte.
        let diff = expected
            .iter()
            .zip(confirm)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff != 0 {
            return Err(CryptoError::BadConfirmation);
        }
        Ok(SessionKeys::derive(&secret))
    }
}

/// The seller's reply to a handshake.
#[derive(Debug)]
pub struct SellerReply {
    /// The value Y to send.
    pub y_pub: [u8; 32],
    /// The confirmation to send.
    pub confirm: [u8; 32],
    /// The session's keys.
    pub keys: SessionKeys,
}

/// A seller's long-term key in the form the handshake uses.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SellerKey {
    b: [u8; 32],
    b_pub: [u8; 32],
}

impl SellerKey {
    /// Converts an Ed25519 secret key, Medallion or continuity.
    pub fn from_ed25519(secret: &[u8; 32]) -> Self {
        let b = super::keys::x25519_secret_from_ed25519(secret);
        Self {
            b: *b,
            b_pub: x25519_public(&b),
        }
    }

    /// Answers a customer's handshake.
    ///
    /// `ephemeral` must be 32 fresh random bytes, used for nothing else. It
    /// is erased before this returns.
    pub fn respond(
        &self,
        x_pub: &[u8; 32],
        ephemeral: [u8; 32],
    ) -> Result<SellerReply, CryptoError> {
        let y = Zeroizing::new(ephemeral);
        let y_pub = x25519_public(&y);
        let dh_ephemeral = Zeroizing::new(x25519(&y, x_pub));
        let dh_static = Zeroizing::new(x25519(&self.b, x_pub));
        let secret = secret(&dh_ephemeral, &dh_static, &self.b_pub, x_pub, &y_pub)?;
        Ok(SellerReply {
            y_pub,
            confirm: confirmation(&secret),
            keys: SessionKeys::derive(&secret),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::keys::ed25519_public;
    use super::*;

    fn run(
        seller_secret: [u8; 32],
        claimed_key: [u8; 32],
    ) -> (Result<SessionKeys, CryptoError>, SessionKeys) {
        let seller = SellerKey::from_ed25519(&seller_secret);
        let customer = CustomerHandshake::start(&claimed_key, [0x41; 32]).unwrap();
        let reply = seller.respond(&customer.public(), [0x42; 32]).unwrap();
        (customer.finish(&reply.y_pub, &reply.confirm), reply.keys)
    }

    #[test]
    fn both_sides_derive_the_same_five_distinct_keys() {
        let seller_secret = [7u8; 32];
        let (customer, seller) = run(seller_secret, ed25519_public(&seller_secret));
        let customer = customer.unwrap();
        assert_eq!(customer.forward_transit, seller.forward_transit);
        assert_eq!(customer.forward_end, seller.forward_end);
        assert_eq!(customer.backward_transit, seller.backward_transit);
        assert_eq!(customer.backward_end, seller.backward_end);
        assert_eq!(customer.ratchet, seller.ratchet);
        let all = [
            customer.forward_transit,
            customer.forward_end,
            customer.backward_transit,
            customer.backward_end,
            customer.ratchet,
        ];
        for i in 0..5 {
            for j in 0..i {
                assert_ne!(all[i], all[j]);
            }
        }
    }

    #[test]
    fn a_seller_without_the_named_key_cannot_confirm() {
        // The customer expects the key of secret 7. The answering seller
        // holds secret 8.
        let (customer, _) = run([8u8; 32], ed25519_public(&[7u8; 32]));
        assert_eq!(customer.unwrap_err(), CryptoError::BadConfirmation);
    }

    #[test]
    fn a_changed_reply_is_refused() {
        let seller_secret = [7u8; 32];
        let seller = SellerKey::from_ed25519(&seller_secret);
        let start = || CustomerHandshake::start(&ed25519_public(&seller_secret), [1; 32]).unwrap();
        let reply = seller.respond(&start().public(), [2; 32]).unwrap();

        let mut y = reply.y_pub;
        y[5] ^= 1;
        assert!(start().finish(&y, &reply.confirm).is_err());
        let mut confirm = reply.confirm;
        confirm[31] ^= 0x80;
        assert_eq!(
            start().finish(&reply.y_pub, &confirm).unwrap_err(),
            CryptoError::BadConfirmation
        );
        assert!(start().finish(&reply.y_pub, &reply.confirm).is_ok());
    }

    #[test]
    fn zero_results_abandon_the_handshake() {
        let seller = SellerKey::from_ed25519(&[7u8; 32]);
        // The point of order one, u = 0, gives zero for every scalar.
        assert_eq!(
            seller.respond(&[0u8; 32], [2; 32]).unwrap_err(),
            CryptoError::ZeroSharedSecret
        );
        let customer = CustomerHandshake::start(&ed25519_public(&[7u8; 32]), [1; 32]).unwrap();
        assert_eq!(
            customer.finish(&[0u8; 32], &[0u8; 32]).unwrap_err(),
            CryptoError::ZeroSharedSecret
        );
    }

    #[test]
    fn sessions_differ_when_either_ephemeral_differs() {
        let secret = [7u8; 32];
        let seller = SellerKey::from_ed25519(&secret);
        let key = ed25519_public(&secret);
        let session = |x: u8, y: u8| {
            let c = CustomerHandshake::start(&key, [x; 32]).unwrap();
            seller
                .respond(&c.public(), [y; 32])
                .unwrap()
                .keys
                .forward_end
        };
        assert_ne!(session(1, 2), session(3, 2));
        assert_ne!(session(1, 2), session(1, 3));
        assert_eq!(session(1, 2), session(1, 2));
    }
}
