//! Relay-cell encryption (Appendix G.5).
//!
//! The body of a RELAY cell is a payload sealed with `secretbox` for one
//! seller, under layers of a wide-block cipher, one per seller between the
//! customer and that seller. Each layer is tweaked by a chain value that
//! depends on every earlier cell, so a cell that is altered, replayed,
//! dropped, or reordered breaks the route for good in that direction.

use crypto_secretbox::aead::{AeadInPlace, KeyInit};
use crypto_secretbox::{Nonce, Tag, XSalsa20Poly1305};
use fsp_wire::cell::CELL_BODY_LEN;
use fsp_wire::hash::{Sha2, Sha256};
use fsp_wire::payload::PAYLOAD_LEN;
use fsp_wire::tags;
use hctr2::Hctr2Aes256;
use zeroize::Zeroize;

use super::CryptoError;
use super::handshake::SessionKeys;

/// The body of a RELAY cell.
pub type Body = [u8; CELL_BODY_LEN];
/// A payload before it is sealed.
pub type Plain = [u8; PAYLOAD_LEN];

const TAG_LEN: usize = CELL_BODY_LEN - PAYLOAD_LEN;

/// One seller's transit layer in one direction, with its chain value.
struct Transit {
    cipher: Hctr2Aes256,
    chain: [u8; 32],
}

impl Transit {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: Hctr2Aes256::new(key),
            chain: Sha2::hashv(&[tags::CHAIN, key]),
        }
    }

    fn advance(&mut self, body_without_layer: &Body) {
        self.chain = Sha2::hashv(&[tags::CHAIN, &self.chain, &body_without_layer[..32]]);
    }

    /// Adds the layer. The chain value in force is the tweak, and is then
    /// advanced with the body as it stood before the layer went on.
    fn add(&mut self, body: &mut Body) {
        let tweak = self.chain;
        self.advance(body);
        // The only error is a length error, and the length is fixed.
        self.cipher
            .seal_in_place(body, &tweak)
            .expect("a cell body is a valid HCTR2 length");
    }

    /// Removes the layer, then advances the chain value with the body as it
    /// stands with the layer gone.
    fn remove(&mut self, body: &mut Body) {
        let tweak = self.chain;
        self.cipher
            .open_in_place(body, &tweak)
            .expect("a cell body is a valid HCTR2 length");
        self.advance(body);
    }
}

impl Drop for Transit {
    fn drop(&mut self) {
        self.chain.zeroize();
    }
}

/// One seller's end key in one direction, with its cell counter.
struct End {
    cipher: XSalsa20Poly1305,
    counter: u64,
}

impl End {
    fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: XSalsa20Poly1305::new(key.into()),
            counter: 0,
        }
    }

    /// The nonce for the current cell: the counter, then sixteen zero
    /// bytes.
    fn nonce(&self) -> Nonce {
        let mut nonce = [0u8; 24];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        nonce.into()
    }

    /// Counts a cell. Every RELAY cell in this direction is counted,
    /// whether or not this key sealed it.
    fn count(&mut self) {
        self.counter = self.counter.wrapping_add(1);
    }

    /// Seals a payload in the layout of NaCl: authenticator, then
    /// ciphertext.
    fn seal(&self, payload: &Plain) -> Body {
        let mut body = [0u8; CELL_BODY_LEN];
        body[TAG_LEN..].copy_from_slice(payload);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&self.nonce(), &[], &mut body[TAG_LEN..])
            .expect("a payload is within the length secretbox accepts");
        body[..TAG_LEN].copy_from_slice(&tag);
        body
    }

    /// Opens a body, leaving it untouched if it does not authenticate.
    fn open(&self, body: &Body) -> Option<Plain> {
        let mut plain = [0u8; PAYLOAD_LEN];
        plain.copy_from_slice(&body[TAG_LEN..]);
        let tag = Tag::clone_from_slice(&body[..TAG_LEN]);
        match self
            .cipher
            .decrypt_in_place_detached(&self.nonce(), &[], &mut plain, &tag)
        {
            Ok(()) => Some(plain),
            Err(_) => {
                plain.zeroize();
                None
            }
        }
    }
}

/// Both directions of one session, as either end holds them.
struct Session {
    forward: Transit,
    forward_end: End,
    backward: Transit,
    backward_end: End,
}

impl Session {
    fn new(keys: &SessionKeys) -> Self {
        Self {
            forward: Transit::new(&keys.forward_transit),
            forward_end: End::new(&keys.forward_end),
            backward: Transit::new(&keys.backward_transit),
            backward_end: End::new(&keys.backward_end),
        }
    }
}

/// What a seller finds when it removes its layer from a cell going away
/// from the customer.
// The payload is returned by value on the path every cell takes. Boxing
// it would add an allocation per cell to save copying a kilobyte.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Inbound {
    /// The cell is addressed to this seller.
    Mine(Plain),
    /// The cell is for a seller further along. The body, as it now stands,
    /// goes out on the far side of the route.
    Forward,
}

/// A seller's cryptographic state for one route.
pub struct SellerRoute {
    session: Session,
}

impl core::fmt::Debug for SellerRoute {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SellerRoute(..)")
    }
}

impl SellerRoute {
    /// Creates the state for a session just opened.
    pub fn new(keys: &SessionKeys) -> Self {
        Self {
            session: Session::new(keys),
        }
    }

    /// Processes a cell going away from the customer: removes this
    /// seller's layer in place and reports whether the cell is addressed
    /// here.
    pub fn from_customer(&mut self, body: &mut Body) -> Inbound {
        self.session.forward.remove(body);
        let opened = self.session.forward_end.open(body);
        self.session.forward_end.count();
        match opened {
            Some(plain) => Inbound::Mine(plain),
            None => Inbound::Forward,
        }
    }

    /// Builds a cell that carries a payload from this seller to the
    /// customer.
    pub fn originate(&mut self, payload: &Plain) -> Body {
        let mut body = self.session.backward_end.seal(payload);
        self.session.backward_end.count();
        self.session.backward.add(&mut body);
        body
    }

    /// Processes a cell going toward the customer from a seller further
    /// along: adds this seller's layer in place.
    pub fn toward_customer(&mut self, body: &mut Body) {
        self.session.backward_end.count();
        self.session.backward.add(body);
    }
}

/// The customer's cryptographic state for one route: a mirror of every
/// seller's state on it.
#[derive(Default)]
pub struct CustomerRoute {
    hops: Vec<Session>,
}

impl core::fmt::Debug for CustomerRoute {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CustomerRoute({} hops)", self.hops.len())
    }
}

impl CustomerRoute {
    /// Creates a route with no sellers on it yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of sellers on the route.
    pub fn len(&self) -> usize {
        self.hops.len()
    }

    /// Whether the route has no sellers yet.
    pub fn is_empty(&self) -> bool {
        self.hops.is_empty()
    }

    /// Adds the session with the next seller along.
    pub fn push(&mut self, keys: &SessionKeys) {
        self.hops.push(Session::new(keys));
    }

    /// Builds a cell that carries a payload to the seller at `hop`,
    /// counting from 0 for the seller the customer is linked to.
    pub fn seal(&mut self, hop: usize, payload: &Plain) -> Result<Body, CryptoError> {
        if hop >= self.hops.len() {
            return Err(CryptoError::NoSuchHop);
        }
        let mut body = self.hops[hop].forward_end.seal(payload);
        // The layers go on from the addressee inward, so that the first
        // seller's is outermost. Every seller up to the addressee sees
        // the cell and counts it.
        for session in self.hops[..=hop].iter_mut().rev() {
            session.forward_end.count();
            session.forward.add(&mut body);
        }
        Ok(body)
    }

    /// Unwraps a cell from the route. Returns the hop that originated it
    /// and the payload.
    ///
    /// An error means the cell authenticated for no seller. That never
    /// happens by accident on a reliable link, and it leaves the route
    /// unusable in this direction: the caller must abandon it.
    pub fn open(&mut self, body: &mut Body) -> Result<(usize, Plain), CryptoError> {
        for (hop, session) in self.hops.iter_mut().enumerate() {
            session.backward.remove(body);
            let opened = session.backward_end.open(body);
            session.backward_end.count();
            if let Some(plain) = opened {
                return Ok((hop, plain));
            }
        }
        Err(CryptoError::Unrecognized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(n: u8) -> SessionKeys {
        let k = |i: u8| Sha2::hashv(&[b"test key", &[n, i]]);
        SessionKeys {
            forward_transit: k(1),
            forward_end: k(2),
            backward_transit: k(3),
            backward_end: k(4),
            ratchet: k(5),
        }
    }

    fn plain(fill: u8) -> Plain {
        let mut p = [fill; PAYLOAD_LEN];
        p[0] = 0x11;
        p
    }

    struct Chain {
        customer: CustomerRoute,
        sellers: Vec<SellerRoute>,
    }

    impl Chain {
        fn new(n: u8) -> Self {
            let mut customer = CustomerRoute::new();
            let mut sellers = Vec::new();
            for i in 0..n {
                customer.push(&keys(i));
                sellers.push(SellerRoute::new(&keys(i)));
            }
            Self { customer, sellers }
        }

        /// Sends a body outward. Returns where it was accepted, and every
        /// form of the body seen on a link.
        fn outward(&mut self, mut body: Body) -> (Option<(usize, Plain)>, Vec<Body>) {
            let mut seen = vec![body];
            for (i, seller) in self.sellers.iter_mut().enumerate() {
                match seller.from_customer(&mut body) {
                    Inbound::Mine(p) => return (Some((i, p)), seen),
                    Inbound::Forward => seen.push(body),
                }
            }
            (None, seen)
        }

        /// Carries a body from seller `from` to the customer's link.
        fn inward(&mut self, from: usize, payload: &Plain) -> Body {
            let mut body = self.sellers[from].originate(payload);
            for seller in self.sellers[..from].iter_mut().rev() {
                seller.toward_customer(&mut body);
            }
            body
        }
    }

    #[test]
    fn sizes() {
        assert_eq!(TAG_LEN, 16);
    }

    #[test]
    fn every_hop_can_be_addressed_in_both_directions() {
        let mut chain = Chain::new(3);
        // Interleave addressees so that counters at different hops differ.
        for round in 0..20u8 {
            for hop in [2usize, 0, 1, 2, 2, 0] {
                let p = plain(round ^ hop as u8);
                let body = chain.customer.seal(hop, &p).unwrap();
                let (got, _) = chain.outward(body);
                assert_eq!(got, Some((hop, p)));

                let q = plain(round.wrapping_add(100) ^ hop as u8);
                let mut body = chain.inward(hop, &q);
                assert_eq!(chain.customer.open(&mut body).unwrap(), (hop, q));
            }
        }
    }

    #[test]
    fn the_body_changes_completely_at_every_hop() {
        let mut chain = Chain::new(3);
        let body = chain.customer.seal(2, &plain(0)).unwrap();
        let (_, seen) = chain.outward(body);
        assert_eq!(seen.len(), 3);
        for i in 0..seen.len() {
            for j in 0..i {
                let same = seen[i].iter().zip(&seen[j]).filter(|(a, b)| a == b).count();
                // Unrelated random strings of this length agree in about 4
                // positions. 40 would be astronomically unlikely.
                assert!(same < 40, "forms {i} and {j} agree in {same} bytes");
            }
        }
    }

    #[test]
    fn identical_payloads_never_produce_identical_cells() {
        let mut chain = Chain::new(2);
        let a = chain.customer.seal(1, &plain(5)).unwrap();
        let (got, _) = chain.outward(a);
        assert!(got.is_some());
        let b = chain.customer.seal(1, &plain(5)).unwrap();
        assert_ne!(a[..], b[..]);
    }

    /// The tagging attack of G.5: the first seller flips one bit, hoping
    /// the last seller can recognize or undo it.
    #[test]
    fn a_flipped_bit_becomes_noise_and_breaks_the_route_for_good() {
        let mut chain = Chain::new(3);
        let p = plain(9);

        // What the honest cell looks like when it reaches the last seller.
        let mut reference = Chain::new(3);
        let honest = reference.customer.seal(2, &p).unwrap();
        let (_, honest_seen) = reference.outward(honest);

        let mut body = chain.customer.seal(2, &p).unwrap();
        assert!(matches!(
            chain.sellers[0].from_customer(&mut body),
            Inbound::Forward
        ));
        body[700] ^= 0x01; // the mark
        assert!(matches!(
            chain.sellers[1].from_customer(&mut body),
            Inbound::Forward
        ));
        // After the honest middle seller, the marked cell differs from the
        // honest one everywhere, not in one bit.
        let differing = body
            .iter()
            .zip(&honest_seen[2])
            .filter(|(a, b)| a != b)
            .count();
        assert!(differing > CELL_BODY_LEN * 9 / 10, "{differing}");
        // It authenticates for no one.
        assert!(matches!(
            chain.sellers[2].from_customer(&mut body),
            Inbound::Forward
        ));

        // Undoing the mark on the next cell does not help: the route
        // beyond the mark is dead in this direction.
        for _ in 0..3 {
            let body = chain.customer.seal(2, &p).unwrap();
            let (got, _) = chain.outward(body);
            assert_eq!(got, None);
        }
        // The seller before the mark still works.
        let body = chain.customer.seal(0, &p).unwrap();
        assert_eq!(chain.outward(body).0, Some((0, p)));
    }

    #[test]
    fn replay_drop_and_reorder_each_break_the_route() {
        let p = plain(1);

        // Replay.
        let mut chain = Chain::new(2);
        let body = chain.customer.seal(1, &p).unwrap();
        assert!(chain.outward(body).0.is_some());
        assert!(chain.outward(body).0.is_none());

        // Drop.
        let mut chain = Chain::new(2);
        let _dropped = chain.customer.seal(1, &p).unwrap();
        let next = chain.customer.seal(1, &p).unwrap();
        assert!(chain.outward(next).0.is_none());

        // Reorder.
        let mut chain = Chain::new(2);
        let first = chain.customer.seal(1, &p).unwrap();
        let second = chain.customer.seal(1, &p).unwrap();
        assert!(chain.outward(second).0.is_none());
        assert!(chain.outward(first).0.is_none());
    }

    #[test]
    fn a_damaged_cell_toward_the_customer_is_reported_and_final() {
        let mut chain = Chain::new(3);
        let mut body = chain.inward(2, &plain(3));
        body[0] ^= 0x80;
        assert_eq!(
            chain.customer.open(&mut body).unwrap_err(),
            CryptoError::Unrecognized
        );
        let mut body = chain.inward(2, &plain(3));
        assert!(chain.customer.open(&mut body).is_err());
    }

    #[test]
    fn a_seller_cannot_read_or_claim_a_cell_for_another() {
        let mut chain = Chain::new(3);
        let p = plain(0x77);
        let body = chain.customer.seal(2, &p).unwrap();
        let (got, seen) = chain.outward(body);
        assert_eq!(got.unwrap().0, 2);
        // No link carried the payload in the clear.
        for form in &seen {
            assert!(!form.windows(32).any(|w| w == &p[100..132]));
        }
    }

    #[test]
    fn sealing_for_a_hop_that_does_not_exist_fails() {
        let mut chain = Chain::new(2);
        assert_eq!(
            chain.customer.seal(2, &plain(0)).unwrap_err(),
            CryptoError::NoSuchHop
        );
        assert_eq!(chain.customer.len(), 2);
        assert!(!chain.customer.is_empty());
    }

    #[test]
    fn a_route_can_grow_while_in_use() {
        let mut chain = Chain::new(1);
        for i in 0..5 {
            let body = chain.customer.seal(0, &plain(i)).unwrap();
            assert!(chain.outward(body).0.is_some());
        }
        chain.customer.push(&keys(1));
        chain.sellers.push(SellerRoute::new(&keys(1)));
        let p = plain(42);
        let body = chain.customer.seal(1, &p).unwrap();
        assert_eq!(chain.outward(body).0, Some((1, p)));
        let mut body = chain.inward(1, &p);
        assert_eq!(chain.customer.open(&mut body).unwrap(), (1, p));
    }
}
