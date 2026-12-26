//! The Free Speech client, in its first form.
//!
//! **This is not the client the requirements describe.** That client is a
//! packet tunnel that carries everything a Mac sends, refuses what it
//! cannot carry, and chooses its sellers at random from the Market. This
//! one is a local SOCKS5 proxy: only the programs a person points at it
//! use it, everything else goes out as before, and it connects to one
//! server that the person names by its contact record. With one server
//! there is no chain, so that server sees both who the customer is and
//! where the customer is going. It gives the reach of a proxy and none of
//! the privacy of the design.
//!
//! It exists because it can be built and run today, and because the part
//! under it — links, sessions, streams, flow control — is the same.
//!
//! - [`socks`] speaks SOCKS5 to local programs.
//! - [`bridge`] joins the packet tunnel core to the client, and [`tun`]
//!   runs it over a TUN device. This is the beginning of the client the
//!   requirements do describe.
//! - [`client`] holds the link to the server and carries the streams, and
//!   pays a server that charges.
//! - [`wallet`] keeps the keys and the deposit the client pays from.

pub mod bridge;
pub mod client;
pub mod socks;
pub mod tun;
pub mod wallet;

use fsp_wire::contact::{CONTACT_LEN, ContactRecord};

/// Reads a chain of servers: their contact records in hexadecimal,
/// separated by commas, the one to connect to first. One record alone is
/// a chain of one. `None` if any is not a contact record.
pub fn chain_from_hex(text: &str) -> Option<Vec<ContactRecord>> {
    let chain: Option<Vec<ContactRecord>> = text.split(',').map(contact_from_hex).collect();
    chain.filter(|chain| !chain.is_empty())
}

/// Reads the description of a test Market (`market.json`, as made by
/// `peddlerd test-market`).
pub fn market_from_json(text: &str) -> Option<client::Market> {
    let description = fsp_control::TestMarket::from_json(&fsp_control::parse(text)?)?;
    Some(client::Market {
        network: fsp_proto::medallion::Network::test(fsp_pow::Params::new(
            description.n,
            description.k,
        )?),
        chain: std::sync::Arc::new(fsp_proto::medallion::TestHash(description.block_hash)),
    })
}

/// The Market whose Medallions are bound to the Solana cluster that the
/// node at `url` belongs to, with the whitepaper's provisional
/// parameters. The node is followed from a thread of its own.
pub fn market_on(url: &str) -> client::Market {
    let network = fsp_proto::medallion::Network::provisional();
    let history = network.regeneration_slots / network.cycle_slots + 2;
    client::Market {
        network,
        chain: std::sync::Arc::new(fsp_chain::cycles::Cycles::start(
            url,
            network.cycle_slots,
            history,
        )),
    }
}

/// Operating-system randomness as an entropy source for protocol code.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsEntropy;

impl fsp_proto::entropy::Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) {
        // There is no safe way to continue without randomness.
        getrandom::fill(buf).expect("the operating system's random generator failed");
    }
}

/// Decodes a contact record from hexadecimal, ignoring surrounding space.
pub fn contact_from_hex(hex: &str) -> Option<ContactRecord> {
    let hex = hex.trim();
    if hex.len() != 2 * CONTACT_LEN || !hex.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; CONTACT_LEN];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    ContactRecord::decode(&bytes).ok()
}
