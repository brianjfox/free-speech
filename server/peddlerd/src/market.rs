//! A server's place in a test Market.
//!
//! In the Market of the design, a seller earns its place: it makes a
//! Medallion bound to a recent block, joins, and has its routing table
//! signed by the sellers it lists, again and again as positions expire.
//! None of that is built. What is here lets a set of servers be given
//! their places all at once by whoever runs the test, so that the rest
//! can be exercised on real machines: customers that navigate, links
//! that sellers make to each other at a customer's request, and chains
//! built over them.
//!
//! A place is a file (`market.json`) holding the server's Medallion key,
//! its Medallions, its signed routing table, and the contact records of
//! the servers the table lists. The key is a secret.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;

use fsp_control::{TestMarket, Value, hex, json, unhex};
use fsp_proto::crypto::keys::ed25519_public;
use fsp_proto::medallion::{Network, TestHash, continuity_statement, generate};
use fsp_proto::ring::forced_connections;
use fsp_proto::table::{sign_as_entry, sign_as_owner};
use fsp_seller::Position;
use fsp_wire::codec::Wire;
use fsp_wire::contact::{CONTACT_LEN, ContactRecord};
use fsp_wire::hash::Sha2;
use fsp_wire::medallion::{ContinuityStatement, Medallion};
use fsp_wire::table::{SignedTable, TableEntry};

/// A server the routing table lists.
#[derive(Debug, Clone)]
pub struct Neighbor {
    /// Its address in the Market.
    pub address: [u8; 32],
    /// How to reach it.
    pub record: ContactRecord,
}

/// A server's place in a test Market.
#[derive(Debug, Clone)]
pub struct Place {
    /// What the Market's members agree on.
    pub market: TestMarket,
    /// The Medallion secret key.
    pub medallion_secret: [u8; 32],
    /// The position to present to customers.
    pub position: Position,
    /// The servers the routing table lists.
    pub neighbors: Vec<Neighbor>,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

/// The network a description stands for.
pub fn network(market: &TestMarket) -> io::Result<Network> {
    fsp_pow::Params::new(market.n, market.k)
        .map(Network::test)
        .ok_or_else(|| invalid("the Market's proof-of-work parameters are not usable"))
}

impl Place {
    /// This server's address in the Market.
    pub fn address(&self) -> [u8; 32] {
        self.position
            .founding
            .address::<Sha2>()
            .expect("a Medallion that was read can be written")
    }

    fn to_json(&self) -> io::Result<Value> {
        let bytes = |w: Result<Vec<u8>, fsp_wire::WireError>| {
            w.map(|b| hex(&b)).map_err(|e| invalid(&e.to_string()))
        };
        Ok(json!({
            "market": self.market.to_json(),
            "medallion_secret": hex(&self.medallion_secret),
            "founding": bytes(self.position.founding.to_bytes())?,
            "current": bytes(self.position.current.to_bytes())?,
            "continuity": bytes(self.position.continuity.to_bytes())?,
            "table": bytes(self.position.table.to_bytes())?,
            "neighbors": self.neighbors.iter().map(|n| json!({
                "address": hex(&n.address),
                "contact": hex(&n.record.encode()),
            })).collect::<Vec<_>>(),
        }))
    }

    fn from_json(value: &Value) -> Option<Self> {
        let bytes = |name: &str| unhex(value[name].as_str()?);
        let neighbors = value["neighbors"]
            .as_array()?
            .iter()
            .map(|n| {
                let record: [u8; CONTACT_LEN] = unhex(n["contact"].as_str()?)?.try_into().ok()?;
                Some(Neighbor {
                    address: unhex(n["address"].as_str()?)?.try_into().ok()?,
                    record: ContactRecord::decode(&record).ok()?,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            market: TestMarket::from_json(&value["market"])?,
            medallion_secret: bytes("medallion_secret")?.try_into().ok()?,
            position: Position {
                founding: Medallion::from_bytes(&bytes("founding")?).ok()?,
                current: Medallion::from_bytes(&bytes("current")?).ok()?,
                continuity: ContinuityStatement::from_bytes(&bytes("continuity")?).ok()?,
                table: SignedTable::from_bytes(&bytes("table")?).ok()?,
            },
            neighbors,
        })
    }

    /// Reads a place from its file.
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path)?;
        fsp_control::parse(&text)
            .as_ref()
            .and_then(Self::from_json)
            .ok_or_else(|| invalid("not a place in a test Market"))
    }

    /// Writes a place to a file that only its owner can read.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        io::Write::write_all(&mut file, format!("{:#}\n", self.to_json()?).as_bytes())
    }
}

/// A server to be given a place.
#[derive(Debug, Clone)]
pub struct Member {
    /// Its continuity secret key.
    pub continuity_secret: [u8; 32],
    /// How its neighbors and customers reach it. Only the address, the
    /// certificate fingerprint, and the knock value are used.
    pub record: ContactRecord,
}

/// Makes a test Market of the given servers: a Medallion for each, the
/// routing tables their addresses call for, and every signature. Returns
/// the places in the order the members were given.
///
/// This does in one step, with every member's key in one hand, what the
/// members of a real Market do for themselves and for each other. It is
/// for tests.
pub fn make(market: &TestMarket, members: &[Member]) -> io::Result<Vec<Place>> {
    let network = network(market)?;
    let hashes = TestHash(market.block_hash);
    let mut secrets = Vec::with_capacity(members.len());
    let mut medallions = Vec::with_capacity(members.len());
    for _ in members {
        // A key that finds no solution is bad luck. Another will.
        let (secret, medallion) = loop {
            let mut secret = [0u8; 32];
            getrandom::fill(&mut secret).map_err(io::Error::other)?;
            if let Some(medallion) = generate(&network, &secret, 0, &hashes.0) {
                break (secret, medallion);
            }
        };
        secrets.push(secret);
        medallions.push(medallion);
    }
    let addresses: Vec<[u8; 32]> = medallions
        .iter()
        .map(|m| m.address::<Sha2>().map_err(|e| invalid(&e.to_string())))
        .collect::<io::Result<_>>()?;
    let index: HashMap<[u8; 32], usize> =
        addresses.iter().enumerate().map(|(i, a)| (*a, i)).collect();

    let mut places = Vec::with_capacity(members.len());
    for (i, member) in members.iter().enumerate() {
        let listed = forced_connections(&addresses[i], &addresses);
        let mut table = SignedTable {
            owner_key: ed25519_public(&secrets[i]),
            founding_cycle: 0,
            issue_cycle: 0,
            entries: listed
                .iter()
                .map(|a| TableEntry {
                    address: *a,
                    key: ed25519_public(&secrets[index[a]]),
                })
                .collect(),
            owner_signature: [0; 64],
            entry_signatures: vec![[0; 64]; listed.len()],
        };
        sign_as_owner(&mut table, &secrets[i]).map_err(|e| invalid(&format!("{e:?}")))?;
        for (k, a) in listed.iter().enumerate() {
            sign_as_entry(&mut table, k, &secrets[index[a]])
                .map_err(|e| invalid(&format!("{e:?}")))?;
        }
        places.push(Place {
            market: *market,
            medallion_secret: secrets[i],
            position: Position {
                founding: medallions[i].clone(),
                current: medallions[i].clone(),
                continuity: continuity_statement(&member.continuity_secret, &secrets[i], 0),
                table,
            },
            neighbors: listed
                .iter()
                .map(|a| Neighbor {
                    address: *a,
                    record: members[index[a]].record,
                })
                .collect(),
        });
    }
    Ok(places)
}

/// A new description of a test Market, with a value of its own in place
/// of a block hash so that its Medallions are good in no other.
pub fn new_description() -> io::Result<TestMarket> {
    let mut block_hash = [0u8; 32];
    getrandom::fill(&mut block_hash).map_err(io::Error::other)?;
    // The parameters of the tests: a Medallion takes milliseconds.
    Ok(TestMarket {
        n: 48,
        k: 5,
        block_hash,
    })
}
