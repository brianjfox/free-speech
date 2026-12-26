//! The slot and the block hash of each Medallion cycle, from a Solana
//! node.
//!
//! A Medallion is bound to the hash of the first block of its cycle
//! (whitepaper Section 5.3). Leaders skip slots, so that block is the
//! first one at or after the cycle's first slot. Only a finalized block
//! is used: every node gives the same answer for it, where two nodes may
//! for a moment disagree about a newer one. A cycle's hash is therefore
//! known some thirty slots after the cycle begins, and until then the
//! Medallions of the cycle before are the newest there are, which is
//! why a verifier accepts those too.
//!
//! [`Cycles`] asks the node from a thread of its own and answers from
//! what that thread has learned, so that it never makes its caller wait.
//! Between questions it reckons the slot from the clock.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fsp_proto::medallion::{BlockHashes, ChainView};

use crate::rpc::Rpc;

/// How often the node is asked for the slot.
const POLL: Duration = Duration::from_secs(2);
/// A cluster's slots, each second, in thousandths, until the node has
/// been asked twice and the rate can be measured.
const USUAL_MILLISLOTS_PER_SECOND: u64 = 2_500;
/// Hashes kept beyond those asked for at the start.
const SPARE_CYCLES: u64 = 4;

#[derive(Debug)]
struct State {
    /// The slot the node last gave, and when.
    slot: u64,
    at: Instant,
    /// Slots in a second, in thousandths, as last measured.
    rate: u64,
    hashes: BTreeMap<u64, [u8; 32]>,
    /// Cycles a caller asked for that are not known.
    wanted: BTreeSet<u64>,
}

#[derive(Debug)]
struct Shared {
    cycle_slots: u64,
    history: u64,
    state: Mutex<State>,
    stop: AtomicBool,
}

/// A view of a Solana cluster through one node. Dropping it stops its
/// thread.
#[derive(Debug)]
pub struct Cycles {
    shared: Arc<Shared>,
}

impl Cycles {
    /// Starts following the node at `url`. `history` is how many cycles
    /// back hashes are fetched without being asked for: a position's
    /// founding Medallion can be that old.
    pub fn start(url: &str, cycle_slots: u64, history: u64) -> Self {
        let shared = Arc::new(Shared {
            cycle_slots: cycle_slots.max(1),
            history,
            state: Mutex::new(State {
                slot: 0,
                at: Instant::now(),
                rate: USUAL_MILLISLOTS_PER_SECOND,
                hashes: BTreeMap::new(),
                wanted: BTreeSet::new(),
            }),
            stop: AtomicBool::new(false),
        });
        let (rpc, theirs) = (Rpc::new(url), Arc::clone(&shared));
        let spawned = std::thread::Builder::new()
            .name("cycles".into())
            .spawn(move || follow(&rpc, &theirs));
        if spawned.is_err() {
            shared.stop.store(true, Ordering::Relaxed);
        }
        Self { shared }
    }

    /// Whether the node has answered yet.
    pub fn ready(&self) -> bool {
        self.shared.state.lock().is_ok_and(|s| s.slot > 0)
    }

    /// Cycles whose hash is known.
    pub fn known(&self) -> usize {
        self.shared.state.lock().map_or(0, |s| s.hashes.len())
    }
}

impl Drop for Cycles {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
    }
}

impl BlockHashes for Cycles {
    fn cycle_hash(&self, cycle: u64) -> Option<[u8; 32]> {
        let mut state = self.shared.state.lock().ok()?;
        let hash = state.hashes.get(&cycle).copied();
        if hash.is_none() && state.wanted.len() < 64 {
            // It is fetched, and known the next time it is asked for.
            state.wanted.insert(cycle);
        }
        hash
    }
}

impl ChainView for Cycles {
    fn slot(&self) -> u64 {
        let Ok(state) = self.shared.state.lock() else {
            return 0;
        };
        if state.slot == 0 {
            return 0;
        }
        // Never further ahead of the node's answer than two polls: a
        // node that has stopped answering must not let the slot run on.
        let waited = state.at.elapsed().min(POLL * 2).as_millis() as u64;
        state.slot + waited * state.rate / 1_000_000
    }
}

fn follow(rpc: &Rpc, shared: &Shared) {
    let mut finalized = 0;
    while !shared.stop.load(Ordering::Relaxed) {
        if let Ok(slot) = rpc.slot() {
            let now = Instant::now();
            if let Ok(mut state) = shared.state.lock() {
                let passed = now.duration_since(state.at).as_millis() as u64;
                if state.slot > 0 && slot > state.slot && passed >= 500 {
                    let measured = (slot - state.slot) * 1_000_000 / passed;
                    state.rate = measured.clamp(500, 100_000);
                }
                if slot >= state.slot {
                    state.slot = slot;
                    state.at = now;
                }
            }
            fetch(rpc, shared, slot, &mut finalized);
        }
        let until = Instant::now() + POLL;
        while Instant::now() < until && !shared.stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Fetches the hashes that are missing: the present cycle's, those of
/// the cycles before it back to `history`, and any that were asked for.
/// The newest first, since those are needed soonest.
fn fetch(rpc: &Rpc, shared: &Shared, slot: u64, finalized: &mut u64) {
    let cycle = slot / shared.cycle_slots;
    let oldest = cycle.saturating_sub(shared.history);
    let missing: Vec<u64> = {
        let Ok(mut state) = shared.state.lock() else {
            return;
        };
        let keep = oldest.saturating_sub(SPARE_CYCLES);
        state.hashes.retain(|c, _| *c >= keep);
        let mut missing: BTreeSet<u64> = (oldest..=cycle)
            .filter(|c| !state.hashes.contains_key(c))
            .collect();
        missing.extend(state.wanted.iter().filter(|c| **c <= cycle));
        state.wanted.clear();
        missing.into_iter().rev().collect()
    };
    for wanted in missing {
        if shared.stop.load(Ordering::Relaxed) {
            return;
        }
        let first = wanted * shared.cycle_slots;
        if *finalized < first {
            match rpc.finalized_slot() {
                Ok(slot) => *finalized = slot,
                Err(_) => return,
            }
            if *finalized < first {
                // Nothing of this cycle is final yet.
                continue;
            }
        }
        let last = (first + shared.cycle_slots - 1).min(*finalized);
        let hash = match rpc.first_block(first, last) {
            Ok(Some(block)) => rpc.block_hash(block),
            // Every slot so far was skipped, or the node no longer
            // keeps blocks that old.
            Ok(None) => continue,
            Err(_) => return,
        };
        match (hash, shared.state.lock()) {
            (Ok(hash), Ok(mut state)) => {
                state.hashes.insert(wanted, hash);
            }
            _ => return,
        }
    }
}
