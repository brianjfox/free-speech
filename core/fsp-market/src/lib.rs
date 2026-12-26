//! A Peddler's membership of the Market (whitepaper Sections 5.3 to 5.5
//! and 5.9, Appendix G.6 and G.10).
//!
//! [`Member`] holds a Peddler's position and does what keeps it: it makes
//! a Medallion each cycle, finds the Peddlers its routing table must list
//! by navigating the Market as a customer would, forms a Market link to
//! each, has each sign the table, signs the tables of Peddlers that list
//! it, and starts on a new position before the old one expires.
//!
//! It does no input or output. The shell gives it the time, the cells
//! that arrive, and the links it asks for, and carries out its
//! [`Action`]s.
//!
//! # What an entry's signature means here
//!
//! A Peddler asked to sign a table checks the owner's Medallions, the
//! form of the table, and one thing only it can know: that no Peddler it
//! knows of lies between one of the owner's target points and itself. A
//! Peddler knows who sits just before it on the ring, because whoever
//! joins there must have its signature. So each signature says, of the
//! points it covers, "nobody is nearer than I am".
//!
//! The three proofs of Section 5.5, which show through a witness that
//! every listed Peddler is in the same Market, are not carried or
//! checked. See `docs/trials/joining.md` for what follows from that.
//!
//! # Whom a Peddler believes
//!
//! A position is believed if its founding Medallion is of this cycle or
//! the one before, as a newcomer's must be (Section 5.4), or if a
//! navigation through signed tables led to it, or if it shows a table in
//! force that a Peddler already believed has signed. An older position
//! that none of these holds for is looked for by navigating to its
//! address, and ignored until found.
//!
//! # How it looks the Market up
//!
//! A newcomer navigates through another Peddler, over a customer link
//! like any customer's: the one it was given to join by, and later any
//! it knows how to reach. A Peddler with a table in force and a link to
//! someone starts from its own server instead, as its own customer,
//! because through another Peddler the way to most places would lead
//! back through itself. One cycle in four it looks from outside all the
//! same, so that Peddlers that have come to know only one another find
//! the rest of the Market again.
//!
//! # Where this departs from the whitepaper
//!
//! - **One position at a time.** Section 5.9 has a Peddler hold the old
//!   position and the new one together through the handover window. Here
//!   the new position is joined within the window while the old one
//!   serves, and the old one is given up the moment the new one's table
//!   is signed. If the old position is the nearest Peddler to one of the
//!   new one's target points, it is given up before, since a Peddler
//!   cannot list itself.
//! - **A position nobody will sign for is abandoned.** A Peddler whose
//!   table goes unsigned for three rounds takes a new position early.
//! - **JOIN and TABLE carry a contact record**, so that a Peddler can
//!   later be used as a way in. The whitepaper's messages do not.

use std::collections::{HashMap, HashSet, VecDeque};

use fsp_customer::{Action as CustomerAction, Customer, Event, RouteId};
use fsp_proto::crypto::keys::{ed25519_public, sign, verify};
use fsp_proto::entropy::Entropy;
use fsp_proto::medallion::{BlockHashes, Network, check, continuity_statement, generate};
use fsp_proto::ring::{Address, cmp, distance, forced_connections, nearest, target_point};
use fsp_proto::table::{check_proposal, check_table, next_hop, sign_as_owner};
use fsp_wire::cell::{CELL_BODY_LEN, CELL_LEN, KeyType};
use fsp_wire::contact::ContactRecord;
use fsp_wire::control::{Assembler, Control};
use fsp_wire::hash::Sha2;
use fsp_wire::link::{LinkDescription, SignedDescription};
use fsp_wire::medallion::{ContinuityStatement, Medallion};
use fsp_wire::message::{Message, Purpose, Target};
use fsp_wire::table::{SignedTable, TableEntry};

/// The shell's number for a link.
pub type LinkId = u32;

/// The member's number for its own customer link, by which it navigates.
const WAY_IN: u32 = 1;

/// Slots a signed link description is good for (Appendix G.12).
const DESCRIPTION_SLOTS: u64 = 150;
/// Slots between rounds of looking the Market over, at least.
const ROUND_GAP_SLOTS: u64 = 8;
/// Slots a way in may take to come up before another is tried.
const WAY_IN_SLOTS: u64 = 40;
/// Times one point is looked up again in a round after a Peddler on the
/// way turned out to be gone.
const RETRIES: u32 = 4;
/// One cycle in this many, a seated Peddler looks the Market up through
/// another Peddler and not from its own table.
const OUTSIDE_EVERY: u64 = 4;
/// Slots a step of a lookup may go unanswered: about twelve seconds.
const LOOKUP_SLOTS: u64 = 30;
/// Rounds in a row a seated Peddler's table may go unsigned before it
/// takes a new position.
const UNSIGNED_ROUNDS: u32 = 3;

/// What a member is configured with.
pub struct Config {
    /// The network's parameters.
    pub network: Network,
    /// Slots before a position expires at which the next is begun.
    pub handover_slots: u64,
    /// The continuity secret key, which vouches for each position.
    pub continuity_secret: [u8; 32],
    /// A Peddler already in the Market, to join through. `None` founds a
    /// new Market, alone.
    pub entry: Option<ContactRecord>,
    /// This Peddler's own contact record, which it gives the Peddlers it
    /// links to so that they can navigate through it.
    pub contact: Option<ContactRecord>,
}

/// A position ready to be served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// The Medallion secret key.
    pub medallion_secret: [u8; 32],
    /// The founding Medallion.
    pub founding: Medallion,
    /// The Medallion for the current cycle.
    pub current: Medallion,
    /// The statement tying the position to the continuity key.
    pub continuity: ContinuityStatement,
    /// The routing table, signed by everyone it lists.
    pub table: SignedTable,
    /// The link to each Peddler the table lists.
    pub targets: Vec<(Address, LinkId)>,
}

/// Something the shell must do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Connect to this Peddler as a customer would, from its contact
    /// record. Report with [`Member::way_in_up`] or [`Member::way_in_down`].
    ConnectWayIn(ContactRecord),
    /// Be this Peddler's own customer from now on: cells for the
    /// customer link go to its own server, as if a customer had sent
    /// them, and what the server answers comes back through
    /// [`Member::way_in_cell`]. Any earlier customer link is dropped.
    WayInSelf,
    /// The Peddlers the server can extend a route to have changed:
    /// each address, and the Market link that reaches it. These replace
    /// the ones given before.
    Targets(Vec<(Address, LinkId)>),
    /// Send a cell on the customer link.
    WayInCell(Box<[u8; CELL_LEN]>),
    /// Prepare this end of a link this Peddler will open. Answer with
    /// [`Member::described`].
    Describe {
        /// Names the attempt.
        id: u64,
    },
    /// Open the link, now that the other end has answered. Report with
    /// [`Member::dialed`].
    Dial {
        /// The attempt.
        id: u64,
        /// The other end's description.
        remote: LinkDescription,
    },
    /// Give up an attempt that [`Action::Describe`] began.
    Forget {
        /// The attempt.
        id: u64,
    },
    /// Send a cell on a Market link.
    Send {
        /// The link.
        link: LinkId,
        /// The cell.
        cell: Box<[u8; CELL_LEN]>,
    },
    /// Close a Market link once what was sent on it has gone.
    Close {
        /// The link.
        link: LinkId,
    },
    /// Serve this position, in place of any other.
    Install(Box<Installed>),
    /// Serve no position: the one held has expired and no other is ready.
    Vacate,
}

/// A position: a key and what follows from it.
#[derive(Debug, Clone)]
struct Held {
    secret: [u8; 32],
    key: [u8; 32],
    address: Address,
    founding: Medallion,
    current: Medallion,
    /// The table in force, once every listed Peddler has signed one.
    table: Option<SignedTable>,
}

/// A Peddler this one knows of.
#[derive(Debug, Clone)]
struct Known {
    key: [u8; 32],
    founding: Medallion,
    current: Medallion,
    contact: Option<ContactRecord>,
    /// Whether it has shown a table signed by everyone it lists. One
    /// that has not is still asking to be let in: nobody lists it, so
    /// nobody can be expected to know of it.
    seated: bool,
}

/// One end of a Market link.
#[derive(Debug)]
struct MarketLink {
    /// The other end's address and Medallion key.
    peer: Address,
    peer_key: [u8; 32],
    /// Which of this Peddler's keys the link was made under.
    mine: [u8; 32],
    assembler: Assembler,
    /// A Medallion the other end sent for a cycle whose block hash this
    /// Peddler has not yet learned. Its node may be a moment behind the
    /// other's. It is checked when the hash is known.
    pending: Option<Medallion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Goal {
    /// Find the Peddler nearest target point `index`.
    Successor(u8),
    /// Find the Peddler just before this one, and tell it.
    Predecessor,
    /// Reach a Peddler already known, to form a link to it.
    Visit,
    /// See whether the Market leads to a Peddler that claims a place.
    Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Opening,
    Table,
    Extending,
    Services,
}

/// A navigation in progress.
#[derive(Debug)]
struct Lookup {
    goal: Goal,
    target: Address,
    step: Step,
    /// The Peddler the route was last extended to, to check the answer
    /// against. `None` at the first hop, which is whoever the way in is.
    expected: Option<TableEntry>,
    /// Set once the route has been extended to the Peddler it is for.
    arrived: bool,
    /// The Peddler at the end of the route.
    at: Option<Address>,
    /// The slot at which the last step was taken.
    stepped: u64,
}

/// An attempt to form a Market link over a route.
#[derive(Debug)]
struct Attempt {
    peer: Address,
    peer_key: [u8; 32],
    route: RouteId,
    mine: [u8; 32],
}

/// A table waiting for signatures.
#[derive(Debug)]
struct Proposal {
    table: SignedTable,
    digest: [u8; 32],
    signed: Vec<bool>,
    deadline: u64,
}

/// One pass over the Market.
#[derive(Debug)]
struct Round {
    began: u64,
    /// The next target point to look up, if any are left.
    next_index: Option<u8>,
    retries: u32,
    /// Whether the Peddler before this one has still to be looked up.
    predecessor_due: bool,
    proposed: bool,
}

/// A Peddler's membership of the Market. See the crate documentation.
pub struct Member {
    config: Config,
    entropy: Box<dyn Entropy>,
    customer: Customer,
    way_in: Option<ContactRecord>,
    way_in_up: bool,
    way_in_since: u64,
    way_in_tried: usize,
    slot: u64,
    /// The position being served.
    held: Option<Held>,
    /// A position being joined, which will replace the one held.
    next: Option<Held>,
    known: HashMap<Address, Known>,
    /// Peddlers found to be unreachable this cycle.
    excluded: HashSet<Address>,
    /// Whether the way in is this Peddler's own server.
    way_in_self: bool,
    /// Rounds in a row that ended with the table for the position held
    /// still unsigned.
    unsigned_rounds: u32,
    /// The targets the shell was last told of.
    targets_sent: Vec<(Address, LinkId)>,
    /// Positions that spoke on a link and are neither new nor known,
    /// to be looked for in the Market.
    to_check: HashSet<Address>,
    links: HashMap<LinkId, MarketLink>,
    lookups: HashMap<RouteId, Lookup>,
    /// Routes left open at a Peddler in case a link to it is wanted.
    parked: HashMap<Address, RouteId>,
    attempts: HashMap<u64, Attempt>,
    next_attempt: u64,
    /// Messages to send to a Peddler once there is a link to it.
    waiting: HashMap<Address, Vec<Control>>,
    proposal: Option<Proposal>,
    round: Option<Round>,
    round_cycle: Option<u64>,
    next_round: u64,
    dirty: bool,
    actions: VecDeque<Action>,
    /// Tables this Peddler declined to sign, for reports and tests.
    refused: u64,
}

impl Member {
    /// Creates a member. `entropy` supplies its Medallion keys.
    pub fn new(
        config: Config,
        mut entropy: Box<dyn Entropy>,
        for_customer: Box<dyn Entropy>,
    ) -> Self {
        // The customer core wants a key to sign tickets with. Navigation
        // stays inside the credit every route is allowed, so none is
        // ever signed.
        let ticket_secret = entropy.array();
        Self {
            config,
            entropy,
            customer: Customer::new(ticket_secret, for_customer),
            way_in: None,
            way_in_up: false,
            way_in_since: 0,
            way_in_tried: 0,
            slot: 0,
            held: None,
            next: None,
            known: HashMap::new(),
            excluded: HashSet::new(),
            way_in_self: false,
            targets_sent: Vec::new(),
            unsigned_rounds: 0,
            to_check: HashSet::new(),
            links: HashMap::new(),
            lookups: HashMap::new(),
            parked: HashMap::new(),
            attempts: HashMap::new(),
            next_attempt: 0,
            waiting: HashMap::new(),
            proposal: None,
            round: None,
            round_cycle: None,
            next_round: 0,
            dirty: true,
            actions: VecDeque::new(),
            refused: 0,
        }
    }

    /// The next thing for the shell to do.
    pub fn poll_action(&mut self) -> Option<Action> {
        self.actions.pop_front()
    }

    /// The address of the position being served.
    pub fn address(&self) -> Option<Address> {
        self.held
            .as_ref()
            .filter(|h| h.table.is_some())
            .map(|h| h.address)
    }

    /// The addresses the table in force lists.
    pub fn listed(&self) -> Vec<Address> {
        self.held
            .as_ref()
            .and_then(|h| h.table.as_ref())
            .map(|t| t.entries.iter().map(|e| e.address).collect())
            .unwrap_or_default()
    }

    /// Peddlers known to hold a current position, this one excluded.
    pub fn known_count(&self) -> usize {
        self.known.len()
    }

    /// One line on where the member stands, for logs and tests.
    pub fn summary(&self) -> String {
        let short = |a: &Address| {
            a[28..]
                .iter()
                .rev()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        format!(
            "slot {} held {} next {} lists [{}] knows {} links {} way-in {} round {} lookups {} attempts {} proposal {}",
            self.slot,
            self.held.as_ref().map_or("-".into(), |h| short(&h.address)),
            self.next.as_ref().map_or("-".into(), |h| short(&h.address)),
            self.listed()
                .iter()
                .map(short)
                .collect::<Vec<_>>()
                .join(" "),
            self.known.len(),
            self.links.len(),
            self.way_in_up,
            self.round.is_some(),
            self.lookups.len(),
            self.attempts.len(),
            self.proposal.as_ref().map_or("-".into(), |p| format!(
                "{}/{} waiting on [{}]",
                p.signed.iter().filter(|s| **s).count(),
                p.signed.len(),
                p.table
                    .entries
                    .iter()
                    .zip(&p.signed)
                    .filter(|(_, signed)| !**signed)
                    .map(|(e, _)| format!(
                        "{}{}",
                        short(&e.address),
                        if self.link_to(&e.address).is_some() {
                            ""
                        } else {
                            " (no link)"
                        }
                    ))
                    .collect::<Vec<_>>()
                    .join(" ")
            )),
        ) + &format!(" refused {}", self.refused)
    }

    /// Tables this Peddler has declined to sign.
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// The position the member is working on: the one being joined if
    /// there is one, else the one held.
    fn working(&self) -> Option<&Held> {
        self.next.as_ref().or(self.held.as_ref())
    }

    fn is_mine(&self, address: &Address) -> bool {
        self.held.as_ref().is_some_and(|h| h.address == *address)
            || self.next.as_ref().is_some_and(|h| h.address == *address)
    }

    fn cycle(&self) -> u64 {
        self.config.network.cycle_of(self.slot)
    }

    /// Whether a known Peddler's position is good at this slot.
    fn valid(&self, known: &Known) -> bool {
        known.current.cycle.saturating_add(1) >= self.cycle()
            && self.slot < self.config.network.expiry_slot(known.founding.cycle)
    }

    /// The link to a Peddler made under the working position's key.
    fn link_to(&self, address: &Address) -> Option<LinkId> {
        let mine = self.working()?.key;
        self.links
            .iter()
            .find(|(_, l)| l.peer == *address && l.mine == mine)
            .map(|(id, _)| *id)
    }

    /// Every Peddler with a position that a Market link made for the
    /// position held reaches. The server can extend a route to any of
    /// them, listed in its table or not.
    fn targets(&self) -> Vec<(Address, LinkId)> {
        let Some(held) = self.held.as_ref().filter(|h| h.table.is_some()) else {
            return Vec::new();
        };
        let mut targets: Vec<(Address, LinkId)> = self
            .links
            .iter()
            .filter(|(_, l)| {
                l.mine == held.key && self.known.get(&l.peer).is_some_and(|k| k.seated)
            })
            .map(|(id, l)| (l.peer, *id))
            .collect();
        targets.sort();
        targets.dedup_by_key(|t| t.0);
        targets
    }

    /// Tells the shell of the targets if they have changed.
    fn sync_targets(&mut self) {
        let targets = self.targets();
        if targets != self.targets_sent {
            self.targets_sent = targets.clone();
            self.actions.push_back(Action::Targets(targets));
        }
    }

    fn send_control(&mut self, link: LinkId, message: &Control) {
        if let Ok(cells) = message.cells() {
            for cell in cells {
                self.actions.push_back(Action::Send {
                    link,
                    cell: Box::new(cell.encode()),
                });
            }
        }
    }

    fn flush_customer(&mut self) {
        while let Some(CustomerAction::Send { cell, .. }) = self.customer.poll_action() {
            self.actions.push_back(Action::WayInCell(cell));
        }
    }

    // ---- Time ----

    /// Tells the member the slot. Call often: this is what drives it.
    pub fn tick(&mut self, slot: u64, hashes: &dyn BlockHashes) {
        let cycle_before = self.cycle();
        self.slot = self.slot.max(slot);
        if self.cycle() != cycle_before {
            self.excluded.clear();
        }
        self.keep_positions(hashes);
        self.check_pending(hashes);
        self.prune();
        self.keep_way_in();
        self.keep_round();
        self.sync_targets();
        self.flush_customer();
    }

    /// Makes a new position: a key and its founding Medallion for the
    /// present cycle.
    fn found(&mut self, hashes: &dyn BlockHashes) -> Option<Held> {
        let cycle = self.cycle();
        let hash = hashes.cycle_hash(cycle)?;
        // A key that finds no solution is bad luck. Another will.
        for _ in 0..8 {
            let secret: [u8; 32] = self.entropy.array();
            if let Some(founding) = generate(&self.config.network, &secret, cycle, &hash)
                && let Ok(address) = founding.address::<Sha2>()
            {
                return Some(Held {
                    secret,
                    key: ed25519_public(&secret),
                    address,
                    current: founding.clone(),
                    founding,
                    table: None,
                });
            }
        }
        None
    }

    /// Starts positions, makes each cycle's Medallions, and lets go of
    /// positions that have run out.
    fn keep_positions(&mut self, hashes: &dyn BlockHashes) {
        let network = self.config.network;
        let cycle = self.cycle();

        // A position being joined is admitted only while its founding
        // Medallion is fresh. One that has waited too long is given up.
        if self
            .next
            .as_ref()
            .is_some_and(|n| n.founding.cycle.saturating_add(1) < cycle)
        {
            if let Some(key) = self.next.take().map(|n| n.key) {
                self.drop_links_of(key);
            }
            self.abandon_round();
        }
        let held_expiry = self
            .held
            .as_ref()
            .map(|h| network.expiry_slot(h.founding.cycle));
        if held_expiry.is_some_and(|expiry| self.slot >= expiry) {
            self.drop_links_of_held();
            self.held = None;
            self.actions.push_back(Action::Vacate);
        }
        // A Peddler whose table the Market will not sign, round after
        // round, holds a position nobody can check any longer: it was
        // founded too long ago to be taken on trust, and the Peddlers
        // that signed for it are gone. It takes a new one early.
        let unsigned = self.unsigned_rounds >= UNSIGNED_ROUNDS;
        let due = match held_expiry {
            None => true,
            Some(expiry) => {
                unsigned || self.slot.saturating_add(self.config.handover_slots) >= expiry
            }
        };
        if self.next.is_none()
            && (self.held.is_none() || due)
            && let Some(next) = self.found(hashes)
        {
            self.next = Some(next);
            self.unsigned_rounds = 0;
            self.abandon_round();
            self.dirty = true;
        }

        // This cycle's Medallion for each position.
        let Some(hash) = hashes.cycle_hash(cycle) else {
            return;
        };
        let mut renewed = Vec::new();
        for (serving, held) in [(true, &mut self.held), (false, &mut self.next)] {
            if let Some(held) = held
                && held.current.cycle < cycle
                && let Some(current) = generate(&network, &held.secret, cycle, &hash)
            {
                held.current = current.clone();
                renewed.push((serving, held.key, current));
            }
        }
        for (serving, key, current) in renewed {
            let links: Vec<LinkId> = self
                .links
                .iter()
                .filter(|(_, l)| l.mine == key)
                .map(|(id, _)| *id)
                .collect();
            for link in links {
                self.send_control(link, &Control::Medallion(current.clone()));
            }
            if serving {
                self.install();
            }
        }
    }

    /// Forgets Peddlers whose positions are no longer good, and closes
    /// the links to them.
    fn prune(&mut self) {
        let gone: Vec<Address> = self
            .known
            .iter()
            .filter(|(_, k)| !self.valid(k))
            .map(|(a, _)| *a)
            .collect();
        for address in gone {
            self.forget(&address);
        }
    }

    fn forget(&mut self, address: &Address) {
        if self.known.remove(address).is_some() {
            self.dirty = true;
        }
        self.waiting.remove(address);
        let links: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, l)| l.peer == *address)
            .map(|(id, _)| *id)
            .collect();
        for link in links {
            self.links.remove(&link);
            self.actions.push_back(Action::Close { link });
        }
    }

    // ---- The way in ----

    /// Peddlers that could serve as the way in: those known with a
    /// contact record, then the entry this member was given.
    fn ways_in(&self) -> Vec<ContactRecord> {
        let own = ed25519_public(&self.config.continuity_secret);
        let mut ways: Vec<ContactRecord> = self
            .known
            .values()
            .filter_map(|k| k.contact)
            .filter(|c| c.continuity_key != own)
            .collect();
        ways.sort_by_key(|c| c.continuity_key);
        ways.extend(self.config.entry);
        ways.dedup_by_key(|c| c.continuity_key);
        ways
    }

    fn keep_way_in(&mut self) {
        // A Peddler with a table in force is its own way in: it looks
        // the Market up from its own table, as its customers do. Through
        // another Peddler the way to most places would lead back through
        // this one, where a route of its own cannot go.
        // With no link to anyone it has nowhere to start from, and goes
        // by another Peddler as a newcomer does.
        let seated = !self.targets().is_empty();
        // Now and then it looks from outside all the same, through
        // another Peddler in turn, the one it first joined by among
        // them. Peddlers that have lost sight of part of the Market, and
        // know only one another, find the rest again this way.
        let turn = self.cycle() + u64::from(self.config.continuity_secret[0]);
        let outside = seated && turn.is_multiple_of(OUTSIDE_EVERY) && !self.ways_in().is_empty();
        if self.way_in_self && (!seated || (outside && self.round.is_none())) {
            self.way_in_down();
        }
        if seated && !outside && !self.way_in_self && self.round.is_none() {
            if self.way_in_up {
                self.customer.link_down(WAY_IN);
                while self.customer.poll_event().is_some() {}
            }
            self.way_in = None;
            self.way_in_self = true;
            self.actions.push_back(Action::WayInSelf);
            self.way_in_up();
            return;
        }
        if self.way_in_up || self.way_in_self {
            return;
        }
        let waited = self.slot.saturating_sub(self.way_in_since);
        if self.way_in.is_some() && waited < WAY_IN_SLOTS {
            return;
        }
        let ways = self.ways_in();
        if ways.is_empty() {
            self.way_in = None;
            return;
        }
        // The entry first for a newcomer, and round the rest in turn.
        let pick = match (&self.way_in, self.config.entry) {
            (None, Some(entry)) if self.known.is_empty() => entry,
            _ => {
                self.way_in_tried += 1;
                ways[self.way_in_tried % ways.len()]
            }
        };
        self.way_in = Some(pick);
        self.way_in_since = self.slot;
        self.actions.push_back(Action::ConnectWayIn(pick));
    }

    /// The customer link is up.
    pub fn way_in_up(&mut self) {
        self.way_in_up = true;
        self.customer.link_up(WAY_IN, true);
        self.dirty = true;
    }

    /// The customer link is gone, or could not be made.
    pub fn way_in_down(&mut self) {
        if self.way_in_up {
            self.customer.link_down(WAY_IN);
            while self.customer.poll_event().is_some() {}
        }
        self.way_in_up = false;
        self.way_in_self = false;
        self.lookups.clear();
        self.parked.clear();
        let attempts: Vec<u64> = self.attempts.keys().copied().collect();
        for id in attempts {
            self.attempts.remove(&id);
            self.actions.push_back(Action::Forget { id });
        }
        self.round = None;
        self.dirty = true;
        // Try another at once.
        self.way_in_since = self.slot.saturating_sub(WAY_IN_SLOTS);
    }

    /// A cell arrived on the customer link.
    pub fn way_in_cell(&mut self, cell: &[u8; CELL_LEN], hashes: &dyn BlockHashes) {
        if !self.way_in_up {
            return;
        }
        self.customer.handle_cell(WAY_IN, cell);
        while let Some(event) = self.customer.poll_event() {
            self.on_event(event, hashes);
        }
        self.keep_round();
        self.flush_customer();
    }

    // ---- Rounds ----

    fn abandon_round(&mut self) {
        let routes: Vec<RouteId> = self
            .lookups
            .keys()
            .chain(self.parked.values())
            .chain(self.attempts.values().map(|a| &a.route))
            .copied()
            .collect();
        for route in routes {
            self.customer.close_route(route);
        }
        self.lookups.clear();
        self.parked.clear();
        for (id, _) in self.attempts.drain() {
            self.actions.push_back(Action::Forget { id });
        }
        self.waiting.clear();
        self.proposal = None;
        self.round = None;
    }

    /// Starts a round when one is due, and moves the one in progress on.
    fn keep_round(&mut self) {
        let cycle = self.cycle();
        if let Some(round) = &self.round {
            let cycle_slots = self.config.network.cycle_slots;
            let late = self.slot.saturating_sub(round.began) > cycle_slots
                || self
                    .proposal
                    .as_ref()
                    .is_some_and(|p| self.slot > p.deadline);
            if late {
                if self.proposal.is_some() && self.next.is_none() {
                    self.unsigned_rounds += 1;
                }
                self.abandon_round();
                self.dirty = true;
            }
        }
        if self.round.is_none() {
            let Some(working) = self.working() else {
                return;
            };
            let due = self.dirty || self.round_cycle != Some(cycle);
            // Nothing can be learned of the Market without a way in. A
            // Peddler with none and none to try is alone.
            // So is one that founded the Market and has lost
            // everyone: it founds it again.
            let alone = (!self.way_in_self && self.way_in.is_none() && self.ways_in().is_empty())
                || (self.config.entry.is_none() && self.held.is_none() && self.known.is_empty());
            if !due || self.slot < self.next_round || !(self.way_in_up || alone) {
                return;
            }
            // The Peddler before this one is told once this one has a
            // table to show.
            let predecessor_due = working.table.is_some() && !alone;
            self.dirty = false;
            self.round_cycle = Some(cycle);
            self.next_round = self.slot + ROUND_GAP_SLOTS;
            self.round = Some(Round {
                began: self.slot,
                next_index: (!alone).then_some(0),
                retries: 0,
                predecessor_due,
                proposed: false,
            });
        }
        // A step that has gone unanswered is given up, and the Peddler
        // that did not answer left out for the rest of the cycle. With
        // no limit, one silent Peddler would hold up every round.
        let silent: Vec<(RouteId, Option<Address>)> = self
            .lookups
            .iter()
            .filter(|(_, l)| self.slot.saturating_sub(l.stepped) > LOOKUP_SLOTS)
            .map(|(route, l)| {
                let gone = match l.step {
                    Step::Extending => l.expected.map(|e| e.address),
                    _ => l.at,
                };
                (*route, gone.filter(|a| !self.is_mine(a)))
            })
            .collect();
        for (route, gone) in silent {
            self.lookup_failed(route, gone);
        }
        self.advance_round();
    }

    fn advance_round(&mut self) {
        loop {
            let Some(round) = &self.round else {
                return;
            };
            if !self.lookups.is_empty() {
                return;
            }
            let Some(own) = self.working().map(|w| w.address) else {
                return;
            };
            if let Some(index) = round.next_index {
                let target = target_point(&own, index);
                if self.start_lookup(Goal::Successor(index), target).is_none() {
                    self.abandon_round();
                    self.dirty = true;
                }
                return;
            }
            let check = self.to_check.iter().next().copied();
            if let Some(address) = check {
                self.to_check.remove(&address);
                if self.start_lookup(Goal::Check, address).is_some() {
                    return;
                }
                continue;
            }
            if round.predecessor_due {
                self.round.as_mut().expect("checked").predecessor_due = false;
                if self.start_lookup(Goal::Predecessor, own).is_some() {
                    return;
                }
                continue;
            }
            if !round.proposed {
                self.round.as_mut().expect("checked").proposed = true;
                self.propose();
                continue;
            }
            // Everything asked for is under way. The round ends when the
            // table is signed, or needs no change.
            if self.proposal.is_none() && self.attempts.is_empty() {
                let parked: Vec<RouteId> = self.parked.drain().map(|(_, r)| r).collect();
                for route in parked {
                    self.customer.close_route(route);
                }
                self.round = None;
            }
            return;
        }
    }

    fn start_lookup(&mut self, goal: Goal, target: Address) -> Option<RouteId> {
        if !self.way_in_up {
            return None;
        }
        let first = if self.way_in_self {
            ed25519_public(&self.config.continuity_secret)
        } else {
            self.way_in?.continuity_key
        };
        let route = self
            .customer
            .open_route(WAY_IN, &first, KeyType::Continuity)
            .ok()?;
        self.lookups.insert(
            route,
            Lookup {
                goal,
                target,
                step: Step::Opening,
                expected: None,
                arrived: false,
                at: None,
                stepped: self.slot,
            },
        );
        Some(route)
    }

    /// Ends a lookup that could not finish, and decides what the round
    /// does about it.
    fn lookup_failed(&mut self, route: RouteId, gone: Option<Address>) {
        let Some(lookup) = self.lookups.remove(&route) else {
            return;
        };
        self.customer.close_route(route);
        if let Some(address) = gone {
            // Left out for the rest of the cycle, not forgotten: one
            // Peddler's failure to reach it is not proof that it is
            // gone. If it is, its Medallions stop coming and it is
            // dropped within two cycles.
            self.excluded.insert(address);
            self.dirty = true;
        }
        let Some(round) = &mut self.round else {
            return;
        };
        round.retries += 1;
        if round.retries > RETRIES {
            self.abandon_round();
            self.dirty = true;
            return;
        }
        if lookup.goal == Goal::Visit {
            // The link that was wanted cannot be made this way.
            self.waiting.remove(&lookup.target);
        }
    }

    /// Ends a lookup that reached the Peddler it was for.
    fn lookup_done(&mut self, route: RouteId) {
        let Some(lookup) = self.lookups.remove(&route) else {
            return;
        };
        match lookup.at {
            Some(at) if !self.parked.contains_key(&at) => {
                self.parked.insert(at, route);
            }
            _ => self.customer.close_route(route),
        }
        match lookup.goal {
            Goal::Successor(index) => self.successor_found(index),
            Goal::Predecessor => {
                if let (Some(at), Some(notice)) = (lookup.at, self.notice()) {
                    self.send_when_linked(at, notice);
                }
            }
            Goal::Visit => self.link_wanted(lookup.target),
            Goal::Check => {}
        }
    }

    /// Chooses the next target point to look up: the first that lies
    /// beyond the Peddler just found, since every point before it leads
    /// to that same Peddler.
    fn successor_found(&mut self, index: u8) {
        let Some(own) = self.working().map(|w| w.address) else {
            return;
        };
        let candidates = self.candidates();
        let point = target_point(&own, index);
        let reach = nearest(&point, candidates.iter()).map(|s| distance(&own, s));
        let next = reach.and_then(|reach| {
            (index as u16 + 1..256)
                .map(|i| i as u8)
                .find(|i| cmp(&distance(&own, &target_point(&own, *i)), &reach).is_gt())
        });
        if let Some(round) = &mut self.round {
            round.next_index = next;
        }
    }

    /// Addresses that may be listed: every Peddler known to hold a good
    /// position and not found unreachable, this one's own excluded.
    fn candidates(&self) -> Vec<Address> {
        self.known
            .iter()
            .filter(|(a, k)| {
                k.seated && self.valid(k) && !self.excluded.contains(*a) && !self.is_mine(a)
            })
            .map(|(a, _)| *a)
            .collect()
    }

    /// The notice of this Peddler's position and table.
    fn notice(&self) -> Option<Control> {
        let held = self.held.as_ref()?;
        Some(Control::Table {
            founding: held.founding.clone(),
            current: held.current.clone(),
            table: held.table.clone()?,
            contact: self.config.contact,
        })
    }

    /// Works out the table the Market calls for and, if it differs from
    /// the one in force, asks the Peddlers it lists to sign it.
    fn propose(&mut self) {
        let Some(working) = self.working().cloned() else {
            return;
        };
        let mut candidates = self.candidates();
        if let (Some(held), true) = (&self.held, self.next.is_some()) {
            // The table of a new position cannot list the old one, which
            // is this same Peddler. If the old one is the nearest to one
            // of the new one's points, no honest Peddler would sign a
            // table without it. So the old position is given up first.
            let own = held.address;
            candidates.push(own);
            if held.table.is_some()
                && forced_connections(&working.address, &candidates).contains(&own)
            {
                self.drop_links_of_held();
                self.held = None;
                self.actions.push_back(Action::Vacate);
            }
            candidates.pop();
        }
        let mut listed = forced_connections(&working.address, &candidates);
        listed.truncate(255);
        let entries: Vec<TableEntry> = listed
            .iter()
            .map(|a| TableEntry {
                address: *a,
                key: self.known[a].key,
            })
            .collect();
        let serving = self.next.is_none();
        if serving && working.table.as_ref().is_some_and(|t| t.entries == entries) {
            // Nothing to sign. A listed Peddler whose link was lost is
            // linked again, or found to be gone.
            for address in listed {
                if self.link_to(&address).is_none() {
                    self.link_wanted(address);
                }
            }
            return;
        }
        let mut table = SignedTable {
            owner_key: working.key,
            founding_cycle: working.founding.cycle,
            issue_cycle: self.cycle(),
            entry_signatures: vec![[0; 64]; entries.len()],
            entries,
            owner_signature: [0; 64],
        };
        let Ok(digest) = table.signing_digest::<Sha2>() else {
            return;
        };
        if sign_as_owner(&mut table, &working.secret).is_err() {
            return;
        }
        let join = Control::Join {
            founding: working.founding.clone(),
            current: working.current.clone(),
            table: table.clone(),
            contact: self.config.contact,
        };
        self.proposal = Some(Proposal {
            signed: vec![false; table.entries.len()],
            table,
            digest,
            deadline: self.slot + self.config.network.cycle_slots,
        });
        for address in listed {
            self.send_when_linked(address, join.clone());
        }
        self.proposal_progress();
    }

    /// Installs the proposed table once everyone it lists has signed.
    fn proposal_progress(&mut self) {
        if !self
            .proposal
            .as_ref()
            .is_some_and(|p| p.signed.iter().all(|s| *s))
        {
            return;
        }
        let proposal = self.proposal.take().expect("checked");
        self.unsigned_rounds = 0;
        let replaced = self.next.is_some();
        if let Some(mut next) = self.next.take() {
            next.table = Some(proposal.table);
            self.drop_links_of_held();
            self.held = Some(next);
        } else if let Some(held) = &mut self.held {
            held.table = Some(proposal.table);
        }
        self.install();
        // Everyone this Peddler is linked to hears that it has a table
        // in force, and which. The Peddler before it on the ring, which
        // must list it, is found and told in the next round.
        if let (Some(notice), Some(key)) = (self.notice(), self.held.as_ref().map(|h| h.key)) {
            let links: Vec<LinkId> = self
                .links
                .iter()
                .filter(|(_, l)| l.mine == key)
                .map(|(id, _)| *id)
                .collect();
            for link in links {
                self.send_control(link, &notice);
            }
        }
        self.dirty |= replaced;
        self.close_unlisted();
    }

    /// Tells the shell to serve the position held.
    fn install(&mut self) {
        let Some(held) = &self.held else {
            return;
        };
        let Some(table) = &held.table else {
            return;
        };
        let targets = self.targets();
        self.targets_sent = targets.clone();
        self.actions.push_back(Action::Install(Box::new(Installed {
            medallion_secret: held.secret,
            founding: held.founding.clone(),
            current: held.current.clone(),
            continuity: continuity_statement(
                &self.config.continuity_secret,
                &held.secret,
                held.founding.cycle,
            ),
            table: table.clone(),
            targets,
        })));
    }

    /// Says goodbye on every link made under the position held, which
    /// is about to be replaced or has expired.
    fn drop_links_of_held(&mut self) {
        if let Some(key) = self.held.as_ref().map(|h| h.key) {
            self.drop_links_of(key);
        }
    }

    /// Says goodbye on every link made under one of this Peddler's keys.
    fn drop_links_of(&mut self, key: [u8; 32]) {
        let links: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, l)| l.mine == key)
            .map(|(id, _)| *id)
            .collect();
        for link in links {
            self.send_control(link, &Control::Leave);
            self.links.remove(&link);
            self.actions.push_back(Action::Close { link });
        }
    }

    /// Closes links this Peddler opened to Peddlers its table no longer
    /// lists and that do not list it. Which those are is not tracked
    /// exactly: a link is kept while its far end is known and good.
    fn close_unlisted(&mut self) {
        let dead: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, l)| !self.known.contains_key(&l.peer))
            .map(|(id, _)| *id)
            .collect();
        for link in dead {
            self.links.remove(&link);
            self.actions.push_back(Action::Close { link });
        }
    }

    // ---- Links ----

    /// Queues a message for a Peddler and sees that a link to it is
    /// made if there is none.
    fn send_when_linked(&mut self, address: Address, message: Control) {
        if let Some(link) = self.link_to(&address) {
            self.send_control(link, &message);
            return;
        }
        self.waiting.entry(address).or_default().push(message);
        self.link_wanted(address);
    }

    /// Starts on a link to a Peddler, over a route that ends at it.
    fn link_wanted(&mut self, address: Address) {
        if self.link_to(&address).is_some() || self.attempts.values().any(|a| a.peer == address) {
            return;
        }
        let (Some(known), Some(mine)) = (self.known.get(&address), self.working().map(|w| w.key))
        else {
            self.waiting.remove(&address);
            return;
        };
        let peer_key = known.key;
        let Some(route) = self.parked.remove(&address) else {
            // No route ends there. Navigate to it.
            let visiting = self
                .lookups
                .values()
                .any(|l| l.goal == Goal::Visit && l.target == address);
            if !visiting && self.start_lookup(Goal::Visit, address).is_none() {
                self.waiting.remove(&address);
            }
            return;
        };
        let id = self.next_attempt;
        self.next_attempt += 1;
        self.attempts.insert(
            id,
            Attempt {
                peer: address,
                peer_key,
                route,
                mine,
            },
        );
        self.actions.push_back(Action::Describe { id });
    }

    /// The shell has prepared this end of a link.
    pub fn described(&mut self, id: u64, description: LinkDescription) {
        let Some(attempt) = self.attempts.get(&id) else {
            return;
        };
        let secret = [&self.next, &self.held]
            .into_iter()
            .flatten()
            .find(|h| h.key == attempt.mine)
            .map(|h| h.secret);
        let mut signed = SignedDescription {
            description,
            signer: attempt.mine,
            peer: attempt.peer_key,
            expiry: self.slot.saturating_add(DESCRIPTION_SLOTS),
            signature: [0; 64],
        };
        let sent = secret.is_some_and(|secret| {
            let Ok(digest) = signed.signing_digest::<Sha2>() else {
                return false;
            };
            signed.signature = sign(&secret, &digest);
            let hop = self.customer.hops(attempt.route).saturating_sub(1);
            self.customer
                .send(
                    attempt.route,
                    hop,
                    &Message::Accept {
                        purpose: Purpose::Market,
                        description: signed,
                    },
                )
                .is_ok()
        });
        if !sent {
            self.attempt_failed(id);
        }
        self.flush_customer();
    }

    fn attempt_failed(&mut self, id: u64) {
        if let Some(attempt) = self.attempts.remove(&id) {
            self.customer.close_route(attempt.route);
            self.waiting.remove(&attempt.peer);
            self.excluded.insert(attempt.peer);
            self.actions.push_back(Action::Forget { id });
            self.dirty = true;
        }
    }

    /// The link an [`Action::Dial`] asked for is up, or could not be
    /// made.
    pub fn dialed(&mut self, id: u64, link: Option<LinkId>) {
        let Some(link) = link else {
            return self.attempt_failed(id);
        };
        let Some(attempt) = self.attempts.remove(&id) else {
            self.actions.push_back(Action::Close { link });
            return;
        };
        self.customer.close_route(attempt.route);
        self.links.insert(
            link,
            MarketLink {
                peer: attempt.peer,
                peer_key: attempt.peer_key,
                mine: attempt.mine,
                assembler: Assembler::default(),
                pending: None,
            },
        );
        self.greet(link, attempt.mine);
        for message in self.waiting.remove(&attempt.peer).unwrap_or_default() {
            self.send_control(link, &message);
        }
        self.sync_targets();
        self.advance_round();
        self.flush_customer();
    }

    /// Sends this cycle's Medallion on a new link.
    fn greet(&mut self, link: LinkId, mine: [u8; 32]) {
        let current = [&self.next, &self.held]
            .into_iter()
            .flatten()
            .find(|h| h.key == mine)
            .map(|h| h.current.clone());
        if let Some(current) = current {
            self.send_control(link, &Control::Medallion(current));
        }
    }

    /// Another Peddler has opened a Market link to this one, with a
    /// description signed by `signer` and made for the position held.
    pub fn inbound(&mut self, link: LinkId, signer: [u8; 32]) {
        let Some(mine) = self.held.as_ref().map(|h| h.key) else {
            self.actions.push_back(Action::Close { link });
            return;
        };
        // Its address is learned from the first thing it sends.
        self.links.insert(
            link,
            MarketLink {
                peer: [0; 32],
                peer_key: signer,
                mine,
                assembler: Assembler::default(),
                pending: None,
            },
        );
        self.greet(link, mine);
    }

    /// A Market link is gone.
    pub fn link_down(&mut self, link: LinkId) {
        if let Some(gone) = self.links.remove(&link) {
            // A Peddler this one lists must be reachable. It is looked
            // for again, and found if it is still there.
            if self.listed().contains(&gone.peer) || self.proposal.is_some() {
                self.dirty = true;
            }
        }
    }

    // ---- What other Peddlers say ----

    /// A CONTROL cell arrived on a Market link.
    pub fn control(&mut self, link: LinkId, body: &[u8; CELL_BODY_LEN], hashes: &dyn BlockHashes) {
        let Some(state) = self.links.get_mut(&link) else {
            return;
        };
        let Ok(Some(message)) = state.assembler.push(body) else {
            return;
        };
        let (peer, peer_key, mine) = (state.peer, state.peer_key, state.mine);
        match message {
            Control::Medallion(current) => {
                if current.public_key == peer_key
                    && current.cycle.saturating_add(1) >= self.cycle()
                    && let Some(state) = self.links.get_mut(&link)
                {
                    state.pending = Some(current);
                    self.check_pending(hashes);
                }
            }
            Control::Join {
                founding,
                current,
                table,
                contact,
            } => {
                let signature =
                    self.consider(link, peer_key, mine, &founding, &current, &table, hashes);
                self.learn_contact(&peer_key, contact);
                if let Some(signature) = signature {
                    let digest = table.signing_digest::<Sha2>().expect("checked");
                    self.send_control(link, &Control::JoinSigned { digest, signature });
                } else {
                    self.refused += 1;
                }
            }
            Control::Table {
                founding,
                current,
                table,
                contact,
            } => {
                let _ = self.learn(link, peer_key, &founding, &current, &table, true, hashes);
                self.learn_contact(&peer_key, contact);
            }
            Control::JoinSigned { digest, signature } => {
                if let Some(proposal) = &mut self.proposal
                    && proposal.digest == digest
                    && let Some(i) = proposal
                        .table
                        .entries
                        .iter()
                        .position(|e| e.address == peer)
                    && verify(&proposal.table.entries[i].key, &digest, &signature)
                {
                    proposal.table.entry_signatures[i] = signature;
                    proposal.signed[i] = true;
                    self.proposal_progress();
                    self.advance_round();
                }
            }
            Control::Leave => {
                if self.links.remove(&link).is_some() {
                    self.actions.push_back(Action::Close { link });
                }
                self.forget(&peer);
                self.dirty = true;
            }
        }
        self.sync_targets();
        self.flush_customer();
    }

    /// Takes in the Medallions that Peddlers have sent on their links,
    /// those whose cycle's block hash is known by now.
    fn check_pending(&mut self, hashes: &dyn BlockHashes) {
        let network = self.config.network;
        for state in self.links.values_mut() {
            let Some(current) = &state.pending else {
                continue;
            };
            if hashes.cycle_hash(current.cycle).is_none() {
                continue;
            }
            let current = state.pending.take().expect("checked");
            if check(&network, hashes, &current).is_ok()
                && let Some(known) = self.known.get_mut(&state.peer)
                && known.key == state.peer_key
                && current.cycle > known.current.cycle
            {
                known.current = current;
            }
        }
    }

    /// Checks what a Peddler on a link says of itself, and remembers it.
    /// `seated` says whether the table it sent must carry every listed
    /// Peddler's signature, as a notice does and a proposal does not.
    ///
    /// A position is believed if its founding Medallion is fresh, as a
    /// newcomer's must be, or if this Peddler already knows it. One that
    /// is neither is looked for in the Market before it is believed.
    /// Returns its address.
    #[allow(clippy::too_many_arguments)]
    fn learn(
        &mut self,
        link: LinkId,
        peer_key: [u8; 32],
        founding: &Medallion,
        current: &Medallion,
        table: &SignedTable,
        seated: bool,
        hashes: &dyn BlockHashes,
    ) -> Option<Address> {
        if founding.public_key != peer_key {
            return None;
        }
        let network = self.config.network;
        let checked = if seated {
            check_table(&network, hashes, founding, current, table, self.slot)
        } else {
            check_proposal(&network, hashes, founding, current, table, self.slot)
        };
        let address = match checked {
            Ok(address) => address,
            Err(_) => return None,
        };
        let fresh = founding.cycle.saturating_add(1) >= self.cycle();
        let before = self.known.get(&address);
        // A table in force carries the signature of every Peddler it
        // lists. If one of them is a Peddler this one already believes,
        // that Peddler has vouched for the position. This is how a
        // Peddler hears of the one that has come to sit just after it,
        // which no table but its own would lead to.
        let vouched = seated
            && table.entries.iter().any(|e| {
                self.known
                    .get(&e.address)
                    .is_some_and(|k| k.seated && k.key == e.key)
            });
        if !fresh && !vouched && before.is_none() {
            if self.to_check.len() < 16 && self.to_check.insert(address) {
                self.dirty = true;
            }
            return None;
        }
        if let Some(state) = self.links.get_mut(&link) {
            state.peer = address;
        }
        let was_seated = before.is_some_and(|k| k.seated);
        let contact = before.and_then(|k| k.contact);
        self.known.insert(
            address,
            Known {
                key: peer_key,
                founding: founding.clone(),
                current: current.clone(),
                contact,
                seated: seated || was_seated,
            },
        );
        if seated && !was_seated {
            self.dirty = true;
        }
        Some(address)
    }

    /// Remembers how a known Peddler says it is reached, if the record
    /// is signed by the key it names. The record is used only to
    /// connect to it as a customer, where a false one finds nobody.
    fn learn_contact(&mut self, peer_key: &[u8; 32], contact: Option<ContactRecord>) {
        let Some(contact) = contact else {
            return;
        };
        if !verify(
            &contact.continuity_key,
            &contact.signing_digest::<Sha2>(),
            &contact.signature,
        ) {
            return;
        }
        if let Some(known) = self.known.values_mut().find(|k| k.key == *peer_key) {
            known.contact = Some(contact);
        }
    }

    /// Decides whether to sign a table that lists this Peddler, and
    /// signs it.
    #[allow(clippy::too_many_arguments)]
    fn consider(
        &mut self,
        link: LinkId,
        peer_key: [u8; 32],
        mine: [u8; 32],
        founding: &Medallion,
        current: &Medallion,
        table: &SignedTable,
        hashes: &dyn BlockHashes,
    ) -> Option<[u8; 64]> {
        let owner = self.learn(link, peer_key, founding, current, table, false, hashes)?;
        let held = self.held.as_ref().filter(|h| h.key == mine)?;
        let me = held.address;
        if !table
            .entries
            .iter()
            .any(|e| e.address == me && e.key == held.key)
        {
            return None;
        }
        // The one thing only this Peddler can say: of the owner's target
        // points that the table gives to it, none has a Peddler nearer
        // that this one knows of.
        let listed: Vec<Address> = table.entries.iter().map(|e| e.address).collect();
        let others: Vec<Address> = self
            .candidates()
            .into_iter()
            .filter(|a| *a != owner && !listed.contains(a))
            .collect();
        for index in 0..=255u8 {
            let point = target_point(&owner, index);
            if nearest(&point, listed.iter()) != Some(&me) {
                continue;
            }
            let reach = distance(&point, &me);
            if others
                .iter()
                .any(|a| cmp(&distance(&point, a), &reach).is_lt())
            {
                return None;
            }
        }
        let digest = table.signing_digest::<Sha2>().ok()?;
        Some(sign(&held.secret, &digest))
    }

    // ---- Navigation ----

    fn on_event(&mut self, event: Event, hashes: &dyn BlockHashes) {
        match event {
            Event::Extended { route, .. } => {
                if let Some(lookup) = self.lookups.get_mut(&route) {
                    lookup.step = Step::Table;
                    lookup.stepped = self.slot;
                    let hop = self.customer.hops(route).saturating_sub(1);
                    if self.customer.send(route, hop, &Message::TableGet).is_err() {
                        self.lookup_failed(route, None);
                    }
                }
            }
            Event::Message { route, message, .. } => {
                if self.lookups.contains_key(&route) {
                    self.on_lookup_message(route, *message, hashes);
                } else if let Some(id) = self
                    .attempts
                    .iter()
                    .find(|(_, a)| a.route == route)
                    .map(|(id, _)| *id)
                {
                    self.on_answer(id, *message);
                }
            }
            Event::Closed { route, .. } => {
                if self.lookups.contains_key(&route) {
                    // The Peddler being extended to did not answer.
                    let gone = self.lookups[&route]
                        .expected
                        .filter(|_| self.lookups[&route].step == Step::Extending)
                        .map(|e| e.address);
                    self.lookup_failed(route, gone);
                } else if let Some(id) = self
                    .attempts
                    .iter()
                    .find(|(_, a)| a.route == route)
                    .map(|(id, _)| *id)
                {
                    self.attempt_failed(id);
                } else {
                    self.parked.retain(|_, r| *r != route);
                }
            }
            _ => {}
        }
    }

    fn on_answer(&mut self, id: u64, message: Message) {
        let Some(attempt) = self.attempts.get(&id) else {
            return;
        };
        let Message::Answer(answer) = message else {
            return self.attempt_failed(id);
        };
        let good = answer.signer == attempt.peer_key
            && answer.peer == attempt.mine
            && answer.expiry >= self.slot
            && answer
                .signing_digest::<Sha2>()
                .is_ok_and(|d| verify(&answer.signer, &d, &answer.signature));
        if !good {
            return self.attempt_failed(id);
        }
        self.actions.push_back(Action::Dial {
            id,
            remote: answer.description,
        });
    }

    fn on_lookup_message(&mut self, route: RouteId, message: Message, hashes: &dyn BlockHashes) {
        let (step, expected) = {
            let lookup = &self.lookups[&route];
            (lookup.step, lookup.expected)
        };
        match (step, message) {
            (
                Step::Table,
                Message::Table {
                    founding,
                    current,
                    table,
                    ..
                },
            ) => {
                let checked = check_table(
                    &self.config.network,
                    hashes,
                    &founding,
                    &current,
                    &table,
                    self.slot,
                );
                let Ok(owner) = checked else {
                    return self.lookup_failed(route, expected.map(|e| e.address));
                };
                if expected.is_some_and(|e| e.address != owner || e.key != founding.public_key) {
                    return self.lookup_failed(route, expected.map(|e| e.address));
                }
                if !self.is_mine(&owner) {
                    let contact = self.known.get(&owner).and_then(|k| k.contact);
                    let before = self.known.insert(
                        owner,
                        Known {
                            key: founding.public_key,
                            founding,
                            current,
                            contact,
                            seated: true,
                        },
                    );
                    if !before.is_some_and(|k| k.seated) {
                        self.dirty = true;
                    }
                }
                self.lookup_at(route, owner, &table.entries);
            }
            (Step::Services, Message::Services(descriptor)) => {
                let at = self.lookups[&route].at;
                if let Some(known) = at.and_then(|a| self.known.get_mut(&a)) {
                    let signed = descriptor
                        .signing_digest::<Sha2>()
                        .is_ok_and(|d| verify(&known.key, &d, &descriptor.signature));
                    let contact = descriptor.contact.filter(|c| {
                        signed
                            && verify(&c.continuity_key, &c.signing_digest::<Sha2>(), &c.signature)
                    });
                    if contact.is_some() {
                        known.contact = contact;
                    }
                }
                self.lookup_done(route);
            }
            (_, Message::Error { .. }) => {
                let gone = expected
                    .filter(|_| step == Step::Extending)
                    .map(|e| e.address);
                self.lookup_failed(route, gone);
                // A way in that will not show a table has no position.
                // Another may.
                if expected.is_none() && step == Step::Table {
                    self.way_in_down();
                }
            }
            _ => self.lookup_failed(route, None),
        }
    }

    /// Decides where a lookup goes from the Peddler at `owner`, whose
    /// table has just been checked.
    fn lookup_at(&mut self, route: RouteId, owner: Address, entries: &[TableEntry]) {
        let (goal, target, arrived) = {
            let lookup = self.lookups.get_mut(&route).expect("caller checked");
            lookup.at = Some(owner);
            (lookup.goal, lookup.target, lookup.arrived)
        };
        let usable: Vec<TableEntry> = entries
            .iter()
            .filter(|e| !self.excluded.contains(&e.address))
            .copied()
            .collect();
        let mut usable = usable;
        if self.is_mine(&owner) {
            // From its own server a route can go to any Peddler this one
            // is linked to, which may be more than its table lists.
            for (address, _) in self.targets() {
                if !self.excluded.contains(&address)
                    && !usable.iter().any(|e| e.address == address)
                    && let Some(known) = self.known.get(&address)
                {
                    usable.push(TableEntry {
                        address,
                        key: known.key,
                    });
                }
            }
            usable.retain(|e| self.targets_sent.iter().any(|t| t.0 == e.address));
        }
        if arrived || (matches!(goal, Goal::Visit | Goal::Check) && owner == target) {
            return self.finish_at(route);
        }
        if goal == Goal::Predecessor && self.is_mine(&owner) {
            // From its own table, the way to the Peddler before this one
            // starts at the farthest Peddler it lists.
            let farthest = usable
                .iter()
                .min_by(|a, b| {
                    cmp(
                        &distance(&a.address, &target),
                        &distance(&b.address, &target),
                    )
                })
                .copied();
            match farthest {
                Some(next) => self.extend_to(route, next, false),
                None => {
                    self.lookups.remove(&route);
                    self.customer.close_route(route);
                    self.advance_round();
                }
            }
            return;
        }
        if goal == Goal::Predecessor {
            // The Peddler before this one is the last that can be
            // reached without going by way of this one. A table that
            // lists this Peddler may still list another nearer before it.
            let others: Vec<TableEntry> = usable
                .iter()
                .filter(|e| !self.is_mine(&e.address))
                .copied()
                .collect();
            return match next_hop(&owner, &others, &target) {
                Some(next) => self.extend_to(route, *next, false),
                None => self.finish_at(route),
            };
        }
        if self.is_mine(&owner) && next_hop(&owner, &usable, &target).is_none() {
            // Nobody this Peddler reaches is nearer the target than it
            // is itself. The way there is then all the way round, and
            // starts at whichever of them is least far from it. This is
            // how a Peddler finds one that has come to sit just after
            // it: the Peddler before it knows.
            let first = usable
                .iter()
                .min_by(|a, b| {
                    cmp(
                        &distance(&a.address, &target),
                        &distance(&b.address, &target),
                    )
                })
                .copied();
            if let Some(first) = first {
                return self.extend_to(route, first, false);
            }
        }
        match next_hop(&owner, &usable, &target) {
            // This Peddler itself is next: whoever supplied the table
            // already lists it.
            Some(next) if self.is_mine(&next.address) => match goal {
                Goal::Predecessor => {
                    self.lookups.remove(&route);
                    self.customer.close_route(route);
                    self.advance_round();
                }
                Goal::Successor(_) => self.toward_successor(route, owner, &usable, target),
                Goal::Visit | Goal::Check => self.lookup_failed(route, None),
            },
            Some(next) => self.extend_to(route, *next, false),
            None => match goal {
                Goal::Successor(_) => self.toward_successor(route, owner, &usable, target),
                Goal::Predecessor => self.finish_at(route),
                Goal::Visit => {
                    // No table leads to it just now. It is left out for
                    // the rest of the cycle, not forgotten.
                    self.excluded.insert(target);
                    self.lookup_failed(route, None);
                }
                Goal::Check => self.lookup_failed(route, None),
            },
        }
    }

    /// The navigation has reached the Peddler before the target point.
    /// The one wanted is the first at or after the point: one of those
    /// this Peddler lists, or this Peddler itself, going round.
    fn toward_successor(
        &mut self,
        route: RouteId,
        owner: Address,
        entries: &[TableEntry],
        target: Address,
    ) {
        let mut around: Vec<TableEntry> = entries
            .iter()
            .filter(|e| !self.is_mine(&e.address))
            .copied()
            .collect();
        let owner_key = self.known.get(&owner).map(|k| k.key);
        if let Some(key) = owner_key.filter(|_| !self.is_mine(&owner)) {
            around.push(TableEntry {
                address: owner,
                key,
            });
        }
        let best = around
            .iter()
            .min_by(|a, b| {
                cmp(
                    &distance(&target, &a.address),
                    &distance(&target, &b.address),
                )
            })
            .copied();
        match best {
            None => {
                // Nobody but this Peddler itself.
                self.lookups.remove(&route);
                self.customer.close_route(route);
                if let Some(round) = &mut self.round {
                    round.next_index = None;
                }
                self.advance_round();
            }
            Some(best) if best.address == owner => self.finish_at(route),
            Some(best) => self.extend_to(route, best, true),
        }
    }

    fn extend_to(&mut self, route: RouteId, next: TableEntry, arriving: bool) {
        let extended = self.customer.extend(
            route,
            Target::Address(next.address),
            &next.key,
            KeyType::Medallion,
        );
        if extended.is_err() {
            return self.lookup_failed(route, None);
        }
        let lookup = self.lookups.get_mut(&route).expect("caller checked");
        lookup.step = Step::Extending;
        lookup.stepped = self.slot;
        lookup.expected = Some(next);
        lookup.arrived = arriving;
    }

    /// The route ends at the Peddler it was for. Ask how it is reached,
    /// so that it can serve as a way in later.
    fn finish_at(&mut self, route: RouteId) {
        let hop = self.customer.hops(route).saturating_sub(1);
        if self
            .customer
            .send(route, hop, &Message::ServicesGet)
            .is_err()
        {
            return self.lookup_failed(route, None);
        }
        if let Some(lookup) = self.lookups.get_mut(&route) {
            lookup.step = Step::Services;
            lookup.stepped = self.slot;
        }
    }
}

pub use fsp_proto::medallion::ChainView;

/// A stand-in for the blockchain in tests: slots that pass at a chosen
/// rate from the moment it is made, and a block hash for each cycle that
/// has begun. It is not a blockchain and nothing about it is hard to
/// predict.
#[derive(Debug, Clone)]
pub struct TestChain {
    began: std::time::Instant,
    slots_per_second: u64,
    first_slot: u64,
    cycle_slots: u64,
    seed: [u8; 32],
}

impl TestChain {
    /// Starts the clock at `first_slot`.
    pub fn new(network: &Network, slots_per_second: u64, first_slot: u64, seed: [u8; 32]) -> Self {
        Self {
            began: std::time::Instant::now(),
            slots_per_second,
            first_slot,
            cycle_slots: network.cycle_slots,
            seed,
        }
    }
}

impl BlockHashes for TestChain {
    fn cycle_hash(&self, cycle: u64) -> Option<[u8; 32]> {
        use fsp_wire::hash::Sha256;
        (cycle <= self.slot() / self.cycle_slots)
            .then(|| Sha2::hashv(&[b"test chain", &self.seed, &cycle.to_le_bytes()]))
    }
}

impl ChainView for TestChain {
    fn slot(&self) -> u64 {
        self.first_slot + self.began.elapsed().as_millis() as u64 * self.slots_per_second / 1000
    }
}
