//! Building a chain of three sellers through the Market.
//!
//! [`ChainBuilder`] drives a [`Customer`] through the procedure of the
//! wire specification: it navigates from the guard to two sellers chosen
//! by random points on the ring, checking every Medallion and routing
//! table on the way, has service links made from the guard to the first
//! and from the first to the second, and extends one route over them.
//! The result is a route through guard, relay, and proxy on which a
//! stream can be opened.
//!
//! The builder does no input or output and pays nobody. The shell passes
//! it each [`Event`] the customer produces, and keeps the routes in credit
//! with [`Customer::pay`] as it would any others.

use fsp_proto::crypto::keys::verify;
use fsp_proto::medallion::{
    BlockHashes, MedallionError, Network, check_continuity, check_position,
};
use fsp_proto::ring::Address;
use fsp_proto::table::{TableError, check_table, next_hop};
use fsp_wire::cell::KeyType;
use fsp_wire::hash::{Sha2, Sha256};
use fsp_wire::message::{ErrorCode, Message, Purpose, Target};
use fsp_wire::services::{ROLE_PROXY, ROLE_RELAY, ServiceDescriptor};
use fsp_wire::table::TableEntry;

use crate::{Customer, Error, Event, LinkId, RouteId};

/// The handle the builder gives each service link. A handle is local to
/// one seller on one route, so the same number serves for both links.
const HANDLE: u16 = 1;

/// Most sellers a navigation may pass through before it is given up. A
/// navigation in a Market of any plausible size takes far fewer.
const NAVIGATION_HOPS_MAX: usize = 64;

/// The guard a chain begins at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guard {
    /// The link to the guard.
    pub link: LinkId,
    /// The guard's continuity key, from its contact record or from an
    /// earlier session.
    pub continuity_key: [u8; 32],
}

/// A seller found by navigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seat {
    /// The seller's address in the Market.
    pub address: Address,
    /// The seller's Medallion key.
    pub key: [u8; 32],
    /// The seller's service descriptor, with its signature checked.
    pub services: ServiceDescriptor,
}

/// A finished chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// The route through guard, relay, and proxy.
    pub route: RouteId,
    /// The guard's address in the Market.
    pub guard: Address,
    /// The guard's Medallion key, which signs its service descriptor.
    pub guard_key: [u8; 32],
    /// The second seller.
    pub relay: Seat,
    /// The third seller.
    pub proxy: Seat,
}

/// Why a chain could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainError {
    /// The customer refused a request.
    Customer(Error),
    /// A route the builder was using ended.
    RouteClosed {
        /// The reason code from the seller, if one closed it.
        reason: Option<u8>,
        /// Whether the route was damaged.
        broken: bool,
    },
    /// A seller's Medallions or continuity statement did not check.
    Position(MedallionError),
    /// A seller's routing table did not check.
    Table(TableError),
    /// The seller reached is not the one the previous table named.
    WrongSeller,
    /// A navigation passed through more sellers than any honest Market
    /// would require.
    TooFar,
    /// A seller answered with something other than what was asked for.
    Unexpected,
    /// A seller refused a command.
    Refused(ErrorCode),
    /// A description for a service link was not signed by the seller it
    /// should have come from, or not made for the seller it was given to.
    BadDescription,
    /// Two sellers could not form a service link.
    LinkFailed,
    /// No suitable pair of distinct sellers was found in the attempts
    /// allowed.
    NoSuitableSeller,
}

impl core::fmt::Display for ChainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Customer(e) => write!(f, "{e}"),
            Self::RouteClosed { reason, broken } => {
                write!(f, "route closed (reason {reason:?}, damaged: {broken})")
            }
            Self::Position(e) => write!(f, "position refused: {e:?}"),
            Self::Table(e) => write!(f, "routing table refused: {e:?}"),
            Self::WrongSeller => f.write_str("reached a seller other than the one named"),
            Self::TooFar => f.write_str("navigation did not end"),
            Self::Unexpected => f.write_str("unexpected answer from a seller"),
            Self::Refused(code) => write!(f, "seller refused: {code:?}"),
            Self::BadDescription => f.write_str("link description not acceptable"),
            Self::LinkFailed => f.write_str("sellers could not form a link"),
            Self::NoSuitableSeller => f.write_str("no suitable sellers found"),
        }
    }
}

impl std::error::Error for ChainError {}

impl From<Error> for ChainError {
    fn from(e: Error) -> Self {
        Self::Customer(e)
    }
}

/// What an event meant to the builder.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Progress {
    /// The event concerns none of the builder's routes. The shell handles
    /// it as it would have without the builder.
    NotMine,
    /// The event was used, and there is more to do. Events about routes
    /// the builder has itself closed are also reported this way, even
    /// after the chain is built.
    Working,
    /// The chain is ready.
    Built(Chain),
    /// The chain could not be built. Every route the builder opened has
    /// been closed.
    Failed(ChainError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavStep {
    /// OPEN sent to the guard.
    Opening,
    /// MEDALLION_GET sent to the guard.
    Medallion,
    /// TABLE_GET sent to the last seller.
    Table,
    /// EXTEND sent.
    Extending,
    /// SERVICES_GET sent to the seller arrived at.
    Services,
}

struct Navigation {
    route: RouteId,
    target: Address,
    step: NavStep,
    /// The table entry that named the seller now being reached.
    expected: Option<TableEntry>,
    /// The seller arrived at.
    arrived: Option<(Address, [u8; 32])>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JoinStep {
    /// OFFER_GET sent to the near seller.
    Offer,
    /// ACCEPT sent to the far seller.
    Answer,
    /// ANSWER_PUT sent to the near seller.
    Linked,
    /// EXTEND sent over the new link.
    Extending,
}

enum Phase {
    /// Looking for the relay, then for the proxy.
    Seeking(Navigation),
    /// OPEN sent to the guard on the chain's own route.
    ChainOpening,
    /// MEDALLION_GET sent to the guard on the chain's own route.
    ChainMedallion,
    /// Joining the seller at `hop` of the chain to the next.
    Joining {
        hop: usize,
        step: JoinStep,
    },
    Finished,
}

struct Found {
    route: RouteId,
    seat: Seat,
}

/// Builds one chain. See the module documentation.
pub struct ChainBuilder {
    guard: Guard,
    network: Network,
    seed: [u8; 32],
    attempts_left: u32,
    next_target: u32,
    phase: Phase,
    guard_address: Option<Address>,
    guard_medallion_key: Option<[u8; 32]>,
    found: Vec<Found>,
    chain: Option<RouteId>,
    /// Routes the builder closed and has not yet seen the end of.
    closing: Vec<RouteId>,
}

impl ChainBuilder {
    /// Begins building a chain from `guard`.
    ///
    /// `seed` must be fresh random bytes: the points on the ring that
    /// choose the relay and the proxy are derived from it, and a seller
    /// that could predict them could arrange to be chosen. `attempts` is
    /// the number of navigations allowed in all; two are needed when
    /// nothing goes wrong, and more when a navigation arrives at the
    /// guard, at the seller already chosen, or at a seller that does not
    /// offer the role wanted.
    pub fn start(
        customer: &mut Customer,
        guard: Guard,
        network: Network,
        seed: [u8; 32],
        attempts: u32,
    ) -> Result<Self, ChainError> {
        let mut builder = Self {
            guard,
            network,
            seed,
            attempts_left: attempts,
            next_target: 0,
            phase: Phase::Finished,
            guard_address: None,
            guard_medallion_key: None,
            found: Vec::new(),
            chain: None,
            closing: Vec::new(),
        };
        builder.seek(customer)?;
        Ok(builder)
    }

    /// Whether the builder has finished, with a chain or without.
    pub fn is_finished(&self) -> bool {
        matches!(self.phase, Phase::Finished)
    }

    /// Gives up. Every route the builder opened is closed, including a
    /// finished chain's navigation routes but not the chain itself once
    /// it has been reported built.
    pub fn abandon(&mut self, customer: &mut Customer) {
        if !self.is_finished() {
            self.close_everything(customer);
            self.phase = Phase::Finished;
        }
    }

    /// Offers the builder an event from the customer.
    pub fn handle_event(
        &mut self,
        customer: &mut Customer,
        event: &Event,
        hashes: &dyn BlockHashes,
        now: u64,
    ) -> Progress {
        let route = match event {
            Event::Extended { route, .. }
            | Event::Message { route, .. }
            | Event::StreamConnected { route, .. }
            | Event::StreamData { route, .. }
            | Event::StreamEnded { route, .. }
            | Event::StreamWritable { route, .. }
            | Event::Closed { route, .. } => *route,
        };
        if let Some(i) = self.closing.iter().position(|r| *r == route) {
            if matches!(event, Event::Closed { .. }) {
                self.closing.swap_remove(i);
            }
            return Progress::Working;
        }
        if !self.owns(route) {
            return Progress::NotMine;
        }
        match self.advance(customer, route, event, hashes, now) {
            Ok(Some(chain)) => Progress::Built(chain),
            Ok(None) => Progress::Working,
            Err(e) => {
                // The route that closed, if one did, is already gone and
                // will send no further event.
                if matches!(event, Event::Closed { .. }) {
                    self.forget(route);
                }
                self.close_everything(customer);
                self.phase = Phase::Finished;
                Progress::Failed(e)
            }
        }
    }

    fn owns(&self, route: RouteId) -> bool {
        if matches!(self.phase, Phase::Finished) {
            return false;
        }
        self.chain == Some(route)
            || self.found.iter().any(|f| f.route == route)
            || matches!(&self.phase, Phase::Seeking(n) if n.route == route)
    }

    fn forget(&mut self, route: RouteId) {
        if self.chain == Some(route) {
            self.chain = None;
        }
        self.found.retain(|f| f.route != route);
        if matches!(&self.phase, Phase::Seeking(n) if n.route == route) {
            self.phase = Phase::Finished;
        }
    }

    fn close(&mut self, customer: &mut Customer, route: RouteId) {
        self.closing.push(route);
        customer.close_route(route);
    }

    fn close_everything(&mut self, customer: &mut Customer) {
        let mut routes: Vec<RouteId> = self.found.drain(..).map(|f| f.route).collect();
        routes.extend(self.chain.take());
        if let Phase::Seeking(n) = &self.phase {
            routes.push(n.route);
        }
        for route in routes {
            self.close(customer, route);
        }
    }

    /// Starts a navigation toward a new point.
    fn seek(&mut self, customer: &mut Customer) -> Result<(), ChainError> {
        if self.attempts_left == 0 {
            return Err(ChainError::NoSuitableSeller);
        }
        self.attempts_left -= 1;
        let target = Sha2::hashv(&[&self.seed, &self.next_target.to_le_bytes()]);
        self.next_target += 1;
        let route = customer.open_route(
            self.guard.link,
            &self.guard.continuity_key,
            KeyType::Continuity,
        )?;
        self.phase = Phase::Seeking(Navigation {
            route,
            target,
            step: NavStep::Opening,
            expected: None,
            arrived: None,
        });
        Ok(())
    }

    /// Checks the guard's answer to MEDALLION_GET against the continuity
    /// key the customer holds for it.
    fn check_guard(
        &mut self,
        message: &Message,
        hashes: &dyn BlockHashes,
        now: u64,
    ) -> Result<(), ChainError> {
        let Message::Medallion {
            founding,
            current,
            continuity,
        } = message
        else {
            return Err(ChainError::Unexpected);
        };
        let address = check_position(&self.network, hashes, founding, current, now)
            .map_err(ChainError::Position)?;
        check_continuity(
            continuity,
            &self.guard.continuity_key,
            &founding.public_key,
            founding.cycle,
        )
        .map_err(ChainError::Position)?;
        self.guard_address = Some(address);
        self.guard_medallion_key = Some(founding.public_key);
        Ok(())
    }

    fn advance(
        &mut self,
        customer: &mut Customer,
        route: RouteId,
        event: &Event,
        hashes: &dyn BlockHashes,
        now: u64,
    ) -> Result<Option<Chain>, ChainError> {
        match event {
            Event::Closed { reason, broken, .. } => {
                return Err(ChainError::RouteClosed {
                    reason: *reason,
                    broken: *broken,
                });
            }
            Event::Message { message, .. } => {
                if let Message::Error { code, .. } = &**message {
                    return Err(ChainError::Refused(*code));
                }
                // Commitments arrive unasked on any route and are the
                // customer's business, not the builder's.
                if matches!(&**message, Message::Commit(_)) {
                    return Ok(None);
                }
            }
            Event::Extended { .. } => {}
            _ => return Err(ChainError::Unexpected),
        }

        match &self.phase {
            Phase::Seeking(n) if n.route == route => {
                self.advance_navigation(customer, event, hashes, now)
            }
            Phase::ChainOpening if self.chain == Some(route) => {
                let Event::Extended { hops: 1, .. } = event else {
                    return Err(ChainError::Unexpected);
                };
                customer.send(route, 0, &Message::MedallionGet)?;
                self.phase = Phase::ChainMedallion;
                Ok(None)
            }
            Phase::ChainMedallion if self.chain == Some(route) => {
                let Event::Message {
                    hop: 0, message, ..
                } = event
                else {
                    return Err(ChainError::Unexpected);
                };
                let before = self.guard_medallion_key;
                self.check_guard(message, hashes, now)?;
                // The guard that the navigations went through and the one
                // the chain begins at must be one seller.
                if before != self.guard_medallion_key {
                    return Err(ChainError::WrongSeller);
                }
                self.begin_join(customer, 0)?;
                Ok(None)
            }
            Phase::Joining { hop, step } => {
                let (hop, step) = (*hop, *step);
                self.advance_join(customer, route, event, hop, step, now)
            }
            // An event on a route that is only being held, such as a
            // navigation route waiting for its turn to be joined.
            _ => Err(ChainError::Unexpected),
        }
    }

    fn advance_navigation(
        &mut self,
        customer: &mut Customer,
        event: &Event,
        hashes: &dyn BlockHashes,
        now: u64,
    ) -> Result<Option<Chain>, ChainError> {
        let Phase::Seeking(nav) = &mut self.phase else {
            return Err(ChainError::Unexpected);
        };
        let route = nav.route;
        match (nav.step, event) {
            (NavStep::Opening, Event::Extended { hops: 1, .. }) => {
                customer.send(route, 0, &Message::MedallionGet)?;
                nav.step = NavStep::Medallion;
                Ok(None)
            }
            (
                NavStep::Medallion,
                Event::Message {
                    hop: 0, message, ..
                },
            ) => {
                let before = self.guard_medallion_key;
                self.check_guard(message, hashes, now)?;
                if before.is_some() && before != self.guard_medallion_key {
                    return Err(ChainError::WrongSeller);
                }
                customer.send(route, 0, &Message::TableGet)?;
                self.navigation_step(NavStep::Table);
                Ok(None)
            }
            (NavStep::Extending, Event::Extended { hops, .. }) => {
                if *hops > NAVIGATION_HOPS_MAX {
                    return Err(ChainError::TooFar);
                }
                customer.send(route, hops - 1, &Message::TableGet)?;
                nav.step = NavStep::Table;
                Ok(None)
            }
            (NavStep::Table, Event::Message { hop, message, .. }) => {
                let Message::Table {
                    founding,
                    current,
                    table,
                    ..
                } = &**message
                else {
                    return Err(ChainError::Unexpected);
                };
                if *hop + 1 != customer.hops(route) {
                    return Err(ChainError::Unexpected);
                }
                let owner = check_table(&self.network, hashes, founding, current, table, now)
                    .map_err(ChainError::Table)?;
                match &nav.expected {
                    Some(entry) => {
                        if owner != entry.address || table.owner_key != entry.key {
                            return Err(ChainError::WrongSeller);
                        }
                    }
                    None => {
                        if Some(table.owner_key) != self.guard_medallion_key {
                            return Err(ChainError::WrongSeller);
                        }
                    }
                }
                if let Some(next) = next_hop(&owner, &table.entries, &nav.target).copied() {
                    customer.extend(
                        route,
                        Target::Address(next.address),
                        &next.key,
                        KeyType::Medallion,
                    )?;
                    nav.expected = Some(next);
                    nav.step = NavStep::Extending;
                    return Ok(None);
                }
                // Arrived. The guard cannot serve twice in one chain, and
                // neither can the relay.
                let taken = Some(owner) == self.guard_address
                    || self.found.iter().any(|f| f.seat.address == owner);
                if taken {
                    return self.try_again(customer);
                }
                nav.arrived = Some((owner, table.owner_key));
                customer.send(route, *hop, &Message::ServicesGet)?;
                nav.step = NavStep::Services;
                Ok(None)
            }
            (NavStep::Services, Event::Message { hop, message, .. }) => {
                let Message::Services(services) = &**message else {
                    return Err(ChainError::Unexpected);
                };
                let (Some((address, key)), true) = (nav.arrived, *hop + 1 == customer.hops(route))
                else {
                    return Err(ChainError::Unexpected);
                };
                let signed = services.validate().is_ok()
                    && services
                        .signing_digest::<Sha2>()
                        .is_ok_and(|d| verify(&key, &d, &services.signature));
                // The first seller found relays and the second is the
                // proxy. Both must relay, since service links are made
                // only by sellers that do.
                let wanted = if self.found.is_empty() {
                    ROLE_RELAY
                } else {
                    ROLE_RELAY | ROLE_PROXY
                };
                if !signed || services.roles & wanted != wanted {
                    return self.try_again(customer);
                }
                self.found.push(Found {
                    route,
                    seat: Seat {
                        address,
                        key,
                        services: services.clone(),
                    },
                });
                if self.found.len() < 2 {
                    self.seek(customer)?;
                } else {
                    let chain = customer.open_route(
                        self.guard.link,
                        &self.guard.continuity_key,
                        KeyType::Continuity,
                    )?;
                    self.chain = Some(chain);
                    self.phase = Phase::ChainOpening;
                }
                Ok(None)
            }
            _ => Err(ChainError::Unexpected),
        }
    }

    fn navigation_step(&mut self, step: NavStep) {
        if let Phase::Seeking(nav) = &mut self.phase {
            nav.step = step;
        }
    }

    /// Drops the navigation in progress and starts another.
    fn try_again(&mut self, customer: &mut Customer) -> Result<Option<Chain>, ChainError> {
        if let Phase::Seeking(nav) = &self.phase {
            let route = nav.route;
            self.close(customer, route);
        }
        self.phase = Phase::Finished;
        self.seek(customer)?;
        Ok(None)
    }

    /// The Medallion key of the seller at `hop` of the chain.
    fn chain_key(&self, hop: usize) -> Result<[u8; 32], ChainError> {
        match hop {
            0 => self.guard_medallion_key,
            n => self.found.get(n - 1).map(|f| f.seat.key),
        }
        .ok_or(ChainError::Unexpected)
    }

    fn begin_join(&mut self, customer: &mut Customer, hop: usize) -> Result<(), ChainError> {
        let chain = self.chain.ok_or(ChainError::Unexpected)?;
        let peer = self.chain_key(hop + 1)?;
        customer.send(
            chain,
            hop,
            &Message::OfferGet {
                handle: HANDLE,
                peer,
            },
        )?;
        self.phase = Phase::Joining {
            hop,
            step: JoinStep::Offer,
        };
        Ok(())
    }

    fn advance_join(
        &mut self,
        customer: &mut Customer,
        route: RouteId,
        event: &Event,
        hop: usize,
        step: JoinStep,
        now: u64,
    ) -> Result<Option<Chain>, ChainError> {
        let chain = self.chain.ok_or(ChainError::Unexpected)?;
        let far_route = self.found.get(hop).ok_or(ChainError::Unexpected)?.route;
        let near_key = self.chain_key(hop)?;
        let far_key = self.chain_key(hop + 1)?;
        let signed = |d: &fsp_wire::link::SignedDescription, signer: &[u8; 32], peer: &[u8; 32]| {
            d.signer == *signer
                && d.peer == *peer
                && d.expiry >= now
                && d.signing_digest::<Sha2>()
                    .is_ok_and(|digest| verify(signer, &digest, &d.signature))
        };
        match (step, event) {
            (
                JoinStep::Offer,
                Event::Message {
                    hop: from, message, ..
                },
            ) if route == chain && *from == hop => {
                let Message::Offer {
                    handle: HANDLE,
                    description,
                } = &**message
                else {
                    return Err(ChainError::Unexpected);
                };
                if !signed(description, &near_key, &far_key) {
                    return Err(ChainError::BadDescription);
                }
                let far_hop = customer.hops(far_route).saturating_sub(1);
                customer.send(
                    far_route,
                    far_hop,
                    &Message::Accept {
                        purpose: Purpose::Service,
                        description: description.clone(),
                    },
                )?;
                self.phase = Phase::Joining {
                    hop,
                    step: JoinStep::Answer,
                };
                Ok(None)
            }
            (JoinStep::Answer, Event::Message { message, .. }) if route == far_route => {
                let Message::Answer(description) = &**message else {
                    return Err(ChainError::Unexpected);
                };
                if !signed(description, &far_key, &near_key) {
                    return Err(ChainError::BadDescription);
                }
                customer.send(
                    chain,
                    hop,
                    &Message::AnswerPut {
                        handle: HANDLE,
                        description: description.clone(),
                    },
                )?;
                self.phase = Phase::Joining {
                    hop,
                    step: JoinStep::Linked,
                };
                Ok(None)
            }
            (
                JoinStep::Linked,
                Event::Message {
                    hop: from, message, ..
                },
            ) if route == chain && *from == hop => {
                let Message::Linked {
                    handle: HANDLE,
                    status,
                } = &**message
                else {
                    return Err(ChainError::Unexpected);
                };
                if *status != 0 {
                    return Err(ChainError::LinkFailed);
                }
                customer.extend(chain, Target::Link(HANDLE), &far_key, KeyType::Medallion)?;
                self.phase = Phase::Joining {
                    hop,
                    step: JoinStep::Extending,
                };
                Ok(None)
            }
            (JoinStep::Extending, Event::Extended { hops, .. })
                if route == chain && *hops == hop + 2 =>
            {
                if hop == 0 {
                    self.begin_join(customer, 1)?;
                    return Ok(None);
                }
                // The chain stands. The navigation routes have done their
                // work.
                let mut found = std::mem::take(&mut self.found);
                for f in &found {
                    self.close(customer, f.route);
                }
                let proxy = found.pop().ok_or(ChainError::Unexpected)?.seat;
                let relay = found.pop().ok_or(ChainError::Unexpected)?.seat;
                self.chain = None;
                self.phase = Phase::Finished;
                Ok(Some(Chain {
                    route: chain,
                    guard: self.guard_address.ok_or(ChainError::Unexpected)?,
                    guard_key: self.guard_medallion_key.ok_or(ChainError::Unexpected)?,
                    relay,
                    proxy,
                }))
            }
            _ => Err(ChainError::Unexpected),
        }
    }
}
