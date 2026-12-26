# Build Plan: Free Speech Server for Linux

| | |
|---|---|
| Status | Draft 0.1 |
| Date | December 24, 2026 |
| Built from | `server/linux/PRD.md` (draft 0.1), `whitepaper/whitepaper.md` version 0.3.1 |

This plan turns the server PRD into an ordered set of work packages. Requirement IDs (MED-1, PAY-5, and so on) are the PRD's. Section references (§5.9, App. G.4) are the whitepaper's. "Free Speech", `peddlerd`, `peddlerctl`, and the `fsp` crate prefix are placeholders.

## 1. How to Read This Plan

- Work is grouped into four stages: a short Stage 0 that removes the largest technical unknowns, then one stage per PRD milestone (M1 Direct, M2 Market, M3 Public).
- Each work package lists what it delivers, the requirements it satisfies, what it depends on, and how it is shown to be done.
- Sizes are rough and relative, for one experienced engineer: **S** is a few days, **M** is one to two weeks, **L** is three weeks or more. No calendar dates are given because team size is not decided. Section 9 shows what can run in parallel.
- Nothing has been built yet. Library choices in Section 3 are candidates to be confirmed in Stage 0, not findings.

## 2. Prerequisites the Server Does Not Own

The PRD lists these as dependencies. Each blocks server work at a known point, so the plan states how each is handled.

| # | Prerequisite | Blocks | Handling in this plan |
|---|---|---|---|
| P1 | Payment program on Solana (App. D), and a test token mint | Everything in M1 payments past local ticket verification | Built under its own plan, `programs/payment/BUILD_PLAN.md` (work packages P-n.n). This plan needs its interface (P-0.5) before WP 1.6, a program on a local validator (P-1.4) during Stage 1, and a devnet deployment with a test mint (P-1.7, P-1.8) before the M1 acceptance run. |
| P2 | A customer to test against | Every end-to-end test | The iPhone app will not be ready in time. Build a headless test client (WP 1.12) on the shared core. It is also the first consumer of the customer half of the core, which the iPhone app later reuses. |
| P3 | Network parameters: cycle length, regeneration interval, handover window, Equihash $(n, k)$ | M2 Medallion work | Define a **test parameter set** in Stage 0 with a small Equihash instance that solves in well under a second, so Market tests run quickly. Production parameters are set from M2 measurements (MED-8). |
| P4 | Equihash solution encoding (App. G.11) | WP 2.1 | Fix it in WP 2.1 and write it back into the whitepaper. |
| P5 | How the first Peddlers of a new Market admit one another (App. G.11) | WP 2.7 and every Market test | A decision is needed before WP 2.7. See Section 10. |
| P6 | Wide-block cipher implementation (HCTR2) | WP 1.2 | Checked in Stage 0 (WP 0.3). |
| P7 | Entry Peddlers | M2 Market tests | The test network supplies its own. Public entry sources are an M3 launch matter. |

## 3. Technical Approach

**Language and layout.** Rust, in one Cargo workspace at the project root, as decided in `ARCHITECTURE.md`. That document gives the directory structure, the shared crates, and the rules they follow. The points that shape this plan:

- Protocol logic lives in shared crates under `core/` and does no input or output. The seller's role is the crate `fsp-seller`. `peddlerd` is the shell around it that owns sockets, storage, and the async runtime. It is one portable program in `server/peddlerd/`, shared with the macOS server.
- Because the seller logic is a library, the simulator can run hundreds of sellers in one process.
- The payment program is a separate workspace under `programs/payment/` that shares the encodings in `fsp-wire`.

**Candidate libraries, to be confirmed in Stage 0.**

| Need | Candidates | What must be confirmed |
|---|---|---|
| Async runtime | tokio | None expected |
| WebRTC, data channels only | str0m, webrtc-rs, libdatachannel bindings | Supports a fixed certificate, caller-supplied ICE credentials, answering on one UDP port without signaling (App. G.2), and no media stack |
| Ed25519, X25519, key conversion | ed25519-dalek, x25519-dalek, curve25519-dalek | None expected |
| `secretbox` | RustCrypto `crypto_secretbox`, or libsodium bindings | Interoperates with the iPhone build |
| HCTR2 | an existing crate, or built from `aes` and `polyval` | Exists, passes published test vectors, speed on x86-64 and ARM |
| Equihash | zcash `equihash` crate | Has a solver as well as a verifier, at parameters we can choose |
| Solana | `solana-sdk`, `solana-client` | Dependency weight; whether a lighter client is practical |
| Durable state | an embedded transactional store (SQLite or redb) | Crash safety under the write pattern of WP 1.8 |

**Development environment.** Development machines are macOS. The daemon targets Linux, so anything touching systemd, sandboxing, or packaging is built and tested in a Linux container or virtual machine, and continuous integration runs on Linux for x86-64 and 64-bit ARM from the first commit.

**Testing approach.**

- *Test vectors.* Every encoding and every cryptographic step in App. G gets fixed vectors checked into the repository. The iPhone build runs the same vectors.
- *Fuzzing.* Every parser of peer input gets a fuzz target in the same change that adds it (SEC-3).
- *Simulator.* `fsp-sim` runs many Peddlers in one process over an in-memory link layer with controllable time and slot progress. Market behavior (joins, regeneration, adversarial peers) is tested there, where a hundred nodes and hours of simulated time cost seconds.
- *Local validator.* Payment paths run against a local Solana validator with the payment program loaded.
- *Privacy checks.* A test scans logs, metrics, and the state directory after an end-to-end run for IP addresses, host names, and creator keys (PRV-1 to PRV-3). It runs in continuous integration from M1 on.

## 4. Stage 0: Foundations and Unknowns

The purpose of this stage is to find out early whether any of the plan's assumptions is wrong. Each item ends in a short written result. If one fails, the plan changes before much has been built on it.

| WP | Deliverable | Size | Done when |
|---|---|---|---|
| 0.1 | Workspace, continuous integration on Linux x86-64 and ARM, lint and formatting rules, fuzzing harness skeleton | S | An empty daemon builds and its tests run on both architectures |
| 0.2 | WebRTC library trial: two processes connect from a contact record alone, with derived credentials and a fixed certificate, and exchange 1,024-byte messages. A request with wrong credentials gets no reply. | M | Demonstrated with one library; the choice and its limits are written down |
| 0.3 | HCTR2 trial: an implementation that passes published vectors; measured cells per second per core on both architectures | S | Throughput per core is known and compared with the 1 Gbit/s target (about 122,000 cells per second per direction per hop) |
| 0.4 | Equihash trial: solve and verify at two or three candidate parameter sets; time and memory measured; test parameter set chosen (P3) | S | Solve time and memory are tabulated; the test set solves in under a second |
| 0.5 | Local validator harness: scripts that start a validator, create a test mint, and load a program | S | One command gives a clean chain for tests |

**Exit:** the three trials have results, and Section 3's library table is replaced by decisions.

## 5. Stage 1: M1 Direct

**Goal (PRD §4, §10):** a server that accepts a direct connection from the test client, acts as a proxy, verifies and redeems tickets on devnet, and enforces the balance of trade. No Market and no Medallions.

Sessions in M1 are keyed to the server's continuity key, since that is the key a contact record carries (App. G.4). The key itself is therefore created in M1, ahead of the rest of MED-6a.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| 1.1 | `fsp-wire`: cell framing, payload layout and fragmentation, the M1 commands (DUMMY, SERVICES, TICKET, COMMIT, BEGIN, CONNECTED, DATA, END, WINDOW, PROBE, ERROR), service descriptor, contact record, ticket; vectors and fuzz targets | NET-1, SEC-3 | 0.1 | M |
| 1.2 | `fsp-proto`, `crypto` module: handshake, key derivation, key conversion, relay-cell layering with chain values, both directions; vectors | NET-1 | 0.3, 1.1 | M |
| 1.3 | `fsp-link`, direct mode: listen on one UDP port with a contact record, connect from one, silent to wrong credentials | NET-1, NET-3 (part) | 0.2 | M |
| 1.4 | `fsp-seller`, cell engine: route table, OPEN and OPENED, single-hop RELAY processing, bounded per-route queues, back-pressure, CLOSE | REL-1, REL-5 | 1.1, 1.2, 1.3 | M |
| 1.5 | `fsp-chain`: read slot, block hashes, and accounts from configured endpoints, including an operator's own node; account subscriptions; build, simulate, and submit transactions | SOL-1, SOL-6 | 0.5 | M |
| 1.6 | `fsp-proto`, `ticket` module, and the seller's ticket path in `fsp-seller`: commitments issued and stored durably; verification of terms and signature; win test; deposit view kept current by subscription, with pending-withdrawal and drawdown checks | PAY-1 to PAY-4, REL-A (part) | 1.1, 1.5, P1 | L |
| 1.7 | Redemption: durable queue ordered by time to decay; two-instruction transaction; simulate before submit; retry across restarts; receipt closing and deposit recovery; claims left by partly paid redemptions tracked and settled when the customer's fund is refilled | PAY-5, PAY-6, PAY-7, PAY-9, PAY-14, REL-A | 1.5, 1.6, P1 | L |
| 1.8 | Accounting: per-route cell counts against tickets received, credit limit, disconnect when exceeded; unpaid allowance limited to SERVICES and COMMIT | REL-4, PAY-10, SEC-4 (part) | 1.4, 1.6 | M |
| 1.9 | Proxy egress and streams: BEGIN handling, host-name form, port policy, configured resolver, refusal of non-public addresses re-checked per connection, TCP forwarding, per-stream windows; proxy role off by default with a second switch for open proxying | PRX-1, PRX-3, PRX-4, PRX-5, PRX-7 | 1.4 | M |
| 1.10 | Administration, written as a portable daemon with a platform interface (service integration, file locations, logging, key storage, system notifications) whose first implementation is Linux, so that the macOS server is a second implementation and not a rewrite: configuration file with validation; control socket; `peddlerctl init`, `check` (M1 checks), `status`, `earnings`, `drain`, `reload`, `keys`, `version`; metrics endpoint; clean shutdown; bandwidth ceiling and monthly cap | ADM-1 to ADM-4, NET-5 | 1.4, 1.7 | M |
| 1.11 | Key handling: continuity, recipient, and fee keys generated and stored with restricted permissions; payout address configured but its key never present | SEC-2 (part) | 1.10 | S |
| 1.12 | `fsp-customer` (M1 part) and `fsp-testclient`: connect from a contact record, open a session, fetch services, create and fund a deposit, issue tickets, open streams, fetch a URL | prerequisite P2 | 1.1 to 1.3, 1.5, P1 | L |
| 1.13 | Privacy test and M1 acceptance run | PRV-1 to PRV-3; PRD §10 M1 | all above | M |

**Order within the stage.** First aim for the shortest end-to-end path: WP 1.1 to 1.4 plus a stub of 1.12, giving a client and server that exchange encrypted cells over WebRTC. Then proxy streams (1.9), then payments (1.5 to 1.8), then administration.

**Exit (PRD §10):**

- The test client browses through the server for 24 hours on devnet.
- Every winning ticket is redeemed before decay start, and no fee is spent on a failed redemption.
- Amounts won fall within the expected statistical range of the tickets' expected value.
- Killing the daemon at random points during the run loses no winning ticket and no unexpired commitment.
- The privacy test finds nothing.

## 6. Stage 2: M2 Market

**Goal:** the complete Peddler role on a test Market: Medallions, signed routing, joining, regeneration by handover, multi-hop relaying with all control segments, pricing, and whitelists.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| 2.1 | `fsp-proto`, `medallion` module, and `fsp-pow`: generation by Algorithm 1; solution encoding fixed (P4); verification of founding and current Medallions, address, and expiry; continuity statements; worker pool bounded in cores and memory that does not disturb the cell path; versioned parameter file | MED-1 to MED-4, MED-8, MED-6a (statements) | 0.4 | L |
| 2.2 | Chain data for Medallions: cycle block hashes from at least two sources, retained for one regeneration interval; skipped-slot rule; halt verification on disagreement | SOL-2, SOL-3 | 1.5 | M |
| 2.3 | `fsp-sim`: in-memory links, virtual time and slots, scripted adversaries | test infrastructure | 1.4 | M |
| 2.4 | `fsp-proto`, `market` module. Routing tables: structure, signing, verification, forced-connection computation on the ring, lookup | MKT-3 (part) | 2.1 | M |
| 2.5 | Market links and link control: CONTROL cells on route 0; per-cycle MEDALLION exchange and dropping of peers that fail; TABLE, LEAVE | MED-4, MKT-3 | 2.4 | M |
| 2.6 | Serving navigation: TABLE_GET, MEDALLION_GET, EXTEND onto a Market link; multi-hop RELAY forwarding with many routes per link | MKT-4, REL-1 | 2.5 | M |
| 2.7 | Carried descriptions and service links: OFFER_GET, ACCEPT, ANSWER_PUT, LINKED; signed descriptions with expiry; EXTEND onto a service link; address discovery; `check` reports reachability | NET-1a, NET-2, NET-3, REL-2 (Initiate Connection) | 1.3, 2.6 | L |
| 2.8 | Joining: as joiner, navigate to forced connections, find the witness, assemble the three proofs, collect signatures; as forced connection and witness, verify proofs and the freshness rule before signing; first-Market procedure (P5) | MKT-1, MKT-2 | 2.6, 2.7, P5 | L |
| 2.9 | Market identification before joining: traversal and density estimate across candidate Markets | MKT-5 | 2.6 | M |
| 2.10 | The server as customer: its own deposit, tickets for its own navigation and join traffic | MKT-6 | 1.12, 2.6 | M |
| 2.11 | Regeneration by handover: expiry tracking, second position inside the handover window, two Medallions per cycle during overlap, service connections kept through expiry, successor notice on every service connection | MED-5, MED-6, MED-6a | 2.8 | L |
| 2.12 | Remaining control segments: BURN with accurate rate holding and filler; RATCHET_PUT and RATCHET cells with the ratchet key | REL-2, REL-3 | 2.6 | M |
| 2.13 | Services and pricing: whitelist matching per App. G.9 and publication; separate relay and proxy prices; price change without dropping connections; utilization report; outbound address selection | PRX-2, PRX-6, PRC-1, PRC-2, PRC-4 | 1.9 | M |
| 2.14 | Payments, second part: batched redemption; priority fees that rise toward decay; sweep to payout address; serving through a chain outage within an exposure limit | PAY-8, PAY-11, PAY-13, SOL-5 | 1.7 | M |
| 2.15 | Unpaid-work limits: per-peer and global bounds on handshakes, proofs checked, and descriptions produced before payment | MKT-7, SEC-4 | 2.8 | S |
| 2.16 | Several identities on one host, sharing the Medallion worker pool and connection limits | MED-7, NET-4 | 2.11 | M |
| 2.17 | Alerts of PRD §5.3 in status, logs, and metrics | PRD §5.3 | 2.11, 2.14 | S |
| 2.18 | Test Market of at least 100 real processes across several hosts; adversarial suite in the simulator; M2 acceptance | PRD §10 M2 | all above | L |

**Order within the stage.** WP 2.1, 2.2, and 2.3 can start together. The Market work (2.4 to 2.9, 2.11) is one dependency chain and is the critical path of the whole plan. WP 2.12, 2.13, and 2.14 do not depend on it and can proceed alongside.

**Exit (PRD §10):**

- A test Market of at least 100 Peddlers stays connected through 48 hours of continuous regeneration, with lookups resolving in about log₂ n hops.
- A Peddler presenting an invalid or stale Medallion, an expired position, a false routing table, a false join proof, or a founding Medallion that is not fresh is rejected in every trial.
- A chain built by the test client carries traffic through a regeneration of each of its hops without being rebuilt, and a returning test client recognizes its guard after several regenerations.
- Measurements the whitepaper asks for are recorded (§9.3): join time against Market size, the overlap a handover needs, compute units and fees per redemption, and income variance under the ticket parameters used. Production values for the parameters of P3 are proposed from them.

## 7. Stage 3: M3 Public

**Goal:** a server fit for strangers to run on mainnet.

| WP | Deliverable | Requirements | Size |
|---|---|---|---|
| 3.1 | More than one payment program version accepted at once; refusal of any program with a live upgrade authority | PAY-12 | M |
| 3.2 | Transaction submission directly to upcoming leaders, as an alternative to RPC | SOL-4 | M |
| 3.3 | Variable-rate burn profiles, once defined in the wire protocol | REL-3 | M |
| 3.4 | Optional automatic pricing within operator bounds | PRC-3 | M |
| 3.5 | Hardening: systemd sandboxing, no capabilities, restricted system calls; review of every peer-controlled bound; fuzzing run continuously with a corpus | SEC-1, SEC-3 | M |
| 3.6 | Performance work to the targets of PRD §7.3, on the hardware to be recommended; recommended hardware published; `check` measures a host against production parameters | PRD §7.3, REL-B | L |
| 3.7 | Packaging: signed `.deb` and `.rpm` for x86-64 and ARM, container image, reproducible builds, upgrade path that preserves keys and the redemption queue | ADM-5 | M |
| 3.8 | Operator documentation, including the guidance on proxy exposure reviewed by counsel | PRD §11 | M |
| 3.9 | Thirty-day unattended run on the test Market | PRD §7.3 | L (elapsed time) |
| 3.10 | Independent security review and resolution of findings | SEC-6 | L (elapsed time) |
| 3.11 | Mainnet parameters and program addresses shipped in the versioned parameter file | MED-8 | S |

**Exit (PRD §10):** performance targets met on recommended hardware, the thirty-day run complete, and the security review closed with no unresolved high-severity findings.

WP 3.9 and 3.10 are mostly waiting. Start both as soon as M2 exits, and do the remaining Stage 3 work while they run. Anything the review changes restarts the affected part of the soak run.

## 8. Requirement Coverage

Every PRD requirement, with the work package that delivers it.

| Area | Requirement and work package |
|---|---|
| Medallions | MED-1, 2, 3, 8 → 2.1 · MED-4 → 2.1, 2.5 · MED-5, 6 → 2.11 · MED-6a → 1.11, 2.1, 2.11 · MED-7 → 2.16 · MED-9 → not scheduled |
| Market | MKT-1, 2 → 2.8 · MKT-3 → 2.4, 2.5 · MKT-4 → 2.6 · MKT-5 → 2.9 · MKT-6 → 2.10 · MKT-7 → 2.15 |
| Transport | NET-1 → 1.1 to 1.4 · NET-1a, NET-2 → 2.7 · NET-3 → 1.3, 2.7 · NET-4 → 2.16 · NET-5 → 1.10 |
| Relay | REL-1 → 1.4, 2.6 · REL-2 → 2.7, 2.12 · REL-3 → 2.12, 3.3 · REL-4 → 1.8 · REL-5 → 1.4 |
| Proxy | PRX-1, 3, 4, 5, 7 → 1.9 · PRX-2, 6 → 2.13 |
| Payments | PAY-1 to 4 → 1.6 · PAY-5, 6, 7, 9, 14 → 1.7 · PAY-10 → 1.8 · PAY-8, 11, 13 → 2.14 · PAY-12 → 3.1 |
| Solana | SOL-1, 6 → 1.5 · SOL-2, 3 → 2.2 · SOL-5 → 2.14 · SOL-4 → 3.2 |
| Pricing | PRC-1, 2, 4 → 2.13 · PRC-3 → 3.4 |
| Administration | ADM-1 to 4 → 1.10 · ADM-5 → 3.7 |
| Privacy | PRV-1 to 3 → 1.13, checked in every stage · PRV-4 → by construction, verified in 3.5 |
| Security | SEC-1 → 3.5 · SEC-2 → 1.11, 2.11 · SEC-3 → every parser, 3.5 · SEC-4 → 1.8, 2.15 · SEC-5 → by construction · SEC-6 → 3.10 |
| Reliability | REL-A → 1.6, 1.7 · REL-B → 3.6 |

## 9. Parallel Work and Critical Path

**Critical path:** 0.2 → 1.3 → 1.4 → 2.5 → 2.6 → 2.7 → 2.8 → 2.11 → 2.18 → 3.9 and 3.10. Everything on it concerns links and the Market. A delay there delays the project. A delay elsewhere usually does not.

**What can run alongside the critical path:**

- *Payments track:* P1 (the payment program), then 1.5, 1.6, 1.7, 2.14, 3.1, 3.2. This is nearly independent of networking until WP 1.8 joins the two.
- *Medallion track:* 0.4, 2.1, 2.2. Independent of everything until WP 2.5.
- *Test tooling:* 1.12, 2.3, 2.18. The test client and simulator are needed by the other tracks at fixed points and should not be left until they are blocking.

With one engineer the tracks are interleaved in the order of Sections 5 to 7. With three, the natural split is networking and Market, payments and chain, and Medallions plus test tooling.

## 10. Decisions Needed

| Decision | Needed before | Options and a recommendation |
|---|---|---|
| Who builds the payment program | Stage 1 payments (WP 1.6) | Its plan now exists (`programs/payment/BUILD_PLAN.md`) and should start alongside Stage 0. What remains to decide is who does the work. |
| How a new Market starts (P5) | WP 2.8 | (a) A small set of founding Peddlers named in the parameter file sign one another's first tables. (b) A single first Peddler with an empty table, with the proofs of §5.5 relaxed until the Market reaches a stated size. Recommended: (a) for the test Market, with the choice for mainnet made from experience. Either belongs in the whitepaper once chosen. |
| WebRTC library | End of Stage 0 | Decided by WP 0.2. |
| Continuity key in M1 | WP 1.11 | Recommended: yes, as this plan assumes, so that M1 contact records have the same form as later ones. |
| Whether the server runs a Solana node in tests | WP 2.2 | Recommended: a local validator for automated tests and two public devnet endpoints for the test Market. |
| Production Equihash parameters and handover window | Start of Stage 3 | Set from the measurements taken at M2 exit. This also settles the cost-against-earnings question the PRD lists as its largest economic risk. |

## 11. Risks to the Plan

- **The WebRTC library cannot do direct connection as specified.** Connecting from a contact record with derived credentials is unusual. If no library supports it cleanly, the choices are to patch one or to change App. G.2. WP 0.2 exists to find this out first.
- **HCTR2 is too slow for the forwarding target.** Each hop encrypts or decrypts every cell once. If WP 0.3 shows a shortfall, the target, the cipher, or the per-core scaling design has to change before WP 1.4.
- **Join time exceeds the freshness rule.** A founding Medallion must be at most one cycle old when the join proofs are presented (§5.9). If joining a 100-node Market takes longer, the rule or the join procedure has to change. This will show first in the simulator (WP 2.8), which should model realistic link delays.
- **Market connectivity under constant regeneration.** Every routing table changes each time a neighbor regenerates, and each change needs new signatures. The volume of this traffic at scale is unknown. WP 2.3 should be able to simulate a few thousand Peddlers to show the trend before the 100-node test.
- **The wire protocol changes under the build.** App. G is version 1 and untested. Expect it to change as the first implementation finds problems. Keeping all encodings in `fsp-wire` with vectors, and treating the whitepaper as the single source, keeps such changes contained. Each change is made in the whitepaper and the code together.
- **The payment program is late.** Payments work stops at local ticket verification without it. It is the only prerequisite that can stall M1 outright.
- **The test client grows into a second product.** It must stay a tool: no tunnel, no user interface, only what the acceptance tests need. The customer logic it exercises lives in `fsp-customer`, where the iPhone app will use it.
