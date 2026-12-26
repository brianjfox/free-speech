# Build Plan: Free Speech VPN for macOS

| | |
|---|---|
| Status | Draft 0.1 |
| Date | December 24, 2026 |
| Built from | `clients/macos/PRD.md` (draft 0.1), `whitepaper/whitepaper.md` version 0.3.1 |
| Related plan | `server/linux/BUILD_PLAN.md` (referred to below as the server plan) |

Requirement IDs are the macOS PRD's. Work packages in the server plan are cited as S-1.2, S-2.6, and so on. Work packages in this plan are numbered C-n.n. Names such as `fsp-tunnel` and `speech` are placeholders.

## 1. How to Read This Plan

- Four stages, as in the server plan: Stage 0 for the platform's unknowns, then one stage per milestone.
- Sizes are rough and relative, for one experienced engineer: **S** is a few days, **M** is one to two weeks, **L** is three weeks or more. No calendar dates are given.
- This client cannot get ahead of the server. Each stage states which server work it waits for.
- Much of what this plan builds is shared with the iPhone client. Those packages are marked **shared**. Whichever client is built first pays for them, and the second client's plan shrinks accordingly. Because development machines are Macs and the Mac has no store review or memory limit to contend with, building the Mac client first is the easier order.

## 2. What This Plan Takes From the Server Plan

| Needed here | Comes from | Used from |
|---|---|---|
| Wire encodings, handshake, relay-cell layers | S-1.1, S-1.2 | Stage 1 |
| Links: direct connection from a contact record | S-1.3 | Stage 1 |
| Solana client | S-1.5 | Stage 1 |
| Ticket format and customer-side issuance; deposit creation | S-1.6 (format), S-1.12 | Stage 1 |
| `fsp-customer`, M1 part: connect, session, services, tickets, streams | S-1.12 | Stage 1 |
| A server to connect to | Server M1 exit | Stage 1 exit |
| Medallion and routing-table verification, Market size estimate | S-2.1, S-2.4, S-2.9 | Stage 2 |
| Navigation and paying for it, as a customer | S-2.10 | Stage 2 |
| A test Market | S-2.18 | Stage 2 exit |
| The network simulator | S-2.3 | Stage 2 |

The server plan's test client exercises `fsp-customer` only as far as the server's acceptance tests need. The complete customer logic is built here (C-2.1 to C-2.6) and is shared with the iPhone client.

## 3. Technical Approach

**Layout.** As decided in `ARCHITECTURE.md`. The parts this plan builds or completes:

- `core/fsp-customer`: customer logic, begun in the server plan and completed here. Shared.
- `core/fsp-tunnel`: user-space TCP/IP, DNS responder, flow table, TLS checks. Shared.
- `core/fsp-ffi`: the interface the Apple apps call. Shared.
- `clients/apple/`: Swift package for the wallet, the settings model, and the core bindings. Shared.
- `clients/macos/`: `App/`, `Extension/`, `CLI/`, `Packaging/`.

**Candidate components, to be confirmed in Stage 0.**

| Need | Candidates | What must be confirmed |
|---|---|---|
| User-space TCP/IP stack | smoltcp, lwIP | Throughput toward the 200 Mbit/s target; behavior with thousands of short flows; memory per flow (matters for the iPhone) |
| Rust-to-Swift bindings | UniFFI, a hand-written C interface | Works inside a system extension; cost per packet across the boundary |
| TLS inspection | a TLS message parser plus a certificate validation library | Parses greetings and, for TLS 1.2, certificate chains from a byte stream it does not terminate |
| Updates | Sparkle, or a small purpose-built checker | Can fetch through a local proxy port supplied by the tunnel; verifies signatures made with an offline key |

**Testing approach.**

- The tunnel core is tested without macOS: packets in, streams out, against recorded traces and a scripted peer. This is where most tunnel bugs can be found cheaply, and the tests serve the iPhone client unchanged.
- Leak tests run on real Macs with packet capture on the physical interface, across connect, disconnect, repair, sleep, wake, interface change, and a killed extension.
- A matrix of supported macOS releases on Apple silicon and Intel, since extension approval and kill switch behavior vary by release.
- The privacy check from the server plan is extended to the Mac: after an end-to-end run, the system log, the app's container, and the extension's storage are scanned for host names and addresses.

## 4. Stage 0: Platform Unknowns

Can start at once. None of these needs the protocol core.

| WP | Deliverable | Size | Done when |
|---|---|---|---|
| C-0.1 | Developer ID signing, notarization, and the network extension entitlement for system extensions, exercised end to end with an empty extension | S | A notarized build installs and loads its extension on a clean Mac |
| C-0.2 | Packet tunnel skeleton: claims the default route, passes packets to a Rust function and back, survives sleep and interface change | M | A build that tunnels to a plain test endpoint; packet rate across the Swift-to-Rust boundary measured |
| C-0.3 | Kill switch trial on each supported macOS release: block-outside-tunnel, the local network exception, and captive portal sign-in, alone and combined | M | A table of what works on which release, and the design for TUN-6, TUN-9, and MAC-1 chosen from it |
| C-0.4 | Extension key trial: hand keys from app to extension; keep them across extension restart and across reboot before login | M | A written design for SEC-2 that has been run on a real system |
| C-0.5 | TCP/IP stack trial: both candidates under a throughput test and a many-flows test | M | Stack chosen, with numbers |
| C-0.6 | Transparent proxy trial: does the system supply host names and the originating application for connections; can unsupported connections be refused; what happens to traffic when the extension is not running | M | A recommendation on MAC-12: build it, defer it, or drop it |
| C-0.7 | Extension approval walkthrough on each supported release, with screenshots | S | Material for the first-run guidance (PRD §5.1) |

**Exit:** each trial has a written result. C-0.3, C-0.4, and C-0.6 can each change the PRD, and it is revised before Stage 1 if they do.

## 5. Stage 1: M1 Direct

**Goal:** the Mac browses the web through one server on devnet, paying with tickets, with nothing leaving outside the tunnel.

**Waits for:** S-1.1 to S-1.3 for the first end-to-end connection; S-1.5, S-1.6, and S-1.12 for payments; server M1 for the exit test.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| C-1.1 | `fsp-tunnel`, part one: TCP termination, flow table with bounds, synthetic DNS and name table, server-name extraction from TLS greetings, classification and dropping of unsupported flows with reasons; test harness. **Shared.** | TUN-2 to TUN-5 | C-0.5 | L |
| C-1.2 | `fsp-ffi` and the Swift bindings for both cores. **Shared.** | — | C-0.2 | M |
| C-1.3 | Extension: packet tunnel provider hosting both cores; streams opened on the protocol core for each accepted flow; flow control joined to stream windows (App. G.8) | TUN-1, TUN-2 | C-1.1, C-1.2, S-1.12 | M |
| C-1.4 | Kill switch, local network setting, captive portal handling, as designed in C-0.3 | TUN-6, TUN-9, MAC-1 | C-0.3, C-1.3 | M |
| C-1.5 | Resilience: sleep and wake, network and interface change, extension restart; link re-established and chain resumed or rebuilt | TUN-7 | C-1.3 | M |
| C-1.6 | Wallet, core side: root seed, hierarchical derivation with a creator key and an owner key per deposit, claims after a slash and their settlement, deposit creation and funding, withdrawal request and completion, transfers, expected-value accounting, low-balance stop. **Shared.** | PAY-1 to PAY-8, PAY-11 to PAY-13 | S-1.5, S-1.12 | L |
| C-1.7 | Wallet, Mac side: keychain storage with authentication, one wallet per user account, key handoff to the extension as designed in C-0.4, fund-moving signatures only in the app | SEC-1 to SEC-3, MAC-4 | C-0.4, C-1.6 | M |
| C-1.8 | App: first run, extension install and approval guidance, funding and deposit screens, wallet section, settings, configured server list | PRD §5.1, §5.3, §5.7; MKT-7; MAC-11 | C-1.7 | L |
| C-1.9 | Menu bar item with state, connect control, balance, and session figures | MAC-7 | C-1.8 | S |
| C-1.10 | Traffic report: in-memory record of flows not carried, by reason and application | MAC-6 | C-1.1, C-1.3 | S |
| C-1.11 | Client side of the balance of trade: bounded prepayment, stop paying a seller that stops delivering | CHN-9 | S-1.12 | S |
| C-1.12 | Leak tests, privacy check, and M1 acceptance | PRV-1 to PRV-5 | all above | M |

**Order within the stage.** C-1.1 and C-1.6 are the two large packages and are independent, so start both. C-1.1 can be built and tested before any server exists.

**Exit:**

- A Mac browses for 24 hours through one server on devnet. The server's redeemed total is within the expected statistical range of the value of tickets the client issued.
- No packet is seen outside the tunnel in capture, across connect, disconnect, sleep and wake, interface change, and a killed extension, with the local network setting both on and off.
- Captive portal sign-in works with the kill switch on.
- The privacy check finds nothing in the system log or on disk.

## 6. Stage 2: M2 Market

**Goal:** chains of any length on a test Market, selected, paid for, kept, and repaired as the whitepaper specifies.

**Waits for:** S-2.1, S-2.4, S-2.6, S-2.7, S-2.9, and S-2.10 as each customer feature needs its server side; S-2.18 for the exit test. C-2.1 to C-2.6 can be developed against the simulator (S-2.3) before a test Market exists.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| C-2.1 | Customer Market logic: Medallion and table verification during navigation, lookup of random addresses, Market identification across candidate entry points, reading of services. **Shared.** | MKT-1 to MKT-6 | S-2.1, S-2.4, S-2.9, S-2.10 | M |
| C-2.2 | Selection: random subset, enumeration of affordable chains, uniform choice; no repeated seller or shared prefix; whitelist-aware proxy choice and second proxy. **Shared.** | CHN-1, CHN-2, CHN-6 | C-2.1 | M |
| C-2.3 | Chain building: carried descriptions between adjacent sellers, sessions over service links, ratchet and direct payment per seller. **Shared.** | CHN-3, PAY-4 | S-2.7, S-2.12, C-2.2 | L |
| C-2.4 | Guard: choice among directly reachable Peddlers, stored contact record and continuity key, recognition after regeneration, unannounced Medallion checks, replacement rule. **Shared.** | CHN-4, 4a, 4b; BOOT-4 | S-2.11, C-2.3 | M |
| C-2.5 | Repair and rotation: probing, locating a break, replacing both sides, pair exclusion, guard break count, scheduled rotation. **Shared.** | CHN-7, CHN-7a, CHN-8 | C-2.3 | M |
| C-2.6 | Burning: BURN to the second seller, constant-rate dummy cells upstream, padding counted separately. **Shared.** | CHN-5 | S-2.12, C-2.3 | S |
| C-2.7 | `fsp-tunnel`, part two: TLS checks on handshakes in transit, with per-host override. **Shared.** | TLS-1 to TLS-3 | C-1.1 | M |
| C-2.8 | Several deposits in use at once, assigned to few sellers each and retired after limited use. **Shared.** | PAY-9 | C-1.6 | M |
| C-2.9 | Two-source block hashes for Medallion verification. **Shared** (uses S-2.2). | SOL-2 | S-2.2 | S |
| C-2.10 | Entry sources: built-in set, import from text, file, clipboard, and QR code; cache between sessions. **Shared** except the import surfaces. | BOOT-1, BOOT-2, BOOT-4 | C-2.1 | S |
| C-2.11 | App, second part: privacy modes with cost shown, status section with the chain, burn settings tied to power and network cost, price limit, TLS-block notices | PRD §5.3, §5.5, §5.7 | C-2.3, C-2.6 | M |
| C-2.12 | Command-line tool and the local channel it uses, restricted to the same user and publisher-signed binaries | MAC-8 | C-1.8 | M |
| C-2.13 | Start at login, reconnect at login, connect on demand | MAC-9, TUN-8 | C-0.4, C-1.5 | S |
| C-2.14 | Coexistence with other VPNs and filters; behavior with several user accounts | MAC-2, MAC-3 | C-1.4 | M |
| C-2.15 | Adversarial tests in the simulator; performance measurement; M2 acceptance; notarized build for testers | PRD §7.3 | all above | L |

**Order within the stage.** C-2.1, C-2.2, C-2.3 form a chain and are the critical path. C-2.7, C-2.8, C-2.12, C-2.13, and C-2.14 depend only on Stage 1 and can proceed while the Market work waits on the server.

**Exit:**

- In an adversarial test where the attacker supplies most entry points, the client picks the real Market in every trial.
- In a simulated Market, attacker-controlled sellers are selected at a rate matching the attacker's share within sampling error, for each of several attacker pricing strategies from App. A.3.
- A chain survives the regeneration of each of its sellers without being rebuilt, and the guard is recognized after the client has been offline through several regenerations.
- A seller that corrupts a cell is located by probing and both sides of the break are replaced.
- The leak tests of Stage 1 pass with multi-seller chains, including during repair.
- The performance figures of PRD §7.3 are measured and recorded, whether or not they are met.

## 7. Stage 3: M3 Public

| WP | Deliverable | Requirements | Size |
|---|---|---|---|
| C-3.1 | Solana queries through the chain; agreement among independent paths for the user's own deposit state. **Shared.** Needs the wire protocol extended (App. G.11). | SOL-3, SOL-4 | L |
| C-3.2 | Proof-of-work bootstrapping over several channels, computed in the background. **Shared** except the progress display. Needs the bootstrapping service and its messages. | BOOT-3, MAC-5 | M |
| C-3.3 | More than one payment program version; refusal of upgradeable programs. **Shared.** | PAY-10, PAY-11 | S |
| C-3.4 | Variable-rate burn profiles, once defined. **Shared.** | CHN-5 | M |
| C-3.5 | Updates: signed packages, offline signing key, check through the chain, opt-out | MAC-10 | M |
| C-3.6 | Selected-applications mode, only if C-0.6 recommended building it | MAC-12 | L |
| C-3.7 | Hardening: sandbox and hardened runtime review, entitlement review, fuzzing of the tunnel core with a standing corpus, local channel review | SEC-4, SEC-5 | M |
| C-3.8 | Performance work to the targets of PRD §7.3 on the oldest supported hardware | PRD §7.3 | M |
| C-3.9 | Accessibility pass; localization | PRD §7.4 | M |
| C-3.10 | Download site, mirrors, release signing procedure, removal that leaves nothing behind | MAC-11, PRD §10 | M |
| C-3.11 | Independent security review of the tunnel, extension key handling, and local channel; resolution of findings | SEC-6 | L (elapsed time) |
| C-3.12 | Test on every supported macOS release and both architectures; installation guidance rechecked | PRD §11 | M |

**Exit:** targets met on the oldest supported hardware, security review closed with no unresolved high-severity findings, and a notarized public build with a working signed update.

## 8. Requirement Coverage

| Area | Requirement and work package |
|---|---|
| Tunnel | TUN-1 → C-1.3 · TUN-2 to 5 → C-1.1, C-1.3 · TUN-6, 9 → C-1.4 · TUN-7 → C-1.5 · TUN-8 → C-2.13 |
| Market | MKT-1 to 6 → C-2.1 · MKT-7 → C-1.8 |
| Chains | CHN-1, 2, 6 → C-2.2 · CHN-3 → C-2.3 · CHN-4, 4a, 4b → C-2.4 · CHN-5 → C-2.6, C-3.4 · CHN-7, 7a, 8 → C-2.5 · CHN-9 → C-1.11 |
| TLS checks | TLS-1 to 3 → C-2.7 |
| Payments | PAY-1 to 8, 12, 13 → C-1.6 · PAY-4 (ratchet) → C-2.3 · PAY-9 → C-2.8 · PAY-10 → C-3.3 · PAY-11 → C-1.6, C-3.3 |
| Solana | SOL-1 → S-1.5 by way of C-1.6 · SOL-2 → C-2.9 · SOL-3, 4 → C-3.1 |
| Bootstrapping | BOOT-1, 2, 4 → C-2.10, C-2.4 · BOOT-3 → C-3.2 |
| Mac-specific | MAC-1 → C-1.4 · MAC-2, 3 → C-2.14 · MAC-4 → C-1.7 · MAC-5 → C-3.2 · MAC-6 → C-1.10 · MAC-7 → C-1.9 · MAC-8 → C-2.12 · MAC-9 → C-2.13 · MAC-10 → C-3.5 · MAC-11 → C-1.8, C-3.10 · MAC-12 → C-0.6, C-3.6 |
| Privacy | PRV-1 to 5 → C-1.12, rechecked at each stage exit |
| Security | SEC-1 to 3 → C-0.4, C-1.7 · SEC-4 → C-1.1, C-3.7 · SEC-5 → C-0.1, C-3.7 · SEC-6 → C-3.11 |

## 9. Parallel Work and Critical Path

**Critical path:** S-1.1 to S-1.3 → C-1.3 → server M1 → S-2.6, S-2.7 → C-2.3 → S-2.18 → C-2.15 → C-3.11. From Stage 2 on, the client is paced by the server's Market work. Client effort spent ahead of that goes to the simulator-based packages and to the parts that do not need a Market.

**Tracks that can run side by side:**

- *Tunnel:* C-0.2, C-0.5, C-1.1, C-1.3 to C-1.5, C-2.7. Independent of the protocol until C-1.3.
- *Wallet:* C-0.4, C-1.6, C-1.7, C-2.8. Needs only the Solana client and the payment program.
- *Customer logic:* C-2.1 to C-2.6, against the simulator first.
- *Application:* C-0.1, C-0.7, C-1.8 to C-1.10, C-2.11 to C-2.14, C-3.5.

With two engineers, the natural split is one on the Rust cores (tunnel, wallet core, customer logic) and one on the Mac application and extension.

## 10. Decisions Needed

| Decision | Needed before | Options and a recommendation |
|---|---|---|
| Which client is built first | Start of Stage 1 | The shared packages (roughly half of this plan by size) are paid for once. Recommended: the Mac first, for the reasons in Section 1. The iPhone plan then consists of its extension, its memory work, its application, and store review. |
| Selected-applications mode | End of Stage 0 | Decided by C-0.6. If it works and can fail closed, it also answers much of the protocol coverage problem for Mac users, and may deserve to move from M3 to M2. |
| Response to protocol coverage | Before M2 testing with outside testers | Extend the protocol with general TCP and UDP exits, rely on selected-applications mode, or allow per-application bypass. This is a product and whitepaper decision more than a client one. Testers will raise it at once. |
| Minimum macOS release | C-0.3 | Recommended: the lowest release on which the kill switch design of C-0.3 works without exceptions. |
| Several users on one Mac | C-2.14 | The PRD proposes that the tunnel stays up through user switching and carries all users' traffic. Confirm or change. |
| Update mechanism | C-3.5 | An existing framework or a small purpose-built one. Recommended: decide after checking whether the existing one can be made to fetch only through the tunnel. |

## 11. Risks to the Plan

- **The kill switch cannot be made to hold on some supported release.** C-0.3 finds this out first. The fallback is a higher minimum release.
- **Keys cannot be kept safely for reconnection before login.** If C-0.4 finds no acceptable design, reconnect-at-login is limited to after the user has opened the app, and MAC-9 is narrowed.
- **The TCP/IP stack is the performance limit.** A user-space stack between the system and the protocol core handles every byte twice. If neither candidate reaches the target in C-0.5, the target is lowered or the transparent proxy design, which needs no stack, becomes the main one on the Mac.
- **Shared code pulled in two directions.** The iPhone's memory limit and the Mac's throughput target make different demands on the tunnel core. Bounds on flow tables and buffers are parameters from the start, and the iPhone's limits are tested in the shared harness even while only the Mac client exists.
- **The server's Market work is late.** The client's Stage 2 exit cannot happen without a test Market. The simulator keeps client work moving, but it is not a substitute for the exit test.
- **The wire protocol changes.** As in the server plan: encodings live in one crate, changes are made in the whitepaper and the code together, and both clients pick them up from the shared core.
- **macOS changes extension approval or behavior in a new release.** A new release during the project means repeating C-0.3 and C-0.7 on it.
