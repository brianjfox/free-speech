# Build Plan: Free Speech VPN for iPhone

| | |
|---|---|
| Status | Draft 0.1 |
| Date | December 24, 2026 |
| Built from | `clients/iphone/PRD.md` (draft 0.2), `ARCHITECTURE.md`, `whitepaper/whitepaper.md` version 0.3.1 |
| Related plans | `clients/macos/BUILD_PLAN.md` (work packages cited as C-n.n), `server/linux/BUILD_PLAN.md` (cited as S-n.n) |

Requirement IDs are those of the iPhone PRD. Work packages in this plan are numbered I-n.n.

## 1. How to Read This Plan

- Four stages, as in the other plans: Stage 0 for the platform's unknowns, then one stage per milestone.
- Sizes are rough and relative, for one experienced engineer: **S** is a few days, **M** is one to two weeks, **L** is three weeks or more. No calendar dates.
- **This plan assumes the macOS client is built first.** The two clients share the protocol core, the tunnel core, the wallet core, the bindings, and a Swift package. The macOS plan builds those and marks them shared. What is left for the iPhone is its extension, its screens, the memory and battery work, and the App Store. Section 10 says what moves into this plan if the order is reversed.
- Three things are harder here than on any other platform, and the plan is arranged around them: the extension's memory limit, the phone's battery and cellular data, and App Store review.

## 2. What This Plan Takes From the Other Plans

| Needed here | Comes from | Used from |
|---|---|---|
| Tunnel core: TCP termination, DNS responder, flow table, flow classification | C-1.1 | Stage 1 |
| Bindings to the Rust cores; shared Swift package | C-1.2 | Stage 1 |
| Wallet core: seed, key derivation, deposits, withdrawals, accounting | C-1.6 | Stage 1 |
| Customer logic, M1 part | S-1.12, C-1.11 | Stage 1 |
| A server to connect to | Server M1 exit | Stage 1 exit |
| Customer logic, Market part: navigation, identification, selection, chain building, guard, repair, burning | C-2.1 to C-2.6 | Stage 2 |
| TLS checks; several deposits; two-source block hashes; entry sources | C-2.7 to C-2.10 | Stage 2 |
| A test Market | S-2.18 | Stage 2 exit |
| Solana queries over the chain; bootstrapping; program versions; burn profiles | C-3.1 to C-3.4 | Stage 3 |

The iPhone places one requirement on the shared code from its first day: every bound on memory (flow table size, buffers per flow, routing tables held during navigation, queue depths) is a parameter, and the shared test harness runs with the iPhone's limits even while only the Mac client exists. The macOS plan already states this as a risk. Stage 0 here supplies the numbers.

## 3. Technical Approach

- **Layout** as in `ARCHITECTURE.md`: `clients/iphone/App/` and `clients/iphone/Extension/` in Swift, on top of `core/` and `clients/apple/`.
- **Extension:** a packet tunnel provider packaged as an app extension. It links the Rust cores as a static library and drives them from a single loop. It allocates its large buffers once at start, so that memory use is flat and predictable.
- **App:** SwiftUI. Screens are iPhone layouts over the models in the shared Swift package.
- **Testing:**
  - The shared core tests run in continuous integration with iPhone memory limits.
  - A device harness runs the extension on real phones, records peak memory, and fails if the margin of PRD §7.3 is not kept. It runs on the oldest supported device for every change to the cores.
  - Leak tests use a capture on the phone's network path, over Wi-Fi and cellular.
  - Battery and data are measured on devices with scripted idle and browsing sessions.
  - TestFlight carries builds to testers from M2.

## 4. Stage 0: Platform Unknowns

Can start at once. I-0.2 needs only early library choices from the other plans, not finished code.

| WP | Deliverable | Size | Done when |
|---|---|---|---|
| I-0.1 | Developer account with the network extension entitlement; a packet tunnel app extension that installs on a device and passes packets to a Rust function and back | S | Demonstrated on the oldest and newest supported devices |
| I-0.2 | Memory trial: the candidate WebRTC library, TCP/IP stack, cell ciphers, and Medallion verification linked into the extension and exercised with synthetic load; peak memory measured against the system's limit | M | A memory budget per component, the actual limit observed on each supported system version, and a yes or no on whether the candidates fit with the required margin |
| I-0.3 | Kill switch trial on each supported iOS version: block-outside-tunnel alone and with the local network exception; a list of system traffic that still bypasses the tunnel | M | A table by version, and accurate wording for the app's description of the kill switch |
| I-0.4 | Key trial: creator keys shared from app to extension through a keychain group, usable while the phone is locked after first unlock; behavior after a restart of the phone before first unlock | S | A written design for SEC-2 that has been run on a device |
| I-0.5 | Battery and radio baseline: an idle tunnel holding one WebRTC link over Wi-Fi and over cellular, at several keepalive intervals; energy and data per hour | M | Figures that say whether the 3% per hour target is plausible and which keepalive interval to use |
| I-0.6 | Extension lifecycle: what the system does to the extension on sleep, low memory, network loss, and on-demand start; how quickly it restarts after being killed | S | A written description used by I-1.3 |
| I-0.7 | App Store review, first reading: the current guidelines for VPN apps and for cryptocurrency wallets read with counsel; country availability; a skeleton build submitted to TestFlight review to learn what reviewers ask | M | A written list of what review will require and anything in the PRD that must change to pass |

**Exit:** each trial has a written result. I-0.2 can change the shared code's library choices for both clients. I-0.7 can change the PRD.

## 5. Stage 1: M1 Direct

**Goal:** an iPhone browses the web through one server on devnet, paying with tickets, with nothing leaving outside the tunnel and memory inside its limit.

**Waits for:** C-1.1, C-1.2, and C-1.6 from the macOS plan; S-1.12; server M1 for the exit test.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| I-1.1 | Extension hosting both cores with iPhone memory bounds; buffers allocated once; streams opened for accepted flows | TUN-1 to TUN-5, PERF-1, SEC-4 | I-0.2, C-1.1, C-1.2 | M |
| I-1.2 | Kill switch and local network setting, as designed in I-0.3 | TUN-6, TUN-9 | I-0.3, I-1.1 | S |
| I-1.3 | Resilience: Wi-Fi to cellular and back, loss of signal, sleep and wake, extension killed and restarted by the system | TUN-7 | I-0.6, I-1.1 | M |
| I-1.4 | Keys: root seed in the keychain behind device authentication; creator keys to the extension as designed in I-0.4, owner keys never; fund-moving signatures only in the app | SEC-1 to SEC-3 | I-0.4, C-1.6 | M |
| I-1.5 | App, first part: first run, wallet creation and recovery phrase, funding screen with QR code, deposit setup with the withdrawal delay explained, main screen, wallet screen, settings, configured server list | PRD §5.1, §5.2, §5.4, §5.5; MKT-7; PAY-2, PAY-3, PAY-8, PAY-12, PAY-13 (screens) | I-1.4 | L |
| I-1.6 | Dropped-flow counts by category in the advanced view | TUN-5 | I-1.1 | S |
| I-1.7 | Device harness for peak memory, run on every change to the cores | PERF-1 | I-1.1 | M |
| I-1.8 | Leak tests over Wi-Fi and cellular; privacy check of device logs and the app's containers; M1 acceptance | PRV-1 to PRV-5 | all above | M |

**Exit:**

- An iPhone browses for 24 hours through one server on devnet, part of the time with the screen locked. The server's redeemed total is within the expected statistical range of the tickets the client issued.
- Peak extension memory stays inside the limit with the margin of PRD §7.3, on the oldest supported device.
- No packet is seen outside the tunnel across connect, disconnect, Wi-Fi to cellular handover, sleep and wake, and a killed extension, apart from the system traffic listed in I-0.3.
- The privacy check finds nothing on the device.

## 6. Stage 2: M2 Market

**Goal:** chains of any length on a test Market, within the phone's memory and battery, in testers' hands through TestFlight.

**Waits for:** C-2.1 to C-2.10 from the macOS plan; S-2.18 for the exit test.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| I-2.1 | Market features inside the memory limit: navigation with bounded routing-table storage, Medallion verification, several routes at once during chain building, two proxies when whitelists require | MKT-1 to MKT-6, CHN-1 to CHN-4b, CHN-6, PERF-1 | C-2.1 to C-2.4, I-1.7 | L |
| I-2.2 | Repair, probing, and rotation scheduled so that they do not wake the radio more than necessary | CHN-7, CHN-7a, CHN-8 | C-2.5, I-0.5 | M |
| I-2.3 | Burning on the phone: off on cellular by default, hourly data cost shown before it is enabled, padding counted separately | CHN-5, PERF-3 | C-2.6 | S |
| I-2.4 | App, second part: privacy modes with relative cost, chain view, burn settings, price limit, notices for connections blocked by TLS checks with per-host override | PRD §5.2, §5.3, §5.5; TLS-3 | C-2.7, I-1.5 | M |
| I-2.5 | Connect on demand | TUN-8 | I-1.3 | S |
| I-2.6 | Entry sources: built-in set, paste, QR code; cached entry points and guard | BOOT-1, BOOT-2, BOOT-4 | C-2.10, C-2.4 | S |
| I-2.7 | Several deposits in use, with screens that keep this understandable | PAY-9 | C-2.8 | S |
| I-2.8 | Battery and data work to the targets of PRD §7.3, measured on devices over Wi-Fi and cellular | PRD §7.3 | I-2.1 to I-2.3 | M |
| I-2.9 | TestFlight release: beta review, tester instructions, a way for testers to send diagnostics by their own action | PRV-4 | I-0.7 | S |
| I-2.10 | Leak tests with multi-seller chains; adversarial and selection tests rerun on devices; M2 acceptance | PRD §11 | all above, S-2.18 | M |

**Exit:**

- The Market tests of the macOS plan's Stage 2 exit pass on an iPhone: real Market chosen over a counterfeit, selection rate matching the attacker's share, chain kept through regeneration, guard recognized after absence, corrupted route located and repaired.
- Peak extension memory stays inside the limit with margin through all of them.
- No packet outside the tunnel, including during repair.
- Battery and data per hour are measured for each privacy mode over Wi-Fi and cellular and recorded, whether or not the targets are met.
- A build is in testers' hands through TestFlight.

## 7. Stage 3: M3 Public

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| I-3.1 | Solana queries through the chain, inside the memory limit | SOL-3, SOL-4 | C-3.1 | S |
| I-3.2 | Bootstrapping on the phone: proof-of-work sized and scheduled for a phone, challenge and reply carried through the share sheet, paste, or QR code | BOOT-3 | C-3.2 | M |
| I-3.3 | More than one payment program version; variable burn profiles | PAY-10, CHN-5 | C-3.3, C-3.4 | S |
| I-3.4 | User testing of the wallet's explanations: probabilistic spending, the penalty escrow, the withdrawal delay; revisions from what is learned | PRD §5.4, §12 | I-1.5 | M |
| I-3.5 | Accessibility: VoiceOver, Dynamic Type, nothing conveyed by color alone. Localization. | PRD §7.4 | I-2.4 | M |
| I-3.6 | Performance to the targets of PRD §7.3 on the oldest supported device | PRD §7.3 | I-2.8 | M |
| I-3.7 | Security review of what is specific to the iPhone: extension key handling, the app, the keychain group | SEC-5 | I-2.10 | M (elapsed time) |
| I-3.8 | App Store submission: privacy disclosures, export compliance, review notes that explain the wallet and the tunnel, country availability decided with counsel, an accurate description of the kill switch | PRD §10 | I-0.7 | M |
| I-3.9 | Response to review: time held for at least one rejection and resubmission | PRD §10 | I-3.8 | M (elapsed time) |

**Exit:** targets met on the oldest supported device, review closed with no unresolved high-severity findings, and the app approved for sale in the countries chosen.

## 8. Requirement Coverage

| Area | Requirement and work package |
|---|---|
| Tunnel | TUN-1 to 5 → C-1.1, I-1.1, I-1.6 · TUN-6, 9 → I-0.3, I-1.2 · TUN-7 → I-1.3 · TUN-8 → I-2.5 |
| Market | MKT-1 to 6 → C-2.1, I-2.1 · MKT-7 → I-1.5 |
| Chains | CHN-1, 2, 6 → C-2.2, I-2.1 · CHN-3 → C-2.3, I-2.1 · CHN-4, 4a, 4b → C-2.4, I-2.1 · CHN-5 → C-2.6, I-2.3, I-3.3 · CHN-7, 7a, 8 → C-2.5, I-2.2 · CHN-9 → C-1.11 |
| TLS checks | TLS-1, 2 → C-2.7 · TLS-3 → C-2.7, I-2.4 |
| Payments | PAY-1 to 8, 11 to 13 → C-1.6, with screens in I-1.5 · PAY-4 (ratchet) → C-2.3 · PAY-9 → C-2.8, I-2.7 · PAY-10 → C-3.3, I-3.3 |
| Solana | SOL-1 → S-1.5 by way of C-1.6 · SOL-2 → C-2.9 · SOL-3, 4 → C-3.1, I-3.1 |
| Bootstrapping | BOOT-1, 2, 4 → C-2.10, I-2.6 · BOOT-3 → C-3.2, I-3.2 |
| Privacy | PRV-1 to 5 → I-1.8, rechecked at each stage exit · PRV-4 → I-2.9 |
| Security | SEC-1 to 3 → I-0.4, I-1.4 · SEC-4 → C-1.1, I-1.1 · SEC-5 → S-3.10, C-3.11, I-3.7 |
| Performance | PERF-1 → I-0.2, I-1.1, I-1.7, I-2.1 · PERF-2 → by construction in the shared core · PERF-3 → I-2.3 · PRD §7.3 → I-2.8, I-3.6 |

## 9. Parallel Work and Critical Path

**Critical path:** I-0.2 → C-1.1 and C-1.2 → I-1.1 → server M1 → C-2.1 to C-2.3 → I-2.1 → S-2.18 → I-2.10 → I-3.8 → I-3.9. Through Stage 2 the pace is set by the macOS and server plans. In Stage 3 it is set by App Store review, which this project does not control.

**Independent of the other plans:** all of Stage 0, and the app's screens (I-1.5, I-2.4) built against a stub of the shared models.

**Worth doing early even if this client is built second:**

- I-0.2, because its result constrains library choices that the macOS and server plans make in their own Stage 0. Choosing a WebRTC library or a TCP/IP stack that cannot fit in the iPhone extension would mean replacing it later in three products.
- I-0.7, because a review objection to the product's basic shape is better learned before the app is built than after.

## 10. Decisions Needed

| Decision | Needed before | Options and a recommendation |
|---|---|---|
| Which client is built first | Start of Stage 1 | This plan assumes the Mac. If the iPhone goes first, work packages C-1.1, C-1.2, C-1.6, C-1.11, C-2.1 to C-2.10, and C-3.1 to C-3.4 move into this plan, which makes it considerably larger, and the macOS plan shrinks by the same amount. Recommended: the Mac first, with I-0.2 and I-0.7 done at the start regardless. |
| Response to protocol coverage | Before TestFlight (I-2.9) | Testers will find that calls, games, and anything not using TLS over TCP stop working. Accept and explain, extend the protocol, or offer a mode that tunnels only some traffic. A product and whitepaper decision. |
| How users acquire SPEECH and SOL | I-0.7, and again before I-3.8 | The first releases assume the user already holds both. What the app may do to help depends on what review allows. Needs counsel. |
| Countries of availability | I-3.8 | Decided with counsel. It determines how much of the Stage 3 bootstrapping work reaches the users it is meant for on this platform. |
| Minimum iOS version | I-0.3 | Recommended: the lowest version on which the kill switch design works and the memory limit leaves the required margin. |
| Default privacy mode on cellular | I-2.8 | The PRD's default is Private. If measurements show its battery or data cost on cellular is too high, the default on cellular may need to be Fast, with the reason shown. |

## 11. Risks to the Plan

- **The shared code does not fit in the extension.** This is the one risk that can force changes in other products. I-0.2 tests it before those products commit to libraries, and I-1.7 keeps testing it on every change afterward.
- **App Store rejection.** A non-custodial token wallet inside a VPN app is an unusual combination, and review outcomes are not predictable. I-0.7 reduces the surprise and I-3.9 holds time for it. A rejection on principle would leave this product with TestFlight and nothing else, and no plan here can prevent that.
- **Battery cost is higher than users accept.** A link that must be kept alive, periodic probing, and Medallion checks all work against the phone's power saving. If the targets cannot be met, the choices are longer intervals with weaker detection of misbehaving sellers, or an honest statement of the cost.
- **The system changes extension behavior in a new release.** Memory limits and kill switch behavior have changed between iOS versions before. A new version during the project means repeating I-0.2 and I-0.3 on it.
- **The macOS client is late or is not built first.** Then this plan absorbs the shared work, as Section 10 describes, and its size and critical path change.
- **Reviewers and testers cannot fund a wallet.** App Store reviewers and TestFlight testers need tokens to see the app do anything. A devnet build with a way to obtain test tokens is needed for both, and it must not look to a reviewer like a hidden purchase mechanism.
