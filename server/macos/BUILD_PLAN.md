# Build Plan: Free Speech Server for macOS

| | |
|---|---|
| Status | Draft 0.1 |
| Date | December 24, 2026 |
| Built from | `server/macos/PRD.md` (draft 0.1), `ARCHITECTURE.md` |
| Related plans | `server/linux/BUILD_PLAN.md` (work packages cited as S-n.n), `clients/macos/BUILD_PLAN.md` (cited as C-n.n) |

Requirement IDs are those of the macOS server PRD. Work packages in this plan are numbered M-n.n.

## 1. How to Read This Plan

- This is a port and an extension, not a second server. The seller's behavior is shared code delivered by the Linux plan. This plan covers what makes that code a Mac service, the conditions a home Mac imposes, and the application.
- Four stages, as in the other plans. Sizes are rough and relative, for one experienced engineer: **S** is a few days, **M** is one to two weeks, **L** is three weeks or more. No calendar dates.
- The plan is much smaller than the Linux plan. Its Stage 1 is small enough to be done by whoever is building the Linux server, as they go.

## 2. What This Plan Takes From the Other Plans

| Needed here | Comes from |
|---|---|
| All seller behavior: Medallions, Market, relaying, proxying, payments, Solana access, pricing | S-1.1 to S-1.9, S-2.1 to S-2.16, S-3.1 to S-3.4 |
| Daemon, control program, configuration, metrics, control socket | S-1.10, S-1.11 |
| Test client, simulator, test Market | S-1.12, S-2.3, S-2.18 |
| Developer ID signing and notarization set up | C-0.1 |
| Update mechanism | C-3.5 |
| Download site and release signing procedure | C-3.10 |

**One requirement placed on the Linux plan.** `peddlerd` and `peddlerctl` must be written as portable programs with a platform layer from the start: service integration, file locations, logging sink, key storage, and system notifications behind one interface, with Linux as its first implementation. `ARCHITECTURE.md` now places them in `server/peddlerd/` and `server/peddlerctl/` for this reason. Doing this in S-1.10 costs little. Doing it afterward means rewriting the daemon's outer layer.

Development machines are Macs, so the daemon will be built and run on macOS daily from the first week of the Linux plan, whether or not this plan has started. Stage 1 here mostly makes that arrangement deliberate and tested.

## 3. Technical Approach

- **Daemon:** Rust, the same crate as on Linux, with a `macos` platform module. System interfaces that have no Rust binding (power assertions, sleep and wake notices, thermal state, network change, unified logging) are reached through small bindings to the system's C interfaces, kept inside that module.
- **Application:** Swift and SwiftUI, in `server/macos/App/`. It speaks to the daemon over the control socket. The control protocol is plain structured text so that Swift can use it without linking any Rust.
- **Packaging:** an installer package and a Homebrew formula for M2; the application bundle, which registers the service itself, for M3.
- **Testing:** the Linux plan's automated tests run on macOS in continuous integration from M1. Sleep, wake, power, heat, and network-change behavior need real hardware: a small set of Mac minis, one of them behind an ordinary home router, with sleep and network events driven by script.

## 4. Stage 0: Platform Unknowns

Can start at once. None needs the protocol code.

| WP | Deliverable | Size | Done when |
|---|---|---|---|
| M-0.1 | A signed, notarized launchd service under a dedicated account, installed by a package, started at boot with no user logged in, sending and receiving UDP | S | Demonstrated on a clean Mac; the system firewall's behavior toward it recorded |
| M-0.2 | Sleep trial: hold an idle-sleep assertion from the service; measure the notice given before forced sleep in each case (lid, menu, low battery); observe what a sleeping Mac does to open UDP flows and timers | M | A table of notice times, and a judgment on whether MACS-7 is achievable |
| M-0.3 | Medallion and cipher measurements on Apple silicon and on one Intel Mac: solve time, memory, power drawn, heat and fan behavior over an hour, at the candidate parameters from S-0.4; forwarding rate from S-0.3 | M | Power and timing figures per model; a decision on whether Intel is supported |
| M-0.4 | Confinement trial: can the service run under the system sandbox with the network access it needs | S | Yes with a working configuration, or no with the reason |
| M-0.5 | Key storage trial: can a system service, before any login, use a hardware-bound key to decrypt its hot keys | M | A written design for SEC-2 that has been run, or the fallback confirmed |
| M-0.6 | Port mapping trial: request and renew a UDP mapping on several common home routers; check reachability from outside | S | Which protocols work on which routers; how often mappings are lost |

**Exit:** each trial has a written result. M-0.2 and M-0.3 can change the PRD. M-0.3 also feeds the choice of production Medallion parameters in the Linux plan, since it gives the cost of holding a position at home electricity prices.

## 5. Stage 1: M1 Direct

**Goal:** the Linux M1 server, running as a Mac service.

**Waits for:** S-1.10 for the daemon's outer layer; server M1 for the exit test.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| M-1.1 | Platform layer interface agreed with the Linux plan, and its macOS implementation for service start and stop, file locations, and signals | MACS-1, MACS-2, ADM-4 | S-1.10 | S |
| M-1.2 | Logging to the system log with peer-derived values private; state directory excluded from backup; crash reports checked for peer data | MACS-3, PRV-1 to PRV-3 | M-1.1 | S |
| M-1.3 | Key storage as designed in M-0.5, behind the same interface the Linux daemon uses | SEC-2 | M-0.5, S-1.11 | M |
| M-1.4 | `peddlerctl check` additions: sleep settings, power source, firewall admission | PRD §5.1 | M-1.1 | S |
| M-1.5 | Continuous integration on macOS for the whole workspace; the privacy scan extended to the system log | — | S-0.1 | S |
| M-1.6 | M1 acceptance on a Mac: the Linux M1 run, including the random-kill test and a power-loss test | PRD §10 M1; REL-A | server M1 | S |

**Exit:** the Linux M1 exit criteria, met on a Mac mini, with nothing found by the privacy scan in the system log.

## 6. Stage 2: M2 Market

**Goal:** a Mac that holds a place in the Market through everything a home does to it.

**Waits for:** the Linux M2 features as each is needed; S-2.11 (regeneration and continuity) before M-2.2; S-2.18 for the exit test.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| M-2.1 | Sleep prevention while serving, with the setting and its warnings | MACS-6 | M-0.2 | S |
| M-2.2 | Sleep and wake: drain on notice with LEAVE, queue flush, and urgent redemptions; on wake, redeem what remains, discard the old position, rejoin under the same continuity key | MACS-7, MACS-8 | M-0.2, S-2.11, S-2.14 | L |
| M-2.3 | Battery policy | MACS-9 | M-2.2 | S |
| M-2.4 | Thermal response: reduce bandwidth, then drain; clear report when the machine cannot keep up | MACS-10 | M-0.3 | S |
| M-2.5 | Scheduling priorities for forwarding and for Medallion work, with the margin-based adjustment | MACS-11 | M-0.3, S-2.1 | M |
| M-2.6 | Serving schedule with drains | MACS-12 | M-2.2 | S |
| M-2.7 | Network change: detect, drop links, reissue contact record, rejoin | MACS-15, NET-3 | S-2.7 | M |
| M-2.8 | Firewall admission and reporting; isolation tests for the service account and for the proxy against home address ranges | MACS-16, MACS-18, MACS-23 | M-0.1, S-1.9 | S |
| M-2.9 | Installer package and Homebrew formula; removal that leaves nothing behind unless asked | MACS-4 | M-1.1 | M |
| M-2.10 | Confinement as decided in M-0.4 | SEC-1 | M-0.4 | S |
| M-2.11 | Hardware test rig: Mac minis with scripted sleep, wake, power, and network events, one behind a home router | test infrastructure | — | M |
| M-2.12 | M2 acceptance: Macs in the test Market for its 48-hour run; sleep-with-notice trials; a person working on one of the Macs throughout | PRD §10 M2 | all above, S-2.18 | M |

**Order within the stage.** M-2.2 is the one large package and the only one with real design risk. Start it as soon as S-2.11 exists, against the simulator, with sleep modeled as a node that stops and later resumes.

**Exit:**

- Macs in the test Market hold their positions through the 48-hour run as reliably as the Linux servers.
- In repeated trials, a Mac put to sleep with notice loses no winning ticket and is back in the Market within two cycles of waking, and a test client that had it as a guard recognizes it.
- A Mac whose network address changes is back in the Market with a new contact record without intervention.
- Measured power drawn and data used over the run are recorded per model.
- A person working on a serving Mac reports no slowdown with default settings.

## 7. Stage 3: M3 Public

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| M-3.1 | Control interface made stable and versioned for a second client | MACS-20 | S-1.10 | S |
| M-3.2 | Application: service registration through the system, setup steps, menu bar item, window (earnings, limits, roles, prices, keys, attention list), notifications | MACS-5, MACS-19, PRD §5.2, §5.3 | M-3.1 | L |
| M-3.3 | Proxy opt-in screens and whitelist editor, with wording reviewed by counsel | PRD §5.2, §11 | M-3.2 | M |
| M-3.4 | Pause and resume from menu bar and terminal | MACS-13 | M-2.6 | S |
| M-3.5 | Port mapping with renewal, external reachability check, and contact record publication and withdrawal | MACS-17 | M-0.6, S-2.7 | M |
| M-3.6 | Yield to the household, if a usable signal exists; otherwise the manual control only | MACS-14 | M-3.4 | S |
| M-3.7 | Key backup and restore | MACS-22 | M-1.3 | S |
| M-3.8 | Updates, reusing the client's mechanism, with a drain before applying | MACS-21 | C-3.5 | S |
| M-3.9 | Recommended models, settings, and expected power and data use published; `check` measures a Mac against production parameters | REL-B | M-0.3 | S |
| M-3.10 | First-time operator trials: people who do not use a terminal install and set up from the application, observed | PRD §10 M3 | M-3.2 | M |
| M-3.11 | Thirty-day unattended run on an always-on Mac behind a home router | PRD §7.3 | M2 exit | L (elapsed time) |
| M-3.12 | Security review of installation and privilege, key storage, control interface, application, and update path | SEC-6 | M-3.2, M-3.8 | M (elapsed time) |

**Exit:** a first-time operator completes setup unaided; the thirty-day run is complete; the review is closed with no unresolved high-severity findings.

## 8. Requirement Coverage

| Area | Requirement and work package |
|---|---|
| Seller behavior | MED, MKT, NET, REL, PRX, PAY, SOL, PRC → the Linux plan (see its Section 8), verified on macOS in M-1.6 and M-2.12 |
| Service lifecycle | MACS-1, 2 → M-1.1 · MACS-3 → M-1.2 · MACS-4 → M-2.9 · MACS-5 → M-3.2 · ADM-1 to 4 → S-1.10, M-1.1 |
| Sleep, power, heat | MACS-6 → M-2.1 · MACS-7, 8 → M-2.2 · MACS-9 → M-2.3 · MACS-10 → M-2.4 · MACS-11 → M-2.5 |
| Household connection | NET-5 → S-1.10 · MACS-12 → M-2.6 · MACS-13 → M-3.4 · MACS-14 → M-3.6 |
| Home networks | MACS-15 → M-2.7 · MACS-16, 18 → M-2.8 · MACS-17 → M-3.5 |
| Application | MACS-19 → M-3.2 · MACS-20 → M-3.1 · MACS-21 → M-3.8 · MACS-22 → M-3.7 |
| Privacy | PRV-1 to 4 → M-1.2, M-1.5, rechecked at each stage exit |
| Security | SEC-1 → M-0.4, M-2.10 · SEC-2 → M-0.5, M-1.3 · SEC-3 to 5 → the Linux plan · SEC-6 → M-3.12 · MACS-23 → M-2.8 |
| Reliability | REL-A → S-1.6, S-1.7, M-1.6, M-2.2 · REL-B → M-3.9 |

## 9. Parallel Work and Critical Path

**Critical path:** S-1.10 → M-1.1 → server M1 → S-2.11 → M-2.2 → S-2.18 → M-2.12 → M-3.2 → M-3.10 and M-3.12. Through Stage 2 this plan is paced by the Linux plan. In Stage 3 the application is the pacing item and depends on nothing but a stable control interface, so it can begin during Stage 2 if someone is free to build it.

**Independent of the Linux plan:** all of Stage 0, the hardware test rig (M-2.11), the installer (M-2.9), and the application's screens built against a stub of the control interface.

## 10. Decisions Needed

| Decision | Needed before | Options and a recommendation |
|---|---|---|
| Portable daemon from the start | S-1.10 in the Linux plan | Recommended: yes. See Section 2. |
| Intel Macs | End of Stage 0 | Decided by M-0.3. Recommended: support them only if they hold a position with margin. |
| When to build the application | Start of Stage 2 | It is planned for M3. If the aim of M2 testing is to recruit home operators outside the team, a first version is needed earlier. |
| Port mapping in M2 or M3 | After the first test Market measurements of how much business unreachable servers lose | Recommended: leave in M3 unless those measurements are bad. |
| Client and server on one Mac | Before either product's public release | Recommended: unsupported at first, with each installer detecting the other. |
| Default monthly data cap and bandwidth ceiling | M-3.2 | Needs a view on what a household will tolerate. Start conservative. |

## 11. Risks to the Plan

- **The notice before forced sleep is too short to drain.** If M-0.2 shows this, MACS-7 is reduced to what fits: flush the queue and send LEAVE, and accept that chains break. The redemption guarantee then rests on tickets having validity windows longer than any plausible sleep, which is a matter for the published payment terms.
- **Holding a position costs too much power.** If M-0.3 shows that a Mac draws more at retail electricity prices than a position can plausibly earn, the result goes to the Linux plan's parameter decision, and this product waits on it.
- **The daemon is not written to be portable.** Then Stage 1 becomes a rewrite of its outer layer and stops being small.
- **Hardware-only tests are slow and manual.** Sleep and network-change behavior cannot be fully tested in continuous integration. The simulator covers the logic, the rig covers the system behavior, and the rig is built early (M-2.11) so that it is not the reason M2 slips.
- **macOS changes service or sleep behavior in a new release.** A new release during the project means repeating M-0.1 and M-0.2 on it.
- **Home routers differ.** Port mapping that works on the routers tested may fail on others. The external reachability check in M-3.5 is what keeps a server from publishing a contact record that does not work.
