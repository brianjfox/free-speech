# Product Requirements: Free Speech Server for macOS

| | |
|---|---|
| Status | Draft 0.1 |
| Date | December 24, 2026 |
| Design reference | `whitepaper/whitepaper.md`, version 0.3.1 |
| Companion documents | `server/linux/PRD.md`, `server/macos/BUILD_PLAN.md`, `ARCHITECTURE.md` |

> "Free Speech" is the working name used in the whitepaper. It appears here as a placeholder, as do the program names `peddlerd` and `peddlerctl`.

Section references such as (§5.9) and (App. G.2) point into the whitepaper. Requirement IDs match the Linux server PRD where the requirement is the same. Requirements that exist only on the Mac are numbered MACS-n.

## 1. Summary

The Free Speech server, running on a Mac. It is the same Peddler as the Linux server: it produces Medallions, holds a position in the Market, relays traffic, optionally acts as a proxy, and redeems winning tickets on Solana. The seller logic is the shared library used on Linux (`fsp-seller`, see `ARCHITECTURE.md`). This product is the part around it that makes it a well-behaved Mac service, and later a small application for people who do not use a terminal.

The reason for a Mac server is the operator it reaches. The whitepaper depends on sellers at residential addresses, because a network whose exits are in homes cannot be blocked without blocking ordinary users (App. B.4). Many always-on home computers are Macs, and current Macs are fast at the memory-hard work a Medallion needs while using little power. The Linux server reaches people who run servers. This one reaches people who own a Mac mini.

That operator brings conditions a data-center server never meets: the machine sleeps, the network belongs to a household, the address changes, a person is using the computer, and the operator may never open a terminal. Most of this document is about those conditions.

## 2. Goals and Non-Goals

### Goals

1. Run the complete Peddler role on macOS with behavior identical to the Linux server on the wire.
2. Stay in the Market on a machine that would otherwise sleep, and recover cleanly when it does sleep, wake, or change networks.
3. Share the household's computer and connection politely: bounded bandwidth, bounded monthly data, bounded heat and noise, and a schedule.
4. Make the safe configuration the default for someone at a home address: relay only, with proxying an explicit and explained choice (§5.8).
5. Be installable and operable without a terminal by M3, and fully operable from a terminal from M1.
6. Protect the operator's keys at least as well as the Linux server does, using what the Mac offers.

### Non-Goals

- A different seller. Protocol behavior, payment handling, and Market behavior are those of the Linux PRD and are not varied here.
- The customer role. That is the macOS client. Running both on one Mac is not supported in the first release (Section 11).
- Distribution through the Mac App Store.
- Running on a laptop that moves between networks. It will work, poorly, and is not a design target.
- Managed fleets of Macs.

## 3. Operators

**Home operator with an always-on Mac.** A Mac mini, a Mac Studio, or an iMac that stays on, usually on Ethernet, behind a home router. Wants to earn something from idle bandwidth and compute without it being noticed by the rest of the household. May be technical or not. This is the main operator.

**Desktop user who also works on the machine.** Same hardware, but someone is sitting at it. Fan noise, a slow machine, or a slow connection during a video call will end the experiment. Needs limits, a schedule, and a pause control.

**Technical operator.** Runs Mac hardware as a server, in a closet or a colocation rack. Wants exactly the Linux experience: a daemon, a configuration file, a control command, metrics. Served from M1.

## 4. Milestones

| Milestone | Network | What the server does |
|---|---|---|
| M1: Direct | Solana devnet | The Linux M1 feature set, running as a launchd service on macOS, operated from the terminal. |
| M2: Market | A test Market | The Linux M2 feature set, plus sleep, wake, and network-change handling, resource limits, and a signed installer. Macs take part in the test Market alongside Linux servers. |
| M3: Public | Solana mainnet | A menu bar application for setup, status, and control; automatic port mapping; updates; hardening; security review of the Mac-specific parts. |

## 5. Operator Experience

### 5.1 From the terminal (M1 onward)

As on Linux, with Mac conventions. A signed and notarized installer package, or a Homebrew formula, installs `peddlerd`, `peddlerctl`, a launchd service definition, and a dedicated unprivileged account. `peddlerctl init`, `check`, `status`, `earnings`, `drain`, `reload`, `keys`, and `version` behave as in the Linux PRD §5. `peddlerctl check` additionally reports whether the Mac is set to sleep, whether it is on battery, whether the system firewall will admit inbound connections, and whether the router offers port mapping.

### 5.2 From the application (M3)

A menu bar application for the operator who will not use a terminal.

**Setup.** Five steps: what this does and what it costs in power and data; create keys and show what must be backed up; enter a payout address; choose limits (bandwidth, monthly data, schedule); fund the fee account. The application then registers the service with the system, which asks for the operator's approval once. Relay only is the default. Becoming a proxy is a separate screen that explains the exposure of carrying traffic to websites from a home address and offers the whitelist first.

**Menu bar.** State at a glance (off, starting, in the Market, paused, attention needed). The menu shows current traffic, earnings today and this month, data used against the monthly cap, and controls to pause for an hour, pause until tomorrow, resume, and open the window.

**Window.** Earnings (with expected value shown beside realized income, as in the Linux PRD), limits and schedule, roles and whitelist, prices, keys and backup, and a plain list of anything needing attention.

The application is a client of the daemon. Closing or quitting it does not stop the service.

### 5.3 Alerts

Those of the Linux PRD §5.3, delivered as system notifications when the application is installed, plus:

- The Mac is configured in a way that will put it to sleep while serving, and sleep prevention is off.
- The Mac is running on battery.
- The system reports sustained thermal pressure.
- The monthly data cap is nearly reached.
- The public address changed and the contact record was reissued.

## 6. Functional Requirements

### 6.1 Seller behavior

Identical to the Linux PRD §6.1 to §6.8, delivered by the same shared code. In brief:

- **MED-1 to MED-8.** Medallion generation and verification, regeneration by handover, continuity key, several identities, versioned parameters.
- **MKT-1 to MKT-7.** Joining, witnessing, routing table upkeep, the four Peddler operations, Market identification, paying for its own Market traffic, no service on credit.
- **NET-1 to NET-5.** WebRTC links and fixed-size cells, carried descriptions, operation behind an address translator, the direct-connection port and contact record, connection and bandwidth limits.
- **REL-1 to REL-5.** Relaying, control segments, accurate burn rate, balance of trade, isolation between connections.
- **PRX-1 to PRX-7.** Proxying to named hosts, whitelist, refusal of non-public addresses, port policy, resolver, outbound address, off by default.
- **PAY-1 to PAY-14.** Commitments, ticket verification, deposit view, redemption with simulation, receipts, terms, batching, sweeps, program versions, priority fees, claims.
- **SOL-1 to SOL-6.** Solana access from several sources, skipped-slot rule, direct submission, riding out outages.
- **PRC-1 to PRC-4.** Pricing.

Where a milestone tag is given in the Linux PRD, the same tag applies here.

### 6.2 Service lifecycle

- **MACS-1 (M1).** Run as a launchd system service under a dedicated unprivileged account, started at boot with no user logged in, restarted by the system if it exits.
- **MACS-2 (M1).** Follow Mac conventions for file locations: configuration, state, and logs under the system Library folders, readable only by the service account and administrators.
- **MACS-3 (M1).** Log through the system's unified logging, with every peer-derived value marked private or omitted, so that the Linux PRD's PRV-1 holds in the system log as well as in the service's own files.
- **ADM-1 to ADM-4 (M1).** Configuration file, control command, metrics endpoint, and clean shutdown, as on Linux. Clean shutdown also runs when the system is shutting down or restarting.
- **MACS-4 (M2).** Install and remove with a signed, notarized package and with Homebrew. Removal deletes the service and its account and, only if the operator asks, its keys and state.
- **MACS-5 (M3).** The application registers and unregisters the service through the system's service management interface, so that the operator approves it once in System Settings and no separate installer is needed.

### 6.3 Sleep, power, and heat

A Peddler that sleeps loses its Medallion, drops out of the Market within a cycle (§5.2), and breaks every chain it carries. It also loses the customers who had chosen it as a guard if it is unreachable when they return.

- **MACS-6 (M2).** While serving, hold a system assertion that prevents idle sleep. The display may sleep. The operator can turn this off, and `peddlerctl check` and the application warn when it is off and the Mac is set to sleep.
- **MACS-7 (M2).** Before a sleep the system is about to force (lid closed, sleep chosen from the menu, low battery), use the notice the system gives to drain: stop accepting connections, send LEAVE to Market neighbors (App. G.10), flush the redemption queue, and submit any redemption close to its decay start.
- **MACS-8 (M2).** After wake, discard the old position, which will have expired or been dropped. Check for winning tickets whose decay began during sleep and redeem what remains. Rejoin the Market as a new position under the same continuity key, so that returning customers still recognize the server (§5.9).
- **MACS-9 (M2).** On battery: by default, drain and stop serving. Configurable for machines with large batteries used as uninterruptible supplies.
- **MACS-10 (M2).** Heat: when the system reports serious thermal pressure, first reduce bandwidth, and if pressure persists, drain. Medallion work is not slowed, since a late Medallion loses the position anyway. If the machine cannot produce Medallions in time without overheating, say so and stop.
- **MACS-11 (M2).** Processor scheduling: forwarding runs at a priority that keeps latency low. Medallion work runs at a lower priority that yields to the person using the Mac, as long as each Medallion still completes with a margin. When the margin shrinks, priority rises. The operator can instead fix the priority either way.

### 6.4 Sharing the household's connection

- **NET-5 (M1).** Bandwidth ceiling and monthly data cap, as on Linux. On the Mac the monthly cap is asked for during setup and has a conservative default, because home connections often have one.
- **MACS-12 (M2).** Schedule: serve only during set hours, with a drain before each stop. The application warns that a server that is often absent earns less and keeps fewer returning customers.
- **MACS-13 (M3).** Pause: stop serving for a chosen time from the menu bar or the terminal, with a drain, and resume without further action.
- **MACS-14 (M3).** Optional yield to the household: lower the bandwidth ceiling while the Mac is in a video call or while the operator has marked the connection busy. Detection must not involve inspecting other applications' traffic.

### 6.5 Home networks

- **MACS-15 (M2).** Network change: when the primary interface or its address changes, treat every link as lost, reissue the contact record if one is published (NET-3), and rejoin the Market.
- **MACS-16 (M2).** System firewall: be admitted for inbound connections without a prompt where the system's settings allow it for signed software, and report clearly in `check` when it is not admitted.
- **MACS-17 (M3).** Port mapping: when the operator enables it, ask the home router for a UDP port mapping by the standard router protocols, and publish a contact record if the mapping is granted and reachable from outside. This turns a server behind a home router into a directly reachable one, which makes it eligible to be an entry node and a guard (§8.2, App. G.2). Renew the mapping, and withdraw the contact record if it is lost.
- **MACS-18 (M2).** The service never connects to, scans, or advertises on the local network beyond what link setup requires. The proxy's refusal of non-public addresses (PRX-3) is tested specifically against home address ranges, the router's address, and local host names.

### 6.6 Application

- **MACS-19 (M3).** Menu bar application as in Section 5.2, written as a client of the daemon's control interface. It holds no keys other than during setup and backup.
- **MACS-20 (M3).** The control interface is the same one `peddlerctl` uses, reachable only by administrators of the Mac, and versioned so that an application and a daemon of different versions fail with a clear message.
- **MACS-21 (M3).** Updates: signed update packages verified before installation, applied with a drain first. Checking can be turned off. The check identifies nothing about the installation.
- **MACS-22 (M3).** Key backup: export the continuity key and the recipient key in an encrypted file, and restore them on a replacement Mac. The payout key is never on the Mac and is not part of the backup.

## 7. Non-Functional Requirements

### 7.1 Privacy of customers

**PRV-1 to PRV-4** of the Linux PRD apply unchanged. The Mac adds places where information could leak, each of which is covered: the system log (MACS-3), crash reports (the service must not include peer data in anything a crash report captures, and submission of crash reports to anyone is off), the application's own storage (aggregates only), and system backups (the state directory is marked for exclusion from backup, since it holds unredeemed tickets and hot keys).

### 7.2 Security

- **SEC-1 (Mac form).** The service runs as a dedicated account with no administrative rights, with the hardened runtime, signed and notarized. It is additionally confined by the system sandbox if the build plan's trial shows a launchd service can run under it with the network access it needs.
- **SEC-2.** Key roles as in the Linux PRD: Medallion key, continuity key, recipient key, fee account, and a payout key that is never on the machine. On Macs with a Secure Enclave, hot keys are stored encrypted under a key that cannot leave that Mac, if the build plan's trial shows a service can use one before any user logs in. Otherwise they are files readable only by the service account.
- **SEC-3 to SEC-5.** As in the Linux PRD.
- **SEC-6.** The Linux server's security review covers the shared code. A further review covers what is new here: service installation and privilege, key storage, the control interface, the application, and the update path.
- **MACS-23.** A home Mac holds the operator's personal data. Compromise of the service must not give access to it. The service account has no access to any user's home folder, and this is tested.

### 7.3 Performance and reliability

Targets are provisional. They are lower than the Linux server's, because the hardware is a desktop computer on a home connection and is shared with a person.

| Measure | Target |
|---|---|
| Forwarding throughput on a current Mac mini | 500 Mbit/s aggregate |
| Added latency per hop under moderate load | under 5 ms |
| Medallion ready before the cycle deadline | 99.9% of cycles on recommended hardware, with a person using the Mac |
| Effect on the person using the Mac | no visible slowdown in ordinary work with default settings |
| Power drawn by the service, in the Market and idle | published per recommended model once measured |
| Return to the Market after wake | within two Medallion cycles of the network returning |
| Winning tickets redeemed before decay start, including across sleep with notice | 100% |
| Unattended operation on an always-on Mac | 30 days without intervention |

- **REL-A.** As on Linux: a crash, a power failure, or a forced sleep loses no winning ticket and no unexpired commitment.
- **REL-B.** Recommended Mac models and settings are published once Equihash parameters are fixed.

### 7.4 Platform

- Minimum system: proposed macOS 14. Apple silicon is the supported architecture. Intel Macs are built and tested if the Medallion trial shows they can keep a position.
- The application is fully usable with VoiceOver and the keyboard.

## 8. Architecture

Three parts, as set out in `ARCHITECTURE.md`:

1. **Shared seller logic**, `fsp-seller` and the crates below it. Unchanged from Linux.
2. **The daemon and control program**, `peddlerd` and `peddlerctl`. One portable program for both operating systems, with a small platform layer. The macOS layer supplies service integration with launchd, file locations, system logging, key storage, power and sleep handling, thermal and network-change notifications, and port mapping.
3. **The application**, in Swift. A client of the daemon's control interface. It contains no protocol logic.

## 9. Dependencies

- The Linux server at the matching milestone. This product is built on its code and cannot precede it.
- Everything the Linux server depends on: the payment program, the wire protocol, network parameters, entry Peddlers.
- An Apple Developer account enrolled as an organization, with a Developer ID certificate for applications and installers.
- A place to host installers and update packages, shared with the macOS client.

## 10. Success Measures

- M1: the Linux M1 acceptance run passes with the server on a Mac.
- M2: Macs make up part of the 100-Peddler test Market for its 48-hour run and hold their positions as reliably as the Linux servers do.
- M2: a Mac that is put to sleep with notice loses no winning ticket, and is back in the Market within two cycles of waking. Customers who had it as a guard recognize it afterward.
- M2: a person working on the Mac during the run reports no slowdown with default settings.
- M3: someone who has never used a terminal installs the application, completes setup, and is serving, without help.
- M3: thirty days unattended on an always-on Mac; Mac-specific security review closed.
- After launch: the share of Peddlers on residential addresses, which is what this product exists to raise.

## 11. Risks and Open Questions

**Cost against earnings, at home prices.** The Linux PRD's largest risk applies with more force. A home operator pays retail electricity prices and often has a data cap. If a Mac in the Market costs more to run than it earns, this product has no reason to exist, however well it is built. Power drawn should be measured as soon as Medallion parameters are proposed, and the result should inform those parameters.

**Sleep.** A Mac that sleeps unpredictably is a poor Peddler. Sleep prevention solves it for desktops at a cost in power. It does not solve it for laptops, which is why they are not a target. Whether the notice macOS gives before a forced sleep is long enough to drain and redeem (MACS-7) needs to be measured.

**Liability at a home address.** An operator who enables open proxying from home is the person the whitepaper warns about (§5.8). The defaults, the wording of the proxy screen, and the guidance reviewed by counsel matter more here than in any other product.

**Reachability.** Most home Macs are behind an address translator. Without port mapping (MACS-17) they cannot be entry nodes or guards, and pairs of them cannot link to each other (App. G.2). How much business that costs them is unknown. If it is large, port mapping moves from M3 to M2.

**Dynamic addresses.** A home address can change at any time. Each change breaks every link and invalidates the contact record, and customers who return later cannot find their guard. Operators on frequently changing addresses will earn less, and the product should tell them so.

**Confinement and key storage.** Two security measures depend on trials: running the service under the system sandbox, and keeping keys under a hardware-bound key before login. Either may prove impractical for a system service, in which case the fallback is account separation and file permissions, which is what Linux has.

**Client and server on one Mac.** A Mac running the client's tunnel with its kill switch on would block or capture the server's own links. Supporting both needs the two products to cooperate, and raises a privacy question of its own, since one address would be visibly both buying and selling. Not supported in the first release, and the two installers should detect each other and say so.

**Yield to the household.** MACS-14 asks the service to know when the connection is busy without looking at anyone's traffic. There may be no good signal for this beyond a manual control.
