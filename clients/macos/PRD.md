# Product Requirements: Free Speech VPN for macOS

| | |
|---|---|
| Status | Draft 0.1 |
| Date | December 24, 2026 |
| Design reference | `whitepaper/whitepaper.md`, version 0.3.1 |
| Companion documents | `clients/iphone/PRD.md`, `server/linux/PRD.md`, `clients/macos/BUILD_PLAN.md` |

> "Free Speech" is the working name used in the whitepaper. It appears here as a placeholder for the product name, the network name, and the token (SPEECH). The command name `speech` is also a placeholder.

Section references such as (§8.2) and (App. G.6) point into the whitepaper. Requirement IDs match the iPhone PRD where the requirement is the same, so that the two clients can be tested against one list. Requirements that exist only on the Mac are numbered MAC-n.

## 1. Summary

A Mac application that routes the computer's web traffic through a proxy chain bought on the Free Speech Market and pays for it with probabilistic micropayment tickets settled on Solana. It is a customer only. It buys bandwidth from Peddlers running the Linux server.

The protocol behavior is the same as the iPhone client's: random selection of sellers, layered encryption per hop, a guard kept across sessions, optional fixed-rate padding, keys and deposits held on the device, no account. What differs is the platform, and the differences matter:

- **Distribution.** A Mac app can be distributed directly, signed and notarized, outside the App Store. That removes the store's constraints on wallets and on VPN availability by country, which are the iPhone client's hardest non-technical problems.
- **Resources.** There is no tight memory limit on the tunnel, and a Mac on external power can hold a fixed-rate padded connection all day. The strongest privacy mode is practical here in a way it is not on a phone.
- **Traffic.** A Mac carries more kinds of traffic than a phone: SSH, version control, mail, development tools. The protocol carries only TLS to named hosts (App. G.11), so more of a Mac user's traffic falls outside it, and the app has to be clearer about what it is not carrying.
- **Expectations.** Mac users expect a menu bar item, a command-line tool, local printers and file sharing that keep working, and behavior that makes sense on a computer with several user accounts.

## 2. Goals and Non-Goals

### Goals

1. Carry the Mac's web traffic through a chain of the user's chosen length (§8.3, App. G.6).
2. Select sellers so that an attacker gets no better than its share of the Market (App. A.6).
3. Pay every seller with tickets, with no on-chain transaction per seller or per session (§7.5).
4. Hold keys and deposits on the Mac. No account and no identity collected by anyone.
5. Fail closed: when the chain is down, traffic does not leave by the direct path unless the user has turned that protection off.
6. Show what is being paid, and show what is not being carried and why.
7. Behave like a Mac application: menu bar control, command-line control, sensible handling of sleep, network changes, captive portals, and the local network.
8. Share the protocol core, the tunnel core, and as much application code as practical with the iPhone client.

### Non-Goals

- Selling bandwidth. That is the macOS server (`server/macos/PRD.md`), a separate product. Running both on one Mac is not supported in the first release.
- Hidden services or content hosting (§11.3).
- Payment privacy beyond the key separation of §7.10.
- An exchange. The app holds and spends SPEECH. It does not sell it.
- Managed deployment (device management profiles, per-app VPN by policy).
- Intel Macs older than the minimum system version, and macOS releases older than the one before current at launch.

## 3. Users

**Privacy-conscious user.** As on the iPhone. On the Mac this user is more likely to keep the tunnel on all day, to use the strongest mode, and to notice when a tool stops working.

**User behind a restrictive firewall.** As on the iPhone, with one difference that favors the Mac: the app can reach this user by direct download, by a mirror, or hand to hand, where an app store may not be available at all.

**User who wants a different exit location.** As on the iPhone.

**Technical user.** Runs terminals, development tools, and remote sessions alongside a browser. Wants scripted control, wants to know exactly which traffic is tunneled, and will be the first to hit the limits of TLS-only exits. This user is new relative to the iPhone PRD and is the reason for the command-line tool and the traffic report.

## 4. Milestones

The milestones are those of the other two products.

| Milestone | Network | What the app does |
|---|---|---|
| M1: Direct | Solana devnet, a configured list of servers | Packet tunnel, one-seller chain, deposits, tickets, balance display, menu bar control. Internal testing. |
| M2: Market | A test Market | Medallion verification, navigation, Market identification, selection, multi-seller chains, guard, burning, repair, command-line tool. Distributed to testers as a notarized build. |
| M3: Public | Solana mainnet | Bootstrapping over several channels, Solana queries over the chain, signed updates, hardening, security review, public release. |

## 5. User Experience

### 5.1 Installation and first run

1. The user opens a notarized disk image and drags the app to Applications.
2. On first launch the app explains what it does and what it does not protect against, then creates a wallet or restores one from a recovery phrase.
3. The app installs its network extension. macOS requires the user to approve this in System Settings and then to allow a VPN configuration. The app shows each step with a picture of what to click, detects when each is complete, and explains what went wrong if one is refused.
4. Funding and deposit setup, as on the iPhone: the wallet address as text and QR code, balances, a proposed split between ticket fund and penalty escrow, and an explanation of the withdrawal delay.

### 5.2 Menu bar

The menu bar item is the main control. It shows state at a glance (off, connecting, connected, repairing, blocked) and opens to:

- Connect or disconnect.
- Privacy mode.
- Balance, as SPEECH and as estimated data remaining.
- Session data carried and amount spent, with padding shown separately.
- A count of connections not carried in this session, leading to the traffic report.
- Open the main window. Quit.

The app can run with no Dock icon and no open window.

### 5.3 Main window

Four sections: **Status** (the chain, one row per seller with role, price, and time in use; no map), **Wallet** (as in the iPhone PRD §5.4), **Traffic** (below), and **Settings**.

### 5.4 Traffic report

Because the protocol carries only TLS to named hosts, some of what a Mac does will be blocked while the tunnel is on. The Traffic section says so plainly and lists, for the current session only and in memory only, connections that were not carried, grouped by reason: not TLS, UDP, no host name, refused by proxy policy, failed a TLS check. Each group names the applications involved where macOS makes that available. Nothing in this report is written to disk.

### 5.5 Privacy modes

As in the iPhone PRD §5.3: Fast (proxy only), Private (two relays and a proxy, the default), Maximum (three relays and a proxy, with burning). On the Mac, Maximum is offered without a warning when the computer is on external power and an unmetered network, and with one otherwise.

### 5.6 Command line

A command-line tool, `speech`, talks to the running app: `connect`, `disconnect`, `status`, `mode`, `balance`, and `report`. Output is plain text by default and JSON on request. The tool cannot sign anything that moves funds.

### 5.7 Settings

- Start at login. Connect at login.
- Kill switch (on by default).
- Local network: allow printers, file sharing, and other devices on the local network to be reached outside the tunnel (on by default).
- Connect on demand: always, on networks not marked trusted, never.
- Maximum price per gigabyte.
- Burning: rate, and whether it is allowed on battery and on networks the system marks as expensive or constrained.
- Solana RPC endpoints. Bootstrap sources.
- Updates: check automatically, or only when asked.
- Diagnostics export.

## 6. Functional Requirements

### 6.1 Tunnel

- **TUN-1 (M1).** Implement the tunnel as a packet tunnel provider that claims the default route for IPv4 and IPv6. For direct distribution it is packaged as a system extension.
- **TUN-2 (M1).** Terminate TCP flows in a user-space TCP/IP stack and carry each as one stream (App. G.8). TLS stays end to end between the application and the website.
- **TUN-3 (M1).** Answer DNS queries locally with synthetic addresses and map them back to host names for BEGIN. No DNS query leaves the Mac while the tunnel is up. Leave multicast DNS for the local network alone.
- **TUN-4 (M1).** For a flow to a non-synthetic address, use the server name from the TLS greeting. With no readable name, drop the flow.
- **TUN-5 (M1).** Drop what the protocol cannot carry: UDP other than DNS, including QUIC, and TCP that is not TLS. Reject QUIC so that clients fall back quickly. Record each dropped flow for the traffic report (MAC-6).
- **TUN-6 (M1).** Kill switch: while enabled, nothing leaves outside the tunnel except traffic the user has allowed (local network, captive portal sign-in), including during chain building and repair and across extension restarts.
- **TUN-7 (M1).** Survive sleep and wake, changes of network, and a change of primary interface (Wi-Fi to Ethernet to tethering) by restoring the first link and resuming the chain where possible.
- **TUN-8 (M2).** Connect-on-demand rules as in Section 5.7.
- **TUN-9 (M1).** Local network traffic bypasses the tunnel when the setting is on, and is dropped when it is off.
- **MAC-1 (M1).** Captive portals: when the system reports that a network requires sign-in, let the system's sign-in window reach the portal, and nothing else, until sign-in completes.
- **MAC-2 (M2).** Coexistence: detect another active VPN or a content filter that takes the default route, tell the user, and do not fight it for the route.
- **MAC-3 (M2).** Several user accounts: the tunnel belongs to the user who started it. It stays up through fast user switching and stops when that user logs out. While it is up it carries every user's traffic, and the app says so.

### 6.2 Market

Identical to the iPhone PRD §6.2. In brief:

- **MKT-1 (M2).** Verify founding and current Medallions, address, and expiry (§5.4, §5.9, App. C).
- **MKT-2 (M2).** Navigate by TABLE_GET and EXTEND, verifying every signed routing table (App. G.6).
- **MKT-3 (M2).** Select Peddlers by lookup of a uniformly random address (§5.1).
- **MKT-4 (M2).** Identify the real Market by traversal and density (§5.7).
- **MKT-5 (M2).** Read services, prices, terms, and whitelists (App. G.9).
- **MKT-6 (M2).** Pay for Market operations with tickets.
- **MKT-7 (M1).** In M1 only, a configured server list replaces the above.

### 6.3 Chains

Identical to the iPhone PRD §6.3. In brief:

- **CHN-1 (M2).** Random selection subject to total cost (App. A.6).
- **CHN-2 (M2).** No seller twice in a chain; sellers sharing an IP prefix count as one.
- **CHN-3 (M2).** Build chains as in App. G.6.
- **CHN-4, 4a, 4b (M2).** Guard chosen at random among directly reachable Peddlers, recognized by continuity key, kept across sessions and regenerations, and checked at unpredictable times (§5.9, §8.2).
- **CHN-5 (M2).** Bandwidth burning by BURN and dummy cells.
- **CHN-6 (M2).** Proxy selection that respects whitelists, with a second proxy when needed.
- **CHN-7, 7a (M2).** Repair, probing, and replacement of the sellers on each side of a break (App. G.5).
- **CHN-8 (M2).** Scheduled rotation of sellers other than the guard.
- **CHN-9 (M1).** Client side of the balance of trade (§7.9).

### 6.4 TLS checks

- **TLS-1 to TLS-3 (M2).** As in the iPhone PRD §6.4: refuse insecure versions and cipher suites, validate visible certificate chains independently, and report blocked connections with a per-host override. On the Mac, blocked connections also appear in the traffic report.

### 6.5 Payments and wallet

- **PAY-1 to PAY-13.** As in the iPhone PRD §6.5: hierarchical keys from one root seed with a separate owner key per deposit, handling of claims after a slash, deposit creation and sizing, ticket issuance with direct and ratchet delivery (App. G.7), limits on terms, expected-value accounting, low-balance handling that never lets the app overspend a deposit, withdrawals with their delay, several deposits, several payment program versions, refusal of upgradeable programs, and transfers in and out.
- **MAC-4 (M1).** One wallet per macOS user account. A wallet is never shared between accounts on the same Mac.

### 6.6 Solana access

- **SOL-1 to SOL-4.** As in the iPhone PRD §6.6: configurable RPC endpoints; two independent sources for the block hashes that anchor Medallions; all queries through the chain once it is up; no reliance on a single proxy for the state of the user's own deposit.

### 6.7 Bootstrapping

- **BOOT-1 to BOOT-4.** As in the iPhone PRD §6.7. Contact records (App. G.2) can also be imported from a file or the clipboard, and with `speech`.
- **MAC-5 (M3).** The Mac has more computation than a phone for the proof-of-work that bootstrapping asks for (App. B.3). The app completes the challenge in the background and shows progress.

### 6.8 Mac-specific

- **MAC-6 (M1).** Traffic report as in Section 5.4, held in memory for the current session only.
- **MAC-7 (M1).** Menu bar item as in Section 5.2, usable with the main window closed.
- **MAC-8 (M2).** Command-line tool as in Section 5.6. It communicates with the app over a local channel that accepts connections only from the same user and from binaries signed by the publisher.
- **MAC-9 (M2).** Start at login, and reconnect at login when the setting is on.
- **MAC-10 (M3).** Updates: signed update packages, verified before installation. The check runs through the chain when one is up, and never sends anything that identifies the installation. Automatic checking can be turned off.
- **MAC-11 (M1).** Extension lifecycle: install, approve, upgrade, and remove the network extension from within the app, and leave nothing behind after removal.
- **MAC-12 (M3).** Selected-applications mode, if the Stage 0 trial in the build plan supports it: tunnel only the applications the user chooses and leave the rest on the direct path. See Section 11.

## 7. Non-Functional Requirements

### 7.1 Privacy

- **PRV-1.** No accounts, sign-in, advertising identifiers, or third-party analytics or crash reporting.
- **PRV-2.** During normal use the app connects to no server operated by the publisher. The update check (MAC-10) is the one exception, and the user can turn it off.
- **PRV-3.** Nothing about destinations is written to disk or to the system log: no host names, no DNS table, no per-flow records. System log messages mark any such value private or omit it.
- **PRV-4.** Diagnostics are produced locally, shown to the user, and shared only by explicit action.
- **PRV-5.** The client keeps no behavioral information beyond what providing the service requires (§4.1).

### 7.2 Security

- **SEC-1.** The root seed is stored in the user's keychain and released only after authentication by Touch ID or the account password.
- **SEC-2.** The network extension runs outside the user's session and cannot read the user's keychain. The app hands it only the creator keys of deposits in use and the session keys, over the extension's private channel. How the extension keeps those keys across its own restarts and across a reboot is settled by a trial in the build plan.
- **SEC-3.** The extension never holds an owner key (App. D.7). Transactions that open a deposit, move funds out of the wallet, or begin or complete a withdrawal are signed in the app after authentication, never in the extension and never by the command-line tool.
- **SEC-4.** All protocol and packet parsing in the extension is written in a memory-safe language.
- **SEC-5.** The app is sandboxed, uses the hardened runtime, and is notarized. The extension requests only the network extension entitlement it needs.
- **SEC-6.** An independent security review of the tunnel, the extension's key handling, and the local command channel is completed before M3. The protocol core is reviewed once for all three products.

### 7.3 Performance and resource use

Targets are provisional.

| Measure | Target |
|---|---|
| Time from click to connected, returning user, Private mode | under 5 seconds |
| Time from click to connected, first run, including Market identification | under 45 seconds |
| Throughput on a three-seller chain | limited by sellers, not by the client, up to 200 Mbit/s |
| Chain repair, single failed seller | under 5 seconds |
| Extension memory | under 150 MB at 500 concurrent flows |
| Processor use, connected and idle, burning off | under 1% of one core |
| Energy, connected and idle on battery, burning off | no "using significant energy" notice from the system |
| Recovery after wake from sleep | traffic flowing within 3 seconds of the network returning |

### 7.4 Platform

- Minimum system: proposed macOS 14, on Apple silicon and Intel, as a universal binary.
- Accessibility: full VoiceOver and keyboard operation, including the menu bar item.
- Localization: English at M2. Languages for M3 chosen with the firewall-circumvention audience in mind.

## 8. Architecture

Four parts:

1. **App.** SwiftUI. Menu bar item, main window, wallet, on-chain transactions, settings, extension lifecycle.
2. **Network extension.** A packet tunnel provider, packaged as a system extension. Hosts the tunnel core and the protocol core.
3. **Command-line tool.** A thin client of the app.
4. **Shared cores, in Rust.** The protocol core is the one the server and iPhone client use. The **tunnel core** (user-space TCP/IP stack, DNS responder, flow table, TLS checks) is shared with the iPhone client. Neither has any dependency on Apple frameworks.

Swift code for the wallet, the settings model, and the bindings to the Rust cores is kept in a package that the iPhone app can also use.

## 9. Dependencies

- The Linux server at the matching milestone.
- The payment program and token mint on the target cluster.
- The protocol core crates described in the server build plan, including the customer logic begun there for the test client.
- Wire protocol version 1 (App. G), and for M3 the items it leaves open: bootstrapping messages and Solana queries over a chain.
- An Apple Developer account enrolled as an organization, with a Developer ID certificate and the network extension entitlement for system extensions.
- A place to host downloads and update packages, and a signing key for updates kept offline.

## 10. Distribution and Legal

- **Primary channel: direct distribution**, signed with Developer ID and notarized. This avoids the store's rules on wallets and purchases and its country restrictions on VPN apps. It needs its own update mechanism (MAC-10) and a download site that can be mirrored.
- **Mac App Store: optional, later.** It would require the extension to be packaged as an app extension instead of a system extension, and it brings back the constraints listed in the iPhone PRD §10. The code should not make this impossible, but no work is planned for it.
- Notarization means Apple sees every build and can revoke the signing certificate. For the firewall-circumvention user this is a dependency on a third party that the network itself is designed to avoid. It is accepted for now and listed as a risk.
- Encryption export documentation is required, as for the iPhone app.

## 11. Risks and Open Questions

**Protocol coverage.** The iPhone PRD's largest open question is larger here. With the tunnel on in its default form, SSH, plain HTTP, most mail protocols, QUIC, and all voice and video calls stop working. Technical users will find this unacceptable for an always-on tool. Three responses are possible and they are not exclusive: extend the protocol with general TCP and UDP exits; offer selected-applications mode (MAC-12) so that only browsers are tunneled; or let named applications bypass the tunnel. The last two weaken the kill switch by design and must be explained that way.

**Selected-applications mode.** macOS offers a second kind of network extension, a transparent proxy, that receives whole connections instead of packets, can tell which application opened each one, and may supply the host name directly. It would fit this protocol better than a packet tunnel and would need no TCP/IP stack. It is specific to the Mac, so it shares less with the iPhone client, and whether it can fail closed is not established. The build plan tests it in Stage 0 before any commitment.

**Keys in the extension.** A system extension runs as a system service, apart from the user's session and keychain. Reconnecting at login or after a restart of the extension needs deposit keys before the user has opened the app. Where those keys live in the meantime, and what protects them, needs a design that has been tried on a real system (SEC-2).

**Approval steps at installation.** Installing a system extension takes several approvals in System Settings, and the exact steps change between macOS releases. Users abandon installations at this point. The guidance in Section 5.1 must be checked against every supported release.

**Kill switch behavior.** The system facility that blocks traffic outside the tunnel has behaved differently across macOS releases and interacts with the local network setting and with captive portals. Each combination in TUN-6, TUN-9, and MAC-1 needs testing on each supported release.

**Notarization and revocation.** See Section 10.

**Several users on one Mac.** MAC-3 has one user paying for every user's traffic while the tunnel is up. The alternative, stopping the tunnel on a user switch, leaves the other users unprotected or blocked. Neither is clearly right.

**Guard supply, linkable deposits, acquiring SPEECH and SOL, first contact with Solana.** These are as described in the iPhone PRD §12 and apply unchanged, except that direct distribution leaves more freedom in how the app can help a user acquire tokens.
