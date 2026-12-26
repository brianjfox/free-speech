# Product Requirements: Free Speech VPN for iPhone

| | |
|---|---|
| Status | Draft 0.2 |
| Date | December 24, 2026 |
| Design reference | `whitepaper/whitepaper.md`, version 0.3.1 |
| Companion documents | `clients/iphone/BUILD_PLAN.md`, `clients/macos/PRD.md`, `server/linux/PRD.md`, `server/macos/PRD.md`, `ARCHITECTURE.md` |

> "Free Speech" is the working name used in the whitepaper. It appears here as a placeholder for the product name, the network name, and the token (SPEECH), and can be replaced without affecting the requirements.

Section references such as (§8.2) and (App. D.5) point into the whitepaper. Where this document adds something the whitepaper does not specify, it says so. Requirement IDs are shared with the macOS client PRD wherever the requirement is the same.

## 1. Summary

An iPhone application that routes the device's Internet traffic through a proxy chain bought on the Free Speech Market, and pays for that bandwidth with probabilistic micropayment tickets settled on Solana. From the user's side it behaves like a VPN: one switch, a status indicator, a balance. Underneath, it differs from a VPN in three ways the whitepaper is built around:

- No single party sees both who the user is and where the traffic goes. Relays and the exit proxy are selected at random from the Market, and each learns only its neighbors (§1, App. B.1).
- There is no provider account. The user holds keys and a token deposit; sellers are paid per unit of traffic with tickets (§7.5).
- Traffic can be padded to a fixed rate so that timing does not reveal activity (§8.2).

The app is a customer only. It buys bandwidth from Peddlers running the Linux or macOS server described in the companion PRDs. It does not relay traffic for others and does not produce Medallions; the whitepaper does not require customers to be Peddlers (§5.1).

## 2. Goals and Non-Goals

### Goals

1. Carry the device's web traffic through a chain of the user's chosen length, with layered encryption so that each hop can read only its own instructions (§8.3).
2. Select sellers in a way that gives an attacker no better than its share of the Market: uniform random choice among affordable chains (App. A.6).
3. Pay every hop with tickets, off-chain, with no on-chain transaction per seller or per session (§7.5).
4. Hold the user's keys and deposits on the device. No account, no email address, no identity collected by anyone.
5. Fail closed. If the chain is down, traffic does not fall back to the direct path unless the user has turned that protection off.
6. Keep the cost visible: what the user is paying per gigabyte, what has been spent, and how much service the remaining deposit will buy.
7. Remain usable on a phone: bounded battery drain, bounded cellular data overhead, and recovery from network changes without user action.

### Non-Goals

- Acting as a relay or proxy. iOS background execution limits and the Medallion proof-of-work make this impractical on a phone. (§11.1 notes proof-of-space might change this later.)
- Hidden services or content hosting (§11.3).
- Stronger-than-pseudonymous payments. The app implements the key-separation measures of §7.10; zero-knowledge payment privacy is future work in the whitepaper and here.
- An exchange. The app holds and spends SPEECH. How users acquire SPEECH is an open question (Section 12), and the first releases assume the user already has it.
- iPad-specific layouts and Android. The macOS client is a separate product with its own PRD. All clients share the protocol core and the tunnel core (`ARCHITECTURE.md`).

## 3. Users

**Privacy-conscious user.** Has open Internet access and does not want an ISP or a VPN company to hold their browsing history. Comfortable installing a wallet. Wants reasonable speed, is willing to pay a premium over a conventional VPN for the security properties (App. A.6).

**User behind a restrictive firewall.** Internet access is provided by an adversary (App. B.3). Needs help finding entry nodes, needs traffic that does not stand out, and may not be able to reach Solana RPC providers or the App Store directly. The most demanding user; served fully only in the third milestone.

**User who wants a different exit location.** Wants to reach a site that blocks their region. Cares about speed and price more than chain length. A zero-relay chain serves this user and is, per the whitepaper, equivalent to a VPN whose provider is chosen at random each session and holds no personal information (App. B.1).

## 4. Milestones

The same three milestones are used in every product's PRD so that they can be tested against each other at each stage.

| Milestone | Network | What the app does |
|---|---|---|
| M1: Direct | Solana devnet, a configured list of servers | Packet tunnel, one-hop chain (proxy only), deposits, ticket issuance, balance display. No Market. Internal testing only. |
| M2: Market | Solana devnet or testnet, a test Market | Medallion verification, Market navigation, real-Market identification, random selection subject to total cost, multi-hop chains, bandwidth burning, chain repair. TestFlight. |
| M3: Public | Solana mainnet | Bootstrapping over multiple channels, Solana queries carried over the chain, hardening, App Store submission. |

## 5. User Experience

### 5.1 First run

1. A short explanation of what the app does and what it does not protect against. No sign-up.
2. Create a new wallet or restore one from a recovery phrase. On creation, the user is shown the recovery phrase and must confirm it before funding.
3. iOS asks for permission to add a VPN configuration.
4. Funding screen: shows the wallet's address as text and QR code, the SPEECH and SOL balances, and what is needed to start (Section 6.5).
5. Once funds arrive, the app proposes a deposit split between ticket fund and penalty escrow, explains the withdrawal delay, and asks the user to confirm the on-chain transactions.

### 5.2 Main screen

- One connect control.
- State: disconnected, finding the Market, building chain (with hop progress), connected, repairing, blocked (kill switch active, no chain).
- Current privacy mode and chain length.
- Remaining balance, expressed both in SPEECH and as an estimate of data remaining at the current price.
- Session figures: data carried, amount spent, effective price per gigabyte. If bandwidth burning is on, padding is shown separately from real traffic.

The app does not display a map with the user's "location," and by default does not show hop IP addresses. An advanced view shows the chain: one row per hop with its role, its price, and how long it has been in use.

### 5.3 Privacy modes

The user chooses a mode; each mode is a preset over chain length and bandwidth burning. The presets below are a proposal derived from the tables in App. B.1.

| Mode | Chain | Burning | Protects against |
|---|---|---|---|
| Fast | proxy only | off | The user's ISP and the website learning each other. The proxy alone can relate user to site. |
| Private (default) | 2 relays + proxy | optional | Any single seller. Relation requires two colluding sellers or a seller colluding with an ISP or the site. |
| Maximum | 3 relays + proxy | on | Every relation requires at least three colluding parties; surviving timing attacks require control of relay 2. |

Each mode shows its expected cost relative to Fast (a chain of four sellers costs roughly four times the bandwidth, plus padding if burning is on). Advanced settings allow chain length and burn rate to be set directly.

### 5.4 Wallet

- Balances: spendable SPEECH, SOL, ticket fund, penalty escrow, pending withdrawals with time remaining.
- Add funds to deposit; begin withdrawal; complete withdrawal once unlocked.
- Recovery phrase export behind device authentication.
- A plain-language explanation of the penalty escrow and of the fact that payments are probabilistic: the ticket fund goes down in steps when a seller's ticket wins, not smoothly with usage.

### 5.5 Settings

- Kill switch (on by default).
- Connect on demand: always, on untrusted Wi-Fi, never.
- Maximum price per gigabyte the user will pay for a chain (the budget used in seller selection).
- Bandwidth burning: rate, and whether it is allowed on cellular.
- Solana RPC endpoints: defaults, plus user-supplied.
- Bootstrap sources (M3).
- Diagnostics export, generated locally and shared only by explicit user action.

## 6. Functional Requirements

Requirement IDs are stable handles for planning and testing. Each is tagged with the milestone in which it is first required.

### 6.1 Tunnel

The whitepaper's proxy accepts one kind of exit request: open a TLS connection to a host given by name, never by raw IP address (§8.1). iOS, on the other hand, hands a VPN raw IP packets. Bridging the two is the central engineering requirement of this app and is not addressed in the whitepaper.

- **TUN-1 (M1).** Implement the tunnel as a `NEPacketTunnelProvider` app extension that claims the default route for IPv4 and IPv6.
- **TUN-2 (M1).** Terminate TCP flows inside the extension with a user-space TCP/IP stack, and carry each flow's byte stream over the chain as one proxied connection. TLS remains end to end between the originating app and the website; the proxy forwards bytes and sees only the hostname and the plaintext parts of the handshake (App. B.1).
- **TUN-3 (M1).** Answer DNS queries locally with synthetic addresses and keep a table from synthetic address to hostname. No DNS query leaves the device. When a flow opens to a synthetic address, the hostname from the table is the name sent in the Initial Web Connection request. The proxy performs the real resolution.
- **TUN-4 (M1).** For a flow to a non-synthetic address (an app that resolved names by its own means), read the server name from the TLS ClientHello and use it. If there is no readable name, drop the flow.
- **TUN-5 (M1).** Drop traffic the protocol cannot carry: UDP other than DNS, including QUIC, and TCP that is not TLS. Reject QUIC in a way that makes clients fall back to TCP promptly. Count dropped flows by category and show the counts in the advanced view so that users can see why an app is not working.
- **TUN-6 (M1).** Kill switch: while enabled, no packet leaves the device outside the tunnel, including while a chain is being built or repaired and across extension restarts. Use the system's include-all-networks facility and verify its behavior on each supported iOS version.
- **TUN-7 (M1).** Survive network changes (Wi-Fi to cellular, sleep and wake, loss of signal) by re-establishing the first-hop connection and resuming the existing chain where possible, rebuilding otherwise.
- **TUN-8 (M2).** Connect-on-demand rules as described in Section 5.5.
- **TUN-9 (M1).** Exclude local-network traffic from the tunnel only if the user enables it. Default is to tunnel or drop.

### 6.2 Market

- **MKT-1 (M2).** Verify a Peddler's founding Medallion and current Medallion: for each, recompute the seed, check the Ed25519 signature, check that the block hash is the correct one for the stated cycle, and check the Equihash solution. Check that both carry the same public key, that the claimed address is the hash of the founding Medallion, and that the position has not expired (§5.4, §5.9, §6.3, App. C). Reject Peddlers whose Medallion is not current.
- **MKT-2 (M2).** Navigate the Market: connect to an entry Peddler, fetch its Medallion and signed routing table, and pay it to forward to the listed Peddler closest to the target address, repeating until the target is reached (§5.2). Verify every routing table's signatures along the way.
- **MKT-3 (M2).** Select Peddlers at random by generating a uniformly random 256-bit address and locating the Peddler closest to it (§5.1).
- **MKT-4 (M2).** Identify the real Market. For each candidate Market reachable from the available entry Peddlers, traverse to a random address, keep the routing tables seen, and compute a density estimate from every hop except the first two. Use the Market with the largest estimated computational power (§5.7).
- **MKT-5 (M2).** Call List Services on candidate Peddlers to learn roles, prices, terms, and proxy whitelists (§5.2, §5.8).
- **MKT-6 (M2).** Pay for all Market operations with tickets, like any other traffic (§5.2).
- **MKT-7 (M1).** In M1 only, replace MKT-1 through MKT-6 with a server list supplied in configuration.

### 6.3 Chain construction and maintenance

- **CHN-1 (M2).** Seller selection follows the whitepaper's reference strategy: gather a random subset of sellers, enumerate the chains of the required length that fit within the user's budget, and choose one uniformly at random (App. A.6). No weighting by price, latency, or any other attribute that a seller controls.
- **CHN-2 (M2).** Never use the same seller twice in one chain. Treat sellers sharing an IP prefix as the same seller for this purpose. (The prefix rule is an addition to the whitepaper.)
- **CHN-3 (M2).** Build the chain as specified in App. G.6: connect to the guard from its contact record, navigate from the guard to each further seller, carry the link descriptions between adjacent sellers, and open a session with each over the new link. Each session has its own keys, so each hop can remove only its own layer (§8.3, App. G.4, G.5).
- **CHN-4 (M2).** Guard node: select the first hop at random through the Market like any other seller, record its continuity key, and keep it across sessions and across its regenerations, so that the user's IP address is exposed to as few parties as possible (§8.2). On reconnecting, ask the guard for its founding Medallion, current Medallion, and continuity statement, and verify the statement against the recorded key. If the guard cannot be reached or cannot show a current position, select a new one at random (§5.9).
- **CHN-4a (M2).** Keep established chains through the regeneration of their sellers. Accept the successor Medallion and continuity statement each seller sends before its position expires, and verify both (§5.9, App. C).
- **CHN-4b (M2).** Ask the guard for its current Medallion at unpredictable times, at least once per regeneration interval. Replace a guard that fails. For other hops, treat a failure as a reason to rotate early (§5.9).
- **CHN-5 (M2).** Bandwidth burning: instruct the second hop, using Burn at Rate, to send to the client at a fixed rate, and send upstream at a fixed rate, filling with Dummy Data. Not available on chains with fewer than two sellers. Support the variable-rate profiles of §8.2 in M3.
- **CHN-6 (M2).** Proxy selection respects whitelists. If the chosen proxy does not serve a requested host, open a second proxied path through a proxy that does. Prefer proxies with open policies when the user's traffic is varied, and keep the number of simultaneous proxies small.
- **CHN-7 (M2).** Repair: when a hop fails, stalls, or delivers below its advertised terms, replace it. When a loss cannot be attributed to one of two adjacent hops, replace both (App. B.4). Never replace the guard as a first response to a fault further down the chain.
- **CHN-7a (M2).** Send PROBE to each seller on a route at unpredictable times. When sellers beyond some point stop answering, abandon the route, replace the seller on each side of the break, and do not pair those two again. Count breaks adjacent to the guard and replace a guard whose routes break more often than its other sellers' failure rate explains (App. G.5).
- **CHN-8 (M2).** Rotate relays other than the guard, and the proxy, on a schedule and at session start. Interval to be set during testing.
- **CHN-9 (M1).** Enforce the client side of the balance of trade: prepay each hop by no more than a configured amount of service, on the order of a thousand packets, and stop paying a hop that stops delivering (§7.9).

### 6.4 TLS checks

The proxy is a stranger on the path of every connection (App. B.2). The client sees each handshake as it passes through the tunnel and applies the following.

- **TLS-1 (M2).** Refuse to carry a connection whose handshake settles on a protocol version or cipher suite on a maintained list of insecure choices.
- **TLS-2 (M2).** Where the server's certificate chain is visible in the handshake (TLS 1.2 and earlier), validate it independently against the hostname and block the connection on failure.
- **TLS-3 (M2).** Report blocked connections to the user with the hostname and the reason. Allow a per-host override in advanced settings.

### 6.5 Payments and wallet

- **PAY-1 (M1).** Generate a root seed on the device and derive all keys from it hierarchically: funding keys, a creator key and a separate owner key for each deposit, and per-session network keys. The creator key signs tickets. The owner key alone can withdraw (App. D.7). Payment keys are never reused as network identity keys (§7.10).
- **PAY-2 (M1).** Create and fund a deposit: deposit record, ticket fund, and penalty escrow (App. D.2). The opening transaction is signed in the app with both the creator key and the owner key. Show the storage deposits these accounts require in SOL and that they are refundable.
- **PAY-3 (M1).** Recommend deposit sizes. The ticket fund should hold a multiple of the largest face value in use, since an honest customer paying several sellers from one deposit can be slashed by several tickets winning at once (App. D.6). The penalty escrow should meet the minimum most sellers require. Warn before the user confirms a split that sellers are likely to refuse.
- **PAY-4 (M1).** Issue tickets as specified in App. D.3 and D.4: obtain a fresh commitment from the seller for each ticket, choose face value, win probability, decay start, and expiry from the seller's published terms, sign the ticket hash with the deposit's creator key, and deliver the ticket. Pay in advance and pay the last seller in a chain with tickets sent directly. Pay each other seller through its successor with Ratchet Ticket, so that a seller is paid only while its forwarding works (§8.1, App. G.7).
- **PAY-5 (M1).** Refuse terms outside limits the app sets: face value above a fraction of the ticket fund, expected value per ticket above the configured prepayment bound, validity windows that are implausibly long.
- **PAY-6 (M1).** Track the expected value of all tickets issued and the on-chain balance of the ticket fund. Show spending as expected value, and reconcile against the chain when redemptions appear.
- **PAY-7 (M1).** Low-balance handling: warn at a configurable threshold, and stop issuing tickets before the ticket fund falls below the largest face value in use. A deposit must never be drawn into the overspending condition by the app's own behavior.
- **PAY-8 (M1).** Withdrawal, signed with the deposit's owner key: record a request, show the unlock time, complete the withdrawal after the delay (App. D.2). Explain that sellers will decline tickets from a deposit with a pending withdrawal.
- **PAY-9 (M2).** Multiple deposits: support several deposit accounts in use at once and assign them so that one deposit pays few sellers and is retired after limited use (§7.10). The default number and lifetime are to be set against the cost in locked funds.
- **PAY-10 (M3).** Support more than one version of the payment program at once, since versions are deployed as new programs (§7.5).
- **PAY-11 (M1).** Refuse to use a payment program whose upgrade authority has not been revoked. The accepted program addresses ship with the app.
- **PAY-12 (M1).** Send and receive SPEECH and SOL to and from external addresses.
- **PAY-13 (M1).** Claims: if a deposit has been slashed, show what it owes and to how many sellers, explain that nothing can be withdrawn from it until those claims are paid, and offer to pay them by refilling the ticket fund and settling each claim (App. D.7). Stop issuing tickets on a deposit with claims outstanding.

### 6.6 Solana access

- **SOL-1 (M1).** Read block hashes, account balances, and deposit state, and submit transactions, through configurable RPC endpoints over HTTPS.
- **SOL-2 (M2).** Use at least two independent sources for the block hashes that anchor Medallion verification and refuse to proceed when they disagree (App. B.3).
- **SOL-3 (M3).** Once a chain is up, send all Solana queries through it, so that the RPC provider does not see the device's IP address alongside its deposit accounts (§7.8, §11.4). Before a chain is up, make only the queries needed to verify Medallions.
- **SOL-4 (M3).** Do not treat information about the user's own deposit that arrives through a single proxy as authoritative; require agreement from independently chosen paths (§11.4).

### 6.7 Bootstrapping

- **BOOT-1 (M2).** Ship with a set of entry Peddler sources and accept additional ones from the user (pasted text or QR code).
- **BOOT-2 (M2).** Assume some entry Peddlers belong to an attacker. Entry points are inputs to MKT-4 and are never trusted on their own.
- **BOOT-3 (M3).** Proof-of-work bootstrapping over several channels: the app produces a challenge, the user carries it over whichever channel works (web, email, a messaging platform), and pastes the reply back (App. B.3). The proof-of-work must be sized for a phone.
- **BOOT-4 (M2).** Cache entry Peddlers and the guard between sessions so that a returning user does not need to bootstrap again.

## 7. Non-Functional Requirements

### 7.1 Privacy

- **PRV-1.** No accounts, no sign-in, no advertising identifiers, no third-party analytics or crash-reporting SDKs.
- **PRV-2.** The app makes no network connection to any server operated by the publisher during normal use. Entry sources and RPC endpoints are the only fixed destinations, and both can be replaced by the user.
- **PRV-3.** Nothing about destinations is written to persistent storage: no hostnames, no DNS table, no per-flow records. Session counters are kept in aggregate.
- **PRV-4.** Diagnostics are generated on the device, reviewed by the user, and shared only by explicit action. They contain no keys, no addresses of the user's deposits, and no hostnames.
- **PRV-5.** Apply the rule the whitepaper sets for peers (§4.1) to the client as well: do not store or share behavioral information except as needed to provide the service.

### 7.2 Security

- **SEC-1.** The root seed is stored in the Keychain, bound to the device, and released only after device authentication. It is never available to the tunnel extension.
- **SEC-2.** The tunnel extension holds only the creator keys of deposits currently in use and the session network keys. It never holds an owner key, so nothing in the extension can withdraw. A creator key can still spend its deposit's ticket fund by signing tickets, which is its purpose, so the app keeps the ticket fund of each deposit small (App. D.7). Because the extension must sign tickets while the phone is locked, these are stored with after-first-unlock accessibility in a keychain group shared between app and extension. (The Secure Enclave does not support Ed25519, so these keys cannot be generated inside it.)
- **SEC-3.** On-chain transactions that open a deposit, move funds out of the wallet, or begin or complete a withdrawal are signed in the app with the owner key or a funding key, after device authentication, never in the extension.
- **SEC-4.** All protocol parsing in the extension is written in a memory-safe language.
- **SEC-5.** An independent security review is completed before M3. The protocol core and the tunnel core are reviewed once for all products. A further review covers what is specific to this app: the extension's key handling and the app itself.

### 7.3 Performance and resource use

Targets are provisional and will be replaced by measurements (§9.3).

| Measure | Target |
|---|---|
| Time from tap to connected, returning user, Private mode | under 10 seconds |
| Time from tap to connected, first run, including Market identification | under 60 seconds |
| Throughput on a 3-seller chain | limited by sellers, not by the client, up to 50 Mbit/s |
| Chain repair, single failed hop | under 5 seconds |
| Extension memory | within the iOS limit for packet tunnel extensions at all times, with a margin of at least 20% |
| Battery, connected and idle, burning off | under 3% per hour |
| Payment overhead on the wire | under 1% of carried bytes |

- **PERF-1.** The memory limit for packet tunnel extensions is the hardest platform constraint. The transport is WebRTC (§10.1); the extension uses a data-channel-only implementation without media components, and flow tables are bounded.
- **PERF-2.** Signature operations stay off the packet path. Tickets pay for batches of packets (§7.5).
- **PERF-3.** Bandwidth burning consumes data and battery whether or not the phone is in use. It is off on cellular by default, and the app shows its hourly data cost before it is enabled.

### 7.4 Platform

- Minimum iOS version: proposed iOS 17. To be confirmed.
- Accessibility: full VoiceOver support, Dynamic Type, no information conveyed by color alone.
- Localization: English at M2. Languages for M3 chosen with the firewall-circumvention audience in mind.

## 8. Architecture

Four parts, laid out as `ARCHITECTURE.md` describes:

1. **App.** SwiftUI interface, wallet screens, on-chain transactions, settings. Starts and stops the tunnel through `NETunnelProviderManager`.
2. **Tunnel extension.** `NEPacketTunnelProvider`, packaged as an app extension. Hosts the two shared cores and supplies their input and output.
3. **Shared cores, in Rust.** The protocol core (wire formats, sessions, tickets, Medallion verification, Market navigation, selection, chain construction, wallet key derivation, Solana client) is the one the servers and the macOS client use. The tunnel core (user-space TCP/IP stack, DNS responder, flow table, TLS checks) is shared with the macOS client. Neither depends on any Apple framework, and neither does input or output of its own.
4. **Shared Swift package**, `clients/apple/`: wallet and settings models and the bindings to the Rust cores, used by both Apple apps.

What is specific to the iPhone is therefore small: the screens, the extension's entry points, keychain handling, and the work of fitting the shared cores inside the extension's memory limit and the phone's battery.

The app and the extension communicate through the provider message interface and a shared app-group container that holds settings and aggregate counters only.

## 9. Dependencies

- The Linux server at the matching milestone.
- The shared cores. The build plan assumes the macOS client is built first and delivers most of them. If the iPhone client goes first, that work moves into this product's plan.
- The payment program deployed on the target Solana cluster, and the SPEECH token mint. Neither is specified by this document.
- The wire protocol of whitepaper App. G, version 1. It is provisional, and the items it leaves open (App. G.11) include the bootstrapping messages and Solana queries over a chain, both needed for M3.
- Network parameters that the whitepaper leaves provisional: Medallion cycle length (150 slots), regeneration interval (4,000 slots), handover window (600 slots), Equihash parameters, decay interval, withdrawal delay.
- Entry Peddler sources, and for M3 the bootstrapping service.
- An Apple Developer account enrolled as an organization, with the Network Extension entitlement.

## 10. App Store and Legal Constraints

These need review by counsel and against the current App Store Review Guidelines before M3. They are listed because several could change the product.

- VPN apps must be published by an organization, must use the NetworkExtension APIs, and must disclose data handling. The app's data handling is favorable here, since it collects nothing.
- The app is a non-custodial wallet for a token. The guidelines for cryptocurrency wallets and for purchases that unlock functionality both apply, and their interaction determines whether and how the app may help a user acquire SPEECH.
- The app uses encryption and requires export compliance documentation.
- VPN apps are restricted or require licenses in some countries. Those are the countries where the firewall-circumvention user lives. Distribution to that audience may not be possible through the App Store at all, which affects how much M3 circumvention work pays off on this platform.
- Some iOS system traffic is known to bypass VPN tunnels. The app's description of the kill switch must be accurate about this.

## 11. Success Measures

The app has no telemetry, so these are measured in testing, from on-chain data, and from opt-in diagnostics.

- M1: a test device browses the web for 24 hours through a one-hop chain, paying with tickets on devnet, with the server's redeemed total within the expected statistical range of the client's issued expected value.
- M2: the app picks the real Market over a counterfeit one in every trial of an adversarial test in which the attacker supplies most of the entry points. Selection frequency of attacker-controlled sellers in a simulated Market matches the attacker's share within sampling error.
- M2: no packet observed outside the tunnel in a capture-based leak test covering connect, disconnect, repair, network change, and extension crash.
- M3: performance targets of Section 7.3 met on the oldest supported device.
- M3: security review complete with no unresolved high-severity findings.

## 12. Risks and Open Questions

**Protocol coverage.** The whitepaper's proxy carries TLS to named hosts and nothing else. A device-wide VPN built on it cannot carry QUIC, other UDP (voice and video calls, many games), or plain TCP protocols. Users will experience this as apps that do not work. Options: accept it and document it; add a general TCP exit service and a UDP exit service to the protocol, which changes the risk profile of running a proxy (§5.8); or offer a per-app mode instead of a device-wide one. This is the largest product decision outstanding.

**Supply of guards.** A guard must be a Peddler the client can connect to directly from a stored contact record (§8.2, App. G.2), which rules out Peddlers behind address translators. If few honest Peddlers are directly reachable, an attacker who makes all of its own reachable holds a larger share of guards than of the Market. A guard whose address changes while the user is away cannot be found again, and the client must select a new one.

**Acquiring SPEECH and SOL.** A new user needs both before the app does anything. Requiring an outside exchange is a severe onboarding barrier. Selling credit through in-app purchase would put a custodial intermediary and Apple's payment records between the user and the network, which works against the purpose of the product. Fee sponsorship (§7.7) removes the need for SOL but not for SPEECH.

**Linkable deposits.** Using a separate deposit per seller limits what redemptions reveal (§7.10), but every deposit is funded from somewhere, and funding them from one wallet links them on-chain. Each also locks storage deposits and escrow. Until a stronger mechanism exists, the app should state plainly that payments are pseudonymous.

**Solana access before the chain exists.** To verify Medallions the app needs a recent block hash before it has a chain to fetch it through. That first query shows an RPC provider, and a firewall, that the device is talking to Solana (App. B.3). SOL-3 limits the exposure but does not remove it.

**Extension memory.** WebRTC, a TCP/IP stack, the cell ciphers, Medallion and routing-table verification, and flow state all have to fit in the extension's memory limit, on code that the macOS client shares and that has no such limit there. If they do not fit, the transport or the stack must change for both clients. The build plan tests this first.

**Whitelisted proxies.** If most proxies publish narrow whitelists, a phone's varied traffic needs many proxies at once, each of which learns part of the user's activity and each of which needs payment setup. The size of this problem depends on operator behavior that cannot be known in advance.

**Cost.** A three-relay chain with burning costs a multiple of a conventional VPN's effective price, and the selection strategy deliberately pays more than the cheapest offer. Whether users accept the premium determines whether Private can remain the default.

**Probabilistic spending.** A ticket fund that drops in steps, and that can be slashed when several tickets win at once, is unfamiliar. The wallet's explanations (Section 5.4) need user testing.

**Battery and data on cellular.** Fixed-rate padding runs against how phones conserve power. Maximum mode may be practical only on Wi-Fi and external power.
