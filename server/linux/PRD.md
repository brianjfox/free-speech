# Product Requirements: Free Speech Server for Linux

| | |
|---|---|
| Status | Draft 0.1 |
| Date | December 23, 2026 |
| Design reference | `whitepaper/whitepaper.md`, version 0.3.1 |
| Companion document | `clients/iphone/PRD.md` |

> "Free Speech" is the working name used in the whitepaper. It appears here as a placeholder for the product name, the network name, and the token (SPEECH). The program names `peddlerd` and `peddlerctl` are also placeholders.

Section references such as (§8.1) and (App. D.6) point into the whitepaper. Where this document adds something the whitepaper does not specify, it says so.

## 1. Summary

A Linux daemon that sells bandwidth on the Free Speech Market. In the whitepaper's terms it is a Peddler: it produces Medallions to earn and keep a place in the Market, maintains a signed routing table, forwards traffic as a relay, optionally connects to websites as a proxy, and is paid with probabilistic micropayment tickets that it redeems through the payment program on Solana.

The operator installs a package, supplies a payout address and a source of Solana data, sets prices and an exit policy, and starts the service. From then on the daemon runs unattended: it keeps its Medallion current, rejoins the Market at each regeneration, checks every ticket, redeems the winners, and reports earnings and health.

The iPhone client in the companion PRD is this server's first customer. The two are developed against each other at each milestone.

## 2. Goals and Non-Goals

### Goals

1. Implement the complete Peddler role: the four Peddler operations (§5.2), signed routing (§5.5), Medallion generation and verification (§6, App. C), and the relay specification (§8.1).
2. Get paid correctly. Verify every ticket before giving service, redeem every winning ticket before it decays, and never pay a fee for a redemption that will fail (App. D.5, D.6).
3. Run unattended on commodity hardware, including behind residential NAT.
4. Let cautious operators limit their exposure: relay-only operation, and proxy operation restricted to a whitelist of sites (§5.8).
5. Keep no record of customer behavior beyond what is needed to deliver the service that was bought (§4.1).
6. Protect the operator's money: hot keys hold as little as possible, and earnings move to an address the server cannot spend from.

### Non-Goals

- The payment program and the token. Both are on-chain components specified elsewhere; this server is a client of them.
- The bootstrapping service that hands out entry Peddler addresses in exchange for proof-of-work (App. B.3). It is a separate service. This server only needs to be discoverable by it.
- A customer-side tunnel. A Linux VPN client is a separate product that would reuse the protocol core.
- A graphical interface. Administration is by configuration file, command line, and metrics endpoint.
- Lightweight in-browser relays (§8.1) and rendezvous nodes for hidden services (§11.3).
- A Solana validator or RPC node. The server uses one; it does not include one.

## 3. Operators

**Data-center operator.** Runs one or more servers with ample bandwidth and wants income from it. Comfortable with systemd, firewalls, and key management. May run many Peddler identities across a fleet and wants to monitor them centrally. Cares about revenue per unit of bandwidth and per unit of compute spent on Medallions.

**Residential operator.** Runs a small machine at home on spare bandwidth. Behind NAT with no ability to open ports reliably. Most likely to want relay-only or whitelist-only operation, because open proxying from a home address carries personal risk (§5.8). Needs safe defaults and clear guidance on that risk. The whitepaper counts on this operator: residential exits are what make the network hard to block (App. B.4).

**Whitelist proxy operator.** Willing to carry traffic to a known set of large sites and nothing else. Needs the whitelist to be simple to express and strictly enforced.

## 4. Milestones

The same three milestones are used in the iPhone PRD.

| Milestone | Network | What the server does |
|---|---|---|
| M1: Direct | Solana devnet | Accepts direct connections from configured clients, acts as proxy, verifies and redeems tickets, enforces balance of trade. No Market, no Medallions. |
| M2: Market | Solana devnet or testnet, a test Market | Medallion generation and verification, Market join with signed routing, regeneration, relay role with all control segments, pricing and List Services, whitelists. |
| M3: Public | Solana mainnet | Hardening, redundancy of Solana sources, direct transaction submission, packaging for general release, security review. |

## 5. Operator Experience

### 5.1 Install and first start

1. Install a signed package (`.deb`, `.rpm`) or run the container image. The package creates an unprivileged service user and a systemd unit.
2. Run `peddlerctl init`. It generates the server's hot keys, writes a commented configuration file, and prints what remains to be supplied: a payout address, at least two Solana RPC endpoints, roles, and prices.
3. Fund the fee account with a small amount of SOL for redemption fees and receipt storage deposits.
4. Run `peddlerctl check`. It verifies that the Solana sources agree, the fee account is funded, the payment program address is one the build accepts, the host can solve a Medallion well inside one cycle, and WebRTC connectivity works from this network.
5. Start the service. `peddlerctl status` shows progress: solving Medallion, joining Market, serving.

The default configuration is relay-only. Becoming a proxy is an explicit choice, and `peddlerctl` explains the difference in exposure when the operator makes it.

### 5.2 Day to day

- `peddlerctl status`: Market membership, current cycle and Medallion state, time to next regeneration, connection count, traffic rate, unredeemed winning tickets, fee account balance.
- `peddlerctl earnings`: redeemed amounts by period, fees paid, storage deposits outstanding and recovered, expected value of tickets received against amount actually won.
- `peddlerctl drain`: stop accepting new connections, let existing ones finish, leave the Market.
- Configuration reload without dropping connections for changes to prices, whitelist, and limits.

### 5.3 Alerts

The daemon raises a condition, visible in status, logs, and metrics, when:

- Medallion solve time exceeds a set fraction of the cycle.
- The fee account cannot cover a set number of redemptions.
- A winning ticket is approaching its decay start without having been redeemed.
- Solana sources disagree or are unreachable.
- The server has been disconnected from the Market.
- Realized ticket income departs from expected value by more than chance plausibly explains, which suggests a fault or an attack.

## 6. Functional Requirements

Requirement IDs are stable handles for planning and testing. Each is tagged with the milestone in which it is first required.

### 6.1 Identity and Medallions

- **MED-1 (M2).** Generate a Medallion by Algorithm 1 of App. C: generate an Ed25519 key pair, obtain the block hash of the first slot of the current cycle that contains a block, sign it, derive the seed, and find an Equihash solution at the network's parameters.
- **MED-2 (M2).** Produce a new solution for each Medallion cycle, in time to present it before peers drop the connection (§5.2, §6.1). The provisional cycle is 150 slots, about one minute, so proof-of-work is a continuous load.
- **MED-3 (M2).** Bound the resources given to Medallion work (cores, memory) by configuration, and keep the packet path responsive while solving.
- **MED-4 (M2).** Verify the Medallions of all Market connections every cycle and drop any that cannot supply a valid one or whose position has expired (§5.4, §5.9). Verification covers the founding Medallion and the current one: signature, seed, block hash for the stated cycle, and Equihash solution for each, the same public key in both, and the match between the address and the hash of the founding Medallion. Retain cycle block hashes for at least one regeneration interval for this purpose (§6.3).
- **MED-5 (M2).** Regenerate by handover (§5.9). A position expires one regeneration interval (provisionally 4,000 slots, a little under 30 minutes) after the first slot of its founding cycle. Within the handover window before expiry (provisionally 600 slots), generate a new key, produce a founding Medallion, and join the Market at the new address while the old position continues to serve. Compute Medallions for both positions during the overlap.
- **MED-6 (M2).** Service connections, those carrying customer chains, are not closed when this server's position or a peer's position expires. They end when payment stops, the balance of trade passes its limit, or the customer closes them (§5.9).
- **MED-6a (M2).** Hold a long-lived continuity key, separate from Medallion keys and payment keys, and publish its public half in List Services. For each position, produce the continuity statement of App. C. Before a position expires, send the successor's founding Medallion and continuity statement over every service connection. Answer a customer's request for the current Medallion, founding Medallion, and continuity statement at any time (§5.9).
- **MED-7 (M2).** Run more than one Peddler identity on a host when the operator configures it and the hardware allows. Market weight is proportional to computation (§5.1), so this is how an operator with more compute earns more positions.
- **MED-8 (M2).** Keep network parameters (cycle length, regeneration interval, Equihash parameters) in versioned configuration shipped with the build, not hard-coded, since the whitepaper leaves them to be set during testing.
- **MED-9 (later).** Algorithm 2, interactive generation, is a proposal needing analysis (App. C). Not required at any milestone here; the Medallion code should not preclude it.

### 6.2 Market

- **MKT-1 (M2).** Join the Market through an entry Peddler: locate the forced connections for the new address, select the witness Peddler from the hash of the connection list, assemble the three proofs as chains of signed routing tables, and obtain signatures from each forced connection (§5.5).
- **MKT-2 (M2).** Act as a forced connection and as a witness for other joining Peddlers: check their proofs fully and sign only when all three hold and the joining position's founding Medallion is fresh, meaning its founding cycle is the current cycle or the one before it (§5.9).
- **MKT-3 (M2).** Maintain the signed routing table as Peddlers join, leave, and regenerate. Forced connections are determined by the addresses in the Market and never by preference (§5.3).
- **MKT-4 (M2).** Serve the four Peddler operations (§5.2): List Services; Get Routing Table and Medallion; Relay Traffic to a peer in the routing table; Purchase Service.
- **MKT-5 (M2).** Before joining, identify the real Market by the density-and-traversal method of §5.7, and refuse to join a Market that scores lower than another reachable one.
- **MKT-6 (M2).** Pay for the server's own Market operations with tickets, as any customer would (§5.2). This means the server holds a deposit as well as a payout account.
- **MKT-7 (M2).** Give no service on credit. The only unpaid exchanges are those needed to state terms and exchange a ticket commitment, and these are rate-limited per peer (App. E.2).

### 6.3 Transport

- **NET-1 (M1).** All connections use WebRTC data channels (§10.1) carrying fixed-size cells, with a session per customer per route established by the handshake of App. G.4 and relay cells processed as in App. G.5.
- **NET-1a (M2).** Form links from carried descriptions: produce a signed link description on request, accept one delivered over a route, and verify the peer's certificate against it (App. G.2, G.6).
- **NET-2 (M2).** Operate behind NAT without manual port forwarding wherever WebRTC's traversal can manage it. `peddlerctl check` reports the NAT situation and whether the host is suitable as an entry point.
- **NET-3 (M2).** Hold no open listening port except while a link is being set up, unless configured as directly reachable. A directly reachable server publishes a contact record and keeps one UDP port that answers only connectivity checks carrying credentials derived from that record (App. B.3, App. G.2). Reissue the record when the address or certificate changes. The administrative and metrics interfaces bind to loopback by default.
- **NET-4 (M2).** Sustain the full set of forced connections, up to 256 per identity, together with customer chains, within configured limits on connections, memory, and bandwidth.
- **NET-5 (M1).** Enforce an operator-set ceiling on total bandwidth and a monthly data cap. Stop accepting new connections as a limit approaches instead of degrading existing ones.

### 6.4 Relay

- **REL-1 (M1).** Receive data on any open connection, decrypt at message boundaries, and forward non-control segments to the connection named in the message (§8.1).
- **REL-2 (M2).** Implement the control segments of §8.1: Dummy Data (discard); Burn at Rate (send at a fixed rate, queueing and generating filler to hold it); Ratchet Ticket (pass a ticket to the peer the segment arrived from); Initiate Connection (open a new connection, at setup and for recovery).
- **REL-3 (M2).** Burn at Rate holds its rate accurately. Padding must be indistinguishable on the wire from forwarded data, and the rate must not vary with the real traffic underneath it. Support the variable-rate profiles of §8.2 in M3.
- **REL-4 (M1).** Track the balance of trade on every connection and disconnect when it passes the declared limit (§7.9, §8.1). The limit is published in List Services.
- **REL-5 (M1).** Isolate connections from one another: a slow or abusive connection does not delay others, and per-connection queues are bounded.

### 6.5 Proxy

- **PRX-1 (M1).** Implement Initial Web Connection: open a connection to the named host for the customer's TLS session. Accept host names only and refuse raw IP addresses (§8.1). The server forwards bytes; it does not terminate TLS.
- **PRX-2 (M2).** Whitelist: when configured, connect only to hosts on the list, and publish the list in List Services (§5.8). Host name form and matching rules are those of App. G.9: exact names, and `*.` patterns that match subdomains but not the name itself. Refuse names that are not in normal form.
- **PRX-3 (M1).** Refuse any name that resolves to a loopback, private, link-local, or otherwise non-public address, and re-check on every connection. Without this, a customer could use the proxy to reach the operator's own network. (An addition to the whitepaper.)
- **PRX-4 (M1).** Restrict destination ports by configuration, with port 443 as the default and only entry.
- **PRX-5 (M1).** Resolve names with a resolver the operator configures. Do not log queries.
- **PRX-6 (M2).** Optional outbound address selection, so that an operator can keep proxy traffic on a different address from the one the Market sees.
- **PRX-7 (M1).** The proxy role is off unless enabled. Open proxying (no whitelist) requires a second explicit setting.

### 6.6 Payments

- **PAY-1 (M1).** Issue a fresh random commitment for every ticket and never reuse one after the ticket built on it has won (App. D.4). Random values are stored durably until the ticket is redeemed or expires, so that a restart does not forfeit a winner.
- **PAY-2 (M1).** Verify each ticket as in App. D.5, without touching the chain on the packet path: the commitment is one this server issued; recipient and program are this server's; the expected value covers the service; the face value justifies the redemption cost; decay start and expiry leave time to redeem; the creator's signature is valid.
- **PAY-3 (M1).** Check the creator's deposit from a locally maintained view of the chain: the ticket fund covers the face value with a configured margin, the penalty escrow meets the server's minimum, the deposit has no outstanding claims, and no pending withdrawal would unlock before redemption (App. D.5). Keep the view current by subscription, and refuse further tickets from a creator whose fund is being drawn down faster than it can cover (App. D.6).
- **PAY-4 (M1).** Determine locally whether each ticket wins, by the rule of App. D.5.
- **PAY-5 (M1).** Redeem winning tickets with the two-instruction transaction of App. D.6: the Ed25519 verification followed by the payment program instruction, signed with the recipient key.
- **PAY-6 (M1).** Simulate every redemption before submitting it, since a failed transaction still pays its fee (App. D.6).
- **PAY-7 (M1).** Redeem before decay start. Redemption is queued durably, retried across restarts and chain outages, and ordered by time remaining before decay.
- **PAY-8 (M2).** Batch several redemptions into one transaction when several are waiting and none is close to decay (App. E.5).
- **PAY-9 (M1).** Close receipt accounts after ticket expiry and recover their storage deposits (App. D.6). Report deposits outstanding.
- **PAY-10 (M1).** Publish payment terms in List Services: accepted payment program versions, price, minimum and maximum face value, acceptable win probabilities, required validity windows, minimum penalty escrow.
- **PAY-11 (M2).** Sweep earnings above a threshold to a payout address whose key is not on the server.
- **PAY-12 (M3).** Accept tickets for more than one payment program version at once (§7.5). Refuse any program whose upgrade authority has not been revoked.
- **PAY-13 (M2).** Set priority fees within an operator-set ceiling, raising them as a ticket's decay start approaches.
- **PAY-14 (M1).** Claims: when a redemption is paid only in part, keep the claim it leaves, watch the customer's ticket fund, and submit a settlement when tokens arrive (App. D.7). Redeem winning tickets even when the customer's escrow is already empty. Do not close a receipt while anything is owed on it. Report claims outstanding in `peddlerctl earnings`, separately from income received.

### 6.7 Solana access

- **SOL-1 (M1).** Obtain block hashes, account state, and slot progress from configured RPC endpoints, and submit transactions through them.
- **SOL-2 (M2).** Require at least two independent sources. Cross-check the block hashes that anchor Medallions between sources and with Market neighbors, and stop verifying Medallions on disagreement instead of guessing (App. B.3).
- **SOL-3 (M2).** Handle a skipped first slot of a cycle as the specification states: use the first slot after it that contains a block (§6.3).
- **SOL-4 (M3).** Submit transactions directly to upcoming leaders as an alternative to RPC submission, so that a provider's refusal to forward does not block redemption (§7.8).
- **SOL-5 (M2).** Ride out a chain outage: continue serving on the strength of tickets already verified, within a configured exposure limit, and resume redemption when blocks resume. Decay is measured in slots, so an outage does not itself erode ticket value (App. D.3).
- **SOL-6 (M1).** Support an operator's own Solana node as a source.

### 6.8 Pricing and services

- **PRC-1 (M2).** Operator-set prices per unit of data, separately for relaying and for proxying, published in List Services and in the response to Get Routing Table (§5.2).
- **PRC-2 (M2).** Price changes take effect for new tickets without dropping connections.
- **PRC-3 (M3).** Optional automatic pricing that adjusts within operator-set bounds to hold a target utilization. The whitepaper's selection strategy gives sellers an ordinary downward-sloping demand curve (App. A.5), which is what makes this workable.
- **PRC-4 (M2).** Report utilization against price so that an operator can price by hand.

### 6.9 Administration

- **ADM-1 (M1).** One configuration file, validated at start and on reload, with errors that name the offending setting.
- **ADM-2 (M1).** `peddlerctl` commands: `init`, `check`, `status`, `earnings`, `drain`, `reload`, `keys` (show public keys, rotate hot keys), `version`.
- **ADM-3 (M1).** A metrics endpoint in Prometheus text format with aggregate counters and gauges only.
- **ADM-4 (M1).** Clean shutdown on `SIGTERM`: stop accepting connections, flush the redemption queue to disk, exit within the systemd stop timeout.
- **ADM-5 (M3).** Signed packages for Debian and Ubuntu LTS and for RHEL-compatible distributions, on x86-64 and 64-bit ARM, plus a container image. Builds are reproducible.

## 7. Non-Functional Requirements

### 7.1 Privacy of customers

- **PRV-1.** The server does not write customer IP addresses, destination host names, ticket creator keys, or per-connection traffic figures to logs, metrics, or disk, at any log level available in release builds (§4.1).
- **PRV-2.** State that must be persisted for payment (unredeemed tickets and their random values) is deleted when the ticket is redeemed or expires.
- **PRV-3.** Metrics are aggregates with no per-peer labels.
- **PRV-4.** No telemetry is sent to the publisher.

### 7.2 Security

- **SEC-1.** The daemon runs as an unprivileged user with no capabilities, under systemd sandboxing: read-only system directories, private temporary directory, no new privileges, restricted address families and system calls.
- **SEC-2.** Keys with different exposure. The Medallion key is short-lived and replaced at each regeneration. The continuity key is long-lived and must be on the server; its loss costs the operator its returning customers, and its theft lets another party claim them, so it is backed up and can be replaced by the operator. The recipient key signs redemptions and must be on the server; it holds only unswept earnings. The fee account holds a small SOL float. The payout key is never on the server.
- **SEC-3.** All input from peers is treated as hostile. Protocol parsing is written in a memory-safe language and is fuzz-tested. Every peer-controlled quantity that drives allocation or computation is bounded.
- **SEC-4.** Resistance to economic denial of service (§4.2): every operation that costs the server bandwidth or computation is paid for, and work done before payment is bounded per peer and in total.
- **SEC-5.** The server does not interfere with traffic it carries. This is stated because the client checks for it (App. B.2), and because a server that altered traffic would be evicted by customers.
- **SEC-6.** An independent security review is completed before M3.

### 7.3 Performance and reliability

Targets are provisional and will be replaced by measurements (§9.3).

| Measure | Target |
|---|---|
| Forwarding throughput, relay role, 4-core host | 1 Gbit/s aggregate |
| Added latency per hop under moderate load | under 5 ms |
| Ticket verification | under 100 microseconds, off the per-packet path |
| Winning tickets redeemed before decay start, chain available | 100% |
| Medallion ready before the cycle deadline | 99.9% of cycles on recommended hardware |
| Market rejoin at regeneration | complete before the old position is dropped |
| Memory outside Medallion work | under 512 MB at 1,000 chains |
| Unattended operation | 30 days without intervention |

- **REL-A.** Crash recovery loses no winning ticket and no unexpired commitment.
- **REL-B.** Recommended hardware is published once Equihash parameters are fixed. `peddlerctl check` measures the host against the current parameters.

## 8. Architecture

One daemon, structured as these components around the shared protocol core:

| Component | Responsibility |
|---|---|
| Transport | WebRTC connections, per-connection encryption, framing |
| Relay engine | Forwarding, control segments, rate holding, per-connection queues and balance of trade |
| Proxy egress | Name resolution, policy and whitelist, outbound connections |
| Market | Routing table, join and witness protocol, Peddler operations, Market identification |
| Medallion worker | Equihash solving in a resource-bounded worker pool; verification |
| Payments | Commitments, ticket verification, deposit view, redemption queue, receipts, sweeps |
| Chain client | Multi-source Solana reads, subscriptions, transaction submission |
| Admin | Configuration, control socket for `peddlerctl`, metrics |

The protocol core (Medallions, routing-table proofs, message framing, tickets, Solana client) is proposed to be a Rust library shared with the iPhone client, so that both ends of every exchange are built from one implementation of the wire formats. The daemon runs entirely in user space and needs no kernel module.

Persistent state is small: configuration, hot keys including the continuity key, the redemption queue, outstanding commitments, and open receipts.

## 9. Dependencies

- The payment program deployed on the target Solana cluster, and the SPEECH token mint.
- The wire protocol of whitepaper App. G, version 1. It is provisional. The items it leaves open (App. G.11) include the Equihash solution encoding and how the first Peddlers of a new Market admit one another, both needed for M2.
- Fixed network parameters: Medallion cycle length, regeneration interval, handover window, Equihash parameters, decay interval, withdrawal delay.
- Entry Peddlers for joining a Market, and a way to create the first Market when none exists. The whitepaper's join procedure is inductive (§5.5) and does not describe the base case.
- An Equihash solver and verifier suitable for the chosen parameters.
- An implementation of the wide-block cipher used for relay cells, provisionally HCTR2 with AES-256 (App. G.5), fast enough on the target hardware to meet the forwarding target of Section 7.3.
- The iPhone client at the matching milestone, for end-to-end testing.

## 10. Success Measures

- M1: a server carries a test client's traffic for 24 hours on devnet. Every winning ticket is redeemed, no fee is spent on a failed redemption, and amounts won are within the expected statistical range of the tickets' expected value.
- M2: a test Market of at least 100 Peddlers stays connected through 48 hours of continuous regeneration, with lookups resolving in about log₂ n hops.
- M2: a Peddler presenting an invalid or stale Medallion, a false routing table, or a false join proof is rejected in every trial.
- M2: an established chain carries traffic through a regeneration of each of its hops without the customer rebuilding it, and a returning test client recognizes its guard after several regenerations.
- M3: performance targets of Section 7.3 met on recommended hardware; 30-day unattended run; security review complete with no unresolved high-severity findings.
- After launch: number of Peddlers in the Market, share of them that are proxies, share on residential addresses, and median operator earnings against cost of bandwidth and compute.

## 11. Risks and Open Questions

**Cost of Medallions against earnings.** A Peddler solves a memory-hard puzzle about once a minute for as long as it is in the Market. If compute and energy cost more than bandwidth earns, honest operators leave and the Market's security falls with them. The Equihash parameters set this balance, and it cannot be set without price data that does not yet exist. This is the largest economic risk to the server product.

**Cost and timing of handover.** Regeneration by handover (§5.9) means computing two Medallions per cycle during the overlap, about 15 percent more computation at the provisional window. The window has to be long enough to complete a join and the admission rule requires a founding Medallion no more than one cycle old, so a join that takes longer than that fails and must be restarted. Both figures are untested until join times are measured in a real Market.

**Protocol coverage.** The proxy carries TLS to named hosts only. The iPhone PRD identifies this as the main limit on the client. Adding general TCP or UDP exit services would be a change to this server and to the risk an operator takes on by enabling them.

**Operator liability.** Running an open proxy can bring legal attention (§5.8). Whitelists and the relay-only default reduce this, but the product should ship with plain guidance, reviewed by counsel, on what each role exposes an operator to.

**Dependence on Solana data.** Without a light client, a server that does not run its own node is trusting its RPC sources for the block hashes that anchor Medallions and for the balances that back tickets (App. B.3). Multiple sources and neighbor cross-checks reduce the risk. A false view of a customer's deposit translates directly into unpaid service.

**Linkability of the operator.** The recipient key appears on-chain in every redemption, and the server's IP address is known to its peers. Anyone who buys service from a server can tie its payout account to its address. Rotating recipient keys is possible, at the cost of more accounts to manage.

**Reachability.** The wire protocol has no relay of last resort (App. G.2). Two servers that are both behind restrictive address translators cannot form a link, and a customer whose chain needs that pair must choose again. Servers that are not directly reachable also cannot be entry nodes or guards. How much this costs residential operators in lost business, and the Market in guard supply, will not be known until it is measured.

**Income variance.** Low face values keep variance small (§7.6), but a small operator may still see uneven income over short periods. The earnings report shows expected value alongside realized income so that this is understood and not mistaken for a fault.

**Exposure during outages.** While Solana is not producing blocks the server cannot see deposits change or redeem tickets. SOL-5 has it continue serving within a limit. Where that limit should sit is a judgment between availability and unpaid service.

**Bootstrapping a Market.** Someone has to run the first Peddlers, and until the Market is large, an attacker needs little computation to hold a large share of it (§6.2 makes this point about proof-of-idle; it applies to any small Market). The launch plan needs an answer that this document does not provide.
