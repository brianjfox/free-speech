# Free Speech

A decentralized market for bandwidth, built to give people Internet access that cannot be watched or blocked. Customers pay strangers to carry their traffic through a chain of relays, so that no single party knows both who the customer is and what they are reading. Payment is made with probabilistic micropayment tickets settled on Solana.

> "Free Speech" is a working name for the protocol, the network, and its token. It appears throughout this repository as a placeholder, as do the program names `peddlerd`, `peddlerctl`, and `speech`, and the crate prefix `fsp`.

## Status

**This repository holds a design, not software.** It contains the protocol specification, product requirements, build plans, and the decision on languages and source layout. No code has been written, and nothing described here has been built or tested. Parameters, library choices, and parts of the wire protocol are provisional and are expected to change as implementation begins.

## What the System Does

- **Bandwidth sellers** join a peer-to-peer network called the Market. Joining requires a proof-of-work called a Medallion, which limits how many positions an attacker can hold.
- **Customers** select sellers at random from the Market and connect them into a proxy chain to a website. Traffic is encrypted in layers, one per seller, and can be padded to a fixed rate to defeat timing analysis.
- **Payment** is by lottery ticket. A customer hands each seller tickets that pay out with a small probability, so that the cost of paying for a packet stays far below the cost of the packet. Only winning tickets touch the blockchain.

The whitepaper explains each of these and the attacks they are designed against.

## Documents

Start with the whitepaper. Everything else is derived from it.

| Document | What it is |
|---|---|
| [`whitepaper/whitepaper.md`](whitepaper/whitepaper.md) | The protocol specification: the Market, Medallions, payments, the relay and proxy roles, attack analysis, and the wire protocol (Appendix G) |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Implementation languages, the source tree, the shared libraries, and the rules they follow |

Each product has a requirements document and a build plan beside it.

| Product | Role | Requirements | Build plan |
|---|---|---|---|
| Linux server | Sells bandwidth: relay and proxy | [`server/linux/PRD.md`](server/linux/PRD.md) | [`server/linux/BUILD_PLAN.md`](server/linux/BUILD_PLAN.md) |
| macOS server | The same seller, for a Mac at home | [`server/macos/PRD.md`](server/macos/PRD.md) | [`server/macos/BUILD_PLAN.md`](server/macos/BUILD_PLAN.md) |
| macOS client | Buys bandwidth: a VPN-style app for the Mac | [`clients/macos/PRD.md`](clients/macos/PRD.md) | [`clients/macos/BUILD_PLAN.md`](clients/macos/BUILD_PLAN.md) |
| iPhone client | Buys bandwidth: a VPN-style app for the iPhone | [`clients/iphone/PRD.md`](clients/iphone/PRD.md) | [`clients/iphone/BUILD_PLAN.md`](clients/iphone/BUILD_PLAN.md) |

## How the Products Fit Together

All four products are thin shells around one set of shared Rust libraries, so that both ends of every exchange are built from a single implementation of the wire formats. Swift is used only for Apple user interfaces. `ARCHITECTURE.md` gives the reasons and the layout.

The products share three milestones, so that they can be tested against one another at each stage:

| Milestone | What exists |
|---|---|
| M1: Direct | A customer connects to one server, with no Market. Proxying and ticket payments work on Solana devnet. |
| M2: Market | The full protocol on a test Market: Medallions, joining, random selection, multi-seller chains, regeneration. |
| M3: Public | Hardening, packaging, security review, and release on Solana mainnet. |

The build plans depend on one another in this order: the Linux server first, since every other product needs a seller to talk to and builds on its code; then the macOS client, which delivers most of the code the two clients share; then the iPhone client and the macOS server.

## What Is Not Here Yet

- **Any source code.** The directories described in `ARCHITECTURE.md` are planned, not present.
- **A plan for the on-chain payment program.** The whitepaper specifies it (Appendix D) and every product depends on it, but no product owns it. The Linux build plan lists this as the one prerequisite that can stall the first milestone.
- **Answers to the open questions.** Each requirements document ends with its risks and open questions, and each build plan with the decisions it needs. Several of these could change the design, among them the cost of proof-of-work against what a seller can earn, the limits of carrying only TLS connections, and how a new Market starts.

## Provenance

The design descends from the Orchid protocol whitepaper, version 0.9.2 (May 2018). This project restates that design, replaces Ethereum with Solana as the settlement layer, and revises what the change of blockchain touches. The whitepaper's Provenance section gives the details.

## License

GNU General Public License, version 2, with additional terms that extend its copyleft to recreations of this software made by AI tools that have read its source code. See [`LICENSE.md`](LICENSE.md), [`GPL-2.0.txt`](GPL-2.0.txt), and [`GPLv2-AI-Copyleft-Terms.md`](GPLv2-AI-Copyleft-Terms.md).
