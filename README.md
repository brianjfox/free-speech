# Free Speech

A decentralized market for bandwidth, built to give people Internet access that cannot be watched or blocked. Customers pay strangers to carry their traffic through a chain of relays, so that no single party knows both who the customer is and what they are reading. Payment is made with probabilistic micropayment tickets settled on Solana.

> "Free Speech" is a working name for the protocol, the network, and its token. It appears throughout this repository as a placeholder, as do the program names `peddlerd`, `peddlerctl`, and `speech`, and the crate prefix `fsp`.

## Status

**Early software. Nothing here is fit to use, and none of it has been reviewed.** The repository holds the protocol specification, product requirements, and build plans, and the first part of the implementation: the shared protocol libraries, a server that accepts a direct connection and proxies through it, a first client, and Mac menu bar applications for both. Parameters, names, and the wire format are provisional and will change.

What works today, on one developer machine, and what does not:

| Works | Does not exist yet |
|---|---|
| Every encoding in the whitepaper's wire protocol, with test vectors | Payment with anything of value: the program is on devnet only, with a test token. Withdrawing a deposit from the Mac application's wallet |
| The session handshake and the layered, chained relay-cell encryption | Redemption in batches, and reading the chain from more than one node or through the chain of sellers |
| A seller and a customer as libraries, tested together in one process: chains of three sellers, streams, tickets, ratchet payment, credit limits | The proofs of whitepaper Section 5.5, by which a seller asked to sign a routing table checks through a witness that everyone listed is in the same Market |
| Checking of Medallions and signed routing tables, navigation, and the building of a chain over service links, tested in one process on a Market that the test constructs | A Market on separate machines: every run so far, of a Market made in one step or of one the servers made, was on one computer |
| Links over WebRTC from a contact record alone | Service links between sellers on real networks, and any path through an address translator |
| `peddlerd`, which serves direct connections and proxies TCP, with `peddlerctl` to watch and control it, and `fsp-testclient`, which fetches through it | Packaging, a service that starts at boot, and administration beyond status, pause, and stop |
| `speech`, a client that offers programs a local SOCKS5 proxy and carries their connections through one server, or a chain of servers, named by contact records | The client the requirements describe: sellers chosen at random from the Market. The iPhone client |
| Chains named by hand: a server keeps lasting links to the servers it is told of (`--peer`), and a client given several contact records builds its route through them in order, checks each server's signed description, and pays each one. A test in containers fetches through three servers and checks that the site saw only the last and that the client spoke only to the first (`tools/e2e/chain.sh`). A test on a local validator pays both servers of a chain of two and checks the tokens each receives | A chain that gives privacy: the person names the servers, so nothing shows that different people run them. Padding to a fixed rate. Repair of a chain that loses a server. A server does not check the signature of a peer's contact record |
| A packet tunnel for the client: local DNS that answers with stand-in addresses, a user-space TCP stack, and a check that each connection is TLS to the name it was resolved for (`fsp-tunnel`). On Linux it runs over a TUN device, and a test in containers fetches through it with no proxy settings (`tools/e2e/run.sh`) | A kill switch, the default route, IPv6 in the tunnel, and anything the tunnel does for traffic that is not TLS to a named host except refuse it |
| A Mac VPN application with a signed packet tunnel extension that links the same tunnel and client code. With it turned on, ordinary programs on the Mac fetched over TLS through a server on a Linux host in another country, and the far site saw that host's address | The whole Mac behind it: it has been run only with the names of a few test domains sent into the tunnel. A system extension, which distribution outside the App Store needs. Sending every name into the tunnel where another program has taken over name lookups, as Tailscale does. The settings that route everything through it and block what goes around, which are built and have never been turned on. Upload speed: 0.5 to 4.7 MB a second across the Atlantic, against 7 to 8 down, for a reason only partly found |
| A test Market on real machines. `peddlerd test-market` gives a set of servers their Medallions and signed routing tables in one step. After that nothing is simulated: each server keeps links to the neighbors its table lists, a client given one server's contact record navigates to two random points on the ring, checking every Medallion and table, has the three servers form WebRTC links from signed descriptions it carries between them, and sends its traffic through the chain, paying each server if they charge. When a server on the chain dies the client builds another chain. Tests run it in one process, with payment on a local validator, and in containers (`tools/e2e/market.sh`) | In a test Market nothing expires and one party places every member, so it shows the mechanism and gives no protection. Sellers behind address translators: every member must be reachable at one public address. Padding to a fixed rate. Chains from the Market in the Mac VPN application |
| The server as a Linux service: a hardened systemd unit, an installer, and build and deploy scripts, used to install it on a rented Debian host. All Rust tests pass on Linux | Packages (`.deb`, `.rpm`), and any use of the installed server beyond one host and one customer |
| Mac menu bar applications for the server and the client, built from source and signed for the Mac that built them | Applications that can be given to anyone else: that needs Developer ID signing and notarization |
| A reference model of the payment program's rules in plain Rust, with randomized and attack tests (`programs/payment/model/`). The program itself (`programs/payment/program/`), run in a Solana virtual machine and compared step by step against the model: deposits, withdrawals, redemption, slashing, claims, and receipts | A payment program fit to deploy: it has run in a test virtual machine, on a local validator, and on devnet (`params/devnet.json`), and is unreviewed |
| Payment from end to end on one machine (`fsp-chain`): a wallet for the `speech` client that opens and fills a deposit, a client that pays a charging server with tickets as it goes, and a server that reads deposits from a Solana node, refuses tickets nothing backs, redeems the winners, collects what a short deposit still owes, and closes receipts once their tickets expire. The `speech` wallet can ask to withdraw, cancel, and complete. A test runs all of it against a local validator and checks the tokens arrive, and it has been run on devnet between a Mac and a rented Linux host, from the `speech` client and from the Mac VPN application, whose wallet keeps its keys in the Keychain | Pricing a person could use: the wallet's amounts are in raw base units, a ticket's size and odds are fixed in the code, and nothing tells the customer what a session will cost |
| An Equihash solver and verifier for Medallions | Medallion parameters chosen by measurement. The whitepaper leaves the Equihash parameters to testing, and (96, 5) is used meanwhile: about ten milliseconds and twelve megabytes a Medallion |
| A Market that servers make for themselves (`peddlerd --found`, `--join`). Each server makes a Medallion every cycle, bound to the hash of the cycle's first finalized Solana block, navigates to the servers its routing table must list, has each sign the table, signs for those that list it, drops servers that die, and moves to a new position before its own expires. The cycle is 150 slots, a position lasts 4,000, and the handover window is 600, as the whitepaper provisionally has them. A client given one member's contact record and a Solana node (`speech run --market-node`) checks every Medallion against the chain and builds its chain of three. Tests run six servers through joining, a death, and regeneration on a fast test clock, four on a local validator with real block hashes, and the installed programs at a cluster's pace (`tools/e2e/joining.sh`) | The Section 5.5 proofs: a signature on a table means only that its signer knows of no server nearer the points it covers. Holding the old and new positions together through the handover: a server here serves one at a time. A Market of this kind on separate machines, on devnet, or with servers that charge |

Unless told to charge, the server charges nothing and never looks at Solana, so it accepts any well-formed ticket. It must not be run as a service for others either way.

**With one server, the client gives no privacy from that server**, which sees both who the customer is and where the customer connects. With a chain, no one server sees both, which protects the customer only if different people run the servers. Choosing them so that this is likely is the work of the Market. The client can choose from a test Market, whose members one party places, and that is not yet a Market anyone can join. The client is a way to exercise the protocol, not yet a way to hide anything. `ARCHITECTURE.md`, Section 8, lists how these first Mac programs differ from the design.

Results of the first technical trials are in [`docs/trials/`](docs/trials/).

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
| Payment program | Holds deposits and settles winning tickets on Solana | Whitepaper Appendix D | [`programs/payment/BUILD_PLAN.md`](programs/payment/BUILD_PLAN.md) |

## How the Products Fit Together

The servers and clients are thin shells around one set of shared Rust libraries, so that both ends of every exchange are built from a single implementation of the wire formats. Swift is used only for Apple user interfaces. `ARCHITECTURE.md` gives the reasons and the layout.

The products share three milestones, so that they can be tested against one another at each stage:

| Milestone | What exists |
|---|---|
| M1: Direct | A customer connects to one server, with no Market. Proxying and ticket payments work on Solana devnet. |
| M2: Market | The full protocol on a test Market: Medallions, joining, random selection, multi-seller chains, regeneration. |
| M3: Public | Hardening, packaging, security review, and release on Solana mainnet. |

The build plans depend on one another in this order: the payment program's interface and the Linux server first, since every other product needs a seller to talk to and a program to pay through; then the macOS client, which delivers most of the code the two clients share; then the iPhone client and the macOS server.

## Building and Testing

Rust 1.100 or later, and a C compiler for one dependency of the WebRTC library.

```text
cargo test --workspace
cargo run --release -p peddlerd -- run --listen 127.0.0.1:47111 --state /tmp/peddler --open-proxy --port 80
cargo run --release -p fsp-testclient -- <contact record printed by peddlerd> example.com 80
```

The second command prints a contact record. The third connects with nothing but that record and fetches a page through the server.

### The Mac Applications

Xcode's Swift is needed as well as Rust.

```text
tools/mac/bundle.sh
open "target/mac/Free Speech Server.app"
open "target/mac/Free Speech.app"
```

Each application is an item in the menu bar. In the server's menu, open Settings, give the address and port customers will send to and the hosts to proxy to, then choose Start Server and Copy Contact Record. In the client's menu, choose Use Server From Copied Contact Record. Then point a program at the proxy, leaving host names for the proxy to look up:

```text
curl -x socks5h://127.0.0.1:1080 https://example.com/
```

The same can be done without the applications, on a Mac or on Linux:

```text
peddlerd run --listen <address:port> --proxy --allow example.com
peddlerctl status | contact | pause | resume | quit | check
speech run
speech connect <contact record> | status | disconnect | quit
```

`peddlerctl check` reports what would keep a Mac from serving: idle sleep, battery power, the firewall. `server/macos/packaging/agent.sh` runs `peddlerd` as a launchd agent that starts at login.

The Swift tests drive the real daemons, so build those first:

```text
cargo build
swift test --package-path clients/apple/FreeSpeechControl
swift test --package-path server/macos/App
swift test --package-path clients/macos/App
```

### The Packet Tunnel and the Linux Server

Docker is needed. The first builds the Linux programs; the second runs a client with a TUN device, a server, and a TLS site in three containers and checks what passes between them:

```text
tools/linux/build.sh arm64          # or amd64
tools/e2e/run.sh
```

To install the server on a Linux machine over SSH, as a systemd service:

```text
tools/linux/build.sh amd64
tools/linux/deploy.sh root@<host> <public address>:47600 --proxy --allow example.com
```

The Mac VPN application needs Xcode, `xcodegen`, and an Apple developer team that may sign network extensions (set in `clients/macos/project.yml`):

```text
tools/mac/vpn.sh
open "target/xcode/Build/Products/Debug/Free Speech VPN.app"
```

Paste a server's contact record, save, and turn the VPN on there or under VPN in System Settings. As built it carries connections made by name and leaves everything else alone. Its settings can instead route everything through it, and block everything while it is on but not connected. Those two settings have never been turned on: with them, anything that is not TLS stops working until the VPN is turned off. The server must be on another machine: a server on the same Mac looks names up through the VPN and refuses the stand-in addresses it gets.

### A Chain of Servers

A server told of another keeps a link to it, and will extend a customer's route to it. Start the last server first, and give each one the contact record of the next (`peddlerctl contact` prints it):

```sh
peddlerd run --listen <ip:port> --open-proxy                # the last server, which connects to sites
peddlerd run --listen <ip:port> --peer <record of the last> # a relay
speech run --server <record of the relay>,<record of the last>
```

The client builds its route through the servers in the order given. Each server takes off one layer of encryption, so the first knows the customer's address and not the destination, and the last knows the destination and not the customer. `tools/e2e/chain.sh` runs three servers this way in containers.

### A Test Market

A test Market has the client choose its own chain. One command gives each server a state directory holding its place: a Medallion, a routing table signed by the servers it lists, and their contact records.

```sh
peddlerd test-market --out market a=<ip:port> b=<ip:port> c=<ip:port> d=<ip:port> e=<ip:port>
# on each server, with its own directory from market/:
peddlerd run --state market/a --listen <ip:port> --market market/a/place.json [--open-proxy]
# on the client: the server to begin at, and the Market's public description
speech run --server "$(cat market/a/contact)" --market market/market.json
```

Each `place.json` holds a secret key, and `market.json` holds none. The client begins at the server named, finds two more by navigating to random points in the Market, and `speech status` shows the three. `tools/e2e/market.sh` runs six servers this way in containers. A test Market never expires and is placed by one party, so it is for testing only. If the servers charge, the client needs a wallet, and if they do not, it must run without one: the two sides must agree on the Solana slot.

### A Market the Servers Make

Servers can also form the Market themselves. One founds it and the rest join through any member. All of them, and the client, name a node of the same Solana cluster, because the Market keeps time by its slots and binds every Medallion to one of its block hashes.

```sh
# the first server; it prints its contact record
peddlerd run --listen <ip:port> --rpc <url> --found
# every other server
peddlerd run --listen <ip:port> --rpc <url> --join <a member's contact record> [--open-proxy]
# the client: one member to begin at, and the cluster
speech run --server <a member's contact record> --market-node <url>
```

`peddlerctl status` shows a server's address in the Market and how many servers its routing table lists. A server is admitted within a cycle or two of starting, a cycle being about a minute, and takes a new address about every 27 minutes. `tools/e2e/joining.sh` runs four servers and a client this way on one machine against a local validator, and needs the Solana tools. The cluster's node is trusted for the slot and the block hashes: a client or server shown false ones would accept Medallions it should not, or refuse good ones.

### The Payment Program

The payment program's reference model is a workspace of its own:

```text
cargo test --manifest-path programs/payment/Cargo.toml --workspace --exclude fsp-payment-tests
```

The tests of the on-chain program need the Solana command-line tools, and `cargo` from rustup ahead of any other on the `PATH`. The program is built for the chain first, then run in a Solana virtual machine:

```text
cargo build-sbf --manifest-path programs/payment/program/Cargo.toml --features bpf-entrypoint
cargo test --manifest-path programs/payment/Cargo.toml -p fsp-payment-tests
```

### Paying a Server

With the Solana tools installed and the program built as above, two tests run the program on a validator that they start on this machine, the second with a real server and client paying for traffic. Without the tools they say so and pass:

```text
cargo test -p fsp-chain --test validator -- --nocapture
cargo test -p speech --test paying
```

By hand, a server charges when told the price of a gibibyte in the token's base units, a Solana node, the program, and the token. Its first start prints the address that needs SOL for fees:

```text
peddlerd run --listen <ip:port> --open-proxy --price 1000000000 --rpc <url> --program <address> --mint <address>
```

A customer makes a wallet, sends SOL and tokens to the address it prints, and moves tokens into a deposit. The client then pays any server that accepts that program and token:

```text
speech wallet setup --rpc <url> --program <address> --mint <address>
speech wallet deposit <fund> <escrow>
speech wallet
speech wallet withdraw <fund> <escrow>
```

A withdrawal waits about a day, by the program's rule, and is finished with `speech wallet withdraw complete`.

The wallet's keys are two files in the client's state directory. A test deployment of the program and a test token are on devnet, at the addresses in `params/devnet.json`, put there by `tools/solana/deploy.sh`. Results are in `docs/trials/payments-local-validator.md`.

## What Is Not Here Yet

- **Most of the software.** See the table under Status. The directories described in `ARCHITECTURE.md` exist only where work has started.
- **A requirements document for the payment program.** The whitepaper's Appendix D is its specification, and its build plan lists eleven points that the appendix leaves open and that must be settled before the program's interface is fixed.
- **Answers to the open questions.** Each requirements document ends with its risks and open questions, and each build plan with the decisions it needs. Several of these could change the design, among them the cost of proof-of-work against what a seller can earn, the limits of carrying only TLS connections, and how a new Market starts.

## Provenance

The design descends from the Orchid protocol whitepaper, version 0.9.2 (May 2018). This project restates that design, replaces Ethereum with Solana as the settlement layer, and revises what the change of blockchain touches. The whitepaper's Provenance section gives the details.

## License

GNU General Public License, version 2, with additional terms that extend its copyleft to recreations of this software made by AI tools that have read its source code. See [`LICENSE.md`](LICENSE.md), [`GPL-2.0.txt`](GPL-2.0.txt), and [`GPLv2-AI-Copyleft-Terms.md`](GPLv2-AI-Copyleft-Terms.md).
