# Code Architecture: Languages and Directory Structure

| | |
|---|---|
| Status | Decision, draft 0.2 |
| Date | December 24, 2026 |
| Applies to | Everything under this directory except `whitepaper`|

This document fixes the implementation languages and the layout of the source tree for all Free Speech products: the Linux and macOS servers, the macOS and iPhone clients, the on-chain payment program, and the tools. The build plans refer to it instead of each carrying its own layout. `fsp`, `peddlerd`, `peddlerctl`, and `speech` are placeholder names.

Building has begun. The Status section of `README.md` says what exists and works. A source directory shown in Section 3 exists only where work on it has started, and the rest are planned. Library names are candidates until Stage 0 of the build plans confirms them.

## 1. Decision

1. **Rust for everything that is not user interface.** The protocol, the tunnel, the server, the wallet logic, the on-chain program, and the tools are Rust.
2. **Swift only where Apple requires it.** The application interface, the network extension's entry points, keychain access, and the Mac command-line tool are Swift, and are kept thin. Any logic that a second platform would need again goes in Rust.
3. **One source tree, with shared code in `core/`.** Products are thin shells around shared libraries.
4. **Shared protocol code does no input or output.** It is written as state machines that are handed bytes, time, and random numbers, and hand back bytes and decisions. Each product supplies the sockets, clocks, and threads.

## 2. Why Rust

Five different things have to share code: a server daemon that runs on Linux and macOS, two Apple network extensions, a Solana program, and a network simulator. The language has to work in all five places.

| | Rust | C or C++ | Go | Swift throughout |
|---|---|---|---|---|
| Memory safety against hostile input (server SEC-3, client SEC-4) | Yes, by default | No. Depends on discipline and tooling | Yes | Yes |
| Fits an iPhone network extension's memory limit | Yes. No runtime, no collector | Yes | Poor. The runtime and collector are a known problem there | Yes |
| Solana programs | The platform's native language | Possible, uncommon | No | No |
| Called from Swift, and later from Kotlin | Good, with generated bindings | Good | Awkward | Native on Apple only |
| Forwarding speed without collector pauses | Yes | Yes | Pauses under load | Reference counting on the hot path |
| Libraries needed: Ed25519, X25519, NaCl, Equihash, Solana client, WebRTC data channels, user-space TCP/IP | All exist. WebRTC is the least mature | All exist. WebRTC is the most mature | Most exist | Several missing on Linux |
| Deterministic simulation and fuzzing | Strong tooling | Good tooling | Adequate | Weak |

The deciding points:

- **Correctness.** Every component parses bytes from strangers who are paid to find faults. The server and client PRDs already require a memory-safe language for that. Rust's type system also lets the encodings, key types, and unit types (slots, cycles, cells, base units of the token) be distinct types that cannot be confused, which matters in code that handles money.
- **Performance.** A relay handles about 122,000 cells per second per direction per hop at the server's target. That needs predictable latency and no collector. On the iPhone the tunnel must stay inside a fixed memory limit. Rust meets both without special effort.
- **Convenience.** One language covers the on-chain program and everything that talks to it, so the ticket layout and its hash are written once and compiled into both. One toolchain builds the server, the simulator, and the libraries the Apple apps link.

What Rust costs:

- **WebRTC.** The Rust implementations are younger than the C++ ones. All WebRTC use is confined to one crate (`fsp-link`) so that a C++ library can be substituted behind the same interface if the Stage 0 trial fails.
- **Build times and learning curve.** Real, and accepted. The crate layout below is chosen partly to keep rebuilds small.
- **Two languages on Apple platforms.** Unavoidable in any design that shares code with a Linux server.

C deserves a specific note, since it would be the most convenient choice for an experienced C programmer and would perform as well. The reason against it is narrow: this code's main job is parsing untrusted input next to private keys, and that is the situation in which C's failure modes are most costly. If that judgment is wrong for this team, the directory structure and the no-input-or-output rule below still apply unchanged to a C core.

## 3. Directory Structure

```text
free-speech/
├── README.md                what the project is and where to start reading
├── ARCHITECTURE.md          this document
├── LICENSE.md               GPLv2 with additional terms
├── GPL-2.0.txt
├── GPLv2-AI-Copyleft-Terms.md
├── Cargo.toml               one workspace: core, server, tools, xtask
├── Cargo.lock
├── rust-toolchain.toml      pinned compiler, for reproducible builds
│
├── whitepaper/              the specification
│
├── core/                    shared Rust libraries (Section 4)
│   ├── fsp-wire/
│   ├── fsp-proto/
│   ├── fsp-pow/
│   ├── fsp-link/
│   ├── fsp-chain/
│   ├── fsp-control/         the local control channel between a daemon and its control programs
│   ├── fsp-seller/
│   ├── fsp-customer/
│   ├── fsp-tunnel/
│   └── fsp-ffi/
│
├── programs/
│   └── payment/             Solana payment program; its own workspace and lock file
│       └── BUILD_PLAN.md
│
├── server/
│   ├── peddlerd/            daemon, portable: sockets, tokio, storage, control socket
│   │   └── src/platform.rs  what differs by operating system: paths, backups, staying awake
│   ├── peddlerctl/          control program, portable
│   ├── linux/
│   │   ├── PRD.md, BUILD_PLAN.md
│   │   └── packaging/       systemd unit, deb and rpm metadata, container file
│   └── macos/
│       ├── PRD.md, BUILD_PLAN.md
│       ├── App/             menu bar application (Swift), a client of the control socket
│       └── packaging/       launchd agent script; later an installer package, Homebrew formula
│
├── clients/
│   ├── apple/               Swift packages shared by the Apple apps
│   │   └── FreeSpeechControl/   the control channel, from Swift
│   ├── speech/              the first client: daemon and control program in one (Section 8)
│   ├── macos/
│   │   ├── PRD.md, BUILD_PLAN.md
│   │   ├── App/             SwiftUI app and menu bar item
│   │   ├── Extension/       packet tunnel provider
│   │   ├── CLI/             the `speech` tool
│   │   └── Packaging/
│   └── iphone/
│       ├── PRD.md, BUILD_PLAN.md
│       ├── App/
│       └── Extension/
│
├── tools/
│   ├── fsp-testclient/      headless customer for end-to-end tests
│   ├── fsp-sim/             many nodes in one process, over in-memory links
│   └── mac/                 script that builds the two Mac applications
│
├── docs/
│   └── trials/              written results of the Stage 0 trials
│
├── params/                  network parameter files: test, devnet, mainnet
├── testdata/
│   └── vectors/             test vectors as JSON, read by Rust and Swift tests alike
├── fuzz/                    fuzz targets and corpora
└── xtask/                   build automation written in Rust
```

Product documents stay beside the product they describe. A future Android or Windows client, or a seller for another operating system, adds a directory under `clients/` or `server/` and nothing under `core/`.

## 4. The Shared Crates

Crates are divided by **who uses them** and **how heavy their dependencies are**, not by topic. Topics are modules inside a crate. This keeps the number of crates small enough to work in, while making sure that no product compiles a large dependency it does not use.

| Crate | Contents | Used by | Notable dependencies |
|---|---|---|---|
| `fsp-wire` | Constants, tags, and every encoding in whitepaper App. G: cells, payloads, commands, tickets, Medallions, routing tables, descriptors, contact records. The ticket hash. Builds without the standard library. | Everything, including the on-chain program | None beyond a hash |
| `fsp-proto` | Protocol logic with no input or output. Modules: `crypto` (handshake, key schedule, cell layers), `ticket` (issue, verify, win test), `medallion` (verification, continuity statements), `market` (routing tables, proofs, lookup, size estimate), `route` (sessions and routes, both ends) | Server, clients, tools | Curve and cipher crates |
| `fsp-pow` | Equihash solver and the Medallion worker pool | Server only | Solver; large memory use |
| `fsp-link` | WebRTC links: direct connection from a contact record, carried descriptions, address discovery | Server, clients, test client | The WebRTC library |
| `fsp-chain` | Solana client: reads from several sources, subscriptions, transaction building, simulation, submission | Server, clients, tools | Solana client libraries |
| `fsp-seller` | The seller's role as a state machine: relay engine, proxy stream logic, accounting, ticket acceptance and redemption decisions, Market membership, regeneration | Server, simulator | `fsp-proto` |
| `fsp-customer` | The customer's role as a state machine: navigation, selection, chain building, guard, repair, burning, paying; wallet key derivation and deposit management | Clients, test client, simulator, and the server for its own Market traffic | `fsp-proto` |
| `fsp-tunnel` | Client tunnel core: user-space TCP/IP, DNS responder, flow table, TLS checks | Clients | TCP/IP stack |
| `fsp-ffi` | The interface the Apple apps call, and its generated Swift bindings | Apple clients | Binding generator |

The seller's logic is a library, `fsp-seller`, and not part of the daemon, so that the simulator can run hundreds of sellers in one process.

**Dependency direction.** `fsp-wire` depends on nothing in the tree. `fsp-proto` depends only on `fsp-wire`. `fsp-seller`, `fsp-customer`, and `fsp-tunnel` depend on `fsp-proto` and never on `fsp-link` or `fsp-chain`. Only the binaries and `fsp-ffi` bring the two heavy crates together with the logic. A change to the WebRTC or Solana library therefore rebuilds very little.

## 5. Rules That Make the Sharing Work

1. **No input or output in `fsp-wire`, `fsp-proto`, `fsp-seller`, `fsp-customer`, or `fsp-tunnel`.** No sockets, no files, no clock reads, no thread creation, no async runtime. Time, slot numbers, and randomness are arguments. This one rule gives three things: the simulator can run a Market in virtual time and replay any failure exactly; every state machine can be fuzzed directly; and the same code runs under tokio on a server and under whatever the network extension provides on an iPhone, without carrying a runtime into the extension.
2. **The daemon is one portable program.** Everything in `peddlerd` that touches the operating system's service manager, file locations, logging, key storage, or power and network notifications goes through one platform interface with an implementation per system. The daemon's control protocol is plain structured text, so that the macOS application can speak it without linking Rust.
3. **The async runtime lives only in binaries.** `peddlerd` and the tools use tokio. The Apple extensions drive the state machines from a small loop in `fsp-ffi`.
4. **No `unsafe` outside `fsp-ffi` and the daemon's platform modules.** The other crates forbid it at the crate level. Cryptographic primitives come from established crates and are not reimplemented, with the possible exception of assembling HCTR2 from an existing block cipher and polynomial hash.
5. **Distinct types for distinct quantities.** Slots, cycles, cell counts, token base units, and each kind of key are separate types. Conversions are explicit.
6. **Encodings exist in one place.** Every byte layout in whitepaper App. G is implemented in `fsp-wire` and nowhere else, with a vector in `testdata/vectors/`. A change to the wire protocol is a change to the whitepaper, to `fsp-wire`, and to the vectors, made together.
7. **The on-chain program shares code, not a lock file.** `programs/payment/` is a separate workspace that depends on `fsp-wire` by path. Solana's build tools pin their own compiler and library versions, and keeping them out of the main workspace prevents those pins from constraining everything else.
8. **Two kinds of interface to Swift.** Control operations (wallet, settings, status) use generated bindings, where convenience matters more than speed. The packet path uses a small hand-written C interface that passes buffers without copying. Both are in `fsp-ffi`.
9. **Swift holds no protocol knowledge.** If a piece of Swift would have to be rewritten for Android, it belongs in Rust. Swift keeps the keychain, the system's network extension interfaces, and the screens.
10. **Parameters are data.** Cycle length, regeneration interval, handover window, Equihash parameters, and accepted program addresses are read from files in `params/` and compiled in as a versioned set, never written as constants in code.
11. **One formatting and lint configuration for the workspace**, enforced in continuous integration, with dependency versions declared once at the workspace level.

## 6. What Each Product Adds

| Product | Its own code | Language |
|---|---|---|
| Server daemon (both systems) | Socket handling, durable storage, configuration, control socket, metrics | Rust |
| Linux server | systemd integration, packaging | Rust |
| macOS server | launchd integration, sleep, power, and network-change handling, packaging; menu bar application | Rust; Swift for the application |
| macOS client | App and menu bar, extension entry points, keychain, command-line tool, update handling | Swift |
| iPhone client | App, extension entry points, keychain | Swift |
| Both Apple clients | Wallet and settings models, bindings to the Rust cores (`clients/apple/`) | Swift |
| Payment program | Instruction handlers and account checks | Rust |
| Test client, simulator | Scripting and scenario control | Rust |

Everything else is in `core/`.

## 7. Open Points

- **WebRTC library.** If the Stage 0 trial (server plan WP 0.2) finds no Rust library that supports direct connection as whitepaper App. G.2 specifies, `fsp-link` wraps a C++ library instead. Nothing outside that crate changes.
- **Whether `fsp-link` can also be free of input and output.** At least one candidate WebRTC library is built that way. If the chosen one is, the simulator can exercise real link setup. If not, the simulator substitutes an in-memory link.
- **Kotlin bindings.** Not planned, but the choice of binding generator in `fsp-ffi` should not rule them out.
- **The payment program's interface.** Account seeds, account layouts, and instruction encodings belong in `fsp-wire` and are fixed by the payment program's build plan (work package P-0.5) after the open points in the whitepaper's Appendix D are settled.
- **Library choices constrained by the iPhone.** The WebRTC library and the TCP/IP stack must fit inside the iPhone extension's memory limit. The iPhone build plan's first trial (I-0.2) tests this, and its result can override choices made for the server and the Mac.

## 8. Where the First Mac Applications Depart From This Document

The first Mac server and client were built before the parts they are designed around exist. They depart from the sections above in these ways, each of which is temporary.

| Planned | Built | Why |
|---|---|---|
| The client is a packet tunnel in a network extension, carrying everything the Mac sends (`clients/macos/Extension/`) | The packet tunnel exists (`fsp-tunnel`, `fsp-ffi`, `clients/macos/Extension/`) and carries TLS connections made by name. As set up, it claims only the range of its stand-in addresses. Settings for claiming the default route and for the system's block on traffic outside the tunnel exist and have not been turned on on a Mac. The SOCKS5 proxy remains beside it | With the default route claimed, everything the protocol cannot carry stops (TUN-5, TUN-6), so that mode is a choice for the person to make and to test on purpose |
| `fsp-ffi` holds no client logic | `fsp-ffi` depends on the `speech` crate, where the client's loop and the bridge to the tunnel live | That code was written for the daemon first. It moves to `core/` when the iPhone client needs it |
| The client chooses sellers at random from the Market and builds a chain of them | The client connects to one server, or builds a chain through several, each named by a contact record that the person copies from it. A server extends a route only to servers it was started with (`--peer`), over a link it keeps open, and does not check the signature of a peer's record | There is no Market on a real network yet. With one server there is no privacy from that server, and a chain the person names protects them only if different people run its servers. The client says so wherever it shows its state |
| Sellers join the Market with a Medallion bound to a recent block, and sign each other's routing tables | Built (`fsp-market`, `peddlerd --found` and `--join`), with the Medallions bound to the first finalized block of each cycle (`fsp-chain::cycles`). A test Market made in one step by `peddlerd test-market`, with one cycle that never ends and a random value in place of a block hash, remains for tests that need no chain | The test Market came first, so that everything a customer does could be run on real machines before sellers could join |
| A seller asked to sign a routing table checks three proofs, through a witness, that the Peddlers listed are those the Market calls for (Section 5.5) | A seller signs if the owner's Medallions and the table's form are good and it knows of no seated Peddler nearer the points the table gives it. No witness, and no chains of tables, are carried | The proofs need messages the whitepaper does not yet lay out byte by byte. Without them a seller's signature rests on what that seller happens to know, which a group of colluding sellers can exploit. This is the largest gap between the Market as built and as specified |
| A regenerating Peddler holds its old position and its new one through the handover window (Section 5.9) | A server joins the new position inside the 600-slot window while the old one serves, then gives the old one up at once. If the old position is itself the nearest Peddler to one of the new one's target points, it is given up first, and the server is out of the Market until the new table is signed | A server serves one position. Holding two means two identities on one set of links, and a Peddler listing itself |
| A Peddler navigates the Market over its own Market links | A newcomer navigates through another member, over a customer link. A seated Peddler navigates as a customer of its own server, starting from its own table and links, and one cycle in four through another member | A route cannot pass through the Peddler that built it, and seen from another member most paths lead back through oneself. The outside look heals a Market that has split into groups that know only themselves |
| JOIN and TABLE carry Medallions and a table (Appendix G.10) | They also carry the sender's contact record, and a CONTROL message is split over cells with a four-byte header of type, more-to-come, and length | A Peddler must learn how to reach others as a customer, and a table does not fit one cell |
| A service link is made with whatever candidates the two sellers can gather | The seller that offers a link calls the one that answers, at the one address it listens on, with new credentials for each link and both standing certificates checked | Every member of a test Market has a public address. Gathering candidates and getting through address translators is not built |
| A seller forwards cells in the order they arrive | A server sends a cell that carries a ratchet payment back toward the customer ahead of data waiting on the same link | Payment that waits behind a full send buffer arrives after the credit limit has closed the route |
| The customer pays for what it has used | The customer also pays ahead for one stream window for each open stream, at every server on the chain | A seller charges for a cell when it sends it, so it is up to one window ahead of what the customer has counted. With a credit limit smaller than a window, payment by use alone always arrives late |
| The client pays with tickets from a wallet in the system's key store | The Mac VPN application keeps its two keys in the Keychain, in a group it shares with its extension, which reads only the ticket key. The `speech` client keeps its keys as files in its state directory. Only the `speech` wallet can withdraw a deposit | The file wallet was built first, where it could be tested from end to end without a person |
| `fsp-chain` reads from several sources and subscribes to accounts | `fsp-chain` asks one node, over HTTP, and polls. It takes the payment program's layouts from the program's own crate | Enough for payment to work from end to end on one machine. The layouts move to `fsp-wire` when the interface is fixed (P-0.5) |
| The `speech` tool is Swift, in `clients/macos/CLI/` | `speech` is Rust, in `clients/speech/`, and is both the daemon and its control program | The daemon is protocol code, which rule 9 keeps out of Swift. As a portable program it also runs on Linux |
| The applications reach Rust through `fsp-ffi` | The applications speak to a daemon over its control socket, and link no Rust | There is no extension to link Rust into. The server's application was always planned this way |
| The server is a launchd service under its own account, started at boot | The server is started by its application, or by a launchd agent of the logged-in user (`server/macos/packaging/agent.sh`) | A system service needs a signed installer package |
| Applications are signed with a Developer ID and notarized | Applications are signed ad hoc and run only on the Mac that built them | Signing identities are the project owner's to use |

The control channel, the daemon's platform layer, the shared Swift package, and both applications' menus are meant to last. The SOCKS5 proxy is not: when the packet tunnel exists it replaces the proxy, and `clients/speech` shrinks to the control program.
