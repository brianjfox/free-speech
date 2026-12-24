# Code Architecture: Languages and Directory Structure

| | |
|---|---|
| Status | Decision, draft 0.2 |
| Date | December 24, 2026 |
| Applies to | Everything under this directory except `whitepaper`|

This document fixes the implementation languages and the layout of the source tree for all Free Speech products: the Linux and macOS servers, the macOS and iPhone clients, the on-chain payment program, and the tools. The build plans refer to it instead of each carrying its own layout. `fsp`, `peddlerd`, `peddlerctl`, and `speech` are placeholder names.

Nothing here has been built. Today the repository holds documents only: this file, `README.md`, the license files, the whitepaper, and a requirements document and build plan for each product. Every source directory shown in Section 3 is planned and does not exist yet. Library names are candidates that Stage 0 of the build plans confirms.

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
│   ├── fsp-seller/
│   ├── fsp-customer/
│   ├── fsp-tunnel/
│   └── fsp-ffi/
│
├── programs/
│   └── payment/             Solana payment program; its own workspace and lock file
│
├── server/
│   ├── peddlerd/            daemon, portable: sockets, tokio, storage, control socket
│   │   └── src/platform/    linux.rs, macos.rs: service integration, paths, logging, keys
│   ├── peddlerctl/          control program, portable
│   ├── linux/
│   │   ├── PRD.md, BUILD_PLAN.md
│   │   └── packaging/       systemd unit, deb and rpm metadata, container file
│   └── macos/
│       ├── PRD.md, BUILD_PLAN.md
│       ├── App/             menu bar application (Swift), a client of the control socket
│       └── packaging/       launchd service definition, installer package, Homebrew formula
│
├── clients/
│   ├── apple/               Swift package shared by both Apple apps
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
│   └── fsp-sim/             many nodes in one process, with virtual time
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
- **The payment program has no build plan.** Its place in the tree is fixed (`programs/payment/`), but no product's plan owns the work.
- **Library choices constrained by the iPhone.** The WebRTC library and the TCP/IP stack must fit inside the iPhone extension's memory limit. The iPhone build plan's first trial (I-0.2) tests this, and its result can override choices made for the server and the Mac.
