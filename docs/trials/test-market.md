# Trial: A Test Market on Real Links

**Date:** 2026-12-26
**Question:** Does everything a customer does with the Market work between real programs over real links, before sellers can join a Market for themselves?

## Method

`peddlerd test-market` makes a Market in one step. For each server it makes a Medallion key and a Medallion (Equihash 48,5, bound to a random value that stands for a block hash), works out the routing table the addresses call for, and signs each table with the keys of the servers it lists. The network has one cycle that never ends, so nothing expires.

Everything after that is the real code:

- Each server keeps a WebRTC link to every neighbor its table lists.
- The client connects to one server, its guard, and navigates to two random points on the ring. It checks the guard's continuity statement, and every Medallion and signed table on the way.
- The client asks the guard for a link to the relay, and the relay for a link to the proxy. Each pair exchanges signed link descriptions through the client. The answering server then accepts one connection with the credentials and the certificate the offer named, and the offering server calls it.
- The client extends one route over those links, and pays each of the three servers if they charge.

Three tests run it: in one process over loopback (`clients/speech/tests/market.rs`, seven servers), with charging servers on a local validator (`clients/speech/tests/paying.rs`, five servers), and in containers through the packet tunnel (`tools/e2e/market.sh`, six servers).

## Results

- Downloads and uploads of 20 MB arrive intact through a chain of three containers, a download in five or six seconds. How long a chain takes to build was not measured.
- The three servers chosen carry the traffic, and the others carry only the few cells of navigation.
- With charging servers, exactly three are paid, each ticket reaches the server it was for, and the customer's deposit falls by the sum. Navigation through other servers stays within their credit and is never paid for.
- The links made for a customer are closed after the customer leaves, and the Market's own links stay up.
- A client given another Market's description refuses the Medallions and builds nothing.
- When the proxy in use is stopped, fetches fail, and the client builds a new chain by another proxy. This took 3 and 22 seconds in two runs once the wait between attempts was capped at 4 seconds. With the ordinary doubling wait it took 18 seconds once and 107 seconds once.

## Findings

- **Selection is very uneven in a small Market.** A seller is chosen in proportion to the part of the ring that falls to it. With six or seven sellers, one often gets most of the sessions: in one run of five sessions, four left by the same proxy. This is the design at a small size, not a fault in the code, and it is a reason a Market needs many members before a random choice means much.
- **A navigation fails if it passes a dead seller.** The tables of its neighbors still list it. The client starts again with new random points. A Market whose members drop the dead from their tables needs regeneration, which is not built.
- **Both sides must agree on the slot.** A link description is good for 150 slots from the seller's view of the slot. A server that does not charge never learns the slot and uses zero, so a client with a wallet, which does know it, refuses that server's descriptions as expired. In a test Market either every server charges and the client has a wallet, or neither.
- **The server watches its sockets in turn.** Links to neighbors and links made for customers each have a socket of their own, and the loop looks at each every millisecond. That is adequate here and will not do for a server with many links.

## What This Does Not Show

- Joining, regeneration, and tables that sellers sign for each other. One party held every key.
- Any protection. Positions that never expire cost nothing to keep, and whoever makes the Market places every member.
- Sellers behind address translators. The offering seller calls the answering one at its one public address.
- The Market on separate machines. Every run was on one computer.
