# Trial: Servers That Make the Market Themselves

**Date:** 2026-12-26
**Question:** Can servers found a Market, join it, keep their routing tables as others come and go, and move to new positions before the old ones expire, with the whitepaper's provisional timing and with Medallions bound to real Solana blocks?

## Parameters

| Parameter | Value | Source |
|---|---|---|
| Medallion cycle | 150 slots, about a minute | Whitepaper, provisional |
| Life of a position | 4,000 slots from the first slot of its founding cycle, about 27 minutes | Whitepaper, provisional |
| Handover window | 600 slots | Whitepaper, provisional |
| Admission | Only while the founding Medallion is of the present cycle or the one before | Whitepaper Section 5.4 |
| Link description | Good for 150 slots | Whitepaper Appendix G.12 |
| Equihash | (96, 5): about 10 ms and 12 MB a Medallion | **Not the whitepaper's.** It leaves these to testing. This is a stand-in that costs a seller nothing to speak of, and so deters nothing |
| Block a cycle is bound to | The first finalized block at or after the cycle's first slot | Whitepaper Section 5.3, with "finalized" added here |

The in-process tests use Equihash (48, 5) to keep debug builds quick. The run of the installed programs uses (96, 5).

## Method

`fsp-market` holds the logic, with no input or output of its own. `peddlerd --found` and `--join <record>` run it. A member:

1. Makes a key and a founding Medallion, and a new Medallion each cycle when that cycle's block hash is known.
2. Looks up the Peddler nearest each of its target points by navigating signed tables, as a customer does.
3. Forms a Market link to each by sending a signed link description over the navigation route and then calling.
4. Proposes its table to those it lists (JOIN). Each signs if it knows of no Peddler nearer the points the table gives it (JOIN_SIGNED). With every signature the table is in force.
5. Finds the Peddler before it on the ring and shows it the table (TABLE), so that Peddler lists it in turn.
6. Repeats this each cycle and whenever it learns something new. Inside the handover window it does the same for a new position, and moves to it when that table is signed.

Three tests:

- **A fast test clock** (`clients/speech/tests/joining.rs`, first test). Slots pass at 100 a second, so a cycle is 1.5 seconds and a position lasts 40. One server founds, five join (three of them at once), one is stopped without notice, and all move to new positions. A client fetches through a chain it chooses from the Market, before and after the move.
- **A Solana validator on this machine** (same file, second test). Slots of about 50 ms. Each of four servers, and the client, follows the validator separately and fetches block hashes for itself. The Market is then left for four cycles and used again.
- **The installed programs at a cluster's pace** (`tools/e2e/joining.sh`). A validator with ordinary 0.4-second slots, four `peddlerd` processes, a `speech` client given one contact record and the validator's address, and a web server.

## Results

- On the test clock the six servers agree on a correct set of tables 1 to 10 seconds after the last three start, which is 1 to 7 cycles. Eight runs in a row passed. A stopped server is out of every table in 1 to 3 seconds. All five remaining servers reach new positions 28 to 38 seconds into the 40-second life of the first positions.
- On the validator, four servers form a Market in about 13 seconds, under two cycles, and hold the same positions four cycles later.
- With the installed programs, four servers formed a Market 77 seconds after the first was started, the client built a chain of three and fetched 2 MB intact, and after one server was killed the other three remade their tables and the client was served again.
- A client's chain takes 0.1 to 0.2 seconds to build on one machine once the client knows the block hashes.

## Findings

- **A Peddler cannot navigate through itself.** Looked at through another member, most paths to the places a seated Peddler needs lead back through that Peddler, and a route cannot pass through the one who built it. A seated Peddler therefore navigates as a customer of its own server, starting from its own table and links. A newcomer, which nobody lists, goes through another member.
- **Only the Peddler before a newcomer can list it first, and it cannot check the newcomer by navigating.** No table leads to a Peddler until its predecessor lists it. A fresh founding Medallion is taken on trust, as the whitepaper has it. For an older position the predecessor here accepts a table in force if a Peddler it already believes has signed it. This is where the Section 5.5 proofs belong.
- **Admission only while fresh makes stalls expensive.** A newcomer whose table is not signed within two cycles must start again with a new key. When several join at once, each blocks the others until they learn of one another, and some go through two or three keys.
- **A position can become unsignable.** If the Peddlers that signed for it have gone and it is too old to be taken on trust, nobody will sign its next table. Such a Peddler now takes a new position after three rounds without signatures.
- **A Market can split.** Peddlers that lose their links to the rest and keep one to each other go on signing each other's tables. One cycle in four each Peddler now looks the Market up from outside, through another member or the one it first joined by, which brings the parts back together.
- **Nodes disagree for a moment about the newest cycle.** A Peddler whose node is a second ahead sends a Medallion its neighbor cannot yet check. Dropping it meant the neighbor's view went stale and it dropped the Peddler two cycles later. Such a Medallion is now kept until the hash is known.
- **Everyone regenerating together is the worst case.** Servers that all started within a minute all reach the handover window together, and the Market is remade around a set of positions that is itself changing. It works, and uses most of the window. A real Market's members start at different times.

## Departures From the Whitepaper

- **No proofs (Section 5.5).** A signature on a table says only that the signer knows of no Peddler nearer the points it covers. Colluding Peddlers can sign each other into positions the Market does not call for. Nothing built here should be relied on against an adversary inside the Market.
- **One position at a time (Section 5.9).** The new position is joined inside the handover window while the old one serves, and the old one is given up when the new table is signed. If the old position is itself the nearest Peddler to one of the new one's target points, it is given up first and the server is out of the Market until the new table is signed.
- **Contact records in JOIN and TABLE, and a framing for CONTROL messages** that do not fit one cell: a four-byte header of type, more-to-come, and length (Appendix G.10 gives neither).
- **Finalized blocks.** The whitepaper says the first block of the cycle. A block that is not yet final can differ between nodes, so the finalized one is used, and a cycle's Medallions appear some thirty slots into it.

## What This Does Not Show

- A Market on separate machines, or on devnet or mainnet. Every run was on one computer with a validator of its own.
- Members that charge. A member looks the Market up as a customer of others, within the credit a route is given before it must pay. That is expected to be enough and was not tested.
- Sellers behind address translators.
- What the proof-of-work should cost. (96, 5) was chosen to be cheap.
- More than six members, or a Market over hours. The longest run was a few minutes.
- A dishonest member of any kind.
