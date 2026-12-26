# Trial: Payment on a Local Validator

**Question.** Does the payment program behave on a real validator as it does in the test virtual machine, and can a server and a client use it to pay for traffic from end to end? What does a redemption cost (build plan P-1.9)?

**Answer.** Yes to both, on one machine, and afterward on devnet between two machines (see the last section). The program is unreviewed.

## Method

`solana-test-validator` 4.4.2 on a Mac, started by the tests themselves with the program loaded at a fresh address as a program that cannot be upgraded (`fsp_chain::local`). Two tests use it:

- `core/fsp-chain/tests/validator.rs` drives the program directly: make a test token, open a deposit, fill it, read it back, redeem a winning ticket, try to redeem it twice, redeem one larger than the fund, and settle the claim that leaves.
- `clients/speech/tests/paying.rs` runs the real server and client in one process against the validator. The customer sets up a wallet, deposits 100 tokens with 10 in escrow, and fetches 3 MB through a server that charges. Every ticket is made a winner, so that the result does not depend on luck.

## Results

The program on the validator:

- Opening, filling, and reading a deposit worked as in the virtual machine.
- A winning ticket paid its face value into the seller's token account. The same ticket a second time was refused by the node before it was sent, and cost the seller no fee.
- A winner for 150 tokens against a fund of 99 paid the 99, burned the whole escrow of 50, and left a claim of 51. With a claim outstanding the deposit backs nothing. After the customer refilled the fund, a transaction signed by the customer alone settled the claim to the seller.

End to end:

- The client paid between 6 and 10 tickets (the bounds the test allows) for 3 MB at 512 cells a ticket, keeping half an allowance ahead. The server accepted each, saw each win, and redeemed each. Its token account held exactly the tickets' total, and the customer's fund was down by the same amount.
- A client with no wallet was told that the server charges. A client with a wallet and no deposit had its first ticket refused and was told so.
- The test passed five runs out of five, in about 9 seconds each.

What one redemption cost:

| | |
|---|---|
| Size on the wire | 777 bytes, of the 1,232 a cluster allows |
| Compute units | 7,867 in one run and 19,867 in another |
| Fees | 10,000 lamports: two signatures, the seller's and the one the built-in Ed25519 program checks |
| Held by the receipt | 1,726,080 lamports, returned when the receipt is closed after the ticket expires |

The spread in compute units is in steps of 1,500, the cost of one attempt at deriving a program address. The program derives the deposit's addresses and the receipt's on each redemption, and how many attempts that takes depends on the keys. Passing the bumps in, as the deposit record already stores its own, would make the cost steady and lower. At 777 bytes there is no room for a second ticket in one transaction without address lookup tables, which bears on batched redemption (P-2.1).

The receipt's holding is 170 times the fee. A seller gets it back, but only after the ticket's expiry. The server now keeps each redeemed ticket until then and closes its receipt, and the end-to-end test, on a validator with short slots, waits for every receipt to be closed. Completing a withdrawal and closing a receipt both need time to pass, so the instructions as the clients build them are also run in the virtual machine, where the clock can be moved (`programs/payment/tests/tests/client_builders.rs`).

## A Chain of Two Servers

The same test then starts two charging servers, the first with a lasting link to the second, and fetches 3 MB through both. The client pays each: a ticket for the second server goes to the first sealed under the second's ratchet key, and comes back one link as proof of delivery. Each server redeemed its winners, each payout equaled its winners times the ticket's value, and the customer's fund fell by the sum.

Two faults appeared first, both with a credit limit (512 cells) smaller than a stream window (1,024 cells):

- The first server cut the route off unpaid at about 2.5 MB. A seller charges for a cell when it sends it, so it runs up to one window ahead of what the customer has counted as used. The client paid when its own count came within half a ticket of what it had paid, which was always too late. The client now pays ahead by one window for each open stream.
- A ratchet payment on its way back toward the customer waited behind data on the same link. The server now sends such cells first.

A seller whose credit limit is below one stream window still depends on the customer paying ahead. Whether the limit should have a floor, or the window should follow the limit, is open.

## What This Does Not Show

- Anything about a public cluster: fees under load, dropped transactions, rate limits of public nodes, or time to confirmation. The local validator confirms in under a second and never drops a transaction.
- Redemption when winners are rare. Here every ticket won. Real odds make winners rare and large.
- The server's behavior when its node is unreachable for long, beyond the code path that keeps winners on disk and tries again.
- A customer who writes more tickets than the deposit covers across several sellers at once, which is the attack the escrow exists for.

## On Devnet

On 2026-12-26 the program was deployed to devnet by `tools/solana/deploy.sh`, without its trial instruction and with no upgrade authority, together with a test token of fixed supply and no mint or freeze authority. Addresses are in `params/devnet.json`. A server on a Debian host in New York was set to charge 1 token a gibibyte through the public devnet node, and the `speech` client on a Mac in Europe was given a wallet with a deposit of 100 tokens and 10 in escrow.

- The client fetched 607 MB through the server and paid 154 tickets worth 0.6016 tokens on average, which is the price of what it used and half an allowance ahead. The server refused none.
- At the default odds of one in a hundred, one ticket won, after about 100 tickets. The server redeemed it without help: its token account then held 0.390625 tokens, the ticket's face value, and the customer's fund was down by exactly that.
- Downloads ran at about 7.5 MB a second while paying, as they did without.

The Mac VPN application was then given a wallet: its keys are made in the Keychain, in an access group shared with the packet tunnel extension, and the application reads the wallet's standing and makes deposits through the client core. With 100 tokens deposited from the application, and the VPN turned on for three test domains, `curl` with no proxy settings fetched 100 MB through the charging server at 7.3 MB a second, and the extension reported 26 tickets paid, worth 0.1016 tokens. Both the sandboxed application and the sandboxed extension reached the Solana node and the Keychain without a prompt.

One fault appeared that the local validator could not show. The public node answers a caller that asks too often with HTTP 429, and waiting for a confirmation by asking five times a second earned one. The node client now waits and asks again when told this, and asks less often.

Still not shown: a server that loses its node for a long time, several sellers drawing on one deposit, and any of this with many customers at once. A public node's limits make it unfit for a server with more than a few customers, since the server reads a deposit for each new one.
