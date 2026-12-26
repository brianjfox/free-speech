# Trial: Learning That the Creator Signed a Ticket

| | |
|---|---|
| Plan item | `programs/payment/BUILD_PLAN.md`, P-0.2 |
| Date | December 24, 2026 |
| Tools | Solana CLI 4.4.2 (Agave), platform tools 1.57, `pinocchio` 0.12.0, `litesvm` 0.18.5 |
| Code | `programs/payment/program/src/sigcheck.rs`, `programs/payment/tests/tests/verify_ticket.rs` |

## Question

The payment program cannot afford to verify an Ed25519 signature itself. It must learn from the transaction that the built-in Ed25519 program verified the creator's key over the ticket's hash. Can it do so in a way that no crafted transaction defeats, and at what cost?

## Method

The program was given one instruction, which performs the four verifications of whitepaper Appendix D.6 and changes nothing. It reads the instruction just before itself from the instructions sysvar and accepts it only if it is addressed to the Ed25519 program and is byte for byte in one fixed layout of 144 bytes: one signature, with the key, the signature, and the message in the instruction's own data at fixed offsets. It then compares the key with the creator and the message with the hash it computed itself.

The program was built for the chain and run in a Solana virtual machine with the real Ed25519 program, against real signed transactions.

## Result

**It can.** Every crafted transaction was refused by the program, with the Ed25519 program satisfied in each case, which is what makes them forgeries and not merely bad signatures.

| Transaction | Outcome |
|---|---|
| Honest check, then the ticket | Accepted |
| Bad signature in the honest form | Whole transaction fails at the Ed25519 program |
| No instruction before, or the check placed after | Refused |
| Check two instructions back, another check between | Refused |
| Preceding instruction addressed to another program | Refused |
| Valid signature over the hash by another key | Refused |
| Creator's valid signature over another message | Refused |
| Creator's key and the hash shown at the usual offsets, with the offsets pointing at attacker-signed bytes further on | Refused |
| The same, with the bytes checked taken from another instruction by index | Refused |
| Only the key read from elsewhere | Refused |
| The instruction naming its own index by number; two signatures; trailing bytes | Refused, although each would verify correctly |
| Another account in place of the instructions sysvar | Refused |
| Recipient named but not signing; another signer presenting the ticket | Refused |
| Ticket made for another program address; any term changed; another random value | Refused |

In addition, native tests flip every bit of the 16-byte header and try every length from 0 to 208 bytes other than 144. All are refused.

**Cost.** The transaction that checks and verifies one ticket consumed 858 compute units. The Ed25519 program is not metered in compute units. It adds one signature to the transaction's fee and 144 bytes plus instruction overhead to its size. The program as built is 6,232 bytes.

## What This Does Not Show

- The virtual machine is LiteSVM, not a validator. The plan's step of repeating the tests on a local validator has not been done.
- The program was invoked directly. When another program calls it, the instruction consulted is still the one before the transaction's top-level instruction, which still proves that the creator signed the hash. No test exercises that path.
- Batched redemption (P-2.1), where each ticket names the index of its check, is not covered. The fixed layout still applies. Only the choice of which instruction to read changes.
- The framework comparison of P-0.3 has not been made. `pinocchio` was used because it adds the least code to an immutable program. That is a provisional choice, not a measured one.
