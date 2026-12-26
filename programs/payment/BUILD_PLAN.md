# Build Plan: Payment Program

| | |
|---|---|
| Status | Draft 0.1 |
| Date | December 24, 2026 |
| Built from | `whitepaper/whitepaper.md` version 0.3.1: §7.5 to §7.8, Appendix D including D.7, Appendix E.5, Appendix G.1 and G.7 |
| Related plans | `server/linux/BUILD_PLAN.md` (work packages cited as S-n.n), `clients/macos/BUILD_PLAN.md` (C-n.n), `clients/iphone/BUILD_PLAN.md` (I-n.n) |
| Layout | `ARCHITECTURE.md`: this program is `programs/payment/`, a separate workspace that shares `core/fsp-wire` |

The payment program is the on-chain half of the payment scheme. It holds customer deposits, pays winning tickets, burns the penalty escrow of a customer who overspends, and time-locks withdrawals. Every other product depends on it, and none of their plans builds it. This plan does.

There is no separate requirements document for the program. The whitepaper is its specification, and Section 2 below restates it as numbered requirements so that the work can be traced. Work packages in this plan are numbered P-n.n. "Free Speech", SPEECH, and `fsp` are placeholders.

Nothing has been built. Tool and framework names are candidates to be confirmed in Stage 0.

## 1. What Makes This Program Different

Three facts shape the whole plan.

- **It cannot be fixed after release.** The upgrade authority is revoked at deployment (§7.5), so that no one can change the rules governing deposits and no one can be coerced into doing so. A fault found afterward cannot be patched. It can only be answered by deploying a new program at a new address and asking everyone to move. The plan therefore spends far more on verification than on construction.
- **It has no administrator.** No configuration account, no pause switch, no fee recipient, no privileged key of any kind. Every parameter is a constant in the code. Changing one means a new program.
- **Its interface is needed before it is finished.** The server and the clients build against its instruction layouts and account derivations from their first milestone. The plan fixes the interface early and delivers it as shared code, ahead of the program's own completion.

## 2. Requirements Derived From the Whitepaper

| ID | Requirement | Source |
|---|---|---|
| PGM-1 | A customer can open a deposit: a deposit record, a ticket fund, and a penalty escrow, all at program-derived addresses, for one token mint. Opening requires the signatures of both the creator key and the owner key | App. D.2, D.7 |
| PGM-2 | Deposits are funded by ordinary token transfers, with no program instruction required | App. D.2 |
| PGM-3 | Withdrawal from either account is in two steps separated by a fixed number of slots: record a request, then complete it. Only the owner key can withdraw. The creator key, which signs tickets, cannot. A pending request is visible on-chain to any seller | §7.5, App. D.2, D.7 |
| PGM-4 | Redemption accepts a ticket only if: the creator's Ed25519 signature over the ticket hash was verified by the built-in Ed25519 program in the same transaction; the transaction is signed by the ticket's recipient; the current slot is not past expiry; no receipt exists for the ticket hash; and the ticket wins. An empty penalty escrow does not prevent redemption | App. D.6, D.7 |
| PGM-5 | The ticket hash is recomputed on-chain from the supplied fields, the program's own address, and the signing recipient, exactly as `fsp-wire` computes it off-chain | App. D.3, D.6, G.1 |
| PGM-6 | The win test: the first eight bytes of $h(\mathit{ticketHash} \parallel \mathit{rand})$ as a big-endian integer are at most $\mathit{winProb}$, where $h(\mathit{rand})$ equals the commitment in the ticket | App. D.5 |
| PGM-7 | The payout is the face value at or before decay start, halved for each fixed interval of slots after it. Time is measured in slots only | App. D.3, D.6, §7.8 |
| PGM-8 | If the ticket fund covers the payout, transfer it to the recipient. Otherwise transfer what the fund holds, burn whatever the penalty escrow holds, and record the unpaid remainder as a claim in the receipt and in the deposit's total of outstanding claims | App. D.6, D.7 |
| PGM-9 | Each redemption creates a receipt account keyed by the ticket hash, paid for by the redeemer. After the ticket's expiry the receipt can be closed and its storage deposit recovered | §7.6, App. D.6 |
| PGM-10 | Several tickets can be redeemed in one transaction | App. E.5 |
| PGM-11 | The program is not tied to one token. The mint is a property of the deposit | §7.7 |
| PGM-12 | The upgrade authority is revoked. Anyone can confirm that the deployed program matches the published source | §7.5 |
| PGM-13 | A ticket for this program cannot be redeemed against another deployment or another cluster | App. D.3, D.6 |
| PGM-14 | Redemption fits within the default compute budget, and its compute units and fees are measured and published | §7.6, §9.3 |
| PGM-15 | Every check the program performs can be performed in advance by the redeemer, so that simulation predicts the outcome | App. D.6 |
| PGM-16 | Anyone can settle a claim: tokens move from the ticket fund to the token account recorded in the receipt, up to the amount owed. A claim's amount is fixed when it is created and does not decay or expire | App. D.7 |
| PGM-17 | While a deposit has an outstanding claim, no withdrawal from it can be completed and it cannot be closed. A receipt cannot be closed while anything is owed on it | App. D.7 |
| PGM-18 | The penalty escrow can leave a deposit only by being burned or by a completed withdrawal. It is never paid to anyone against a ticket or a claim | App. D.7 |

## 3. Points the Whitepaper Leaves Open

Writing the program forces a decision on each of these. Two have been decided and are now in the whitepaper as Appendix D.7. The rest are settled in P-0.1 and written back into the whitepaper, because the server and clients must agree with the program on every one.

**Decided.**

- **Who may withdraw.** Each deposit has a ticket key (the creator key) and a separate owner key. Only the owner key can withdraw. Both must sign to open a deposit, so that no one can open a deposit for another party's creator key and name themselves its owner.
- **After a slash.** An empty escrow no longer blocks redemption. A winning ticket that the fund cannot cover is paid in part and the rest becomes a claim, payable from tokens that later reach the fund by a settle instruction that anyone may submit. Withdrawal and closing are blocked while a claim is outstanding. The escrow is still burned and is never used to pay claims, since a customer could otherwise issue itself a ticket and take its own penalty back.

**Still open.**

1. **Withdrawal details.** Whether a request names amounts or takes everything; whether it can be canceled; whether a second request replaces the first; the length of the delay.
2. **The decay interval,** and whether a ticket past its last halving pays zero or a floor.
3. **Where the payout goes.** Any token account of the right mint that the signing recipient names, or only the recipient's own. The first lets a seller send earnings straight to cold storage. Whichever is chosen, the account is recorded in the receipt, since a later settlement pays to it.
4. **Batch redemption.** App. D.6 says the signature check is the *preceding* instruction. With several tickets in one transaction, each payment instruction must instead name the index of its signature check.
5. **Which token programs.** The original SPL Token program only, or also the newer token program, whose optional features (transfer fees, transfer hooks) could break the program's arithmetic or hand control to outside code. Recommended: the original program only in the first version.
6. **Wrapped SOL.** The whitepaper says the program could be configured for it, but wrapped SOL cannot be burned in the way an ordinary token can. Either exclude it in the first version or define another way to destroy a slashed escrow.
7. **Closing a deposit.** Whether an empty deposit's accounts can be closed to recover their storage deposits, and by whom.
8. **Receipts.** Who may close one (the payer only, or anyone on the payer's behalf), and whether the alternative in App. E.5, a compact per-deposit record over a sliding window, is wanted in the first version. Recommended: simple receipts first.
9. **Separate program keys per cluster.** A ticket is bound to a program address. If the same address were deployed on devnet and mainnet, a ticket would be valid on both. Each cluster's deployment must use its own address.

## 4. Technical Approach

**Layout.**

```text
programs/payment/
├── BUILD_PLAN.md
├── Cargo.toml, Cargo.lock     separate workspace; pinned Solana toolchain
├── program/                   the on-chain program
├── tests/                     in-process tests against a Solana virtual machine
├── fuzz/                      instruction-sequence fuzzing with invariant checks
├── model/                     a plain Rust reference model of the program's rules
└── scripts/                   deployment, verification, authority revocation
```

The interface shared with the rest of the project lives outside this directory, in `core/fsp-wire`: the ticket layout and hash, account seeds and layouts, and instruction encodings. The program and every off-chain product compile the same definitions.

**Candidate tools, to be confirmed in Stage 0.**

| Need | Candidates | What must be confirmed |
|---|---|---|
| Program framework | Anchor; plain `solana-program`; a minimal-dependency framework | Size and compute cost of each for the redeem instruction; how much unaudited framework code ends up in an immutable program; how readily auditors work with it |
| In-process testing | LiteSVM, Mollusk, `solana-program-test` | Supports the Ed25519 program and the instructions sysvar faithfully; lets tests set the slot |
| Fuzzing | Trident, or a hand-written harness over the in-process machine | Can drive sequences of instructions with arbitrary accounts and check invariants after each |
| Reproducible build | the Solana verifiable-build tooling | Produces identical bytes on independent machines |

**The reference model.** `model/` is a small, ordinary Rust implementation of the program's rules with no Solana in it: balances, pending withdrawals, receipts, and the outcome of each instruction. It serves three purposes. Fuzzing compares the real program against it after every step. The server and clients use it to predict outcomes without a validator. And it is the clearest statement of intended behavior for an auditor to read first.

**Testing approach.** In order of increasing cost:

1. Unit tests of arithmetic and encodings, including vectors shared with `fsp-wire`.
2. In-process tests of each instruction, one per accepted case and one per rejected case in Section 6.
3. Fuzzing of instruction sequences against the reference model, with the invariants of Section 6 checked after every instruction.
4. A local validator, to confirm that in-process behavior matches a real one, including real Ed25519 verification and real fees.
5. Devnet, with the server and the test client from the server plan.
6. Independent audits.

## 5. Stage 0: Decisions and Unknowns

Starts at once, alongside the server plan's Stage 0. The server needs P-0.1 and P-0.5 before its payment work begins (S-1.6).

| WP | Deliverable | Size | Done when |
|---|---|---|---|
| P-0.1 | Decisions on every point in Section 3, written into the whitepaper as a revision of Appendix D | M | Appendix D states each rule without ambiguity, and the server and client plans' authors have read it |
| P-0.2 | Signature-check trial: a throwaway program that confirms, by reading the transaction's instructions, that the built-in Ed25519 program verified a given key over a given message; tested against transactions crafted to fool it | M | The check rejects every crafted transaction in P-0.2's list (see Section 6, signature spoofing), and its compute cost is known |
| P-0.3 | Framework trial: the redeem instruction sketched in each candidate; binary size, compute units, and amount of framework code compared | M | A framework chosen, with numbers |
| P-0.4 | Test tooling trial: each candidate in-process machine run against the P-0.2 program; reproducible build tried on two machines | S | Tools chosen; identical bytes produced twice |
| P-0.5 | **Interface version 0** in `fsp-wire`: account seeds, account layouts, instruction encodings, error codes, and the constants (decay interval, withdrawal delay) as named parameters | M | The server plan's S-1.5 to S-1.7 can be written against it; vectors checked in |

**Exit:** Appendix D is revised, the interface is published in `fsp-wire`, and the framework and tools are chosen.

## 6. What Must Be True

These are fixed here because they define "done" for every later stage. Each becomes a test, and the invariants are also checked by the fuzzer after every instruction.

**Invariants.**

- Tokens leave a ticket fund only by a valid redemption, the settlement of a claim, or a completed withdrawal.
- Tokens leave a penalty escrow only by a slash, which burns all of it, or a completed withdrawal.
- No withdrawal completes before its unlock slot.
- No ticket hash is ever redeemed twice, including after its receipt has been closed.
- The total ever paid on a ticket, at redemption and by settlement together, is at most its payout as computed at redemption, which is at most its face value.
- A deposit's total of outstanding claims equals the sum of the amounts owed on its receipts, at all times.
- No withdrawal completes, and no deposit closes, while that total is above zero.
- Nothing is ever transferred out of a penalty escrow to a seller.
- The sum paid to sellers plus the sum burned plus the sum withdrawn plus the balances held equals the sum deposited, for every deposit, at all times.
- No instruction succeeds without the signature the rules require: the recipient for redemption, the owner key for withdrawal and closing, both keys for opening.
- No account the program does not own is ever written, and no lamports leave an account except a receipt's deposit to its payer on closing and a closed deposit's to its owner.

**Attacks to be tested by name.**

| Attack | What the test does |
|---|---|
| Signature spoofing | Supplies an Ed25519 instruction whose offsets point at data in a different instruction, at a different key, or at a different message; supplies one from a program that is not the built-in one; places it at the wrong index |
| Replay | Redeems the same ticket twice; redeems after closing the receipt; redeems a ticket made for another program address |
| Withdrawal racing | Requests withdrawal, then redeems before and after the unlock slot; completes early; replaces a request to shorten the wait |
| Self-redemption | The customer issues itself a certain winner to empty its own fund ahead of a seller. The seller's later redemption must then burn the escrow |
| Account substitution | Passes another deposit's fund or escrow, a token account of the wrong mint, a look-alike token program, a deposit record at the wrong address |
| Arithmetic | Face value and thresholds at zero and at the maximum; decay shifts at and beyond 64 intervals; expiry before decay start |
| Account revival | Closes a receipt or a deposit and reuses it within the same transaction |
| Compute exhaustion | Batches sized to run out of compute partway, confirming all-or-nothing behavior |
| Wrong signer | Redemption signed by someone other than the recipient; withdrawal or closing signed by the ticket key; a deposit opened with only one of the two signatures |
| Deposit squatting | Opens a deposit for a creator key the attacker does not hold, naming itself owner |
| Stolen ticket key | Issues a certain winner for the whole fund to the thief's own account. The fund is lost, as App. D.7 states. The test confirms that the escrow cannot be taken and that no withdrawal is possible |
| Claim abuse | Settles a claim twice, settles to an account other than the recorded one, settles more than is owed, closes a receipt with an amount still owed, withdraws or closes a deposit with claims outstanding, redeems after a slash with the escrow empty |
| Penalty recovery | The customer overspends, then tries every route to get escrow tokens back: a self-issued ticket, a self-issued claim, a withdrawal |

## 7. Stage 1: Devnet Program for M1

**Goal:** the complete single-ticket program on devnet, in time for the server's first payment work. Not yet audited, and every deployment labeled as such.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| P-1.1 | Reference model with unit tests | all | P-0.1 | M |
| P-1.2 | Deposit instructions: open, requiring both the creator and owner signatures, and close if adopted | PGM-1, PGM-2, PGM-11 | P-0.3, P-0.5 | M |
| P-1.3 | Withdrawal instructions, authorized by the owner key only: request, cancel if adopted, complete; completion refused while claims are outstanding | PGM-3, PGM-17 | P-1.2 | M |
| P-1.4 | Redeem: hash recomputation, signature-check inspection, win test, expiry, receipt creation, decay, settlement with transfer, or with partial transfer, burn, and a recorded claim; redemption with the escrow already empty | PGM-4 to PGM-9, PGM-13, PGM-15, PGM-18 | P-0.2, P-1.2 | L |
| P-1.5 | Claim settlement by anyone, to the recorded account; receipt closing after expiry once nothing is owed | PGM-9, PGM-16, PGM-17 | P-1.4 | M |
| P-1.6 | In-process tests: every accepted and rejected case, and every named attack in Section 6 | Section 6 | P-1.2 to P-1.5 | L |
| P-1.7 | Test mint on devnet with the properties planned for the real token: fixed supply, nine decimals, no mint authority, no freeze authority | §7.7 | — | S |
| P-1.8 | Devnet deployment with its own program address, made final so that clients' refusal of upgradeable programs is exercised from the start; address and constants published in `params/`; each redeployment gets a new address | PGM-12, PGM-13 | P-1.6 | S |
| P-1.9 | Compute units, transaction size, fee, and receipt deposit measured for a single redemption on a local validator | PGM-14 | P-1.4 | S |
| P-1.10 | **Interface version 1**: any changes since version 0 agreed with the server and client plans and released together | — | P-1.6 | S |

**Exit:**

- Every test in Section 6 passes in process and the accepted cases pass on a local validator.
- The server's M1 acceptance run (24 hours, every winner redeemed, no fee spent on a failed redemption) completes against the devnet deployment.
- The server's simulation of each redemption agreed with the on-chain result in every case during that run (PGM-15).
- Redemption cost figures are recorded.

## 8. Stage 2: Hardening for M2

**Goal:** a program believed correct by everyone who built it, with the evidence an auditor will ask for, and with its parameters set from measurement.

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| P-2.1 | Batched redemption: several tickets in one transaction, each naming its own signature check; all-or-nothing | PGM-10 | P-1.4 | M |
| P-2.2 | Fuzzing of instruction sequences against the reference model, with all invariants checked; run continuously with a kept corpus | Section 6 | P-1.1, P-1.6 | L |
| P-2.3 | Measurements for the whitepaper (§9.3): compute and fees per redemption alone and batched; capital locked in receipts at realistic redemption rates; whether receipts are affordable or the sliding-window alternative is needed | PGM-14 | P-2.1, server M2 | M |
| P-2.4 | Parameters proposed from M2 data: decay interval, withdrawal delay, and the range of face values and win probabilities that keep fees near one percent of revenue | §7.6 | P-2.3 | S |
| P-2.5 | Outage behavior confirmed on a local cluster that is halted and restarted: no ticket loses value while no slots are produced | PGM-7, §7.8 | P-1.4 | S |
| P-2.6 | Internal review: every line read by someone who did not write it, against the reference model and Section 6 | — | P-2.2 | M |
| P-2.7 | Audit package: specification (revised Appendix D), reference model, test and fuzz reports, threat list, known limitations | — | P-2.6 | S |
| P-2.8 | Feature freeze, and engagement of the first independent auditor | PGM-12 | P-2.7 | S |

**Exit:**

- The fuzzer has run for an agreed length of time with no invariant broken and no disagreement with the model.
- The server's M2 acceptance run completes against the frozen program, including batched redemptions and a simulated chain outage.
- Measurements and proposed parameters are written into the whitepaper.
- The audit package has been handed over.

After the freeze, any change to the program restarts the affected verification. Changes for convenience are not made.

## 9. Stage 3: Audit and Mainnet for M3

| WP | Deliverable | Requirements | Depends on | Size |
|---|---|---|---|---|
| P-3.1 | First independent audit, and resolution of its findings | — | P-2.8 | L (elapsed time) |
| P-3.2 | Second independent audit by a different firm, on the code as corrected | — | P-3.1 | L (elapsed time) |
| P-3.3 | Final parameters compiled in, taken from P-2.4 and the Medallion and pricing decisions in the server plan | — | P-2.4 | S |
| P-3.4 | Reproducible build of the final program, confirmed on independent machines, with the procedure published so that anyone can repeat it | PGM-12 | P-3.2 | S |
| P-3.5 | Mainnet deployment rehearsal on devnet, end to end with the real procedure: deploy, verify bytes, revoke authority, confirm revocation, publish address | PGM-12 | P-3.4 | S |
| P-3.6 | Mainnet deployment, authority revoked, verification published; address shipped to all products through `params/` | PGM-12, PGM-13 | P-3.5 | S |
| P-3.7 | A watcher that follows the deployed program and reports anything outside the invariants of Section 6. It cannot intervene. It gives early warning. | Section 6 | P-3.6 | M |
| P-3.8 | Public disclosure policy and bug bounty | — | P-3.6 | S |
| P-3.9 | Succession procedure: how a new program version is announced, how products accept two versions at once (server PAY-12, client PAY-10), and how customers move deposits. Written and rehearsed on devnet before it is needed. | §7.5 | P-3.6 | M |

**Exit:** two audits closed with no unresolved finding of high or medium severity; the deployed bytes match the published source; the upgrade authority is confirmed absent; the server and client M3 acceptance runs pass against the mainnet program.

**Not in this plan:** creation and distribution of the real token. The mint's technical properties are those of P-1.7. Who receives the supply, on what schedule, and under what legal structure are decisions outside engineering and need their own plan and counsel.

## 10. Requirement Coverage

| Requirement | Work package |
|---|---|
| PGM-1, PGM-2, PGM-11 | P-1.2 |
| PGM-3, PGM-17 | P-1.3, P-1.5 |
| PGM-4, PGM-5, PGM-6, PGM-8 | P-0.2, P-1.4 |
| PGM-7 | P-1.4, P-2.5 |
| PGM-9 | P-1.4, P-1.5, P-2.3 |
| PGM-16 | P-1.5 |
| PGM-18 | P-1.4, tested by name in P-1.6 |
| PGM-10 | P-2.1 |
| PGM-12 | P-0.4, P-1.8, P-3.4 to P-3.6 |
| PGM-13 | P-1.4, P-1.8, P-3.6 |
| PGM-14 | P-1.9, P-2.3 |
| PGM-15 | P-1.1, P-1.4, verified at the Stage 1 exit |
| Invariants and attacks of Section 6 | P-1.6, P-2.2, P-3.1, P-3.2, P-3.7 |

## 11. How This Plan Meets the Others

| This plan delivers | To | By |
|---|---|---|
| Revised Appendix D (P-0.1) and interface version 0 (P-0.5) | S-1.5, S-1.6, S-1.7; C-1.6 | Before the server's payment work starts |
| A program on a local validator (P-1.4, P-1.6) | S-1.6, S-1.7, S-1.12 | During server Stage 1 |
| Devnet deployment and test mint (P-1.7, P-1.8) | Server M1 exit; C-1.12; I-1.8 | Before any M1 acceptance run |
| Batched redemption (P-2.1) | S-2.14 | During server Stage 2 |
| Frozen program (P-2.8) | Server and client M2 exits | Before M2 acceptance runs |
| Mainnet program and succession procedure (P-3.6, P-3.9) | S-3.1, S-3.11; C-3.3; I-3.3 | Before any M3 acceptance run |

| This plan needs | From |
|---|---|
| A server and test client to exercise the program under realistic use | S-1.12, server M1 and M2 |
| Redemption rates and income variance under real ticket parameters | Server M2 measurements |
| Final network parameters | Server plan, start of its Stage 3 |

**Critical path:** P-0.1 → P-0.5 → P-1.4 → P-1.6 → P-1.8 → P-2.2 → P-2.8 → P-3.1 → P-3.2 → P-3.6. The construction is short. From the freeze onward the path is two audits in sequence, which is elapsed time this project does not control, and it is likely the longest single item on the way to M3 for the whole project. P-2.8 should not slip.

## 12. Decisions Needed

| Decision | Needed before | Options and a recommendation |
|---|---|---|
| The nine open points of Section 3 | P-0.5 | Recommendations are given there. The owner key and the treatment of tickets after a slash are decided and in the whitepaper. |
| Framework | End of Stage 0 | Decided by P-0.3. The question is how much code that the project did not write should be frozen into a program that holds funds. |
| One audit or two | P-2.8 | Recommended: two, in sequence, by different firms. An immutable program gets no second chance. |
| A guarded first release | P-3.3 | Because there is no administrator, limits cannot be lifted later. An option is a first mainnet version with a compiled-in cap on the size of a deposit, replaced after some months by a version without it, using the succession procedure. It costs every user a migration and gives the succession procedure a real trial. |
| When to freeze | P-2.8 | A freeze before the M2 measurements are in risks freezing the wrong parameters. A freeze long after delays the audits. Recommended: freeze the logic at P-2.8 and leave only the named constants of P-3.3 open, with the auditors told which they are. |

## 13. Risks

- **A fault found after deployment.** The response is the succession procedure of P-3.9 and nothing else. Funds already in the faulty program are protected only by whatever the fault leaves intact. This is the price of having no upgrade authority, and it is why the plan has a reference model, fuzzing, two audits, a watcher, and a bounty.
- **The signature check is subtly wrong.** Confirming another program's work by inspecting the transaction is the most error-prone part of the design, and mistakes here have been exploited in other programs. P-0.2 isolates it at the start, and it is the first item on the auditors' list.
- **The interface changes after others have built on it.** Each change costs the server and both clients. Interface versions are numbered, changes are batched into P-1.10 and nothing later without agreement, and all definitions live in one crate.
- **Audit schedules.** Good auditors are booked well ahead. Engagement at P-2.8 may mean a wait before work starts. Approaching firms during Stage 1, with the specification and the reference model in hand, shortens it.
- **Platform changes.** Solana's fees, compute limits, storage deposits, and token programs change over time. A change after deployment cannot be accommodated in an immutable program. P-3.5's rehearsal is repeated immediately before P-3.6, and the watcher of P-3.7 notices if behavior drifts afterward.
- **Parameters frozen wrong.** A decay interval or withdrawal delay that proves badly chosen can be corrected only by a new program. P-2.4 bases them on measurement, and the guarded first release in Section 12 would give a second chance.
- **Receipts cost more than expected.** If P-2.3 shows that storage deposits locked in receipts are a burden at realistic redemption rates, the sliding-window design of App. E.5 is needed, which is a larger change than its one-line mention suggests and would have to precede the freeze.
