//! A customer's deposit as it stands on the chain, and whether it backs
//! a ticket (whitepaper Appendix D.5, step 3).

use fsp_payment::state::{Deposit, Receipt};
use fsp_wire::ticket::Ticket;
use solana_address::Address;

use crate::build::{DepositAddresses, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM};
use crate::rpc::{Error, Rpc};

/// A deposit: its record and the balances of its two token accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositState {
    /// The record.
    pub record: Deposit,
    /// What the ticket fund holds.
    pub fund: u64,
    /// What the penalty escrow holds.
    pub escrow: u64,
}

/// Reads the deposit of `creator` under `program`. `None` if there is
/// none, or if what is at its addresses is not what the program would
/// have put there.
pub fn read(
    rpc: &Rpc,
    program: &Address,
    creator: &[u8; 32],
) -> Result<Option<DepositState>, Error> {
    let at = DepositAddresses::of(program, creator);
    let accounts = rpc.accounts(&[at.deposit, at.fund, at.escrow])?;
    let [Some(record), Some(fund), Some(escrow)] = &accounts[..] else {
        return Ok(None);
    };
    if record.owner != *program {
        return Ok(None);
    }
    let Some(record) = Deposit::decode(&record.data) else {
        return Ok(None);
    };
    let balance = |account: &crate::rpc::Account| {
        (account.owner == TOKEN_PROGRAM && account.data.len() == TOKEN_ACCOUNT_LEN)
            .then(|| u64::from_le_bytes(account.data[64..72].try_into().expect("eight bytes")))
    };
    let (Some(fund), Some(escrow)) = (balance(fund), balance(escrow)) else {
        return Ok(None);
    };
    if record.creator != *creator
        || record.fund != at.fund.to_bytes()
        || record.escrow != at.escrow.to_bytes()
    {
        return Ok(None);
    }
    Ok(Some(DepositState {
        record,
        fund,
        escrow,
    }))
}

/// Reads the receipts of `tickets`, in order: what the program recorded
/// when each was redeemed, including anything still owed on it. `None`
/// for a ticket with no receipt, because it was never redeemed or the
/// receipt has been closed.
pub fn receipts(rpc: &Rpc, tickets: &[Ticket]) -> Result<Vec<Option<Receipt>>, Error> {
    let mut out = Vec::with_capacity(tickets.len());
    // A node answers for at most 100 accounts at a time.
    for batch in tickets.chunks(100) {
        let addresses: Vec<Address> = batch.iter().map(crate::build::receipt_of).collect();
        for (account, ticket) in rpc.accounts(&addresses)?.into_iter().zip(batch) {
            out.push(account.and_then(|account| {
                (account.owner.to_bytes() == ticket.program)
                    .then(|| Receipt::decode(&account.data))
                    .flatten()
            }));
        }
    }
    Ok(out)
}

impl DepositState {
    /// Whether the deposit backs a ticket of `face_value` in `mint` for a
    /// seller who asks for an escrow of at least `min_escrow`.
    ///
    /// The fund must cover the ticket, the escrow must meet the minimum,
    /// and there must be no outstanding claim. A pending withdrawal that
    /// can be completed by slot `redeem_by`, the latest the seller
    /// expects to have redeemed, counts as already taken.
    pub fn backs(&self, mint: &[u8; 32], face_value: u64, min_escrow: u64, redeem_by: u64) -> bool {
        let (mut fund, mut escrow) = (self.fund, self.escrow);
        if let Some(pending) = self.record.pending
            && pending.unlock_slot <= redeem_by
        {
            fund = fund.saturating_sub(pending.fund);
            escrow = escrow.saturating_sub(pending.escrow);
        }
        self.record.mint == *mint
            && self.record.claims == 0
            && fund >= face_value
            && escrow >= min_escrow
    }
}

#[cfg(test)]
mod tests {
    use fsp_payment::state::PendingWithdrawal;

    use super::*;

    fn deposit(fund: u64, escrow: u64) -> DepositState {
        DepositState {
            record: Deposit {
                bump: 255,
                creator: [1; 32],
                owner: [2; 32],
                mint: [3; 32],
                fund: [4; 32],
                escrow: [5; 32],
                claims: 0,
                pending: None,
            },
            fund,
            escrow,
        }
    }

    #[test]
    fn a_funded_deposit_backs_a_ticket_it_covers() {
        let d = deposit(100, 50);
        assert!(d.backs(&[3; 32], 100, 50, 1_000));
        assert!(!d.backs(&[3; 32], 101, 50, 1_000), "the fund is short");
        assert!(!d.backs(&[3; 32], 100, 51, 1_000), "the escrow is short");
        assert!(!d.backs(&[9; 32], 100, 50, 1_000), "another token");
    }

    #[test]
    fn a_deposit_with_a_claim_against_it_backs_nothing() {
        let mut d = deposit(100, 50);
        d.record.claims = 1;
        assert!(!d.backs(&[3; 32], 1, 0, 1_000));
    }

    #[test]
    fn a_withdrawal_counts_once_it_could_be_completed_in_time() {
        let mut d = deposit(100, 50);
        d.record.pending = Some(PendingWithdrawal {
            fund: 60,
            escrow: 50,
            unlock_slot: 2_000,
        });
        assert!(
            d.backs(&[3; 32], 100, 50, 1_999),
            "it cannot be completed yet"
        );
        assert!(!d.backs(&[3; 32], 100, 0, 2_000));
        assert!(d.backs(&[3; 32], 40, 0, 2_000));
        assert!(!d.backs(&[3; 32], 40, 1, 2_000));
    }
}
