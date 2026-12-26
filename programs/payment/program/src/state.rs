//! Accounts the program owns, and the addresses it derives.
//!
//! Provisional, like the instruction encodings: the build plan (P-0.5)
//! moves these to `fsp-wire`.

use pinocchio::Address;

/// Slots between a withdrawal request and the earliest moment it can be
/// completed. Provisional: about a day. The build plan sets the real
/// value from measurements (P-2.4).
pub const WITHDRAWAL_DELAY_SLOTS: u64 = 216_000;

/// Seed prefix of a deposit record's address. The other seed is the
/// creator key.
pub const DEPOSIT_SEED: &[u8] = b"deposit";
/// Seed prefix of a ticket fund's address. The other seed is the deposit
/// record's address.
pub const FUND_SEED: &[u8] = b"fund";
/// Seed prefix of a penalty escrow's address. The other seed is the
/// deposit record's address.
pub const ESCROW_SEED: &[u8] = b"escrow";

/// Seed prefix of a receipt's address. The other seed is the ticket's
/// hash.
pub const RECEIPT_SEED: &[u8] = b"receipt";

/// Slots in which a ticket's payout halves, once its decay has begun.
/// Provisional: about an hour. The build plan sets the real value from
/// measurements (P-2.4).
pub const DECAY_INTERVAL_SLOTS: u64 = 9_000;

/// Address of the receipt for the ticket with this hash, and its bump.
pub fn receipt_address(program: &Address, ticket_hash: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[RECEIPT_SEED, ticket_hash], program)
}

/// Address of the deposit record of `creator`, and its bump.
pub fn deposit_address(program: &Address, creator: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[DEPOSIT_SEED, creator], program)
}

/// Address of the ticket fund of the deposit record at `deposit`, and its
/// bump.
pub fn fund_address(program: &Address, deposit: &Address) -> (Address, u8) {
    Address::find_program_address(&[FUND_SEED, deposit.as_array()], program)
}

/// Address of the penalty escrow of the deposit record at `deposit`, and
/// its bump.
pub fn escrow_address(program: &Address, deposit: &Address) -> (Address, u8) {
    Address::find_program_address(&[ESCROW_SEED, deposit.as_array()], program)
}

/// A withdrawal that has been requested and not yet completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingWithdrawal {
    /// At most this much from the ticket fund.
    pub fund: u64,
    /// At most this much from the penalty escrow.
    pub escrow: u64,
    /// The first slot at which it can be completed.
    pub unlock_slot: u64,
}

/// A deposit record (whitepaper Appendix D.2).
///
/// ```text
/// offset  bytes
///      0  1    kind = 1
///      1  1    layout version = 0
///      2  1    bump of the record's address
///      3  1    1 if a withdrawal is pending, else 0
///      4  4    zero
///      8  32   creator key
///     40  32   owner key
///     72  32   mint
///    104  32   ticket fund
///    136  32   penalty escrow
///    168  8    total of outstanding claims
///    176  8    pending withdrawal: from the fund
///    184  8    pending withdrawal: from the escrow
///    192  8    pending withdrawal: unlock slot
/// ```
///
/// The three pending fields are zero when nothing is pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deposit {
    /// Bump of the record's address.
    pub bump: u8,
    /// The ticket key.
    pub creator: [u8; 32],
    /// The key that alone can withdraw.
    pub owner: [u8; 32],
    /// The token the deposit holds.
    pub mint: [u8; 32],
    /// Address of the ticket fund.
    pub fund: [u8; 32],
    /// Address of the penalty escrow.
    pub escrow: [u8; 32],
    /// The total of outstanding claims.
    pub claims: u64,
    /// The pending withdrawal, if any.
    pub pending: Option<PendingWithdrawal>,
}

impl Deposit {
    /// Length of a deposit record.
    pub const LEN: usize = 200;
    /// The first byte of every deposit record.
    pub const KIND: u8 = 1;

    /// Encodes the record.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::KIND;
        out[2] = self.bump;
        out[3] = self.pending.is_some() as u8;
        out[8..40].copy_from_slice(&self.creator);
        out[40..72].copy_from_slice(&self.owner);
        out[72..104].copy_from_slice(&self.mint);
        out[104..136].copy_from_slice(&self.fund);
        out[136..168].copy_from_slice(&self.escrow);
        out[168..176].copy_from_slice(&self.claims.to_le_bytes());
        if let Some(p) = &self.pending {
            out[176..184].copy_from_slice(&p.fund.to_le_bytes());
            out[184..192].copy_from_slice(&p.escrow.to_le_bytes());
            out[192..200].copy_from_slice(&p.unlock_slot.to_le_bytes());
        }
        out
    }

    /// Decodes a record. Anything that [`Deposit::encode`] could not have
    /// produced is refused.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let data: &[u8; Self::LEN] = data.try_into().ok()?;
        if data[0] != Self::KIND || data[1] != 0 || data[3] > 1 || data[4..8] != [0; 4] {
            return None;
        }
        let key = |at: usize| -> [u8; 32] {
            let mut k = [0u8; 32];
            k.copy_from_slice(&data[at..at + 32]);
            k
        };
        let int = |at: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[at..at + 8]);
            u64::from_le_bytes(b)
        };
        let pending = PendingWithdrawal {
            fund: int(176),
            escrow: int(184),
            unlock_slot: int(192),
        };
        let pending = match data[3] {
            1 => Some(pending),
            _ if data[176..200] == [0; 24] => None,
            _ => return None,
        };
        Some(Self {
            bump: data[2],
            creator: key(8),
            owner: key(40),
            mint: key(72),
            fund: key(104),
            escrow: key(136),
            claims: int(168),
            pending,
        })
    }
}

/// A receipt (whitepaper Appendix D.2): the mark that a ticket has been
/// redeemed, and the record of what is still owed on it.
///
/// ```text
/// offset  bytes
///      0  1    kind = 2
///      1  1    layout version = 0
///      2  6    zero
///      8  32   creator key of the deposit the ticket was drawn on
///     40  32   token account the ticket pays to
///     72  32   recipient, who paid for the receipt and gets that back
///    104  8    the ticket's expiry slot
///    112  8    amount still owed
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    /// The creator key of the deposit the ticket was drawn on.
    pub creator: [u8; 32],
    /// The token account the ticket pays to.
    pub payout_account: [u8; 32],
    /// Who paid the storage deposit.
    pub payer: [u8; 32],
    /// The ticket's expiry slot.
    pub expiry: u64,
    /// The amount still owed.
    pub owed: u64,
}

impl Receipt {
    /// Length of a receipt.
    pub const LEN: usize = 120;
    /// The first byte of every receipt.
    pub const KIND: u8 = 2;

    /// Encodes the receipt.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0] = Self::KIND;
        out[8..40].copy_from_slice(&self.creator);
        out[40..72].copy_from_slice(&self.payout_account);
        out[72..104].copy_from_slice(&self.payer);
        out[104..112].copy_from_slice(&self.expiry.to_le_bytes());
        out[112..120].copy_from_slice(&self.owed.to_le_bytes());
        out
    }

    /// Decodes a receipt. Anything that [`Receipt::encode`] could not
    /// have produced is refused.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let data: &[u8; Self::LEN] = data.try_into().ok()?;
        if data[0] != Self::KIND || data[1..8] != [0; 7] {
            return None;
        }
        let key = |at: usize| -> [u8; 32] {
            let mut k = [0u8; 32];
            k.copy_from_slice(&data[at..at + 32]);
            k
        };
        let int = |at: usize| -> u64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[at..at + 8]);
            u64::from_le_bytes(b)
        };
        Some(Self {
            creator: key(8),
            payout_account: key(40),
            payer: key(72),
            expiry: int(104),
            owed: int(112),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_survives_encoding_and_is_not_a_deposit() {
        let r = Receipt {
            creator: [1; 32],
            payout_account: [2; 32],
            payer: [3; 32],
            expiry: 5_000,
            owed: 42,
        };
        assert_eq!(Receipt::decode(&r.encode()), Some(r));
        assert_eq!(Deposit::decode(&r.encode()), None);
        assert_eq!(Receipt::decode(&sample().encode()), None);
        let mut bad = r.encode();
        bad[5] = 1;
        assert_eq!(Receipt::decode(&bad), None);
    }

    fn sample() -> Deposit {
        Deposit {
            bump: 254,
            creator: [1; 32],
            owner: [2; 32],
            mint: [3; 32],
            fund: [4; 32],
            escrow: [5; 32],
            claims: 77,
            pending: Some(PendingWithdrawal {
                fund: 10,
                escrow: 0,
                unlock_slot: 999,
            }),
        }
    }

    #[test]
    fn a_record_survives_encoding() {
        let d = sample();
        assert_eq!(Deposit::decode(&d.encode()), Some(d));
        let d = Deposit { pending: None, ..d };
        assert_eq!(Deposit::decode(&d.encode()), Some(d));
    }

    #[test]
    fn what_encode_could_not_have_written_is_refused() {
        let good = sample().encode();
        assert_eq!(Deposit::decode(&good[..199]), None);
        for (at, value) in [(0, 2), (1, 1), (3, 2), (4, 1), (7, 1)] {
            let mut bad = good;
            bad[at] = value;
            assert_eq!(Deposit::decode(&bad), None, "byte {at}");
        }
        // Not pending, yet with pending amounts left behind.
        let mut bad = good;
        bad[3] = 0;
        assert_eq!(Deposit::decode(&bad), None);
    }
}
