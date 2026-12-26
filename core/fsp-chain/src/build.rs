//! The payment program's instructions, and the few of the token and
//! system programs' that go with them.
//!
//! The order of accounts in each is the program's, stated beside each
//! instruction tag in its crate.

use fsp_payment::instruction::{
    CANCEL_WITHDRAWAL, CLOSE_RECEIPT, COMPLETE_WITHDRAWAL, OPEN_DEPOSIT, REDEEM,
    REQUEST_WITHDRAWAL, SETTLE_CLAIM, VerifyTicket,
};
use fsp_payment::sigcheck::{ED25519_PROGRAM, check_data};
use fsp_payment::state::{deposit_address, escrow_address, fund_address, receipt_address};
use fsp_wire::hash::Sha2;
use fsp_wire::ticket::Ticket;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

/// Address of the instructions sysvar.
pub const INSTRUCTIONS_SYSVAR: Address =
    Address::from_str_const("Sysvar1nstructions1111111111111111111111111");
/// Address of the original token program, the only one the payment
/// program accepts.
pub const TOKEN_PROGRAM: Address =
    Address::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
/// Address of the system program.
pub const SYSTEM_PROGRAM: Address = Address::new_from_array([0; 32]);

/// Length of a token account.
pub const TOKEN_ACCOUNT_LEN: usize = 165;
/// Length of a mint.
pub const MINT_LEN: usize = 82;

/// The three addresses of a creator key's deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DepositAddresses {
    /// The record.
    pub deposit: Address,
    /// The ticket fund.
    pub fund: Address,
    /// The penalty escrow.
    pub escrow: Address,
}

impl DepositAddresses {
    /// Derives them as the program does.
    pub fn of(program: &Address, creator: &[u8; 32]) -> Self {
        let (deposit, _) = deposit_address(program, creator);
        Self {
            deposit,
            fund: fund_address(program, &deposit).0,
            escrow: escrow_address(program, &deposit).0,
        }
    }
}

/// Opens the deposit of `creator`, to be withdrawn only by `owner`. All
/// of `payer`, `creator`, and `owner` sign. The deposit starts empty: it
/// is filled by ordinary token transfers to its fund and escrow.
pub fn open_deposit(
    program: &Address,
    payer: &Address,
    creator: &Address,
    owner: &Address,
    mint: &Address,
) -> Instruction {
    let at = DepositAddresses::of(program, creator.as_array());
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(*creator, true),
            AccountMeta::new_readonly(*owner, true),
            AccountMeta::new(at.deposit, false),
            AccountMeta::new(at.fund, false),
            AccountMeta::new(at.escrow, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM, false),
        ],
        data: vec![OPEN_DEPOSIT],
    }
}

/// Asks to withdraw up to these amounts, signed by `owner`.
pub fn request_withdrawal(
    program: &Address,
    owner: &Address,
    deposit: &Address,
    fund: u64,
    escrow: u64,
) -> Instruction {
    let mut data = vec![REQUEST_WITHDRAWAL];
    data.extend_from_slice(&fund.to_le_bytes());
    data.extend_from_slice(&escrow.to_le_bytes());
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new_readonly(*owner, true),
            AccountMeta::new(*deposit, false),
        ],
        data,
    }
}

/// Cancels the pending withdrawal, signed by `owner`.
pub fn cancel_withdrawal(program: &Address, owner: &Address, deposit: &Address) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new_readonly(*owner, true),
            AccountMeta::new(*deposit, false),
        ],
        data: vec![CANCEL_WITHDRAWAL],
    }
}

/// Completes the pending withdrawal into `destination`, signed by
/// `owner`.
pub fn complete_withdrawal(
    program: &Address,
    owner: &Address,
    at: &DepositAddresses,
    destination: &Address,
) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new_readonly(*owner, true),
            AccountMeta::new(at.deposit, false),
            AccountMeta::new(at.fund, false),
            AccountMeta::new(at.escrow, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM, false),
        ],
        data: vec![COMPLETE_WITHDRAWAL],
    }
}

/// The address of a ticket's receipt.
pub fn receipt_of(ticket: &Ticket) -> Address {
    receipt_address(
        &Address::new_from_array(ticket.program),
        &ticket.hash::<Sha2>(),
    )
    .0
}

/// Redeems a winning ticket into `payout_account`: the creator's
/// signature check, then the redemption, which must stay next to each
/// other and in this order. The ticket's recipient signs and pays for
/// the receipt.
pub fn redeem(
    ticket: &Ticket,
    rand: [u8; 32],
    mint: &Address,
    payout_account: &Address,
) -> [Instruction; 2] {
    let program = Address::new_from_array(ticket.program);
    let at = DepositAddresses::of(&program, &ticket.creator);
    let check = Instruction {
        program_id: ED25519_PROGRAM,
        accounts: vec![],
        data: check_data(&ticket.creator, &ticket.creator_sig, &ticket.hash::<Sha2>()).to_vec(),
    };
    let args = VerifyTicket {
        creator: ticket.creator,
        rand,
        nonce: ticket.nonce,
        face_value: ticket.face_value,
        win_prob: ticket.win_prob,
        decay_start: ticket.decay_start,
        expiry: ticket.expiry,
    };
    let redeem = Instruction {
        program_id: program,
        accounts: vec![
            AccountMeta::new(Address::new_from_array(ticket.recipient), true),
            AccountMeta::new(at.deposit, false),
            AccountMeta::new(at.fund, false),
            AccountMeta::new(at.escrow, false),
            AccountMeta::new(*mint, false),
            AccountMeta::new(receipt_of(ticket), false),
            AccountMeta::new(*payout_account, false),
            AccountMeta::new_readonly(INSTRUCTIONS_SYSVAR, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM, false),
        ],
        data: args.encode_as(REDEEM).to_vec(),
    };
    [check, redeem]
}

/// Pays toward the claim on a receipt from the deposit's fund. Needs no
/// signature.
pub fn settle_claim(
    program: &Address,
    receipt: &Address,
    at: &DepositAddresses,
    payout_account: &Address,
) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new(*receipt, false),
            AccountMeta::new(at.deposit, false),
            AccountMeta::new(at.fund, false),
            AccountMeta::new(*payout_account, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM, false),
        ],
        data: vec![SETTLE_CLAIM],
    }
}

/// Closes a receipt after its ticket's expiry, signed by the recipient
/// who paid for it.
pub fn close_receipt(program: &Address, payer: &Address, receipt: &Address) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*receipt, false),
        ],
        data: vec![CLOSE_RECEIPT],
    }
}

/// The system program's instruction that creates an account of `space`
/// bytes owned by `owner`. Both `payer` and `new` sign.
pub fn create_account(
    payer: &Address,
    new: &Address,
    lamports: u64,
    space: usize,
    owner: &Address,
) -> Instruction {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&(space as u64).to_le_bytes());
    data.extend_from_slice(owner.as_array());
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(*payer, true), AccountMeta::new(*new, true)],
        data,
    }
}

/// The system program's transfer of lamports, signed by `from`.
pub fn transfer_lamports(from: &Address, to: &Address, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        data,
    }
}

/// The token program's instruction that makes an account created for it
/// a token account of `mint` belonging to `owner`.
pub fn init_token_account(account: &Address, mint: &Address, owner: &Address) -> Instruction {
    let mut data = vec![18];
    data.extend_from_slice(owner.as_array());
    Instruction {
        program_id: TOKEN_PROGRAM,
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new_readonly(*mint, false),
        ],
        data,
    }
}

/// The token program's transfer, signed by `authority`. This is how a
/// deposit's fund and escrow are filled.
pub fn token_transfer(
    from: &Address,
    to: &Address,
    authority: &Address,
    amount: u64,
) -> Instruction {
    let mut data = vec![3];
    data.extend_from_slice(&amount.to_le_bytes());
    Instruction {
        program_id: TOKEN_PROGRAM,
        accounts: vec![
            AccountMeta::new(*from, false),
            AccountMeta::new(*to, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

/// The token program's instruction that makes an account created for it
/// a mint with nine decimals. For test tokens.
pub fn init_mint(mint: &Address, authority: &Address) -> Instruction {
    let mut data = vec![20, 9];
    data.extend_from_slice(authority.as_array());
    data.push(0);
    Instruction {
        program_id: TOKEN_PROGRAM,
        accounts: vec![AccountMeta::new(*mint, false)],
        data,
    }
}

/// The token program's instruction that mints `amount` to an account,
/// signed by the mint's authority. For test tokens.
pub fn mint_to(mint: &Address, to: &Address, authority: &Address, amount: u64) -> Instruction {
    let mut data = vec![7];
    data.extend_from_slice(&amount.to_le_bytes());
    Instruction {
        program_id: TOKEN_PROGRAM,
        accounts: vec![
            AccountMeta::new(*mint, false),
            AccountMeta::new(*to, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

/// Address of the associated token account program.
pub const ASSOCIATED_TOKEN_PROGRAM: Address =
    Address::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

/// The address of the token account of `mint` that wallets take to be
/// `owner`'s by default.
pub fn associated_token_account(owner: &Address, mint: &Address) -> Address {
    Address::find_program_address(
        &[owner.as_array(), TOKEN_PROGRAM.as_array(), mint.as_array()],
        &ASSOCIATED_TOKEN_PROGRAM,
    )
    .0
}

/// Creates that account, paid for by `payer`. Does nothing if it exists.
pub fn create_associated_token_account(
    payer: &Address,
    owner: &Address,
    mint: &Address,
) -> Instruction {
    Instruction {
        program_id: ASSOCIATED_TOKEN_PROGRAM,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(associated_token_account(owner, mint), false),
            AccountMeta::new_readonly(*owner, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM, false),
        ],
        data: vec![1],
    }
}
