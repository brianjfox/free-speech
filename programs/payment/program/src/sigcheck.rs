//! Learning that the creator signed a ticket.
//!
//! A Solana program cannot afford to verify an Ed25519 signature itself.
//! Instead the transaction carries an instruction to the built-in Ed25519
//! program, which the runtime executes before any other, failing the whole
//! transaction if a signature in it is bad. This program then reads that
//! instruction and decides whether it proves what is needed: that the
//! *creator's key* signed *this ticket's hash*.
//!
//! The danger is in how flexible the built-in program is. Its instruction
//! says where to find each of the key, the signature, and the message, by
//! offset and by instruction index, and may point into any instruction of
//! the transaction. An attacker can therefore build an instruction that
//! verifies correctly while the bytes a careless reader takes for the key
//! and the message were never checked at all.
//!
//! [`inspect`] closes this by accepting exactly one layout and no other:
//!
//! ```text
//! offset  bytes
//!      0  1    number of signatures = 1
//!      1  1    padding = 0
//!      2  2    signature offset = 48
//!      4  2    signature instruction index = 0xFFFF (this instruction)
//!      6  2    public key offset = 16
//!      8  2    public key instruction index = 0xFFFF
//!     10  2    message offset = 112
//!     12  2    message size = 32
//!     14  2    message instruction index = 0xFFFF
//!     16  32   public key
//!     48  64   signature
//!    112  32   message
//! ```
//!
//! The instruction is 144 bytes, no more. Since every offset and index is
//! fixed, the key at 16 and the message at 112 are the ones the built-in
//! program checked. Forms that the built-in program would also verify
//! correctly, such as naming its own index by number, are refused: one
//! form is easier to reason about than several.

use solana_address::Address;

use crate::instruction::PaymentError;

/// Address of the built-in Ed25519 program.
pub const ED25519_PROGRAM: Address =
    Address::from_str_const("Ed25519SigVerify111111111111111111111111111");

/// Length of the one accepted instruction.
pub const CHECK_LEN: usize = 144;

/// The first 16 bytes of the one accepted instruction.
pub const CHECK_HEADER: [u8; 16] = [
    1, 0, // one signature, padding
    48, 0, 0xFF, 0xFF, // signature at 48, in this instruction
    16, 0, 0xFF, 0xFF, // public key at 16, in this instruction
    112, 0, 32, 0, 0xFF, 0xFF, // message at 112, 32 bytes, in this instruction
];

/// Builds the one accepted instruction's data. For clients and tests.
pub fn check_data(key: &[u8; 32], signature: &[u8; 64], message: &[u8; 32]) -> [u8; CHECK_LEN] {
    let mut out = [0u8; CHECK_LEN];
    out[..16].copy_from_slice(&CHECK_HEADER);
    out[16..48].copy_from_slice(key);
    out[48..112].copy_from_slice(signature);
    out[112..].copy_from_slice(message);
    out
}

/// Decides whether an instruction, given by the program it is addressed
/// to and its data, proves that `key` signed `message`.
///
/// The caller must have taken the instruction from the instructions
/// sysvar of the transaction being executed, so that the runtime is known
/// to have executed it.
pub fn inspect(
    program: &[u8; 32],
    data: &[u8],
    key: &[u8; 32],
    message: &[u8; 32],
) -> Result<(), PaymentError> {
    if program != ED25519_PROGRAM.as_array() {
        return Err(PaymentError::NotEd25519Program);
    }
    let Ok(data): Result<&[u8; CHECK_LEN], _> = data.try_into() else {
        return Err(PaymentError::SignatureCheckForm);
    };
    if data[..16] != CHECK_HEADER {
        return Err(PaymentError::SignatureCheckForm);
    }
    if data[16..48] != key[..] {
        return Err(PaymentError::WrongSigner);
    }
    if data[112..] != message[..] {
        return Err(PaymentError::WrongMessage);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const MESSAGE: [u8; 32] = [9; 32];

    fn good() -> [u8; CHECK_LEN] {
        check_data(&KEY, &[3; 64], &MESSAGE)
    }

    fn inspect_data(data: &[u8]) -> Result<(), PaymentError> {
        inspect(ED25519_PROGRAM.as_array(), data, &KEY, &MESSAGE)
    }

    #[test]
    fn the_one_form_is_accepted() {
        assert_eq!(inspect_data(&good()), Ok(()));
    }

    #[test]
    fn another_program_is_refused() {
        assert_eq!(
            inspect(&[0; 32], &good(), &KEY, &MESSAGE),
            Err(PaymentError::NotEd25519Program)
        );
    }

    #[test]
    fn every_change_to_the_header_is_refused() {
        // Every single-bit change to every header byte: other counts,
        // other offsets, other instruction indices, a nonzero padding.
        for byte in 0..16 {
            for bit in 0..8 {
                let mut data = good();
                data[byte] ^= 1 << bit;
                assert_eq!(
                    inspect_data(&data),
                    Err(PaymentError::SignatureCheckForm),
                    "byte {byte} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn every_other_length_is_refused() {
        let mut long = [0u8; CHECK_LEN + 64];
        long[..CHECK_LEN].copy_from_slice(&good());
        for len in 0..long.len() {
            if len != CHECK_LEN {
                assert_eq!(
                    inspect_data(&long[..len]),
                    Err(PaymentError::SignatureCheckForm),
                    "length {len}"
                );
            }
        }
    }

    #[test]
    fn another_key_or_message_is_refused() {
        for byte in 16..48 {
            let mut data = good();
            data[byte] ^= 1;
            assert_eq!(inspect_data(&data), Err(PaymentError::WrongSigner));
        }
        for byte in 112..CHECK_LEN {
            let mut data = good();
            data[byte] ^= 1;
            assert_eq!(inspect_data(&data), Err(PaymentError::WrongMessage));
        }
    }

    #[test]
    fn the_signature_bytes_are_not_this_programs_business() {
        let mut data = good();
        data[48..112].fill(0xEE);
        assert_eq!(inspect_data(&data), Ok(()));
    }
}
