//! The signature-check trial (build plan P-0.2): real transactions, built
//! to fool the program into believing the creator signed a ticket, run in
//! a Solana virtual machine with the real Ed25519 program.

// The virtual machine's result type is large, and an instruction used more
// than once in a test reads most plainly when cloned where it is sent.
#![allow(clippy::result_large_err, clippy::cloned_ref_to_slice_refs)]

use ed25519_dalek::{Signer as _, SigningKey};
use fsp_payment::instruction::PaymentError;
use fsp_payment::sigcheck::{CHECK_HEADER, check_data};
use fsp_payment_tests::{
    INSTRUCTIONS_SYSVAR, PROGRAM, World, ed25519_instruction, signature_check, ticket_check,
    verify, verify_with,
};
use fsp_wire::hash::Sha2;
use litesvm::types::TransactionResult;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;

/// The index of the instruction that failed, and why.
fn failure(result: TransactionResult) -> (u8, InstructionError) {
    match result {
        Ok(meta) => panic!("accepted: {:?}", meta.logs),
        Err(failed) => match failed.err {
            TransactionError::InstructionError(index, e) => (index, e),
            other => panic!("{other:?}"),
        },
    }
}

fn refused(result: TransactionResult, index: u8, why: PaymentError) {
    assert_eq!(
        failure(result),
        (index, InstructionError::Custom(why as u32))
    );
}

/// The attacker's key, which signs whatever it likes.
fn attacker() -> SigningKey {
    SigningKey::from_bytes(&[0xA7; 32])
}

#[test]
fn a_winning_ticket_with_its_signature_check_is_accepted() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let meta = w
        .send(&[ticket_check(&ticket), verify(&ticket, rand)])
        .unwrap();
    // The cost of the four verifications, for the record. The bound is
    // loose: it is here to catch a change of kind, not of degree.
    println!(
        "verify-ticket transaction: {} compute units",
        meta.compute_units_consumed
    );
    assert!(
        meta.compute_units_consumed < 5_000,
        "{}",
        meta.compute_units_consumed
    );
}

#[test]
fn a_forged_signature_fails_the_whole_transaction_before_the_program_runs() {
    let mut w = World::new();
    let (mut ticket, rand) = w.winning_ticket(1);
    ticket.creator_sig[5] ^= 1;
    let (index, _) = failure(w.send(&[ticket_check(&ticket), verify(&ticket, rand)]));
    assert_eq!(index, 0);
}

#[test]
fn without_a_preceding_instruction_there_is_no_check() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    refused(
        w.send(&[verify(&ticket, rand)]),
        0,
        PaymentError::NoSignatureCheck,
    );
    // Nor does a check that comes after count.
    refused(
        w.send(&[verify(&ticket, rand), ticket_check(&ticket)]),
        0,
        PaymentError::NoSignatureCheck,
    );
}

#[test]
fn a_check_that_is_not_the_instruction_just_before_does_not_count() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let (other, other_rand) = w.winning_ticket(2);
    // The check for this ticket is two back. The one just before is a
    // good check of something else.
    refused(
        w.send(&[
            ticket_check(&ticket),
            ticket_check(&other),
            verify(&ticket, rand),
        ]),
        2,
        PaymentError::WrongMessage,
    );
    // Each ticket directly after its own check is fine.
    w.send(&[
        ticket_check(&ticket),
        verify(&ticket, rand),
        ticket_check(&other),
        verify(&other, other_rand),
    ])
    .unwrap();
}

#[test]
fn an_instruction_to_another_program_is_not_a_check() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    // The same bytes, addressed to this program instead: a first
    // instruction that succeeds and proves nothing.
    let (first, first_rand) = w.winning_ticket(2);
    refused(
        w.send(&[
            ticket_check(&first),
            verify(&first, first_rand),
            verify(&ticket, rand),
        ]),
        2,
        PaymentError::NotEd25519Program,
    );
}

#[test]
fn a_valid_signature_by_someone_else_is_refused() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let hash = ticket.hash::<Sha2>();
    let key = attacker();
    let check = signature_check(
        &key.verifying_key().to_bytes(),
        &key.sign(&hash).to_bytes(),
        &hash,
    );
    refused(
        w.send(&[check, verify(&ticket, rand)]),
        1,
        PaymentError::WrongSigner,
    );
}

#[test]
fn the_creators_signature_over_something_else_is_refused() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    // The creator really signed this, and it is not the ticket.
    let message = [0x11; 32];
    let check = signature_check(
        &w.creator_key(),
        &w.creator.sign(&message).to_bytes(),
        &message,
    );
    refused(
        w.send(&[check, verify(&ticket, rand)]),
        1,
        PaymentError::WrongMessage,
    );
}

/// Ed25519 instruction data with one signature whose three inputs are
/// read from the given offsets of the given instructions.
fn header(sig: (u16, u16), key: (u16, u16), message: (u16, u16)) -> Vec<u8> {
    let mut h = vec![1, 0];
    for v in [sig.0, sig.1, key.0, key.1, message.0, 32, message.1] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    h
}

#[test]
fn offsets_that_point_past_the_bytes_shown_are_refused() {
    // The classic forgery. The instruction shows the creator's key and
    // the ticket's hash where a careless reader looks for them, and tells
    // the Ed25519 program to check other bytes further on, which the
    // attacker signed. The Ed25519 program is satisfied.
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let hash = ticket.hash::<Sha2>();
    let key = attacker();
    let message = [0x22; 32];

    let mut data = header((176, u16::MAX), (144, u16::MAX), (240, u16::MAX));
    data.extend_from_slice(&ticket.creator); // 16: shown, never checked
    data.extend_from_slice(&[0; 64]); // 48
    data.extend_from_slice(&hash); // 112: shown, never checked
    data.extend_from_slice(&key.verifying_key().to_bytes()); // 144: checked
    data.extend_from_slice(&key.sign(&message).to_bytes()); // 176: checked
    data.extend_from_slice(&message); // 240: checked
    refused(
        w.send(&[ed25519_instruction(data), verify(&ticket, rand)]),
        1,
        PaymentError::SignatureCheckForm,
    );
}

#[test]
fn inputs_read_from_another_instruction_are_refused() {
    // The same forgery by instruction index. Instruction 0 is an honest
    // check of the attacker's own signature. Instruction 1 shows the
    // creator's key and the ticket's hash in its own data and has the
    // Ed25519 program check the bytes of instruction 0 instead.
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let hash = ticket.hash::<Sha2>();
    let key = attacker();
    let message = [0x33; 32];
    let honest = signature_check(
        &key.verifying_key().to_bytes(),
        &key.sign(&message).to_bytes(),
        &message,
    );

    let mut data = header((48, 0), (16, 0), (112, 0));
    data.extend_from_slice(&ticket.creator);
    data.extend_from_slice(&[0; 64]);
    data.extend_from_slice(&hash);
    assert_eq!(data.len(), 144);
    refused(
        w.send(&[honest, ed25519_instruction(data), verify(&ticket, rand)]),
        2,
        PaymentError::SignatureCheckForm,
    );
}

#[test]
fn only_one_of_the_three_inputs_elsewhere_is_enough_to_refuse() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let hash = ticket.hash::<Sha2>();
    let key = attacker();

    // The attacker signs the real hash with its own key, shows the
    // creator's key at 16, and has the key read from the end.
    let mut data = header((48, u16::MAX), (144, u16::MAX), (112, u16::MAX));
    data.extend_from_slice(&ticket.creator);
    data.extend_from_slice(&key.sign(&hash).to_bytes());
    data.extend_from_slice(&hash);
    data.extend_from_slice(&key.verifying_key().to_bytes());
    refused(
        w.send(&[ed25519_instruction(data), verify(&ticket, rand)]),
        1,
        PaymentError::SignatureCheckForm,
    );
}

#[test]
fn forms_the_ed25519_program_would_verify_correctly_are_still_refused() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let hash = ticket.hash::<Sha2>();
    let good = check_data(&ticket.creator, &ticket.creator_sig, &hash);

    // Its own index by number instead of by the marker.
    let mut numbered = header((48, 0), (16, 0), (112, 0));
    numbered.extend_from_slice(&good[16..]);
    refused(
        w.send(&[ed25519_instruction(numbered), verify(&ticket, rand)]),
        1,
        PaymentError::SignatureCheckForm,
    );

    // Two signatures, the creator's first.
    let mut two = vec![2, 0];
    two.extend_from_slice(&header((62, u16::MAX), (30, u16::MAX), (126, u16::MAX))[2..]);
    two.extend_from_slice(&header((62, u16::MAX), (30, u16::MAX), (126, u16::MAX))[2..]);
    two.extend_from_slice(&good[16..]);
    refused(
        w.send(&[ed25519_instruction(two), verify(&ticket, rand)]),
        1,
        PaymentError::SignatureCheckForm,
    );

    // The accepted form with bytes after it.
    let mut long = good.to_vec();
    long.push(0);
    refused(
        w.send(&[ed25519_instruction(long), verify(&ticket, rand)]),
        1,
        PaymentError::SignatureCheckForm,
    );
    assert_eq!(good[..16], CHECK_HEADER);
}

#[test]
fn an_account_dressed_as_the_instructions_sysvar_is_refused() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    // Any account at all in the sysvar's place, here the recipient's.
    let fake = w.recipient.pubkey();
    let ix = verify_with(&ticket, rand, &w.recipient.pubkey(), true, fake);
    let (index, e) = failure(w.send(&[ticket_check(&ticket), ix]));
    assert_eq!((index, e), (1, InstructionError::UnsupportedSysvar));
}

#[test]
fn the_recipient_must_sign_and_must_be_the_one_named() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);

    // Named but not signing: the fee payer is someone else.
    let thief = Keypair::new();
    w.svm.airdrop(&thief.pubkey(), 1_000_000_000).unwrap();
    let unsigned = verify_with(
        &ticket,
        rand,
        &w.recipient.pubkey(),
        false,
        INSTRUCTIONS_SYSVAR,
    );
    let tx = solana_transaction::Transaction::new_signed_with_payer(
        &[ticket_check(&ticket), unsigned],
        Some(&thief.pubkey()),
        &[&thief],
        w.svm.latest_blockhash(),
    );
    assert_eq!(
        failure(w.svm.send_transaction(tx)),
        (1, InstructionError::MissingRequiredSignature)
    );

    // Signing but not named: the thief presents the ticket as its own.
    // The hash it yields is one the creator never signed.
    let stolen = verify_with(&ticket, rand, &thief.pubkey(), true, INSTRUCTIONS_SYSVAR);
    refused(
        w.send_signed(&[ticket_check(&ticket), stolen], &[&thief]),
        1,
        PaymentError::WrongMessage,
    );
}

#[test]
fn a_ticket_made_for_another_program_is_refused() {
    let mut w = World::new();
    let (mut ticket, rand) = w.winning_ticket(1);
    ticket.program = [0xEE; 32];
    ticket.creator_sig = w.creator.sign(&ticket.hash::<Sha2>()).to_bytes();
    assert_ne!(Address::new_from_array(ticket.program), PROGRAM);
    refused(
        w.send(&[ticket_check(&ticket), verify(&ticket, rand)]),
        1,
        PaymentError::WrongMessage,
    );
}

#[test]
fn any_changed_term_is_refused() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let check = ticket_check(&ticket);
    let mut changed: Vec<Instruction> = Vec::new();
    for field in 0..5 {
        let mut t = ticket;
        match field {
            0 => t.face_value += 1,
            1 => t.win_prob -= 1,
            2 => t.decay_start += 1,
            3 => t.expiry += 1,
            _ => t.nonce[0] ^= 1,
        }
        changed.push(verify(&t, rand));
    }
    // A different random value changes the commitment in the hash.
    changed.push(verify(&ticket, [0x77; 32]));
    for ix in changed {
        refused(w.send(&[check.clone(), ix]), 1, PaymentError::WrongMessage);
    }
}

#[test]
fn a_losing_ticket_is_refused() {
    let mut w = World::new();
    let (mut ticket, rand) = w.winning_ticket(1);
    ticket.win_prob = 0;
    ticket.creator_sig = w.creator.sign(&ticket.hash::<Sha2>()).to_bytes();
    refused(
        w.send(&[ticket_check(&ticket), verify(&ticket, rand)]),
        1,
        PaymentError::NotAWinner,
    );
}

#[test]
fn a_ticket_is_good_through_its_expiry_slot_and_not_after() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let tx = [ticket_check(&ticket), verify(&ticket, rand)];
    w.svm.warp_to_slot(ticket.expiry);
    w.send(&tx).unwrap();
    w.svm.warp_to_slot(ticket.expiry + 1);
    refused(w.send(&tx), 1, PaymentError::Expired);
}

#[test]
fn an_unknown_instruction_or_a_wrong_length_is_refused() {
    let mut w = World::new();
    let (ticket, rand) = w.winning_ticket(1);
    let good = verify(&ticket, rand);
    for data in [
        vec![],
        vec![0x00],
        good.data[..good.data.len() - 1].to_vec(),
        [good.data.clone(), vec![0]].concat(),
    ] {
        let ix = Instruction {
            data,
            ..good.clone()
        };
        assert_eq!(
            failure(w.send(&[ticket_check(&ticket), ix])),
            (1, InstructionError::InvalidInstructionData)
        );
    }
}
