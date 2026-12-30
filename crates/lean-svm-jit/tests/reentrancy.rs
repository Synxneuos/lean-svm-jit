//! Which programs a program can call while others wait for it, on real `litesvm` and on this engine.

use lean_svm_jit::crypto::murmur3_32;
use lean_svm_jit::{JitMode, LiteSVM as Jit};
use litesvm::LiteSVM as Agave;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{Hash, Message, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

/// Programs `A`, `B` and `C` have the same code.
fn program(name: u8) -> Address {
    Address::new_from_array([name; 32])
}

/// The instruction data is a route of program ids, and then the ids of the three programs. The program calls the
/// first of the route, if there is one, with the data after it.
fn relay() -> Vec<u8> {
    let mut text = vec![];
    let mut op = |code: u8, dst: u8, src: u8, off: i16, imm: i32| {
        text.extend([code, dst | src << 4]);
        text.extend(off.to_le_bytes());
        text.extend(imm.to_le_bytes());
    };
    op(0x79, 7, 2, -8, 0); // r2 = the data, r7 = its length
    op(0x55, 7, 0, 2, 96);
    op(0xb7, 0, 0, 0, 0);
    op(0x95, 0, 0, 0, 0);
    // The instruction at fp - 64: program, accounts, their number, data, its length.
    op(0x7b, 10, 2, -64, 0);
    op(0xbf, 3, 10, 0, 0);
    op(0x07, 3, 0, 0, -128);
    op(0x7b, 10, 3, -56, 0);
    op(0x7a, 10, 0, -48, 3);
    op(0xbf, 4, 2, 0, 0);
    op(0x07, 4, 0, 0, 32);
    op(0x7b, 10, 4, -40, 0);
    op(0xbf, 5, 7, 0, 0);
    op(0x07, 5, 0, 0, -32);
    op(0x7b, 10, 5, -32, 0);
    // Its accounts at fp - 128: the three programs, read-only.
    op(0x0f, 2, 7, 0, 0);
    for i in 0..3 {
        op(0x07, 2, 0, 0, if i == 0 { -96 } else { 32 });
        op(0x7b, 10, 2, -128 + 16 * i, 0);
        op(0x7a, 10, 0, -120 + 16 * i, 0);
    }
    op(0xbf, 1, 10, 0, 0);
    op(0x07, 1, 0, 0, -64);
    for r in 2..6 {
        op(0xb7, r, 0, 0, 0);
    }
    op(0x85, 0, 0, 0, murmur3_32(b"sol_invoke_signed_c") as i32);
    op(0xb7, 0, 0, 0, 0);
    op(0x95, 0, 0, 0, 0);
    let mut elf = vec![0u8; 120];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let mut put = |at: usize, v: u64, n: usize| elf[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
    for (at, v, n) in [(16, 3, 2), (18, 247, 2), (20, 1, 4), (24, 1 << 32, 8), (32, 64, 8), (48, 3, 4), (52, 64, 2),
        (54, 56, 2), (56, 1, 2), (64, 1, 4), (68, 1, 4), (72, 120, 8), (80, 1 << 32, 8), (88, 1 << 32, 8),
        (96, text.len() as u64, 8), (104, text.len() as u64, 8), (112, 8, 8)] {
        put(at, v, n);
    }
    [elf, text].concat()
}

/// Runs a transaction with one instruction for each route: whether it succeeds, fails because of reentrancy, or
/// fails otherwise, and the compute units.
macro_rules! run {
    ($svm:expr, $routes:expr) => {{
        let mut svm = $svm;
        let payer = Keypair::new_from_array([3; 32]);
        svm.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
        for name in *b"ABC" {
            svm.add_program(program(name), &relay()).unwrap();
        }
        let ixs: Vec<Instruction> = $routes
            .split(' ')
            .map(|route| Instruction {
                program_id: program(route.as_bytes()[0]),
                accounts: b"ABC".iter().map(|&p| AccountMeta::new_readonly(program(p), false)).collect(),
                data: [&route.as_bytes()[1..], b"ABC"].concat().iter().flat_map(|&p| [p; 32]).collect(),
            })
            .collect();
        let hash: Hash = svm.latest_blockhash();
        let message = Message::new_with_blockhash(&ixs, Some(&payer.pubkey()), &hash);
        let tx = VersionedTransaction::try_new(VersionedMessage::Legacy(message), &[&payer]).unwrap();
        match svm.send_transaction(tx) {
            Ok(meta) => ("ok", meta.compute_units_consumed),
            Err(failed) if format!("{:?}", failed.err).contains("ReentrancyNotAllowed") => {
                ("reentrancy", failed.meta.compute_units_consumed)
            }
            Err(failed) => ("error", failed.meta.compute_units_consumed),
        }
    }};
}

#[test]
fn a_program_that_waits_for_its_call_cannot_be_called() {
    for (expected, routes) in [
        // Every program calls the next one of the word; each word is an instruction of the transaction.
        ("ok", "A AA AB ABC AAB ABB ABBC AABBC AAAAA"),
        ("ok", "AB BA ABC CBA A"),
        ("reentrancy", "ABA"),
        ("reentrancy", "AABA"),
        ("reentrancy", "ABBA"),
        ("reentrancy", "ABCA"),
        ("reentrancy", "ABCB"),
        ("reentrancy", "AABCA"),
        ("reentrancy", "ABC AB BCB"),
        ("error", "AAAAAA"),
    ] {
        let agave = run!(Agave::new().with_feature_set(Agave::mainnet_feature_set()), routes);
        assert_eq!(agave.0, expected, "{routes} on Agave");
        for mode in [JitMode::OnTheFly, JitMode::Eager] {
            assert_eq!(run!(Jit::new().with_jit_mode(mode), routes), agave, "{routes} ({mode:?})");
        }
    }
}

#[test]
fn a_refused_call_leaves_nothing_behind() {
    let mut jit = Jit::new();
    let payer = Keypair::new_from_array([3; 32]);
    jit.airdrop(&payer.pubkey(), 1_000_000_000).unwrap();
    for name in *b"ABC" {
        jit.add_program(program(name), &relay()).unwrap();
    }
    for (route, works) in [("ABA", false), ("BA", true), ("ABCA", false), ("CAB", true), ("A", true)] {
        let ix = Instruction {
            program_id: program(route.as_bytes()[0]),
            accounts: b"ABC".iter().map(|&p| AccountMeta::new_readonly(program(p), false)).collect(),
            data: [&route.as_bytes()[1..], b"ABC"].concat().iter().flat_map(|&p| [p; 32]).collect(),
        };
        let message = Message::new_with_blockhash(&[ix], Some(&payer.pubkey()), &jit.latest_blockhash());
        let tx = VersionedTransaction::try_new(VersionedMessage::Legacy(message), &[&payer]).unwrap();
        assert_eq!(jit.send_transaction(tx).is_ok(), works, "{route}");
    }
}
