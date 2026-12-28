//! Programs that run past their last instruction, on real `litesvm` and on this engine in both JIT modes.

use lean_svm_jit::crypto::murmur3_32;
use lean_svm_jit::{JitMode, LiteSVM as Jit};
use litesvm::LiteSVM as Agave;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_keypair::Keypair;
use solana_message::{Hash, Message, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

const PROGRAM: Address = Address::new_from_array([7; 32]);
const FUNDS: u64 = 1_000_000_000;
type Op = (u8, u8, i16, i32);

fn elf(ops: &[Op]) -> Vec<u8> {
    let text: Vec<u8> = ops
        .iter()
        .flat_map(|(code, regs, off, imm)| [&[*code, *regs][..], &off.to_le_bytes(), &imm.to_le_bytes()].concat())
        .collect();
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

#[test]
fn a_program_that_runs_past_its_end_fails_as_on_agave() {
    let payer = Keypair::new_from_array([3; 32]);
    let syscall = |name: &[u8]| (0x85, 0, 0, murmur3_32(name) as i32);
    let mut programs: Vec<(String, Vec<Op>)> = vec![
        ("a plain instruction".into(), vec![(0xb7, 0, 0, 0)]),
        ("a syscall".into(), vec![syscall(b"sol_log_compute_units_")]),
        ("a syscall after others".into(), vec![(0xb7, 0, 0, 1), syscall(b"sol_log_compute_units_")]),
        ("a syscall that does not exist".into(), vec![syscall(b"sol_no_such_syscall"), (0x95, 0, 0, 0)]),
        ("a counted loop".into(), vec![(0xb7, 0, 0, 0), (0x07, 0, 0, 1), (0xa5, 0, -2, 5)]),
        ("a branch over the exit".into(), vec![(0x15, 0, 1, 0), (0x95, 0, 0, 0), (0x55, 0, -2, 0)]),
        ("a call that returns there".into(),
            vec![(0x05, 0, 2, 0), (0xb7, 0, 0, 0), (0x95, 0, 0, 0), (0x85, 0x10, 0, -3)]),
    ];
    // Every conditional branch, with a number and with a register, taken or not: r0 is 0 and r2 is 0.
    for op in [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0xa0, 0xb0, 0xc0, 0xd0] {
        for (what, code, regs) in [("number", 5 | op, 0), ("register", 0xd | op, 0x10)] {
            // Back to an exit when it is taken, so that both ways end.
            programs.push((format!("branch {op:#x} on a {what}"),
                vec![(0x05, 0, 1, 0), (0x95, 0, 0, 0), (code, regs, -2, 5)]));
        }
    }
    let (mut ran_out, mut ended) = (0, 0);
    for (what, ops) in programs {
        let elf = elf(&ops);
        let send = |hash: Hash| {
            let ix = Instruction { program_id: PROGRAM, accounts: vec![], data: vec![] };
            let message = Message::new_with_blockhash(&[ix], Some(&payer.pubkey()), &hash);
            VersionedTransaction::try_new(VersionedMessage::Legacy(message), &[&payer]).unwrap()
        };
        let mut agave = Agave::new().with_feature_set(Agave::mainnet_feature_set());
        agave.airdrop(&payer.pubkey(), FUNDS).unwrap();
        agave.add_program(PROGRAM, &elf).unwrap_or_else(|e| panic!("{what}: {e:?}"));
        let expected = match agave.send_transaction(send(agave.latest_blockhash())) {
            Ok(meta) => (true, meta.compute_units_consumed),
            Err(failed) => (false, failed.meta.compute_units_consumed),
        };
        if expected.0 { ended += 1 } else { ran_out += 1 }
        for mode in [JitMode::OnTheFly, JitMode::Eager] {
            println!("{what}, {mode:?}");
            let mut jit = Jit::new().with_jit_mode(mode);
            jit.airdrop(&payer.pubkey(), FUNDS).unwrap();
            jit.add_program(PROGRAM, &elf).unwrap();
            let seen = match jit.send_transaction(send(jit.latest_blockhash())) {
                Ok(meta) => (true, meta.compute_units_consumed),
                Err(failed) => (false, failed.meta.compute_units_consumed),
            };
            assert_eq!(seen, expected, "{what}, {mode:?}");
        }
    }
    assert!(ran_out > 10 && ended > 5, "{ran_out} ran past the end, {ended} did not");
}
