//! V0 transactions with address lookup tables on real `litesvm` and on this engine, and the ed25519 signature check.
//! `litesvm` has the signature check only with a feature that needs OpenSSL, so the errors expected of it are
//! those of `agave-precompiles` 4.3.2, `ed25519.rs`.

use lean_svm_jit::builtins::SYSVAR_SLOT_HASHES_ID;
use lean_svm_jit::crypto::murmur3_32;
use lean_svm_jit::LiteSVM as Jit;
use litesvm::LiteSVM as Agave;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::compiled_instruction::CompiledInstruction;
use solana_message::v0::{Message, MessageAddressTableLookup};
use solana_message::{Hash, MessageHeader, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

const SLOT: u64 = 2_000;
const FUNDS: u64 = 1_000_000_000;
const SYSTEM: Address = Address::from_str_const("11111111111111111111111111111111");
const TABLES: Address = Address::from_str_const("AddressLookupTab1e1111111111111111111111111");
const LOADER: Address = Address::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
const BUDGET: Address = Address::from_str_const("ComputeBudget111111111111111111111111111111");
const ED25519: Address = Address::from_str_const("Ed25519SigVerify111111111111111111111111111");
const PROGRAM: Address = key(7);

const fn key(n: u8) -> Address {
    Address::new_from_array([n; 32])
}
fn payer() -> Keypair {
    Keypair::new_from_array([3; 32])
}

struct Pair(Agave, Jit);

impl Pair {
    fn new() -> Self {
        let mut pair = Pair(Agave::new().with_feature_set(Agave::mainnet_feature_set()), Jit::new());
        pair.0.warp_to_slot(SLOT);
        pair.1.warp_to_slot(SLOT);
        // The last 512 slots, as on mainnet
        let mut hashes = 512u64.to_le_bytes().to_vec();
        for slot in (SLOT - 512..SLOT).rev() {
            hashes.extend(slot.to_le_bytes());
            hashes.extend([1; 32]);
        }
        let sysvar = Account {
            lamports: FUNDS,
            data: hashes,
            owner: Address::from_str_const("Sysvar1111111111111111111111111111111111111"),
            executable: false,
            rent_epoch: u64::MAX,
        };
        pair.0.set_account(Address::new_from_array(SYSVAR_SLOT_HASHES_ID), sysvar).unwrap();
        pair.set(payer().pubkey(), SYSTEM, vec![], FUNDS);
        pair
    }

    fn set(&mut self, key: Address, owner: Address, data: Vec<u8>, lamports: u64) {
        let account = Account { lamports, data, owner, executable: false, rent_epoch: u64::MAX };
        self.0.set_account(key, account.clone()).unwrap();
        self.1.set_account(key, account).unwrap();
    }

    /// The result, which has to be the same on both, as have all accounts in `keys` afterwards.
    fn send(&mut self, what: &str, message: &Message, keys: &[Address]) -> String {
        let sign = |hash: Hash| {
            let message = Message { recent_blockhash: hash, ..message.clone() };
            VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer()]).unwrap()
        };
        let agave = self.0.send_transaction(sign(self.0.latest_blockhash()));
        let jit = self.1.send_transaction(sign(self.1.latest_blockhash()));
        let agave = agave.map_or_else(|e| format!("{:?}", e.err), |_| "Ok".into());
        let jit = jit.map_or_else(|e| format!("{:?}", e.err), |_| "Ok".into());
        let plain = |s: &str| s.replace("InstructionError(0, ", "").replace("Builtin(", "").replace(')', "");
        assert_eq!(plain(&agave), plain(&jit), "{what}");
        for k in keys.iter().chain([&payer().pubkey()]) {
            let shown = |a: Option<Account>| a.map(|a| (a.lamports, a.owner, a.data));
            assert_eq!(shown(self.0.get_account(k)), shown(self.1.get_account(k)), "{what}: {k}");
        }
        plain(&agave)
    }
}

/// A lookup table that holds `addresses`, of which those from `start` on were added in slot `extended`.
fn table(deactivated: u64, extended: u64, start: u8, addresses: &[Address]) -> Vec<u8> {
    let mut data = 1u32.to_le_bytes().to_vec();
    data.extend(deactivated.to_le_bytes());
    data.extend(extended.to_le_bytes());
    data.extend([start, 0]);
    data.resize(56, 0);
    addresses.iter().for_each(|a| data.extend(a.to_bytes()));
    data
}

/// A transfer of 1,000,000 from the payer to account `to`, with `extra` as further static accounts.
fn transfer(to: u8, extra: &[Address], tables: &[(Address, &[u8], &[u8])]) -> Message {
    let lookups = tables.iter().map(|(key, writable, readonly)| MessageAddressTableLookup {
        account_key: *key,
        writable_indexes: writable.to_vec(),
        readonly_indexes: readonly.to_vec(),
    });
    Message {
        header: MessageHeader {
            num_required_signatures: 1,
            num_readonly_signed_accounts: 0,
            num_readonly_unsigned_accounts: 1 + extra.len() as u8,
        },
        account_keys: [&[payer().pubkey(), SYSTEM][..], extra].concat(),
        recent_blockhash: Hash::default(),
        instructions: vec![CompiledInstruction {
            program_id_index: 1,
            accounts: vec![0, to],
            data: [&2u32.to_le_bytes()[..], &1_000_000u64.to_le_bytes()].concat(),
        }],
        address_table_lookups: lookups.collect(),
    }
}

#[test]
fn loaded_accounts_come_after_the_messages_own_writable_ones_first() {
    let (a, b) = (key(50), key(51));
    let held: Vec<Address> = (60..70).map(key).collect();
    // Accounts 2 and 3 are the writable ones of both tables, 4 and 5 the others.
    for to in 0..6 {
        let mut pair = Pair::new();
        pair.set(a, TABLES, table(u64::MAX, 5, 0, &held[..5]), FUNDS);
        pair.set(b, TABLES, table(u64::MAX, 5, 0, &held[5..]), FUNDS);
        held.iter().for_each(|k| pair.set(*k, SYSTEM, vec![], FUNDS));
        let message = transfer(to, &[], &[(a, &[3], &[1]), (b, &[0], &[4])]);
        let result = pair.send(&format!("to {to}"), &message, &held);
        assert_eq!(result == "Ok", to == 0 || to == 2 || to == 3, "to {to}: {result}");
        let paid = [(2, held[3]), (3, held[5])].iter().find(|p| p.0 == to).map(|p| p.1);
        for k in &held {
            let expected = FUNDS + if Some(*k) == paid { 1_000_000 } else { 0 };
            assert_eq!(pair.1.get_account(k).unwrap().lamports, expected, "to {to}: {k}");
        }
    }
    let mut pair = Pair::new();
    pair.set(a, TABLES, table(u64::MAX, 5, 0, &held), FUNDS);
    let result = pair.send("an index past all accounts", &transfer(9, &[], &[(a, &[3], &[1])]), &held);
    assert_eq!(result, "SanitizeFailure");
}

#[test]
fn a_table_that_agave_refuses_is_refused() {
    let t = key(50);
    let held = [key(60), key(61), key(62)];
    let live = table(u64::MAX, 5, 0, &held);
    let mut unknown = live.clone();
    unknown[0] = 2;
    let mut bad_option = live.clone();
    bad_option[21] = 2;
    let off = |slot| table(slot, 5, 0, &held);
    let cases: Vec<(&str, Address, Vec<u8>, &[u8], &str)> = vec![
        ("works", TABLES, live.clone(), &[2], "Ok"),
        ("other owner", SYSTEM, live.clone(), &[2], "InvalidAddressLookupTableOwner"),
        ("no data", TABLES, vec![], &[2], "InvalidAddressLookupTableData"),
        ("cut head", TABLES, live[..55].to_vec(), &[2], "InvalidAddressLookupTableData"),
        ("no addresses", TABLES, live[..56].to_vec(), &[0], "InvalidAddressLookupTableIndex"),
        ("cut address", TABLES, live[..100].to_vec(), &[0], "InvalidAddressLookupTableData"),
        ("not opened", TABLES, vec![0; 88], &[0], "InvalidAddressLookupTableData"),
        ("unknown state", TABLES, unknown, &[2], "InvalidAddressLookupTableData"),
        ("bad authority", TABLES, bad_option, &[2], "InvalidAddressLookupTableData"),
        ("index past the end", TABLES, live.clone(), &[3], "InvalidAddressLookupTableIndex"),
        ("index far past the end", TABLES, live.clone(), &[255], "InvalidAddressLookupTableIndex"),
        ("same address twice", TABLES, live.clone(), &[1, 1], "AccountLoadedTwice"),
        ("added in this slot", TABLES, table(u64::MAX, SLOT, 2, &held), &[2], "InvalidAddressLookupTableIndex"),
        ("there before this slot", TABLES, table(u64::MAX, SLOT, 2, &held), &[1], "Ok"),
        ("added in the last slot", TABLES, table(u64::MAX, SLOT - 1, 2, &held), &[2], "Ok"),
        ("the payer again", TABLES, table(u64::MAX, 5, 0, &[payer().pubkey()]), &[0], "AccountLoadedTwice"),
        ("off since this slot", TABLES, off(SLOT), &[2], "Ok"),
        ("off since the last slot", TABLES, off(SLOT - 1), &[2], "Ok"),
        ("off for 512 slots", TABLES, off(SLOT - 512), &[2], "Ok"),
        ("off for 513 slots", TABLES, off(SLOT - 513), &[2], "AddressLookupTableNotFound"),
        ("off in the future", TABLES, off(SLOT + 1), &[2], "AddressLookupTableNotFound"),
    ];
    for (what, owner, data, picked, expected) in cases {
        for writable in [true, false] {
            let mut pair = Pair::new();
            held.iter().for_each(|k| pair.set(*k, SYSTEM, vec![], FUNDS));
            pair.set(t, owner, data.clone(), FUNDS);
            let (w, r): (&[u8], &[u8]) = if writable { (picked, &[]) } else { (&[], picked) };
            // To the payer itself, so that it also works with a read-only account loaded
            assert_eq!(pair.send(what, &transfer(0, &[], &[(t, w, r)]), &held), expected, "{what}");
        }
    }
    let mut pair = Pair::new();
    let missing = pair.send("no table", &transfer(0, &[], &[(t, &[0], &[])]), &held);
    assert_eq!(missing, "AddressLookupTableNotFound");
}

#[test]
fn loaded_accounts_count_for_the_limit_of_locks() {
    let (t, many) = (key(50), (100..200).map(key).collect::<Vec<_>>());
    for (n, expected) in [(62u8, "Ok"), (63, "TooManyAccountLocks")] {
        let mut pair = Pair::new();
        pair.set(t, TABLES, table(u64::MAX, 5, 0, &many), FUNDS);
        let picked: Vec<u8> = (0..n).collect();
        let result = pair.send("many accounts", &transfer(0, &[], &[(t, &[], &picked)]), &[]);
        assert_eq!(result, expected, "{n}");
    }
}

/// A program that calls `target` without accounts, with one byte of data.
fn caller(target: Address, data: u8) -> Vec<u8> {
    let mut text: Vec<u8> = vec![];
    let mut op = |opc: u8, dst: u8, src: u8, off: i16, imm: i32| {
        text.extend([opc, dst | (src << 4)]);
        text.extend(off.to_le_bytes());
        text.extend(imm.to_le_bytes());
    };
    // r10 - 200: the instruction (40 bytes); - 100: the program's address; - 60: the data
    for (i, part) in target.to_bytes().chunks(4).enumerate() {
        op(0x62, 10, 0, -104 + 4 * i as i16, i32::from_le_bytes(part.try_into().unwrap()));
    }
    op(0x7a, 10, 0, -64, data as i32);
    for (field, to) in [(0i16, Some(-104)), (8, Some(-64)), (16, None), (24, Some(-64))] {
        op(0xb7, 2, 0, 0, 0);
        if let Some(to) = to {
            op(0xbf, 2, 10, 0, 0);
            op(0x07, 2, 0, 0, to);
        }
        op(0x7b, 10, 2, -200 + field, 0);
    }
    op(0x7a, 10, 0, -168, 1);
    op(0xbf, 1, 10, 0, 0);
    op(0x07, 1, 0, 0, -200);
    (2..6).for_each(|r| op(0xb7, r, 0, 0, 0));
    op(0x85, 0, 0, 0, murmur3_32(b"sol_invoke_signed_c") as i32);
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

#[test]
fn programs_call_only_what_agave_lets_them() {
    let run = |target: Address, data: u8| {
        let mut pair = Pair::new();
        pair.0.add_program(PROGRAM, &caller(target, data)).unwrap();
        pair.1.add_program(PROGRAM, &caller(target, data)).unwrap();
        let ix = Instruction::new_with_bytes(PROGRAM, &[], vec![AccountMeta::new_readonly(target, false)]);
        let message = |hash| Message::try_compile(&payer().pubkey(), &[ix.clone()], &[], hash).unwrap();
        let sign = |hash| VersionedTransaction::try_new(VersionedMessage::V0(message(hash)), &[&payer()]).unwrap();
        let agave = pair.0.send_transaction(sign(pair.0.latest_blockhash()));
        let jit = pair.1.send_transaction(sign(pair.1.latest_blockhash()));
        (
            agave.map_or_else(|e| format!("{:?}", e.err), |_| "Ok".into()),
            jit.map_or_else(|e| format!("{:?}", e.err), |_| "Ok".into()),
        )
    };
    let refused = ("InstructionError(0, ProgramFailedToComplete)".to_string(), "SyscallAbort".to_string());
    assert_eq!(run(BUDGET, 0), ("Ok".into(), "Ok".into()));
    for tag in [0, 1, 2, 6, 8] {
        assert_eq!(run(LOADER, tag), refused, "loader instruction {tag}");
    }
    for tag in [3, 4, 5, 7] {
        let (agave, jit) = run(LOADER, tag);
        assert!(agave != refused.0 && jit != refused.1 && jit != "Ok", "loader instruction {tag}: {agave}, {jit}");
    }
    assert_eq!(run(ED25519, 0).1, refused.1);
}

/// Where a signature check finds the signature, the public key and the message: (instruction, offset).
fn check(at: [(u16, u16); 3], len: u16) -> Vec<u8> {
    let mut data = vec![1, 0];
    let [(si, s), (ki, k), (mi, m)] = at;
    [s, si, k, ki, m, len, mi].iter().for_each(|v| data.extend(v.to_le_bytes()));
    data
}

#[test]
fn a_signature_check_reads_other_instructions_and_costs_the_fee_when_it_fails() {
    let text = b"signed elsewhere";
    let signed = [&<[u8; 64]>::from(payer().sign_message(text))[..], &payer().pubkey().to_bytes(), text].concat();
    let places = [(1, 0), (1, 64), (1, 96)];
    let with = |i: usize, xor: u8| {
        let mut data = signed.clone();
        data[i] ^= xor;
        data
    };
    let mut off_curve = signed.clone();
    off_curve[64..96].copy_from_slice(&[2; 32]);
    assert!(!lean_svm_jit::crypto::is_on_ed25519_curve(&[2; 32]));
    let cases = [
        ("right", check(places, 16), signed.clone(), "Ok"),
        ("wrong signature", check(places, 16), with(3, 1), "Custom(2)"),
        ("signature out of range", check(places, 16), with(63, 0xE0), "Custom(2)"),
        ("wrong message", check(places, 16), with(100, 1), "Custom(2)"),
        ("no public key", check(places, 16), off_curve, "Custom(0)"),
        ("no such instruction", check([(2, 0), (1, 64), (1, 96)], 16), signed.clone(), "Custom(3)"),
        ("message past the end", check(places, 17), signed.clone(), "Custom(3)"),
        ("cut offsets", check(places, 16)[..10].to_vec(), signed.clone(), "Custom(4)"),
        ("no signature but data", vec![0, 0, 0], signed.clone(), "Custom(4)"),
        ("no signature", vec![0, 0], signed.clone(), "Ok"),
    ];
    for (what, first, second, expected) in cases {
        let mut jit = Jit::new();
        let account = Account { lamports: FUNDS, data: vec![], owner: SYSTEM, executable: false, rent_epoch: u64::MAX };
        jit.set_account(payer().pubkey(), account).unwrap();
        // The second instruction only carries the data: a compute budget with bytes after it
        // would be refused, so it goes to a program that does nothing.
        jit.add_program(PROGRAM, &caller(BUDGET, 0)).unwrap();
        let fee = 5_000 * (1 + first[0] as u64);
        let ixs = [
            Instruction::new_with_bytes(ED25519, &first, vec![]),
            Instruction::new_with_bytes(PROGRAM, &second, vec![AccountMeta::new_readonly(BUDGET, false)]),
        ];
        let message = Message::try_compile(&payer().pubkey(), &ixs, &[], jit.latest_blockhash()).unwrap();
        let tx = VersionedTransaction::try_new(VersionedMessage::V0(message), &[&payer()]).unwrap();
        let result = jit.send_transaction(tx).map_or_else(|e| format!("{:?}", e.err), |_| "Ok".into());
        assert_eq!(result, expected, "{what}");
        assert_eq!(jit.get_account(&payer().pubkey()).unwrap().lamports, FUNDS - fee, "{what}");
    }
}
