//! The Instructions sysvar and the accounts that no transaction can write, on real `litesvm` and on this engine.

use lean_svm_jit::crypto::murmur3_32;
use lean_svm_jit::{JitMode, LiteSVM as Jit};
use litesvm::LiteSVM as Agave;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v0, AddressLookupTableAccount, Hash, Message, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;

const FUNDS: u64 = 1_000_000_000;
const SYSTEM: Address = Address::from_str_const("11111111111111111111111111111111");
const SYSVAR: Address = Address::from_str_const("Sysvar1111111111111111111111111111111111111");
const INSTRUCTIONS: Address = Address::from_str_const("Sysvar1nstructions1111111111111111111111111");
const BUDGET: Address = Address::from_str_const("ComputeBudget111111111111111111111111111111");
const TABLES: Address = Address::from_str_const("AddressLookupTab1e1111111111111111111111111");
const SHOW: Address = key(7);
const TABLE: Address = key(8);

const fn key(n: u8) -> Address {
    Address::new_from_array([n; 32])
}
fn payer() -> Keypair {
    Keypair::new_from_array([3; 32])
}

/// A program that returns the owner, lamports, data length and data of its first account.
fn show() -> Vec<u8> {
    let mut text = vec![];
    let mut op = |code: u8, dst: u8, src: u8, off: i16, imm: i32| {
        text.extend([code, dst | src << 4]);
        text.extend(off.to_le_bytes());
        text.extend(imm.to_le_bytes());
    };
    // The data is a memory region of its own, so gather both parts on the heap.
    op(0xbf, 6, 1, 0, 0); // r6 = input
    op(0x79, 7, 1, 88, 0); // r7 = data length
    op(0x18, 1, 0, 0, 0);
    op(0, 0, 0, 0, 3);
    op(0xbf, 2, 6, 0, 0);
    op(0x07, 2, 0, 0, 48); // where the owner is
    op(0xb7, 3, 0, 0, 48);
    op(0x85, 0, 0, 0, murmur3_32(b"sol_memcpy_") as i32);
    op(0x18, 1, 0, 0, 48);
    op(0, 0, 0, 0, 3);
    op(0xbf, 2, 6, 0, 0);
    op(0x07, 2, 0, 0, 96); // where the data is
    op(0xbf, 3, 7, 0, 0);
    op(0x85, 0, 0, 0, murmur3_32(b"sol_memcpy_") as i32);
    op(0x18, 1, 0, 0, 0);
    op(0, 0, 0, 0, 3);
    op(0xbf, 2, 7, 0, 0);
    op(0x07, 2, 0, 0, 48);
    op(0x85, 0, 0, 0, murmur3_32(b"sol_set_return_data") as i32);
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

struct Trio(Agave, Jit, Jit);

impl Trio {
    fn new() -> Self {
        let jit = |mode| Jit::new().with_jit_mode(mode);
        let mut all = Trio(
            Agave::new().with_feature_set(Agave::mainnet_feature_set()),
            jit(JitMode::Eager),
            jit(JitMode::OnTheFly),
        );
        all.0.add_program(SHOW, &show()).unwrap();
        all.1.add_program(SHOW, &show()).unwrap();
        all.2.add_program(SHOW, &show()).unwrap();
        all.set(payer().pubkey(), SYSTEM, vec![]);
        all
    }

    fn set(&mut self, key: Address, owner: Address, data: Vec<u8>) {
        let account = Account { lamports: FUNDS, data, owner, executable: false, rent_epoch: u64::MAX };
        self.0.set_account(key, account.clone()).unwrap();
        self.1.set_account(key, account.clone()).unwrap();
        self.2.set_account(key, account).unwrap();
    }

    /// The returned data and compute units, or the error, which have to be the same on all.
    fn send(&mut self, what: &str, message: impl Fn(Hash) -> VersionedMessage) -> Result<Vec<u8>, String> {
        macro_rules! sent {
            ($svm:expr) => {{
                let tx = VersionedTransaction::try_new(message($svm.latest_blockhash()), &[&payer()]);
                let sent = $svm.send_transaction(tx.unwrap());
                sent.map(|m| (m.return_data.data, m.compute_units_consumed))
                    .map_err(|e| format!("{:?}", e.err).replace("Builtin(", "").replace(')', ""))
            }};
        }
        let agave = sent!(self.0);
        let plain = agave.map_err(|e| e.replace("InstructionError(0, ", ""));
        assert_eq!(sent!(self.1), plain, "{what}, Eager");
        assert_eq!(sent!(self.2), plain, "{what}, OnTheFly");
        plain.map(|(data, _)| data)
    }
}

fn shown(accounts: &[AccountMeta], data: &[u8]) -> Instruction {
    let first = AccountMeta::new_readonly(INSTRUCTIONS, false);
    Instruction { program_id: SHOW, accounts: [&[first], accounts].concat(), data: data.to_vec() }
}
fn transfer(to: Address, amount: u64) -> Instruction {
    let accounts = vec![AccountMeta::new(payer().pubkey(), true), AccountMeta::new(to, false)];
    let data = [&2u32.to_le_bytes()[..], &amount.to_le_bytes()].concat();
    Instruction { program_id: SYSTEM, accounts, data }
}
fn legacy(ixs: &[Instruction]) -> impl Fn(Hash) -> VersionedMessage + '_ {
    |hash| VersionedMessage::Legacy(Message::new_with_blockhash(ixs, Some(&payer().pubkey()), &hash))
}

#[test]
fn a_program_reads_the_instructions_of_its_transaction() {
    let mut all = Trio::new();
    all.set(key(20), SYSTEM, vec![]);
    let limit = Instruction { program_id: BUDGET, accounts: vec![], data: vec![2, 0x40, 0x0d, 3, 0] };
    // Every mix of flags, and an account that is writable only because another instruction writes it
    let accounts = [
        AccountMeta::new(payer().pubkey(), true),
        AccountMeta::new_readonly(payer().pubkey(), true),
        AccountMeta::new(key(21), false),
        AccountMeta::new_readonly(key(22), false),
        AccountMeta::new_readonly(key(20), false),
        AccountMeta::new(INSTRUCTIONS, false),
    ];
    let before = [limit, transfer(key(20), 5), shown(&[], b"first"), transfer(key(20), 6)];
    for index in 0..=before.len() {
        let ixs = [&before[..index], &[shown(&accounts, b"last")]].concat();
        let seen = all.send(&format!("at {index}"), legacy(&ixs)).unwrap();
        assert_eq!(seen[..32], SYSVAR.to_bytes());
        assert_eq!(seen[48..50], (ixs.len() as u16).to_le_bytes());
        assert_eq!(seen[seen.len() - 2..], (index as u16).to_le_bytes());
        // It is gone with the transaction.
        assert!(all.1.get_account(&INSTRUCTIONS).is_none());
    }
}

#[test]
fn the_sysvar_names_accounts_from_lookup_tables() {
    let mut all = Trio::new();
    all.0.warp_to_slot(100);
    all.1.warp_to_slot(100);
    all.2.warp_to_slot(100);
    let addresses = vec![key(30), key(31), INSTRUCTIONS];
    let mut data = 1u32.to_le_bytes().to_vec();
    data.extend(u64::MAX.to_le_bytes());
    data.extend(5u64.to_le_bytes());
    data.resize(56, 0);
    addresses.iter().for_each(|a| data.extend(a.to_bytes()));
    all.set(TABLE, TABLES, data);
    let accounts = [AccountMeta::new(key(30), false), AccountMeta::new_readonly(key(31), false)];
    let ixs = [transfer(key(30), FUNDS), shown(&accounts, b"loaded")];
    let table = AddressLookupTableAccount { key: TABLE, addresses };
    let message = |hash| {
        let message = v0::Message::try_compile(&payer().pubkey(), &ixs, &[table.clone()], hash).unwrap();
        assert!(!message.account_keys.contains(&INSTRUCTIONS));
        VersionedMessage::V0(message)
    };
    // The payer cannot pay all it has, so first with too much and then with less.
    assert!(all.send("too much", message).is_err());
    let ixs = [transfer(key(30), FUNDS / 2), shown(&accounts, b"loaded")];
    let message = |hash| {
        let tables = [table.clone()];
        VersionedMessage::V0(v0::Message::try_compile(&payer().pubkey(), &ixs, &tables, hash).unwrap())
    };
    let seen = all.send("loaded", message).unwrap();
    assert!(seen.windows(33).any(|w| w[0] == 2 && w[1..] == key(30).to_bytes()));
    assert!(seen.windows(33).any(|w| w[0] == 0 && w[1..] == key(31).to_bytes()));
}

#[test]
fn a_transaction_too_long_for_the_sysvar_is_refused_only_when_it_is_read() {
    let mut all = Trio::new();
    let filler = Instruction { program_id: SHOW, accounts: vec![AccountMeta::new_readonly(key(40), false)], data: vec![0; 40_000] };
    let without = [filler.clone(), filler.clone(), filler.clone()];
    assert!(all.send("not read", legacy(&without)).is_ok());
    let with = [filler.clone(), filler, shown(&[], b"")];
    assert_eq!(all.send("read", legacy(&with)), Err("SanitizeFailure".into()));
}

#[test]
fn no_transaction_writes_a_reserved_account() {
    for reserved in agave_reserved_account_keys::ReservedAccountKeys::default().active {
        let mut all = Trio::new();
        let result = all.send(&reserved.to_string(), legacy(&[transfer(reserved, 1_000_000)]));
        assert!(result.is_err(), "{reserved}: {result:?}");
    }
    let mut all = Trio::new();
    all.send("another account", legacy(&[transfer(key(50), 1_000_000)])).unwrap();
}

#[test]
fn clock_and_rent_belong_to_the_sysvar_program() {
    let all = Trio::new();
    for sysvar in ["SysvarC1ock11111111111111111111111111111111", "SysvarRent111111111111111111111111111111111"] {
        let sysvar = Address::from_str_const(sysvar);
        assert_eq!(all.0.get_account(&sysvar).unwrap().owner, SYSVAR);
        assert_eq!(all.1.get_account(&sysvar).unwrap().owner, SYSVAR);
    }
}
