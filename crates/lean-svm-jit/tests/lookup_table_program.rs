//! The Address Lookup Table program, step by step on real `litesvm` and on this engine. After every step the
//! result, the compute units, the table, the account that a closed table pays and the payer have to be the same.

use agave_feature_set::{account_data_direct_mapping, syscall_parameter_address_restrictions, virtual_address_space_adjustments};
use lean_svm_jit::builtins::SYSVAR_SLOT_HASHES_ID;
use lean_svm_jit::crypto::find_program_address;
use lean_svm_jit::syscalls::RentData;
use lean_svm_jit::{JitMode, LiteSVM as Jit};
use litesvm::LiteSVM as Agave;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;

const NOW: u64 = 3_000;
const LIVE: u64 = u64::MAX;
const RICH: u64 = 30_000_000;
const SYSTEM: Address = Address::from_str_const("11111111111111111111111111111111");
const TABLES: Address = Address::from_str_const("AddressLookupTab1e1111111111111111111111111");
const TABLE: Address = Address::new_from_array([40; 32]);
const RECIPIENT: Address = Address::new_from_array([42; 32]);

fn payer() -> Keypair {
    Keypair::new_from_array([9; 32])
}
fn authority() -> Keypair {
    Keypair::new_from_array([41; 32])
}
fn stranger() -> Keypair {
    Keypair::new_from_array([43; 32])
}

/// `litesvm` with the memory rules of mainnet, as in `memory_regions.rs`.
fn agave() -> Agave {
    let mut features = Agave::mainnet_feature_set();
    for id in [virtual_address_space_adjustments::ID, syscall_parameter_address_restrictions::ID] {
        features.activate(&id, 0);
    }
    features.deactivate(&account_data_direct_mapping::ID);
    Agave::default()
        .with_feature_set(features)
        .with_builtins()
        .with_lamports(1_000_000_000_000_000)
        .with_sysvars()
        .with_feature_accounts()
        .with_default_programs()
        .with_sigverify(true)
        .with_blockhash_check(true)
}

struct Pair(Agave, Jit);

impl Pair {
    fn new(mode: JitMode) -> Self {
        let mut pair = Pair(agave(), Jit::new().with_jit_mode(mode));
        pair.1.engine.set_rent(RentData { lamports_per_byte_year: 5080, ..Default::default() }); // litesvm's default
        pair.0.warp_to_slot(NOW);
        pair.1.warp_to_slot(NOW);
        // 512 blocks with every second slot skipped: 2998, 2996, ... 1976
        let mut hashes = 512u64.to_le_bytes().to_vec();
        for i in 0..512 {
            hashes.extend((NOW - 2 - 2 * i).to_le_bytes());
            hashes.extend([1; 32]);
        }
        let owner = Address::from_str_const("Sysvar1111111111111111111111111111111111111");
        pair.set(Address::new_from_array(SYSVAR_SLOT_HASHES_ID), owner, hashes, 1_000_000_000);
        pair.set(payer().pubkey(), SYSTEM, vec![], 10_000_000_000);
        pair.set(RECIPIENT, SYSTEM, vec![], 1_000_000);
        pair
    }

    fn set(&mut self, key: Address, owner: Address, data: Vec<u8>, lamports: u64) {
        let account = Account { lamports, data, owner, executable: false, rent_epoch: u64::MAX };
        self.0.set_account(key, account.clone()).unwrap();
        self.1.set_account(key, account).unwrap();
    }

    fn step(&mut self, what: &str, ix: &Instruction) -> String {
        // The same instruction again is a new transaction.
        self.0.expire_blockhash();
        self.1.expire_blockhash();
        let known = [payer(), authority(), stranger()];
        let signers: Vec<&Keypair> = known
            .iter()
            .filter(|k| k.pubkey() == payer().pubkey() || ix.accounts.iter().any(|a| a.is_signer && a.pubkey == k.pubkey()))
            .collect();
        let sign = |hash| Transaction::new(&signers, Message::new(&[ix.clone()], Some(&payer().pubkey())), hash);
        let agave = match self.0.send_transaction(sign(self.0.latest_blockhash())) {
            Ok(meta) => ("Ok".to_string(), meta.compute_units_consumed),
            Err(e) => (format!("{:?}", e.err), e.meta.compute_units_consumed),
        };
        let jit = match self.1.send_transaction(sign(self.1.latest_blockhash())) {
            Ok(meta) => ("Ok".to_string(), meta.compute_units_consumed),
            Err(e) => (format!("{:?}", e.err), e.meta.compute_units_consumed),
        };
        let plain = |s: &str| s.replace("InstructionError(0, ", "").replace("Builtin(", "").replace(')', "");
        assert_eq!((plain(&agave.0), agave.1), (plain(&jit.0), jit.1), "{what}");
        for k in [ix.accounts.first().map_or(TABLE, |a| a.pubkey), RECIPIENT, payer().pubkey()] {
            let shown = |a: Option<Account>| a.map(|a| (a.lamports, a.owner, a.data));
            assert_eq!(shown(self.0.get_account(&k)), shown(self.1.get_account(&k)), "{what}: {k}");
        }
        plain(&agave.0)
    }
}

/// A table of `authority()` with `held` addresses, deactivated in slot `off` (`LIVE` for never).
fn table(off: u64, held: usize) -> Vec<u8> {
    let mut data = 1u32.to_le_bytes().to_vec();
    data.extend(off.to_le_bytes());
    data.extend([0; 9]);
    data.push(1);
    data.extend(authority().pubkey().to_bytes());
    data.resize(56, 0);
    (0..held).for_each(|i| data.extend([i as u8 + 1; 32]));
    data
}

fn call(tag: u32, rest: &[u8], accounts: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: TABLES, accounts, data: [&tag.to_le_bytes()[..], rest].concat() }
}
fn create(slot: u64) -> Instruction {
    let authority = authority().pubkey();
    let (key, bump) = find_program_address(&[authority.as_ref(), &slot.to_le_bytes()], &TABLES.to_bytes()).unwrap();
    call(0, &[&slot.to_le_bytes()[..], &[bump]].concat(), vec![
        AccountMeta::new(Address::new_from_array(key), false),
        AccountMeta::new_readonly(authority, false),
        AccountMeta::new(payer().pubkey(), true),
        AccountMeta::new_readonly(SYSTEM, false),
    ])
}
fn by(who: &Keypair, signs: bool) -> Vec<AccountMeta> {
    vec![AccountMeta::new(TABLE, false), AccountMeta::new_readonly(who.pubkey(), signs)]
}
fn freeze(who: &Keypair, signs: bool) -> Instruction {
    call(1, &[], by(who, signs))
}
fn addresses(n: usize) -> Vec<u8> {
    let mut data = (n as u64).to_le_bytes().to_vec();
    (0..n).for_each(|i| data.extend([0x80 + i as u8; 32]));
    data
}
fn extend(n: usize, who: &Keypair, signs: bool) -> Instruction {
    let mut accounts = by(who, signs);
    accounts.extend([AccountMeta::new(payer().pubkey(), true), AccountMeta::new_readonly(SYSTEM, false)]);
    call(2, &addresses(n), accounts)
}
fn deactivate(who: &Keypair, signs: bool) -> Instruction {
    call(3, &[], by(who, signs))
}
fn close(who: &Keypair, to: Address) -> Instruction {
    let mut accounts = by(who, true);
    accounts.push(AccountMeta::new(to, false));
    call(4, &[], accounts)
}

fn both_modes(run: impl Fn(JitMode)) {
    run(JitMode::OnTheFly);
    run(JitMode::Eager);
}

/// A table is made for a recent block only: not for a skipped slot, an old one, this one or one to come.
#[test]
fn create_needs_a_slot_of_slot_hashes() {
    both_modes(|mode| {
        for (slot, expected) in [
            (2_998, "Ok"),
            (1_976, "Ok"),
            (2_997, "InvalidInstructionData"),
            (1_974, "InvalidInstructionData"),
            (NOW, "InvalidInstructionData"),
            (9_999, "InvalidInstructionData"),
        ] {
            assert_eq!(Pair::new(mode).step(&format!("create for {slot}"), &create(slot)), expected);
        }
    });
}

/// A table is closed when its deactivation slot has left `SlotHashes`, which is later than 512 slots if some were
/// skipped. A close that is refused moves no lamports.
#[test]
fn close_waits_for_slot_hashes() {
    both_modes(|mode| {
        for (off, expected) in [
            (1_000, "Ok"),
            (1_974, "Ok"),
            (1_976, "InvalidArgument"),
            (2_400, "InvalidArgument"),
            (2_486, "InvalidArgument"),
            (2_488, "InvalidArgument"),
            (2_998, "InvalidArgument"),
            (NOW, "InvalidArgument"),
            (LIVE, "InvalidArgument"),
        ] {
            let mut pair = Pair::new(mode);
            pair.set(TABLE, TABLES, table(off, 2), RICH);
            assert_eq!(pair.step(&format!("off since {off}"), &close(&authority(), RECIPIENT)), expected);
        }
    });
}

/// The life of a table with every refusal on the way. What they return is in `Pair::step`.
#[test]
fn every_instruction_as_on_agave() {
    let (owner, other) = (&authority(), &stranger());
    let without_payer = |n| call(2, &addresses(n), by(owner, true));
    let readonly = |mut ix: Instruction| {
        ix.accounts[0].is_writable = false;
        ix
    };
    let lives: Vec<(&str, Vec<u8>, Address, u64, Vec<Instruction>)> = vec![
        ("extend and freeze", table(LIVE, 0), TABLES, RICH, vec![
            freeze(owner, true), extend(1, owner, true), extend(3, owner, true), extend(0, owner, true),
            extend(1, owner, false), extend(1, other, true), extend(30, owner, true), without_payer(1),
            freeze(other, true), freeze(owner, false), readonly(freeze(owner, true)), freeze(owner, true),
            freeze(owner, true), extend(1, owner, true), deactivate(owner, true), close(owner, RECIPIENT),
        ]),
        ("deactivate and close", table(LIVE, 2), TABLES, RICH, vec![
            close(owner, RECIPIENT), deactivate(owner, false), deactivate(other, true), readonly(deactivate(owner, true)),
            deactivate(owner, true), deactivate(owner, true), extend(1, owner, true), freeze(owner, true),
            close(owner, RECIPIENT),
        ]),
        ("closed long after", table(1_000, 2), TABLES, RICH, vec![
            close(owner, TABLE), close(other, RECIPIENT), close(owner, RECIPIENT), close(owner, RECIPIENT),
        ]),
        ("up to 256", table(LIVE, 250), TABLES, RICH * 10, vec![
            extend(7, owner, true), extend(6, owner, true), extend(1, owner, true),
        ]),
        ("the payer tops up", table(LIVE, 0), TABLES, 1_000_000, vec![without_payer(5), extend(5, owner, true)]),
        ("another owner", table(LIVE, 2), SYSTEM, RICH, vec![
            freeze(owner, true), extend(1, owner, true), deactivate(owner, true), close(owner, RECIPIENT),
        ]),
        ("not opened", vec![0; 56], TABLES, RICH, vec![freeze(owner, true), extend(1, owner, true)]),
        ("cut head", vec![1, 0, 0, 0], TABLES, RICH, vec![freeze(owner, true)]),
        ("cut address", [table(LIVE, 2), vec![9]].concat(), TABLES, RICH, vec![extend(1, owner, true), freeze(owner, true)]),
        ("no such instruction", table(LIVE, 2), TABLES, RICH, vec![
            call(5, &[], by(owner, true)), call(1, &[], vec![]), call(2, &addresses(2)[..40], by(owner, true)),
            Instruction { program_id: TABLES, accounts: vec![], data: vec![] }, call(1, &[1, 2], by(owner, true)),
        ]),
    ];
    both_modes(|mode| {
        for (life, data, owner, lamports, steps) in &lives {
            let mut pair = Pair::new(mode);
            pair.set(TABLE, *owner, data.clone(), *lamports);
            for (i, ix) in steps.iter().enumerate() {
                pair.step(&format!("{life}, step {i}"), ix);
            }
        }
    });
}
