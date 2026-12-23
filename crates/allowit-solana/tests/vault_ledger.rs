//! The rail's vault instructions against the vault program itself, in LiteSVM: what the rail
//! builds is what the program runs, with the signers and the fee payer that the rail names.
//!
//! The program comes from `SBF_OUT_DIR`, else the `deploy` folder of `CARGO_TARGET_DIR`, else
//! `target/deploy` of the repository: `scripts/build-sbf.sh` writes it there.
use allowit_core::vendor::{KeyProvider as _, runtime::Signer as _};
use allowit_core::{AllowitValue, policy::PolicyValue, vendor::kinds::WalletKind};
use allowit_solana::{
    KEYS, KeySigner,
    native::{Address, TOKEN_PROGRAM},
    vault::{self, Bound, StoredPolicy, Vault, VaultState},
};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::Message;
use solana_signature::Signature;
use solana_transaction::Transaction;
use std::{collections::BTreeMap, path::PathBuf};

const USDC: u64 = 1_000_000;
const NOW: i64 = 1_800_000_000;
const SLOT: u64 = 1_000;

fn program_file() -> PathBuf {
    let candidates = [
        std::env::var_os("SBF_OUT_DIR").map(PathBuf::from),
        std::env::var_os("CARGO_TARGET_DIR").map(|dir| PathBuf::from(dir).join("deploy")),
        Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy")),
    ];
    candidates
        .into_iter()
        .flatten()
        .map(|dir| dir.join("allowit_vault.so"))
        .find(|file| file.exists())
        .expect("the vault program: run scripts/build-sbf.sh, or set SBF_OUT_DIR to its folder")
}

fn signer(seed: u8) -> KeySigner {
    KeySigner(KEYS.derive(&[seed; 32]).unwrap())
}
fn address(signer: &KeySigner) -> Address {
    signer.identity().parse().unwrap()
}

struct Ledger {
    svm: LiteSVM,
    owner: KeySigner,
    agent: KeySigner,
    server: KeySigner,
    mint: Address,
    payee: Address,
}

fn token_account(svm: &LiteSVM, mint: &Address, holder: &Address) -> Account {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(holder.as_ref());
    data[108] = 1;
    Account {
        lamports: svm.minimum_balance_for_rent_exemption(165),
        data,
        owner: TOKEN_PROGRAM,
        executable: false,
        rent_epoch: 0,
    }
}

impl Ledger {
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        svm.add_program_from_file(vault::DEVNET_PROGRAM, program_file())
            .unwrap();
        let mut clock = svm.get_sysvar::<solana_clock::Clock>();
        clock.unix_timestamp = NOW;
        clock.slot = SLOT;
        svm.set_sysvar(&clock);
        let (owner, agent, server) = (signer(1), signer(2), signer(3));
        for s in [&owner, &server] {
            svm.airdrop(&address(s), 10_000_000_000).unwrap();
        }
        let mint: Address = allowit_solana::USDC_DEVNET.parse().unwrap();
        let mut data = vec![0u8; 82];
        data[0..4].copy_from_slice(&1u32.to_le_bytes());
        data[4..36].copy_from_slice(address(&owner).as_ref());
        data[44] = vault::DECIMALS;
        data[45] = 1;
        let lamports = svm.minimum_balance_for_rent_exemption(82);
        svm.set_account(
            mint,
            Account {
                lamports,
                data,
                owner: TOKEN_PROGRAM,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let recipient = Address::new_from_array([7; 32]);
        let payee = Address::new_from_array([8; 32]);
        let account = token_account(&svm, &mint, &recipient);
        svm.set_account(payee, account).unwrap();
        let owner_ata = vault::associated_token_account(&address(&owner), &mint);
        let account = token_account(&svm, &mint, &address(&owner));
        svm.set_account(owner_ata, account).unwrap();
        Self {
            svm,
            owner,
            agent,
            server,
            mint,
            payee,
        }
    }

    fn vault(&self, instance: u8) -> Vault {
        Vault {
            program: vault::DEVNET_PROGRAM,
            owner: address(&self.owner),
            instance: [instance; 32],
            mint: self.mint,
            rules: None,
        }
    }

    /// Send `ixs` paid by `payer`, signed by every signer that the message names.
    fn send(
        &mut self,
        ixs: &[Instruction],
        payer: &KeySigner,
        others: &[&KeySigner],
    ) -> Result<(), String> {
        self.svm.expire_blockhash();
        let message =
            Message::new_with_blockhash(ixs, Some(&address(payer)), &self.svm.latest_blockhash());
        let required = usize::from(message.header.num_required_signatures);
        let bytes = message.serialize();
        let signatures = message.account_keys[..required]
            .iter()
            .map(|key| {
                let by = std::iter::once(payer)
                    .chain(others.iter().copied())
                    .find(|s| address(s) == *key)
                    .expect("every signer of the message is given");
                Signature::from(<[u8; 64]>::try_from(by.sign_bytes(&bytes).unwrap()).unwrap())
            })
            .collect();
        self.svm
            .send_transaction(Transaction {
                signatures,
                message,
            })
            .map(|_| ())
            .map_err(|failure| format!("{:?}", failure.err))
    }

    fn mint_to(&mut self, to: &Address, amount: u64) {
        let mut data = vec![7u8];
        data.extend_from_slice(&amount.to_le_bytes());
        let ix = Instruction::new_with_bytes(
            TOKEN_PROGRAM,
            &data,
            vec![
                AccountMeta::new(self.mint, false),
                AccountMeta::new(*to, false),
                AccountMeta::new_readonly(address(&self.owner), true),
            ],
        );
        let owner = signer(1);
        self.send(&[ix], &owner, &[]).unwrap();
    }

    fn balance(&self, at: &Address) -> u64 {
        let data = self.svm.get_account(at).unwrap().data;
        u64::from_le_bytes(data[64..72].try_into().unwrap())
    }

    fn state(&self, v: &Vault) -> VaultState {
        VaultState::decode(&self.svm.get_account(&v.state()).unwrap().data).unwrap()
    }

    fn execute(&mut self, v: &Vault, amount: u64, bound: Bound) -> Result<(), String> {
        let ix = v.execute(
            &address(&self.agent),
            &address(&self.server),
            &self.payee,
            amount,
            bound,
            NOW + 60,
            None,
        );
        let (server, agent) = (signer(3), signer(2));
        // The server pays the fee; the agent holds no account.
        self.send(&[ix], &server, &[&agent])
    }
}

fn int(value: i128) -> PolicyValue {
    PolicyValue(AllowitValue::Int(value))
}

fn standard(limit: i128) -> StoredPolicy {
    let params = BTreeMap::from([
        ("payment_limit".to_string(), int(limit)),
        ("daily_spending_limit".to_string(), int(8 * USDC as i128)),
    ]);
    let rules = ["payment_limit", "daily_spending_limit"].map(String::from);
    let (rules, params) = vault::standard_policy(&rules, &params).unwrap();
    StoredPolicy {
        source_hash: [6; 32],
        check_program: [0; 32],
        rules,
        params,
    }
}

#[test]
fn a_standard_vault_runs_its_whole_life_through_the_rails_instructions() {
    let mut l = Ledger::new();
    let v = l.vault(9);
    let (agent, server, owner) = (address(&l.agent), address(&l.server), signer(1));
    let ix = v
        .initialize(
            WalletKind::Standard,
            &agent,
            &server,
            &standard(5 * USDC as i128),
        )
        .unwrap();
    l.send(&[ix], &owner, &[]).unwrap();
    let state = l.state(&v);
    assert_eq!(
        (state.kind, state.version, state.nonce),
        (vault::STANDARD, 0, 0)
    );
    assert_eq!(state.created_slot, SLOT);
    l.mint_to(&v.token_account(), 20 * USDC);

    // The agent and the server pay; the vault binds the nonce of the state.
    l.execute(&v, 3 * USDC, Bound::from(&state)).unwrap();
    assert_eq!(l.balance(&l.payee.clone()), 3 * USDC);
    let state = l.state(&v);
    assert_eq!((state.nonce, state.figures.calls), (1, 1));
    // The same request again is stale; over the payment limit is denied by the rule.
    let stale = Bound {
        nonce: 0,
        ..Bound::from(&state)
    };
    assert!(
        l.execute(&v, USDC, stale)
            .unwrap_err()
            .contains("Custom(5)")
    );
    assert!(
        l.execute(&v, 6 * USDC, Bound::from(&state))
            .unwrap_err()
            .contains("Custom(18)")
    );
    // The agent alone, or the owner in the server's place, cannot pay.
    let lone = v.execute(
        &agent,
        &address(&owner),
        &l.payee,
        USDC,
        Bound::from(&state),
        NOW + 60,
        None,
    );
    assert!(
        l.send(&[lone], &owner, &[&signer(2)])
            .unwrap_err()
            .contains("Custom(4)")
    );

    // Pause at the next version: nothing pays; resume, then recover one token to the owner.
    l.send(&[v.set_pause(true, 1)], &owner, &[]).unwrap();
    let state = l.state(&v);
    assert!(
        l.execute(&v, USDC, Bound::from(&state))
            .unwrap_err()
            .contains("Custom(6)")
    );
    l.send(&[v.set_pause(false, 2)], &owner, &[]).unwrap();
    l.send(&[v.recover(USDC, &v.owner_token_account())], &owner, &[])
        .unwrap();
    assert_eq!(l.balance(&v.owner_token_account()), USDC);

    // A new limit at the next version; usage stays.
    let ix = v.update_policy(3, &agent, &server, &standard(10 * USDC as i128));
    l.send(&[ix], &owner, &[]).unwrap();
    let state = l.state(&v);
    assert_eq!((state.version, state.figures.calls), (3, 1));
    // The day's spending stays: 3 spent, 6 more pass the new payment limit but not the day's 8.
    assert!(
        l.execute(&v, 6 * USDC, Bound::from(&state))
            .unwrap_err()
            .contains("Custom(18)")
    );
    l.execute(&v, 5 * USDC, Bound::from(&state)).unwrap();

    // Stop moves the whole balance to the owner; close returns every lamport.
    l.send(&[v.stop(4)], &owner, &[]).unwrap();
    assert_eq!(l.balance(&v.token_account()), 0);
    assert_eq!(l.balance(&v.owner_token_account()), 12 * USDC);
    assert!(l.state(&v).paused);
    l.svm.warp_to_slot(SLOT + 10);
    l.send(&[v.close(5)], &owner, &[]).unwrap();
    assert!(
        l.svm
            .get_account(&v.state())
            .is_none_or(|a| a.lamports == 0)
    );
    assert!(
        l.svm
            .get_account(&v.token_account())
            .is_none_or(|a| a.lamports == 0)
    );
}

#[test]
fn a_simple_vault_stores_no_rules_and_pays_what_its_balance_covers() {
    let mut l = Ledger::new();
    let v = l.vault(4);
    let (agent, server, owner) = (address(&l.agent), address(&l.server), signer(1));
    let none = StoredPolicy {
        source_hash: [6; 32],
        check_program: [0; 32],
        rules: vec![],
        params: vec![],
    };
    let ix = v
        .initialize(WalletKind::Simple, &agent, &server, &none)
        .unwrap();
    l.send(&[ix], &owner, &[]).unwrap();
    l.mint_to(&v.token_account(), 2 * USDC);
    let state = l.state(&v);
    assert!(state.rules.is_empty());
    assert!(
        l.execute(&v, 3 * USDC, Bound::from(&state))
            .unwrap_err()
            .contains("Custom(14)")
    );
    l.execute(&v, 2 * USDC, Bound::from(&state)).unwrap();
    // Rules on a Simple vault are refused by the program.
    let v2 = l.vault(5);
    let ix = v2
        .initialize(WalletKind::Simple, &agent, &server, &standard(USDC as i128))
        .unwrap();
    assert!(
        l.send(&[ix], &owner, &[])
            .unwrap_err()
            .contains("Custom(2)")
    );
}
