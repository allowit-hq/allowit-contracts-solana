//! The rail's runtime with a vault wallet on a ledger: LiteSVM runs the vault program (built by
//! `scripts/build-sbf.sh`) with SPL Token, Compute Budget and Memo behind the runtime's `Chain`.
//! A server and an agent take a payment of a Standard vault through every step of
//! `RuntimeProvider`; the vault enforces its rules again on chain.
mod common;
use allowit_core::{
    AllowitValue,
    vendor::{kinds::WalletKind, runtime::Tier},
};
use allowit_solana::runtime::Program;
use allowit_solana::vault::{self, StoredPolicy, Vault, VaultState};
use common::*;
use sha2::{Digest as _, Sha256};
use std::path::PathBuf;

fn program_file() -> PathBuf {
    deployed("allowit_vault.so")
}

/// A program that `scripts/build-sbf.sh` built.
fn deployed(name: &str) -> PathBuf {
    [
        std::env::var_os("SBF_OUT_DIR").map(PathBuf::from),
        std::env::var_os("CARGO_TARGET_DIR").map(|dir| PathBuf::from(dir).join("deploy")),
        Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy")),
    ]
    .into_iter()
    .flatten()
    .map(|dir| dir.join(name))
    .find(|file| file.exists())
    .unwrap_or_else(|| panic!("{name}: run scripts/build-sbf.sh, or set SBF_OUT_DIR to its folder"))
}

/// The earlier vault program's file, whose bytes are the earlier Devnet vault program
/// ([`vault::DEVNET_EARLIER_PROGRAM`], the build of commit `a58bf18`; `solana program dump`
/// gives them): from `EARLIER_VAULT_SO`, `SBF_OUT_DIR` or `target/deploy`. A test of the earlier program fails without it, and with a
/// file of other bytes: it never passes without running that program.
fn earlier_program() -> PathBuf {
    let name = "allowit_vault_earlier.so";
    let file = [
        std::env::var_os("EARLIER_VAULT_SO").map(PathBuf::from),
        std::env::var_os("SBF_OUT_DIR").map(|dir| PathBuf::from(dir).join(name)),
        Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/deploy")
                .join(name),
        ),
    ]
    .into_iter()
    .flatten()
    .find(|file| file.exists())
    .unwrap_or_else(|| {
        panic!("{name}: set EARLIER_VAULT_SO, or put it in SBF_OUT_DIR or target/deploy")
    });
    let digest: [u8; 32] = sha2::Sha256::digest(std::fs::read(&file).unwrap()).into();
    assert_eq!(
        digest,
        vault::DEVNET_EARLIER_PROGRAM_SHA256,
        "{} is not the earlier Devnet vault program",
        file.display()
    );
    file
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

/// Send `ixs` as `payer`, outside the runtime: the owner's steps that a later slice prepares.
fn send(chain: &Svm, ixs: &[Instruction], payer: &KeySigner) {
    let mut state = chain.0.lock().unwrap();
    state.svm.expire_blockhash();
    let message =
        Message::new_with_blockhash(ixs, Some(&address(payer)), &state.svm.latest_blockhash());
    let signature: [u8; 64] = payer
        .sign_bytes(&message.serialize())
        .unwrap()
        .try_into()
        .unwrap();
    state
        .svm
        .send_transaction(Transaction {
            signatures: vec![Signature::from(signature)],
            message,
        })
        .unwrap();
}

/// Send `ixs` as `payer`, as [`send`] does: whether the ledger took the transaction.
fn try_send(chain: &Svm, ixs: &[Instruction], payer: &KeySigner) -> bool {
    let mut state = chain.0.lock().unwrap();
    state.svm.expire_blockhash();
    let message =
        Message::new_with_blockhash(ixs, Some(&address(payer)), &state.svm.latest_blockhash());
    let signature: [u8; 64] = payer
        .sign_bytes(&message.serialize())
        .unwrap()
        .try_into()
        .unwrap();
    state
        .svm
        .send_transaction(Transaction {
            signatures: vec![Signature::from(signature)],
            message,
        })
        .is_ok()
}

/// Fixture: the mint authority mints `balance` to the vault's token account.
fn mint_to_vault(chain: &Svm, vault: &Vault, owner: &KeySigner, balance: u64) {
    let mut data = vec![7u8];
    data.extend_from_slice(&balance.to_le_bytes());
    let mint_to = Instruction::new_with_bytes(
        TOKEN_PROGRAM,
        &data,
        vec![
            AccountMeta::new(vault.mint, false),
            AccountMeta::new(vault.token_account(), false),
            AccountMeta::new_readonly(address(owner), true),
        ],
    );
    send(chain, &[mint_to], owner);
}

/// Fixture: the ledger holds the values of the Custom installation `config` in the check state
/// of `vault`, as its check program writes them. The fixtures of `custom-policy` keep their
/// values in the code and write no check state.
fn hold_values(chain: &Svm, vault: &Vault, config: &WalletConfig) {
    let values = config.check_values().unwrap();
    let mut data = vec![vault::CHECK_STATE_LAYOUT];
    data.extend_from_slice(vault.state().as_ref());
    // The slot of the vault's creation, as its state holds it: the check state is this vault's.
    // Then the vault's version, at which the values were written.
    let (created, version) = chain
        .0
        .lock()
        .unwrap()
        .svm
        .get_account(&vault.state())
        .map_or(([0; 8], [0; 4]), |state| {
            (
                state.data[168..176].try_into().unwrap(),
                state.data[4..8].try_into().unwrap(),
            )
        });
    data.extend_from_slice(&created);
    data.extend_from_slice(&version);
    data.extend_from_slice(&(values.len() as u16).to_le_bytes());
    data.extend_from_slice(&values);
    // No kept state yet: its length, then the form of no entries, in the policy's room.
    data.extend_from_slice(&[2, 0, 0, 0]);
    data.resize(
        vault::check_state_len(&config.policy_source, values.len()).unwrap(),
        0,
    );
    let mut state = chain.0.lock().unwrap();
    let lamports = state.svm.minimum_balance_for_rent_exemption(data.len());
    let held = Account {
        lamports,
        data,
        owner: vault.check_program(),
        executable: false,
        rent_epoch: 0,
    };
    state.svm.set_account(vault.check_state(), held).unwrap();
}

struct VaultFixture {
    chain: Arc<Svm>,
    runtime: Runtime,
    owner: KeySigner,
    agent: KeySigner,
    server: KeySigner,
    vault: Vault,
    config: WalletConfig,
    authority: ServerAuthority,
    payee: Address,
    payee_owner: Address,
}

/// A Devnet USDC Standard vault with a payment limit of 5 tokens that holds `balance`.
fn vault_fixture(balance: u64) -> VaultFixture {
    fixture(Tier::Standard, balance)
}

thread_local! {
    /// The check program of this test's Custom vaults. Each test runs on its own thread.
    static CHECK: std::cell::Cell<&'static str> = const { std::cell::Cell::new("daily_limits.so") };
    /// Whether the ledger of this test's created Custom vault holds the owner's values in the
    /// check state from the start. The fixtures of `custom-policy` keep their values in the code
    /// and write no check state, so the fixture puts the account there for them.
    static VALUES: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
    /// The policy source of this test's installation.
    static SOURCE: std::cell::Cell<&'static str> = const { std::cell::Cell::new(STANDARD_SOURCE) };
    /// The file of the earlier vault program, when this test's wallet is a wallet of it. The
    /// ledger then holds both vault programs, and the installation names the earlier one by its
    /// wallet.
    static EARLIER: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// A Devnet USDC Custom vault that holds `balance`. Its check program is the `daily-limits`
/// fixture of `sbf-tests/programs/custom-policy`, at most 5 tokens a day, unless the test
/// names another one in [`CHECK`].
fn custom_fixture(balance: u64) -> VaultFixture {
    fixture(Tier::Custom, balance)
}

fn fixture(tier: Tier, balance: u64) -> VaultFixture {
    fixture_of(tier, balance, true)
}

/// `created` is false for a wallet that nothing on the ledger holds yet: no vault, and for a
/// Custom wallet no check program.
fn fixture_of(tier: Tier, balance: u64, created: bool) -> VaultFixture {
    let mut svm = LiteSVM::new();
    lighthouse::install(&mut svm);
    svm.add_program_from_file(vault::DEVNET_PROGRAM, program_file())
        .unwrap();
    let earlier = EARLIER.with_borrow(Clone::clone);
    if let Some(file) = &earlier {
        svm.add_program_from_file(vault::DEVNET_EARLIER_PROGRAM, file)
            .unwrap();
    }
    let mut clock = svm.get_sysvar::<solana_clock::Clock>();
    clock.unix_timestamp = NOW as i64;
    clock.slot = 500;
    svm.set_sysvar(&clock);
    let (owner, agent, server) = (signer(1), signer(2), signer(3));
    for s in [&owner, &server] {
        svm.airdrop(&address(s), 10_000_000_000).unwrap();
    }
    let mint: Address = USDC_DEVNET.parse().unwrap();
    let mut data = vec![0u8; 82];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..36].copy_from_slice(address(&owner).as_ref());
    data[44] = DECIMALS;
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
    // The share mint of each tokenized vault that the rail knows on Devnet, as the ledger holds
    // it: a close of the wallet opens and empties its share account of each.
    for state in allowit_solana::networks::test_vault_states(DEVNET) {
        let state: Address = state.parse().unwrap();
        let mut data = vec![0u8; 82];
        data[0..4].copy_from_slice(&1u32.to_le_bytes());
        data[4..36].copy_from_slice(state.as_ref());
        data[44] = DECIMALS;
        data[45] = 1;
        let account = Account {
            lamports: svm.minimum_balance_for_rent_exemption(82),
            data,
            owner: TOKEN_PROGRAM,
            executable: false,
            rent_epoch: 0,
        };
        svm.set_account(vault::Tokenized::of(&state, &mint).share_mint, account)
            .unwrap();
    }
    let payee_owner = Address::new_from_array([7; 32]);
    // The payee's token account is its associated one: a payment names the payee's address.
    let payee = vault::associated_token_account(&payee_owner, &mint);
    let account = token_account(&svm, &mint, &payee_owner);
    svm.set_account(payee, account).unwrap();
    let source = SOURCE.get();
    // A Standard vault stores the canonical rules that its source keeps on chain, each with a
    // limit of 5 tokens; a Custom one stores none.
    let rules = match tier {
        Tier::Standard => vault::standard_rules(source).unwrap(),
        _ => vec![],
    };
    let five = || allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(5 * TOKEN)));
    let params = match tier {
        Tier::Standard => rules.iter().map(|rule| (rule.clone(), five())).collect(),
        _ => BTreeMap::from([("payment_limit".to_string(), five())]),
    };
    let mut config = WalletConfig {
        network: DEVNET.into(),
        policy_instance: [5; 32],
        wallet: String::new(),
        owner: address(&owner).to_string(),
        agent: address(&agent).to_string(),
        server: address(&server).to_string(),
        route: Route::Vault,
        tier: Some(tier),
        rules: rules.clone(),
        mint: USDC_DEVNET.into(),
        asset_symbol: "USDC".into(),
        decimals: DECIMALS,
        policy_source: source.into(),
        source_hash: source_hash(source),
        module_digest: vault::DEVNET_PROGRAM_SHA256,
        params,
        max_fee_lamports: 20_000,
    };
    // A Custom vault's code is its check program: the shared rules program when the
    // installation names its code, and otherwise one at the address of its owner and instance.
    let file = deployed(CHECK.get());
    // The shared rules program is the one whose code the rail names for the network. The ledger
    // of a test runs this tree's build at the network's address, and states that code for it,
    // as the network does from a deployment on: the tests then hold for any build of the tree.
    let digest: [u8; 32] = match CHECK.get() {
        "allowit_rules.so" => vault::RULES_DEVNET_SHA256,
        _ => Sha256::digest(std::fs::read(&file).unwrap()).into(),
    };
    if tier == Tier::Custom {
        config.module_digest = digest;
    } else if earlier.is_some() {
        config.module_digest = vault::DEVNET_EARLIER_PROGRAM_SHA256;
    }
    let mut vault = config.vault().unwrap().unwrap();
    if earlier.is_some() {
        vault.program = vault::DEVNET_EARLIER_PROGRAM;
    }
    config.wallet = vault.state().to_string();
    // The document names its vault program by its wallet.
    assert_eq!(config.vault().unwrap().unwrap(), vault);
    let mut programs = BTreeMap::new();
    if tier == Tier::Custom && created {
        svm.add_program_from_file(vault.check_program(), file)
            .unwrap();
        programs.insert(
            vault.check_program(),
            Some(Program {
                immutable: true,
                digest,
            }),
        );
    }
    config.validate().unwrap();
    let chain = Arc::new(Svm(Mutex::new(State {
        svm,
        height: 1_000,
        lose: false,
        unread: None,
        genesis: DEVNET_GENESIS.into(),
        submissions: 0,
        finalized: BTreeMap::new(),
        token_balances: BTreeMap::new(),
        settled_proofs: BTreeMap::new(),
        named: BTreeMap::new(),
        programs,
        heights: BTreeMap::new(),
        issued: BTreeMap::new(),
        recent_lag: 0,
        slot_millis: 240,
        tip_lead: 0,
        reads: Vec::new(),
        history_bound: None,
        stale_histories: 0,
        clock: NOW,
        history_reads: 0,
        transaction_reads: 0,
        refuse_blockhash_reads: false,
        refuse_newest_reads: false,
    })));
    if created {
        let policy: StoredPolicy = config.stored_policy().unwrap();
        let create = vault
            .initialize(config.kind(), &address(&agent), &address(&server), &policy)
            .unwrap();
        send(&chain, &[create], &owner);
        mint_to_vault(&chain, &vault, &owner, balance);
        if tier == Tier::Custom && VALUES.get() {
            hold_values(&chain, &vault, &config);
        }
    }
    let authority =
        ServerAuthority::validated(DEVNET, "https://allowit.example", &config.server).unwrap();
    VaultFixture {
        runtime: Runtime::new(DEVNET, chain.clone()).unwrap(),
        chain,
        owner,
        agent,
        server,
        vault,
        config,
        authority,
        payee,
        payee_owner,
    }
}

impl VaultFixture {
    fn bundle(&self) -> Vec<u8> {
        let payload = consent_payload(
            &self.config,
            "policy-1",
            1,
            "ir",
            "portable",
            &["payment_limit".into()],
            &serde_json::json!({}),
            "params",
        );
        let signature = self
            .owner
            .sign_bytes(consent_message(&payload).unwrap().as_bytes())
            .unwrap();
        serde_json::to_vec(&Bundle {
            version: 1,
            policy_id: "policy-1".into(),
            config: self.config.clone(),
            consent: Consent {
                payload,
                signature: bs58::encode(signature).into_string(),
            },
        })
        .unwrap()
    }
    fn installed(&self) -> Installation {
        self.runtime
            .import(&self.authority, &self.bundle())
            .unwrap()
    }
    fn balance(&self, at: &Address) -> u64 {
        amount_of(&self.chain.0.lock().unwrap().svm, at).unwrap().1
    }
    fn state(&self) -> VaultState {
        let state = self.chain.0.lock().unwrap();
        VaultState::decode(&state.svm.get_account(&self.vault.state()).unwrap().data).unwrap()
    }
    fn validity(&self) -> Validity {
        Validity {
            now: NOW,
            expires_at: NOW + 600,
        }
    }
    /// A payment of `units` to the payee, prepared, signed by agent and server and authorized.
    fn signed(&self, i: &Installation, id: u8, units: u64) -> (Prepared, Signed) {
        let accounting = Accounting::default();
        let action = Action::Transfer {
            recipient: self.payee_owner.to_string(),
            units: i128::from(units),
        };
        let request = self
            .runtime
            .request(i, [id; 32], action, Some(&accounting))
            .unwrap();
        let prepared = self
            .runtime
            .prepare(
                i,
                &request,
                &Terms::default(),
                Some(&accounting),
                self.validity(),
            )
            .unwrap();
        let by_agent = self.runtime.sign(i, &prepared, &self.agent, NOW).unwrap();
        let by_server = self.runtime.sign(i, &prepared, &self.server, NOW).unwrap();
        let signed = self
            .runtime
            .authorize(i, &prepared, &[by_agent, by_server], NOW)
            .unwrap();
        (prepared, signed)
    }
}

use allowit_core::vendor::plugin::OwnerRuntime as _;
use allowit_core::vendor::runtime::{OwnerAction, OwnerPacket, Prepared, Signed};

#[test]
fn a_vault_payment_passes_every_step_and_settles_what_the_vault_moved() {
    let f = vault_fixture(10 * TOKEN);
    let i = f.installed();
    assert!(f.runtime.wallet_closed(&i, 0).unwrap().is_none());
    let resources = f.runtime.resources(&i).unwrap();
    assert!(resources.code_present && resources.wallet_present);
    let accounting = Accounting::default();
    let snapshot = f.runtime.snapshot(&i, Some(&accounting)).unwrap();
    assert!(!snapshot.paused);

    // A request that names the token account in place of the payee's address is refused before
    // anything is prepared, by name.
    let refused = f
        .runtime
        .request(
            &i,
            [3; 32],
            Action::Transfer {
                recipient: f.payee.to_string(),
                units: i128::from(2 * TOKEN),
            },
            Some(&accounting),
        )
        .and_then(|request| {
            f.runtime.prepare(
                &i,
                &request,
                &Terms::default(),
                Some(&accounting),
                f.validity(),
            )
        })
        .unwrap_err();
    assert!(
        refused.message.contains("is a token account"),
        "{}",
        refused.message
    );

    // The request names the payee's address. The policy evaluates that address, the owner of
    // the destination that the vault's rules read, and the action needs no ledger read.
    let request = f
        .runtime
        .request(
            &i,
            [4; 32],
            Action::Transfer {
                recipient: f.payee_owner.to_string(),
                units: i128::from(2 * TOKEN),
            },
            Some(&accounting),
        )
        .unwrap();
    let Action::Transfer { recipient, .. } = f.runtime.action(&i, &request).unwrap() else {
        panic!("a transfer");
    };
    assert_eq!(recipient, f.payee_owner.to_string());

    let prepared = f
        .runtime
        .prepare(
            &i,
            &request,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    let metadata = prepared
        .0
        .provider()
        .prepared_metadata(&prepared.0)
        .unwrap();
    assert!(blockhash_end(metadata.expires_at));
    // The vault's program takes no request after its end, so the end is in the signed message.
    // The blockhash is still the last read.
    assert!(
        f.chain
            .0
            .lock()
            .unwrap()
            .reads
            .ends_with(&["slots", "tip", "blockhash"])
    );
    assert_eq!(metadata.debit.recipient, f.payee_owner.to_string());
    f.runtime.revalidate(&i, &prepared, NOW).unwrap();
    let by_agent = f.runtime.sign(&i, &prepared, &f.agent, NOW).unwrap();
    let by_server = f.runtime.sign(&i, &prepared, &f.server, NOW).unwrap();
    assert!(f.runtime.sign(&i, &prepared, &f.owner, NOW).is_err());
    let signed = f
        .runtime
        .authorize(&i, &prepared, &[by_agent, by_server], NOW)
        .unwrap();
    f.runtime.validate_signed(&signed, NOW).unwrap();
    assert_eq!(
        f.runtime.broadcast(&signed, NOW).unwrap(),
        Status::Submitted
    );
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 2 * TOKEN);
    assert_eq!(f.balance(&f.vault.token_account()), 8 * TOKEN);
    assert_eq!(f.state().nonce, 1);

    let receipt = f.runtime.observe(&signed).unwrap().unwrap();
    let provider = receipt.0.provider();
    provider.verify_receipt(&receipt.0, &signed.0).unwrap();
    let info = provider.receipt_info(&receipt.0).unwrap();
    assert_eq!(info.status, Status::Confirmed);
    // Two signatures and one lamport of priority fee, as a Native payment.
    assert_eq!(info.fee.native_units, 10_001);
    assert_eq!(info.debits[0].units, i128::from(2 * TOKEN));
    let settlement = f
        .runtime
        .settle_receipt(&prepared, &signed, &receipt, Some(&accounting), 0)
        .unwrap();
    assert_eq!(settlement.outcome, OperationOutcome::Executed);
    // The vault refuses a replay by itself: the server keeps no nonce of it.
    assert_eq!(settlement.next_nonce, None);
    // The server's key paid the fee: the request is charged for it, and the wallet nothing.
    assert_eq!(settlement.fee_units, 0);
    assert_eq!(settlement.host_fee_units, Some(10_001));
    f.chain.0.lock().unwrap().height = 9_000;
    assert!(!f.runtime.lapsed(&prepared).unwrap());
}

#[test]
fn the_vault_takes_one_payment_per_nonce_and_enforces_its_rules_again() {
    let f = vault_fixture(10 * TOKEN);
    let i = f.installed();
    // Two payments prepared against the same state: the first moves the nonce, and the second
    // is refused before anyone signs it again.
    let (_, first) = f.signed(&i, 1, TOKEN);
    let accounting = Accounting::default();
    let request = f
        .runtime
        .request(
            &i,
            [2; 32],
            Action::Transfer {
                recipient: f.payee_owner.to_string(),
                units: i128::from(TOKEN),
            },
            Some(&accounting),
        )
        .unwrap();
    let second = f
        .runtime
        .prepare(
            &i,
            &request,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    f.runtime.broadcast(&first, NOW).unwrap();
    assert_eq!(f.runtime.status(&first).unwrap(), Status::Confirmed);
    assert!(f.runtime.revalidate(&i, &second, NOW).is_err());
    // Neither key signs it either: signing reads the vault's state too.
    assert!(f.runtime.sign(&i, &second, &f.server, NOW).is_err());
    assert!(f.runtime.sign(&i, &second, &f.agent, NOW).is_err());

    // Over the stored payment limit: the server did not stop it here, the vault does.
    let (_, over) = f.signed(&i, 3, 6 * TOKEN);
    f.runtime.broadcast(&over, NOW).unwrap();
    assert_eq!(f.runtime.status(&over).unwrap(), Status::Failed);
    assert_eq!(f.balance(&f.vault.token_account()), 9 * TOKEN);
    let receipt = f.runtime.observe(&over).unwrap().unwrap();
    assert_eq!(
        receipt
            .0
            .provider()
            .receipt_info(&receipt.0)
            .unwrap()
            .status,
        Status::Failed
    );

    // A payment above the balance is refused before it is prepared.
    let request = f
        .runtime
        .request(
            &i,
            [5; 32],
            Action::Transfer {
                recipient: f.payee_owner.to_string(),
                units: i128::from(10 * TOKEN),
            },
            Some(&accounting),
        )
        .unwrap();
    assert!(
        f.runtime
            .prepare(
                &i,
                &request,
                &Terms::default(),
                Some(&accounting),
                f.validity()
            )
            .is_err()
    );

    // The payee's token account gets another owner after a payment is prepared: the payment is
    // refused at signing, and so is a new one, while the policy evaluated the payee alone.
    let (pending, _) = f.signed(&i, 8, TOKEN);
    let kept = {
        let mut state = f.chain.0.lock().unwrap();
        let kept = state.svm.get_account(&f.payee).unwrap();
        let mut moved = kept.clone();
        moved.data[32..64].copy_from_slice(&[9; 32]);
        state.svm.set_account(f.payee, moved).unwrap();
        kept
    };
    let error = f.runtime.revalidate(&i, &pending, NOW).unwrap_err();
    assert_eq!(error.code, 5, "uncertain: {}", error.message);
    assert!(
        error.message.contains("changed its owner before signing"),
        "{}",
        error.message
    );
    let again = f.runtime.request(
        &i,
        [9; 32],
        Action::Transfer {
            recipient: f.payee_owner.to_string(),
            units: i128::from(TOKEN),
        },
        Some(&accounting),
    );
    let error = again
        .and_then(|request| {
            f.runtime.prepare(
                &i,
                &request,
                &Terms::default(),
                Some(&accounting),
                f.validity(),
            )
        })
        .unwrap_err();
    assert!(
        error
            .message
            .contains("does not own its associated token account"),
        "{}",
        error.message
    );
    // The vault's token account is no payee: refused as the request is made.
    let own = f.runtime.request(
        &i,
        [10; 32],
        Action::Transfer {
            recipient: f.vault.token_account().to_string(),
            units: i128::from(TOKEN),
        },
        Some(&accounting),
    );
    assert!(own.is_err());
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(f.payee, kept)
        .unwrap();
    f.runtime.revalidate(&i, &pending, NOW).unwrap();

    // The owner pauses: nothing is prepared, and a payment prepared before is refused at signing.
    let (pending, _) = f.signed(&i, 6, TOKEN);
    let version = f.state().version;
    send(&f.chain, &[f.vault.set_pause(true, version + 1)], &f.owner);
    assert!(f.runtime.snapshot(&i, Some(&accounting)).unwrap().paused);
    assert!(f.runtime.revalidate(&i, &pending, NOW).is_err());
    let request = f.runtime.request(
        &i,
        [7; 32],
        Action::Transfer {
            recipient: f.payee_owner.to_string(),
            units: i128::from(TOKEN),
        },
        Some(&accounting),
    );
    assert!(request.is_err());
    // An unsent payment lapses with its blockhash.
    f.chain.0.lock().unwrap().height = 9_000;
    assert!(f.runtime.lapsed(&pending).unwrap());
}

#[test]
fn a_vault_is_imported_only_as_the_ledger_holds_it() {
    let f = vault_fixture(TOKEN);
    f.installed();
    // Another payment limit than the vault stores is another installation.
    let mut other = vault_fixture(TOKEN);
    other.config.params.insert(
        "payment_limit".into(),
        allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(TOKEN))),
    );
    assert!(
        other
            .runtime
            .import(&other.authority, &other.bundle())
            .is_err()
    );
    // A vault that was never created is closed.
    let mut absent = vault_fixture(TOKEN);
    absent.config.policy_instance = [6; 32];
    absent.config.wallet = absent.config.vault().unwrap().unwrap().state().to_string();
    assert!(
        absent
            .runtime
            .import(&absent.authority, &absent.bundle())
            .is_err()
    );
}

/// The owner signs an owner step alone: the signed transaction travels as base64 text.
fn owner_signs(
    f: &VaultFixture,
    packet: &OwnerPacket,
) -> allowit_core::vendor::runtime::OwnerSigned {
    let info = packet.0.provider().owner_info(&packet.0).unwrap();
    let message = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    let signature = f.owner.sign_bytes(&message).unwrap();
    let mut wire = vec![1u8];
    wire.extend_from_slice(&signature);
    wire.extend_from_slice(&message);
    f.runtime
        .read_owner_signed(packet, STANDARD.encode(wire).as_bytes())
        .unwrap()
}

/// Send a signed owner step and read its receipt: whether the ledger ran it.
fn owner_step(f: &VaultFixture, packet: &OwnerPacket) -> Status {
    let signed = owner_signs(f, packet);
    f.runtime.validate_owner_signed(&signed, None, NOW).unwrap();
    f.runtime.broadcast_owner(&signed, None, NOW).unwrap();
    let receipt = f.runtime.observe_owner(&signed).unwrap().unwrap();
    receipt
        .0
        .provider()
        .receipt_info(&receipt.0)
        .unwrap()
        .status
}

#[test]
fn vault_fund_refuses_changed_settings_at_execution() {
    use allowit_core::vendor::runtime::ParamsUpdate;

    let mut f = fixture(Tier::Standard, 5 * TOKEN);
    f.config.params.insert(
        "payment_limit".into(),
        allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(TOKEN))),
    );
    let vault = f.vault;
    let mut original = f.state();
    original.params = f.config.stored_policy().unwrap().params;
    {
        let mut bank = f.chain.0.lock().unwrap();
        let mut account = bank.svm.get_account(&vault.state()).unwrap();
        account.data = borsh::to_vec(&original).unwrap();
        bank.svm.set_account(vault.state(), account).unwrap();
        let mut source = token_account(&bank.svm, &vault.mint, &vault.owner);
        source.data[64..72].copy_from_slice(&(10 * TOKEN).to_le_bytes());
        bank.svm
            .set_account(vault.owner_token_account(), source)
            .unwrap();
    }
    let installation = f.installed();
    let fund = f
        .runtime
        .prepare_owner(
            &installation,
            OwnerAction::Fund {
                units: i128::from(10 * TOKEN),
            },
            10_000,
            NOW,
        )
        .unwrap();
    let update = f
        .runtime
        .prepare_params_update(
            &installation,
            &ParamsUpdate {
                policy_id: "policy-2".into(),
                expected_revision: Some(0),
                changes: BTreeMap::from([(
                    "payment_limit".into(),
                    allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(5 * TOKEN))),
                )]),
            },
            10_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &update), Status::Confirmed);
    assert_eq!(owner_step(&f, &fund), Status::Failed);
    assert_eq!(f.balance(&vault.token_account()), 5 * TOKEN);
}

#[test]
fn vault_close_refuses_recreated_vault() {
    let f = vault_fixture(5 * TOKEN);
    let reviewed = f.state();
    assert_eq!(reviewed.created_slot, 500);
    let close = f.runtime.prepare_close(&f.installed(), 5_000, NOW).unwrap();
    {
        let mut bank = f.chain.0.lock().unwrap();
        bank.svm.warp_to_slot(601);
        let mut account = bank.svm.get_account(&f.vault.state()).unwrap();
        account.data = borsh::to_vec(&VaultState {
            created_slot: 600,
            ..reviewed
        })
        .unwrap();
        bank.svm.set_account(f.vault.state(), account).unwrap();
    }
    assert_eq!(owner_step(&f, &close), Status::Failed);
    assert_eq!(f.state().created_slot, 600);
    assert_eq!(f.balance(&f.vault.token_account()), 5 * TOKEN);
}

/// Pause, a withdrawal and a full Return are bound to the creation that was read: prepared for
/// the vault created in the slot 500, none of them runs on a vault that was created again at the
/// address in the slot 600, at the same version and with the same balance.
#[test]
fn vault_pause_and_recovery_refuse_recreated_vault() {
    let f = vault_fixture(5 * TOKEN);
    let reviewed = f.state();
    assert_eq!(reviewed.created_slot, 500);
    assert!(!reviewed.paused);
    let i = f.installed();
    let prepare = |action| f.runtime.prepare_owner(&i, action, 10_000, NOW).unwrap();
    let pause = prepare(OwnerAction::SetPause { paused: true });
    let withdraw = prepare(OwnerAction::Recover {
        units: Some(i128::from(TOKEN)),
        recipient: None,
    });
    let all = prepare(OwnerAction::Recover {
        units: None,
        recipient: None,
    });
    {
        let mut bank = f.chain.0.lock().unwrap();
        bank.svm.warp_to_slot(601);
        let mut account = bank.svm.get_account(&f.vault.state()).unwrap();
        account.data = borsh::to_vec(&VaultState {
            created_slot: 600,
            ..reviewed.clone()
        })
        .unwrap();
        bank.svm.set_account(f.vault.state(), account).unwrap();
    }
    for packet in [&pause, &withdraw, &all] {
        assert_eq!(owner_step(&f, packet), Status::Failed);
    }
    assert!(!f.state().paused);
    assert_eq!(f.state().created_slot, 600);
    assert_eq!(f.balance(&f.vault.token_account()), 5 * TOKEN);
    // Prepared for the vault that the ledger holds, the withdrawal runs.
    let again = prepare(OwnerAction::Recover {
        units: Some(i128::from(TOKEN)),
        recipient: None,
    });
    assert_eq!(owner_step(&f, &again), Status::Confirmed);
    assert_eq!(f.balance(&f.vault.token_account()), 4 * TOKEN);
}

/// A Standard source of two canonical rules: a payment limit and a day's spending limit.
const DAILY_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    allowit::daily_spending_limit(ctx, &ctx.params[allowit::DAILY_SPENDING_LIMIT])?;
    Ok(())
}
";

/// A Standard update writes every rule and value, the ones that the owner did not edit too. It
/// is bound to the creation that was read: prepared for a vault with a day's limit of 10
/// tokens, it does not run on a vault that was created again at the address, at the same
/// version, with a limit of 2, and the limit of 2 stays.
#[test]
fn standard_update_refuses_recreated_vault() {
    use allowit_core::{policy::PolicyValue, vendor::runtime::ParamsUpdate};
    type Values = BTreeMap<String, PolicyValue>;

    SOURCE.set(DAILY_SOURCE);
    let mut f = vault_fixture(5 * TOKEN);
    let int = |units: u64| PolicyValue(AllowitValue::Int(i128::from(units)));
    let limits = |payment: u64, day: u64| -> Values {
        BTreeMap::from([
            ("payment_limit".to_string(), int(payment * TOKEN)),
            ("daily_spending_limit".to_string(), int(day * TOKEN)),
        ])
    };
    assert_eq!(f.config.rules, ["payment_limit", "daily_spending_limit"]);
    let stored = |f: &VaultFixture, values: &Values| {
        vault::standard_policy(&f.config.rules, values).unwrap()
    };
    let hold = |f: &VaultFixture, created: u64, values: &Values| {
        let (rules, params) = stored(f, values);
        let state = VaultState {
            created_slot: created,
            rules,
            params,
            ..f.state()
        };
        let mut bank = f.chain.0.lock().unwrap();
        let mut account = bank.svm.get_account(&f.vault.state()).unwrap();
        account.data = borsh::to_vec(&state).unwrap();
        bank.svm.set_account(f.vault.state(), account).unwrap();
    };
    f.config.params = limits(5, 10);
    hold(&f, 500, &limits(5, 10));
    let prepare = |f: &VaultFixture, now| {
        f.runtime
            .prepare_params_update(
                &f.installed(),
                &ParamsUpdate {
                    policy_id: "policy-1".into(),
                    expected_revision: Some(u64::from(f.state().version)),
                    changes: BTreeMap::from([("payment_limit".into(), int(4 * TOKEN))]),
                },
                10_000,
                now,
            )
            .unwrap()
    };
    let update = prepare(&f, NOW);
    f.chain.0.lock().unwrap().svm.warp_to_slot(601);
    hold(&f, 600, &limits(5, 2));
    assert_eq!(owner_step(&f, &update), Status::Failed);
    assert_eq!(f.state().created_slot, 600);
    assert_eq!(f.state().params, stored(&f, &limits(5, 2)).1);
    // Prepared for the vault that the ledger holds, the update runs and keeps its day's limit.
    f.config.params = limits(5, 2);
    assert_eq!(owner_step(&f, &prepare(&f, NOW + 1)), Status::Confirmed);
    assert_eq!(f.state().params, stored(&f, &limits(4, 2)).1);
}

/// The configuration that the server passes for an installation: its native document, read as
/// the owner runtime reads it.
fn configuration_of(
    installation: &Installation,
) -> allowit_core::vendor::runtime::owner::Configuration {
    allowit_solana::owner_runtime::OWNER_RUNTIME
        .configuration(DEVNET, installation.native_document())
        .unwrap()
}

/// The server reads a vault's configuration revision before an owner's update without its own
/// account of the wallet's usage. On Devnet every vault policy update was refused then. Without
/// the server's account the revision is the vault's version on the ledger, and the update that
/// names it prepares; with it, the server's account stays unchanged.
#[test]
fn a_vault_reports_its_version_as_the_configuration_revision() {
    use allowit_core::{policy::PolicyValue, vendor::runtime::ParamsUpdate};
    let mut f = vault_fixture(5 * TOKEN);
    let configuration = configuration_of(&f.installed());
    let read = f
        .runtime
        .discover_snapshot(&configuration, None)
        .expect("a vault reports its revision without the server's accounting");
    assert_eq!(read.accounting.deployment_version, 0);
    assert_eq!(read.accounting.nonce, f.state().nonce);
    assert_eq!(read.accounting.calls, f.state().figures.calls);
    let limit = PolicyValue(AllowitValue::Int(i128::from(4 * TOKEN)));
    let update = f
        .runtime
        .prepare_params_update(
            &f.installed(),
            &ParamsUpdate {
                policy_id: "policy-1".into(),
                expected_revision: Some(read.accounting.deployment_version),
                changes: BTreeMap::from([("payment_limit".into(), limit.clone())]),
            },
            10_000,
            NOW,
        )
        .expect("the update that names the revision read prepares");
    assert_eq!(owner_step(&f, &update), Status::Confirmed);
    f.config.params.insert("payment_limit".into(), limit);
    let configuration = configuration_of(&f.installed());
    let read = f.runtime.discover_snapshot(&configuration, None).unwrap();
    assert_eq!(read.accounting.deployment_version, 1);
    // The server's own account stays its own, its revision included.
    let server = Accounting {
        deployment_version: 7,
        calls: 3,
        nonce: 9,
        ..Accounting::default()
    };
    let read = f
        .runtime
        .discover_snapshot(&configuration, Some(&server))
        .unwrap();
    assert_eq!(read.accounting, server);
}

#[test]
fn a_vault_read_with_the_servers_account_keeps_the_journals_revision() {
    // A vault installed by an earlier rail has the journal revision 1 while its ledger version
    // is 0. The server's next preparation refuses a revision below its journal.
    let f = vault_fixture(5 * TOKEN);
    assert_eq!(f.state().version, 0);
    let journal = Accounting {
        deployment_version: 1,
        ..Accounting::default()
    };
    let read = f
        .runtime
        .discover_snapshot(&configuration_of(&f.installed()), Some(&journal))
        .unwrap();
    assert_eq!(read.accounting, journal);
}

#[test]
fn vault_resume_requires_the_reviewed_creation_and_limit() {
    let f = vault_fixture(3 * TOKEN);
    send(&f.chain, &[f.vault.set_pause(true, 1)], &f.owner);
    let reviewed = f.state();
    let prepare = |now| {
        f.runtime
            .prepare_owner(
                &f.installed(),
                OwnerAction::SetPause { paused: false },
                5_000,
                now,
            )
            .unwrap()
    };
    let hold = |state: &VaultState| {
        let mut bank = f.chain.0.lock().unwrap();
        let mut account = bank.svm.get_account(&f.vault.state()).unwrap();
        account.data = borsh::to_vec(state).unwrap();
        bank.svm.set_account(f.vault.state(), account).unwrap();
    };
    let variants = [
        VaultState {
            created_slot: reviewed.created_slot + 1,
            ..reviewed.clone()
        },
        VaultState {
            params: vault::standard_policy(
                &f.config.rules,
                &BTreeMap::from([(
                    "payment_limit".to_owned(),
                    allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(TOKEN))),
                )]),
            )
            .unwrap()
            .1,
            ..reviewed.clone()
        },
    ];
    for (offset, other) in variants.into_iter().enumerate() {
        let resume = prepare(NOW + offset as u64);
        hold(&other);
        assert_eq!(owner_step(&f, &resume), Status::Failed);
        assert!(f.state().paused);
        hold(&reviewed);
    }
    assert_eq!(owner_step(&f, &prepare(NOW + 2)), Status::Confirmed);
    assert!(!f.state().paused);
}

/// An owner step of a vault runs in passes through the caller's journal as a Native wallet's
/// does: it is the same signed transaction of the owner. The first pass records and sends it,
/// and the next one reads its receipt.
#[test]
fn an_owner_step_of_a_vault_runs_in_passes_through_the_journal() {
    use allowit_core::vendor::runtime::{OwnerStepJournal, OwnerStepState};
    struct Kept(Option<Vec<u8>>);
    impl OwnerStepJournal for Kept {
        fn load(&self) -> Result<Option<Vec<u8>>> {
            Ok(self.0.clone())
        }
        fn save(&mut self, record: &[u8]) -> Result<()> {
            self.0 = Some(record.to_vec());
            Ok(())
        }
    }
    let f = vault_fixture(10 * TOKEN);
    let i = f.installed();
    let pause = f
        .runtime
        .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 10_000, NOW)
        .unwrap();
    let signed = owner_signs(&f, &pause);
    let mut journal = Kept(None);
    let before = f.chain.0.lock().unwrap().submissions;
    let first = f
        .runtime
        .run_owner_step(&mut journal, &signed, Some(&i), NOW)
        .unwrap();
    assert!(matches!(first.state, OwnerStepState::Pending));
    assert_eq!(f.chain.0.lock().unwrap().submissions, before + 1);
    let settled = f
        .runtime
        .run_owner_step(&mut journal, &signed, Some(&i), NOW + 1)
        .unwrap();
    assert!(matches!(settled.state, OwnerStepState::Settled(_)));
    assert_eq!(f.chain.0.lock().unwrap().submissions, before + 1);
    assert!(f.state().paused);
}

const STANDARD_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    Ok(())
}
";

#[test]
fn the_owner_creates_funds_pauses_updates_withdraws_and_closes_a_vault_alone() {
    use allowit_core::vendor::{
        input::asset::Asset,
        plugin::RailPlugin as _,
        profiles::Description,
        runtime::{ParamsUpdate, PolicyInstallation},
    };
    let f = vault_fixture(0);
    // The owner's own token account, with 30 tokens.
    let owner_ata = f.vault.owner_token_account();
    {
        let mut state = f.chain.0.lock().unwrap();
        let account = token_account(&state.svm, &f.vault.mint, &address(&f.owner));
        state.svm.set_account(owner_ata, account).unwrap();
    }
    let mut data = vec![7u8];
    data.extend_from_slice(&(30 * TOKEN).to_le_bytes());
    let mint_to = Instruction::new_with_bytes(
        TOKEN_PROGRAM,
        &data,
        vec![
            AccountMeta::new(f.vault.mint, false),
            AccountMeta::new(owner_ata, false),
            AccountMeta::new_readonly(address(&f.owner), true),
        ],
    );
    send(&f.chain, &[mint_to], &f.owner);

    // The server installs a Standard vault of a new instance from its portable installation.
    let limit = allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(5 * TOKEN)));
    let installation = PolicyInstallation {
        description: Description {
            network: DEVNET.into(),
            wallet: String::new(),
            agent: f.config.agent.clone(),
            policy_id: "policy-2".into(),
            owner: f.config.owner.clone(),
            server: f.config.server.clone(),
            asset: USDC_DEVNET.into(),
            asset_symbol: "USDC".into(),
            source: STANDARD_SOURCE.into(),
            source_hash: String::new(),
            module_digest: String::new(),
            params: BTreeMap::from([("payment_limit".to_string(), limit)]),
        },
        policy_instance: [9; 32],
        tier: Tier::Standard,
        asset: Asset::Token {
            code: "USDC".into(),
            issuer: Some(USDC_DEVNET.into()),
        },
        max_fee_units: 20_000,
    };
    let i = allowit_solana::PLUGIN.install(installation).unwrap();
    let config = WalletConfig::decode(i.native_document()).unwrap();
    assert_eq!(config.rules, ["payment_limit"]);
    let vault = config.vault().unwrap().unwrap();
    assert_eq!(i.description.wallet, vault.state().to_string());
    assert!(f.runtime.wallet_closed(&i, 0).unwrap().is_some());
    assert_eq!(
        f.runtime
            .prepare_code_within(&i, &[], 1, NOW)
            .unwrap()
            .map(|_| ()),
        None
    );

    // An owner without the SOL of the fee and of the two deposits signs no creation.
    owner_sol_agrees(&f.chain, &f.owner, true, &|| {
        f.runtime.prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: vec![],
                units: i128::from(10 * TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
    });
    // Create with a first deposit of 10, in one transaction of the owner.
    let create = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: vec![],
                units: i128::from(10 * TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
        .unwrap();
    // The owner's client signs only the creation that it builds from the draft itself.
    {
        let info = create.0.provider().owner_info(&create.0).unwrap();
        let message = STANDARD
            .decode(String::from_utf8(info.signing_payload).unwrap())
            .unwrap();
        use allowit_solana::vault_client::check_creation;
        check_creation(&config, 10 * TOKEN, &message).unwrap();
        assert!(check_creation(&config, 9 * TOKEN, &message).is_err());
        assert!(check_creation(&config, 0, &message).is_err());
        let mut other = config.clone();
        other.agent = address(&signer(9)).to_string();
        assert!(check_creation(&other, 10 * TOKEN, &message).is_err());
        let mut simple = config.clone();
        simple.tier = Some(Tier::Simple);
        simple.rules.clear();
        assert!(check_creation(&simple, 10 * TOKEN, &message).is_err());
    }
    assert_eq!(owner_step(&f, &create), Status::Confirmed);
    assert!(f.runtime.wallet_closed(&i, 0).unwrap().is_none());
    assert_eq!(f.balance(&vault.token_account()), 10 * TOKEN);
    // Every later step needs the SOL of its fee.
    for action in [
        OwnerAction::SetPause { paused: true },
        OwnerAction::Fund {
            units: i128::from(TOKEN),
        },
        OwnerAction::Recover {
            units: None,
            recipient: None,
        },
    ] {
        owner_sol_agrees(&f.chain, &f.owner, true, &|| {
            f.runtime.prepare_owner(&i, action.clone(), 10_000, NOW)
        });
    }
    // A second creation is refused before it is built.
    assert!(
        f.runtime
            .prepare_owner(
                &i,
                OwnerAction::Create {
                    wasm: vec![],
                    units: 0,
                    fee_asset_units: 0
                },
                10_000,
                NOW
            )
            .is_err()
    );
    let version = |f: &VaultFixture| {
        let state = f.chain.0.lock().unwrap();
        VaultState::decode(&state.svm.get_account(&vault.state()).unwrap().data)
            .unwrap()
            .version
    };

    let fund = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Fund {
                units: i128::from(5 * TOKEN),
            },
            10_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &fund), Status::Confirmed);
    assert_eq!(f.balance(&vault.token_account()), 15 * TOKEN);
    // The deposit asserts the settings that the owner reviewed and moves no version.
    assert_eq!(version(&f), 0);

    let pause = f
        .runtime
        .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 10_000, NOW)
        .unwrap();
    // A deposit that the owner reviewed before the pause asserts the settings without it: sent
    // after the pause, it fails on the ledger and moves nothing.
    let overtaken = f
        .runtime
        .prepare_owner(&i, OwnerAction::Fund { units: 1 }, 10_000, NOW)
        .unwrap();
    assert_eq!(owner_step(&f, &pause), Status::Confirmed);
    assert_eq!(version(&f), 1);
    assert_eq!(owner_step(&f, &overtaken), Status::Failed);
    assert_eq!(f.balance(&vault.token_account()), 15 * TOKEN);
    assert!(
        f.runtime
            .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 10_000, NOW)
            .is_err()
    );
    let resume = f
        .runtime
        .prepare_owner(&i, OwnerAction::SetPause { paused: false }, 10_000, NOW)
        .unwrap();
    assert_eq!(owner_step(&f, &resume), Status::Confirmed);

    // A new payment limit at the next version; the installation follows the confirmed step.
    let update = ParamsUpdate {
        policy_id: "policy-2".into(),
        expected_revision: Some(2),
        changes: BTreeMap::from([(
            "payment_limit".to_string(),
            allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(8 * TOKEN))),
        )]),
    };
    let stale = ParamsUpdate {
        expected_revision: Some(1),
        ..update.clone()
    };
    assert!(
        f.runtime
            .prepare_params_update(&i, &stale, 10_000, NOW)
            .is_err()
    );
    owner_sol_agrees(&f.chain, &f.owner, true, &|| {
        f.runtime.prepare_params_update(&i, &update, 10_000, NOW)
    });
    let step = f
        .runtime
        .prepare_params_update(&i, &update, 10_000, NOW)
        .unwrap();
    // A deposit that the owner reviewed under the earlier limit asserts the settings that hold
    // it: the update lands first, and the deposit fails on the ledger instead of landing under
    // the new limit.
    let under_earlier = f
        .runtime
        .prepare_owner(&i, OwnerAction::Fund { units: 1 }, 10_000, NOW)
        .unwrap();
    assert_eq!(owner_step(&f, &step), Status::Confirmed);
    assert_eq!(version(&f), 3);
    assert_eq!(owner_step(&f, &under_earlier), Status::Failed);
    assert_eq!(f.balance(&vault.token_account()), 15 * TOKEN);
    let configuration = allowit_solana::owner_runtime::OWNER_RUNTIME
        .configuration(DEVNET, i.native_document())
        .unwrap();
    let next = allowit_solana::owner_runtime::OWNER_RUNTIME
        .with_params(&configuration, &update)
        .unwrap();
    let next_config = WalletConfig::decode(next.bytes()).unwrap();
    assert_eq!(next_config.wallet, config.wallet);
    let verify = |config| {
        allowit_solana::owner_client::params::verify_on(
            &f.runtime,
            config,
            &serde_json::Value::Null,
        )
        .unwrap()
    };
    assert!(!verify(&config).matches);
    assert!(verify(&next_config).matches);
    // The ledger now holds the new limit: the old installation no longer matches it.
    assert!(
        f.runtime
            .prepare_owner(&i, OwnerAction::Fund { units: 1 }, 10_000, NOW)
            .is_err()
    );
    let i = Installation {
        config: serde_json::value::RawValue::from_string(
            String::from_utf8(next.bytes().to_vec()).unwrap(),
        )
        .unwrap(),
        ..i
    };

    let withdraw = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Recover {
                units: Some(i128::from(TOKEN)),
                recipient: Some(owner_ata.to_string()),
            },
            10_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &withdraw), Status::Confirmed);
    assert_eq!(f.balance(&owner_ata), 16 * TOKEN);
    // Not to another holder's account: the vault refuses it on chain.
    let elsewhere = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Recover {
                units: Some(i128::from(TOKEN)),
                recipient: Some(f.payee.to_string()),
            },
            10_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &elsewhere), Status::Failed);

    // A deposit that the owner reviewed while the vault was open, sent after the close.
    let late = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Fund {
                units: i128::from(2 * TOKEN),
            },
            10_000,
            NOW,
        )
        .unwrap();
    let late = owner_signs(&f, &late);

    // Close: the balance returns to the owner and the vault leaves the ledger.
    f.chain.0.lock().unwrap().svm.warp_to_slot(600);
    owner_sol_agrees(&f.chain, &f.owner, false, &|| {
        f.runtime.prepare_close(&i, 10_000, NOW)
    });
    let close = f.runtime.prepare_close(&i, 10_000, NOW).unwrap();
    assert_eq!(owner_step(&f, &close), Status::Confirmed);
    assert_eq!(f.balance(&owner_ata), 30 * TOKEN);
    assert!(f.runtime.wallet_closed(&i, 0).unwrap().is_some());

    // The deposit carries the vault's own check of its state, so the ledger refuses it whole.
    // Without that check the transfer would fail here only because the close also removed the
    // token account; with the account opened again by anyone, it would land where no vault
    // controls it. The account is opened again to show that the check alone refuses it.
    {
        let mut state = f.chain.0.lock().unwrap();
        let account = token_account(&state.svm, &vault.mint, &vault.state());
        state
            .svm
            .set_account(vault.token_account(), account)
            .unwrap();
    }
    f.runtime.broadcast_owner(&late, None, NOW).unwrap();
    let receipt = f.runtime.observe_owner(&late).unwrap().unwrap();
    assert_eq!(
        receipt
            .0
            .provider()
            .receipt_info(&receipt.0)
            .unwrap()
            .status,
        Status::Failed
    );
    assert_eq!(f.balance(&owner_ata), 30 * TOKEN);
    assert_eq!(f.balance(&vault.token_account()), 0);
}

#[test]
fn wallet_show_does_not_display_a_superseded_vault_cap() {
    use allowit_core::{PAYMENT_LIMIT, vendor::plugin::RailPlugin as _};

    let f = vault_fixture(10 * TOKEN);
    let profile: serde_json::Value = serde_json::from_slice(&f.bundle()).unwrap();
    let installed = &profile["config"];
    let read = |document| {
        allowit_solana::PLUGIN
            .draft_params(DEVNET, document)
            .unwrap()
    };
    assert_eq!(
        read(installed).params,
        vec![(PAYMENT_LIMIT.into(), serde_json::json!({"Int": "5000000"}))],
    );
    // An owner update may change the cap without re-exporting the agent's profile.
    assert!(read(&profile).params.is_empty());
    let (description, _) = allowit_solana::PLUGIN
        .decode_profile(DEVNET, &f.bundle())
        .unwrap();
    assert!(!description.params.contains_key(PAYMENT_LIMIT));
}

#[test]
fn vault_payment_cannot_fund_a_missing_payee_account() {
    let f = vault_fixture(10 * TOKEN);
    let i = f.installed();
    let agent = address(&f.agent);
    let agent_lamports = 1_000_000_000;
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .airdrop(&agent, agent_lamports)
        .unwrap();
    let (_, signed) = f.signed(&i, 1, TOKEN);
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(f.payee, Account::default())
        .unwrap();

    f.runtime.broadcast(&signed, NOW).unwrap();
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Failed);
    let receipt = f.runtime.observe(&signed).unwrap().unwrap();
    let info = receipt.0.provider().receipt_info(&receipt.0).unwrap();
    assert!(info.debits.is_empty());
    let state = f.chain.0.lock().unwrap();
    assert!(
        state
            .svm
            .get_account(&f.payee)
            .is_none_or(|account| account.lamports == 0)
    );
    assert_eq!(state.svm.get_balance(&agent), Some(agent_lamports));
    drop(state);
    assert_eq!(f.balance(&f.vault.token_account()), 10 * TOKEN);
    assert_eq!(f.state().nonce, 0);
}

#[test]
fn a_signed_vault_payment_fails_on_the_ledger_when_the_payee_no_longer_owns_its_account() {
    let f = vault_fixture(10 * TOKEN);
    let i = f.installed();
    let held = |f: &VaultFixture| f.chain.0.lock().unwrap().svm.get_account(&f.payee).unwrap();
    let failed = |f: &VaultFixture, signed: &Signed| {
        f.runtime.broadcast(signed, NOW).unwrap();
        assert_eq!(f.runtime.status(signed).unwrap(), Status::Failed);
        let receipt = f.runtime.observe(signed).unwrap().unwrap();
        let info = receipt.0.provider().receipt_info(&receipt.0).unwrap();
        assert_eq!(info.status, Status::Failed);
        assert!(info.debits.is_empty(), "a failed payment moved nothing");
    };

    // Both keys signed while the payee owned its account. Then the account gets another
    // owner: SPL Token lets the holder of a token account hand it over. The vault alone
    // would pay it, since this payment is within its rules and names the same account.
    let (_, signed) = f.signed(&i, 1, TOKEN);
    let kept = held(&f);
    let mut moved = kept.clone();
    moved.data[32..64].copy_from_slice(&[9; 32]);
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(f.payee, moved)
        .unwrap();
    failed(&f, &signed);
    assert_eq!(f.balance(&f.payee), 0);
    assert_eq!(f.balance(&f.vault.token_account()), 10 * TOKEN);
    assert_eq!(f.state().nonce, 0, "the vault took no payment");

    // The account is the payee's again and a new payment is signed. Then the account closes:
    // the check would open it again at its funder's cost. The funder is the agent, whose key
    // holds no lamports, so the payment fails and the server pays for no account.
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(f.payee, kept.clone())
        .unwrap();
    let (_, signed) = f.signed(&i, 2, TOKEN);
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(f.payee, Account::default())
        .unwrap();
    failed(&f, &signed);
    assert_eq!(f.balance(&f.vault.token_account()), 10 * TOKEN);
    assert_eq!(f.state().nonce, 0);

    // Unchanged, the same payee is paid.
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(f.payee, kept)
        .unwrap();
    let (_, signed) = f.signed(&i, 3, TOKEN);
    f.runtime.broadcast(&signed, NOW).unwrap();
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), TOKEN);
}

/// A Custom vault calls its check program on every payment. The rail names that program in
/// the payment, and prepares and signs only while the ledger holds the exact code that the
/// installation names; the check program refuses on chain what the server let through.
/// The check program of `programs/check` is built from a policy source as
/// an owner writes it, against the rail's on-chain `allowit` crate: the day's two canonical
/// limits and a cap of its own, read from an owner param through `ok`. The code holds no value
/// of the owner: the owner writes the values to the wallet's check state, and the wallet pays
/// nothing before that.
#[test]
fn a_custom_vault_pays_through_a_check_program_built_from_an_authored_policy() {
    CHECK.set("authored_policy.so");
    VALUES.set(false);
    // The installation's source is the policy that the program was built from: its state keys
    // size the wallet's check state.
    SOURCE.set(include_str!("../../../programs/check/policy/policy.rs"));
    let int = |units: u64| allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(units)));
    let text = |text: &str| {
        allowit_core::policy::PolicyValue(AllowitValue::Str(allowit_core::String::from(text)))
    };
    // The owner's values of the policy: the day's two limits, the policy's own cap, the most
    // payments of a day and a text that the policy does not read. The server's own limit of
    // five a payment stays.
    let values = |day: u64, cap: u64| {
        BTreeMap::from([
            ("payment_limit".to_string(), int(5 * TOKEN)),
            ("daily_spending_limit".to_string(), int(day * TOKEN)),
            ("daily_volume_limit".to_string(), int((day + 1) * TOKEN)),
            ("payment_cap".to_string(), int(cap * TOKEN)),
            ("day_payments".to_string(), int(3)),
            ("note".to_string(), text("a")),
        ])
    };
    let mut f = custom_fixture(40 * TOKEN);
    f.config.params = values(5, 3);
    f.config.validate().unwrap();
    let i = f.installed();
    assert_eq!(f.config.kind(), WalletKind::Custom);
    assert!(f.runtime.resources(&i).unwrap().code_present);
    let pay = |i: &Installation, nonce, units: u64| {
        let (_, signed) = f.signed(i, nonce, units * TOKEN);
        f.runtime.broadcast(&signed, NOW).unwrap();
        f.runtime.status(&signed).unwrap()
    };
    let prepare = |i: &Installation, id: u8| {
        let action = Action::Transfer {
            recipient: f.payee_owner.to_string(),
            units: i128::from(TOKEN),
        };
        let accounting = Accounting::default();
        let request = f.runtime.request(i, [id; 32], action, Some(&accounting))?;
        f.runtime.prepare(
            i,
            &request,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
    };
    // A transaction of `payer` that funds the check state for `stored` bytes and then runs
    // `write`: whether the ledger took it.
    let funded = |write: Instruction, stored: usize, payer: &KeySigner| {
        let deposit = f
            .chain
            .deposit(vault::check_state_len(&f.config.policy_source, stored).unwrap() as u64)
            .unwrap();
        let fund =
            allowit_solana::loader::transfer(&address(payer), &f.vault.check_state(), deposit);
        try_send(&f.chain, &[fund, write], payer)
    };
    let stored_values = || {
        let state = f.chain.0.lock().unwrap();
        state
            .svm
            .get_account(&f.vault.check_state())
            .filter(|account| account.owner == f.vault.check_program())
            .map(|account| {
                vault::check_state_parts(&account.data, &f.vault.state())
                    .unwrap()
                    .values
                    .to_vec()
            })
    };
    // The policy's own state as the check state keeps it: each key with the end of its window.
    let kept = || {
        let state = f.chain.0.lock().unwrap();
        let account = state.svm.get_account(&f.vault.check_state()).unwrap();
        let kept = vault::check_state_parts(&account.data, &f.vault.state())
            .unwrap()
            .kept;
        vault::kept_state(kept).unwrap()
    };
    let amount = |units: u64| AllowitValue::Int(i128::from(units * TOKEN));
    let update = |changes: BTreeMap<String, allowit_core::policy::PolicyValue>| {
        allowit_core::vendor::runtime::ParamsUpdate {
            policy_id: "policy-1".into(),
            expected_revision: None,
            changes,
        }
    };

    // The ledger holds the wallet and its program and no value of the owner: the rail prepares
    // no payment, and the program refuses a check without the values.
    let error = prepare(&i, 1).unwrap_err();
    assert!(
        error.message.contains("has not written"),
        "{}",
        error.message
    );
    assert_eq!(stored_values(), None);

    // Only the wallet's owner writes the values. The server's key is refused, as the vault's
    // owner and under its own name; so are bytes that are not the stored form of values.
    let first = vault::check_values(&f.config.params).unwrap();
    let write = f
        .vault
        .set_check_values(f.state().created_slot, f.state().version, &first);
    let mut by_server = write.clone();
    by_server.accounts[1] = AccountMeta::new(address(&f.server), true);
    assert!(!funded(by_server, first.len(), &f.server));
    let mut unsigned = write.clone();
    unsigned.accounts[1] = AccountMeta::new_readonly(address(&f.owner), false);
    assert!(!funded(unsigned, first.len(), &f.server));
    assert!(!funded(
        f.vault.set_check_values(
            f.state().created_slot,
            f.state().version,
            &[1, 0, 1, b'a', 9]
        ),
        5,
        &f.owner
    ));
    assert_eq!(stored_values(), None);

    // The creation of a Custom wallet goes on while the ledger lacks its values: the wallet is
    // not present yet, no update is prepared, and the creation's next transaction writes the
    // values of the installation, a day of five tokens and a cap of three. It moves no tokens
    // and leaves the vault's version.
    assert!(!f.runtime.resources(&i).unwrap().wallet_present);
    let mut changes = values(5, 3);
    changes.insert("payment_cap".to_string(), int(TOKEN));
    let error = f
        .runtime
        .prepare_params_update(&i, &update(changes), 10_000, NOW)
        .unwrap_err();
    assert!(error.message.contains("not complete"), "{}", error.message);
    let create = || {
        f.runtime.prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: Vec::new(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
    };
    // The bytes of an owner step on the wire, and how many bytes of stored values fit beside
    // the rest of it in one packet.
    let message_of = |step: &OwnerPacket| {
        let info = step.0.provider().owner_info(&step.0).unwrap();
        STANDARD
            .decode(String::from_utf8(info.signing_payload).unwrap())
            .unwrap()
    };
    let room = |step: &OwnerPacket, stored: usize| {
        let message = message_of(step);
        assert_eq!(message[0], 1, "one required signature");
        let wire = 1 + 64 + message.len();
        assert!(wire <= 1_232, "{wire} bytes");
        1_232 - (wire - stored)
    };
    // The write carries the assertion of the creation's first write and the version that it
    // writes at: values of the most bytes that one write takes still fit beside them.
    let second = create().unwrap();
    let left = room(&second, first.len());
    assert!(left >= vault::DIRECT_VALUES, "{left} bytes");
    // The owner's client signs only the write that it builds itself from its own installation
    // and its own endpoint's ledger: the server chooses neither a value nor the deposit.
    {
        use allowit_solana::vault_client::check_custom_values;
        let message = message_of(&second);
        check_custom_values(&f.runtime, &f.config, &message).unwrap();
        let mut other = f.config.clone();
        other.params = values(5, 4);
        let refused = check_custom_values(&f.runtime, &other, &message).unwrap_err();
        assert!(refused.message.contains("differ"), "{}", refused.message);
        // A write that sends the check state more lamports than its deposit is another message.
        // The creation's own write asserts first that the check state has no values yet.
        let mut ixs = vec![
            f.vault.first_values_guard(None),
            allowit_solana::loader::transfer(
                &address(&f.owner),
                &f.vault.check_state(),
                f.chain
                    .deposit(
                        vault::check_state_len(&f.config.policy_source, first.len()).unwrap()
                            as u64,
                    )
                    .unwrap()
                    + 1_000_000,
            ),
        ];
        ixs.push(
            f.vault
                .set_check_values(f.state().created_slot, f.state().version, &first),
        );
        ixs.push(Instruction::new_with_bytes(
            allowit_solana::native::MEMO_PROGRAM,
            format!("allowit:owner:{}", "0".repeat(64)).as_bytes(),
            vec![],
        ));
        let more = Message::new_with_blockhash(&ixs, Some(&address(&f.owner)), &Default::default());
        let refused = check_custom_values(&f.runtime, &f.config, &more.serialize()).unwrap_err();
        assert!(refused.message.contains("differ"), "{}", refused.message);
        // The same message with the deposit alone is the rail's own; without the assertion it
        // is another message.
        ixs[1] = allowit_solana::loader::transfer(
            &address(&f.owner),
            &f.vault.check_state(),
            f.chain
                .deposit(
                    vault::check_state_len(&f.config.policy_source, first.len()).unwrap() as u64,
                )
                .unwrap(),
        );
        let exact =
            Message::new_with_blockhash(&ixs, Some(&address(&f.owner)), &Default::default());
        check_custom_values(&f.runtime, &f.config, &exact.serialize()).unwrap();
        let unguarded =
            Message::new_with_blockhash(&ixs[1..], Some(&address(&f.owner)), &Default::default());
        let refused =
            check_custom_values(&f.runtime, &f.config, &unguarded.serialize()).unwrap_err();
        assert!(refused.message.contains("differ"), "{}", refused.message);
    }
    assert_eq!(owner_step(&f, &second), Status::Confirmed);
    // The ledger holds the values now: no second write of the creation is signed.
    let refused = allowit_solana::vault_client::check_custom_values(
        &f.runtime,
        &f.config,
        &message_of(&second),
    )
    .unwrap_err();
    assert!(refused.message.contains("already"), "{}", refused.message);
    assert_eq!(stored_values(), Some(first.clone()));
    assert_eq!(f.state().version, 0);
    assert_eq!(f.balance(&f.vault.token_account()), 40 * TOKEN);
    assert!(f.runtime.resources(&i).unwrap().wallet_present);
    // The wallet is created: no creation follows.
    let error = create().unwrap_err();
    assert!(
        error.message.contains("exists already"),
        "{}",
        error.message
    );
    // Four tokens are within the server's five a payment and over the policy's own cap of
    // three: the policy's typed read of the owner's param runs on the ledger and refuses.
    assert_eq!(pay(&i, 3, 4), Status::Failed);
    assert_eq!(f.balance(&f.payee), 0);
    // Three pass the cap and the day's five.
    assert_eq!(pay(&i, 4, 3), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 3 * TOKEN);
    // Three more would be six a day: the canonical rule refuses.
    assert_eq!(pay(&i, 5, 3), Status::Failed);
    // Two more are within the day.
    assert_eq!(pay(&i, 6, 2), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 5 * TOKEN);
    // The wallet keeps the policy's own state: the day's count of the two payments that ran,
    // in a window of one day from the first of them, and the largest payment, which lasts. A
    // payment that the ledger refused left nothing. The server reads the same values.
    let window = NOW + 86_399;
    assert_eq!(
        kept(),
        BTreeMap::from([
            ("day_count".to_string(), (window, AllowitValue::Int(2))),
            ("largest".to_string(), (0, amount(3))),
        ])
    );
    let seen = f
        .runtime
        .snapshot(&i, Some(&Accounting::default()))
        .unwrap()
        .state;
    assert_eq!(seen["day_count"].0, AllowitValue::Int(2));
    assert_eq!(seen["largest"].0, amount(3));

    // The owner writes other values, of another size: a day of twenty tokens, a cap of one and
    // a longer text. The installation that names the earlier values prepares no payment then.
    let mut changes = values(20, 1);
    changes.insert("note".to_string(), text("a longer text"));
    let step = f
        .runtime
        .prepare_params_update(&i, &update(changes.clone()), 10_000, NOW)
        .unwrap();
    assert!(room(&step, vault::check_values(&changes).unwrap().len()) >= vault::DIRECT_VALUES);
    // The owner's client signs only the update that it builds itself: to exactly the values
    // that the owner approved, of the same installation.
    {
        use allowit_solana::vault_client::check_custom_update;
        let message = message_of(&step);
        let mut approved = f.config.clone();
        approved.params = changes.clone();
        check_custom_update(&f.runtime, &f.config, &approved, &message).unwrap();
        let mut other = approved.clone();
        other
            .params
            .insert("payment_cap".to_string(), int(9 * TOKEN));
        assert!(check_custom_update(&f.runtime, &f.config, &other, &message).is_err());
        let mut moved = approved.clone();
        moved.agent = f.config.server.clone();
        let refused = check_custom_update(&f.runtime, &f.config, &moved, &message).unwrap_err();
        assert!(refused.message.contains("more of the installation"));
    }
    assert_eq!(owner_step(&f, &step), Status::Confirmed);
    assert_eq!(f.state().version, 1);
    assert_eq!(
        stored_values(),
        Some(vault::check_values(&changes).unwrap())
    );
    // The installation that did not see this update names the earlier values: an update of
    // another param from it would write them back, a cap of three over the cap of one. The
    // rail prepares none.
    let stale = f
        .runtime
        .prepare_params_update(
            &i,
            &update(BTreeMap::from([("note".to_string(), text("x"))])),
            10_000,
            NOW,
        )
        .unwrap_err();
    assert!(
        stale.message.contains("another update changed them"),
        "{}",
        stale.message
    );
    // The creation's write, signed again and landing after the update, names the version of
    // the creation: the check program refuses it, and the update's values stay. A second
    // write at the update's version is refused as well.
    for late in [
        f.vault.set_check_values(f.state().created_slot, 0, &first),
        f.vault.set_check_values(f.state().created_slot, 1, &first),
    ] {
        let deposit =
            allowit_solana::loader::transfer(&address(&f.owner), &f.vault.check_state(), 1);
        assert!(!try_send(&f.chain, &[deposit, late], &f.owner));
    }
    assert_eq!(
        stored_values(),
        Some(vault::check_values(&changes).unwrap())
    );
    let error = prepare(&i, 7).unwrap_err();
    assert!(
        error.message.contains("not the values"),
        "{}",
        error.message
    );
    let mut next = f.config.clone();
    next.params = changes;
    let i = Installation {
        config: serde_json::value::RawValue::from_string(serde_json::to_string(&next).unwrap())
            .unwrap(),
        ..i
    };
    // The update moved the values and kept the policy's state.
    assert_eq!(kept()["day_count"], (window, AllowitValue::Int(2)));
    assert_eq!(pay(&i, 8, 2), Status::Failed);
    assert_eq!(pay(&i, 9, 1), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 6 * TOKEN);
    assert_eq!(f.balance(&f.vault.token_account()), 34 * TOKEN);
    // That was the third payment of the day, and the owner allows three: the policy's own
    // count refuses a fourth, which changes nothing.
    assert_eq!(kept()["day_count"], (window, AllowitValue::Int(3)));
    assert_eq!(pay(&i, 10, 1), Status::Failed);
    assert_eq!(kept()["day_count"], (window, AllowitValue::Int(3)));
    assert_eq!(f.balance(&f.payee), 6 * TOKEN);
    // A count whose window has ended reads as absent, on the ledger and to the server: the next
    // payment passes and opens a window from its own time. The lasting value stays.
    {
        let mut state = f.chain.0.lock().unwrap();
        let mut account = state.svm.get_account(&f.vault.check_state()).unwrap();
        let ended = (NOW - 1).to_le_bytes();
        let at = account
            .data
            .windows(8)
            .position(|bytes| bytes == window.to_le_bytes())
            .unwrap();
        account.data[at..at + 8].copy_from_slice(&ended);
        state
            .svm
            .set_account(f.vault.check_state(), account)
            .unwrap();
    }
    assert_eq!(kept()["day_count"], (NOW - 1, AllowitValue::Int(3)));
    let seen = f
        .runtime
        .snapshot(&i, Some(&Accounting::default()))
        .unwrap()
        .state;
    assert!(!seen.contains_key("day_count") && seen["largest"].0 == amount(3));
    assert_eq!(pay(&i, 11, 1), Status::Confirmed);
    assert_eq!(
        kept(),
        BTreeMap::from([
            ("day_count".to_string(), (window, AllowitValue::Int(1))),
            ("largest".to_string(), (0, amount(3))),
        ])
    );
    assert_eq!(f.balance(&f.payee), 7 * TOKEN);
}

#[test]
fn a_wallet_with_an_authored_check_state_in_layout_three_still_pays() {
    let f = custom_fixture(10 * TOKEN);
    let i = f.installed();
    let at = f.vault.check_state();
    let mut stored = account_on_the_ledger(&f, &at).unwrap();
    assert_eq!(stored.data[0], vault::CHECK_STATE_LAYOUT);
    stored.data[0] = vault::EARLIER_CHECK_STATE_LAYOUT;
    stored.data.drain(41..45);
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(at, stored)
        .unwrap();

    // The fixture's immutable check program runs its policy on chain. The test supplies
    // the account bytes that an earlier authored program would have written.
    assert!(f.runtime.resources(&i).unwrap().wallet_present);
    let (_, signed) = f.signed(&i, 1, TOKEN);
    f.runtime.broadcast(&signed, NOW).unwrap();
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), TOKEN);
    let update = allowit_core::vendor::runtime::ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: None,
        changes: BTreeMap::from([(
            "payment_limit".into(),
            allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(4 * TOKEN))),
        )]),
    };
    let error = f
        .runtime
        .prepare_params_update(&i, &update, 10_000, NOW)
        .unwrap_err();
    assert!(error.message.contains("earlier values layout"), "{error}");
}

/// The rail sizes a check state as the check program allocates it, and reads the kept state as
/// the program writes it: the bounds and the room are the on-chain binding's own.
#[test]
fn the_rail_sizes_and_reads_a_check_state_as_the_check_program_does() {
    use allowit_onchain::values;
    assert_eq!(vault::MAX_STATE_VALUE, values::MAX_STATE_VALUE);
    assert_eq!(vault::MAX_KEPT_KEYS, values::MAX_KEPT_KEYS);
    let source = include_str!("../../../programs/check/policy/policy.rs");
    let keys = vault::kept_keys(source).unwrap();
    let names = || keys.iter().map(|(key, _)| key.as_str());
    assert_eq!(vault::kept_room(names()), values::kept_room(names()));
    // The head, the values, the kept state's length and its room.
    assert_eq!(
        vault::check_state_len(source, 100).unwrap(),
        vault::CHECK_STATE_HEAD + 100 + 2 + values::kept_room(names())
    );
    // What the program encodes, the rail reads; what the program would not read, neither.
    let kept: values::Kept = vec![
        (
            "day_count".into(),
            NOW + 86_399,
            allowit_onchain::AllowitValue::Int(2),
        ),
        ("largest".into(), 0, allowit_onchain::AllowitValue::Int(3)),
    ];
    let stored = values::encode_kept(&kept).unwrap();
    assert_eq!(
        vault::kept_state(&stored).unwrap(),
        BTreeMap::from([
            (
                "day_count".to_string(),
                (NOW + 86_399, AllowitValue::Int(2))
            ),
            ("largest".to_string(), (0, AllowitValue::Int(3))),
        ])
    );
    let entry = |key: &str, value: &[u8]| {
        let mut bytes = vec![1, 0, key.len() as u8];
        bytes.extend_from_slice(key.as_bytes());
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(value);
        bytes
    };
    let mut long = vec![2, 80, 0];
    long.extend_from_slice(&[b'x'; 80]);
    for bytes in [
        entry("no key", &[1, 1]),
        entry("k", &long),
        entry("k", &[1, 2]),
    ] {
        assert!(vault::kept_state(&bytes).is_none());
        assert!(values::decode_kept(&bytes).is_none());
    }
    assert!(vault::kept_state(&entry("k", &[1, 1])).is_some());
}

/// The stored form of a Custom wallet's values is the one that the rail's on-chain binding
/// reads: Core checks the values first, and an address is stored only as the ledger writes it.
#[test]
fn the_stored_values_of_a_custom_wallet_are_checked_before_an_owner_signs() {
    let value = |value: AllowitValue| allowit_core::policy::PolicyValue(value);
    let stored = |key: &str, v: AllowitValue| {
        vault::check_values(&BTreeMap::from([(key.to_string(), value(v))]))
    };
    assert_eq!(vault::check_values(&BTreeMap::new()).unwrap(), [0, 0]);
    let cap = stored("cap", AllowitValue::Int(5)).unwrap();
    assert_eq!(&cap[..7], [1, 0, 3, b'c', b'a', b'p', 0]);
    assert_eq!(cap.len(), 2 + 1 + 3 + 1 + 16);
    let address = |text: &str| AllowitValue::Addr(allowit_core::Address::new(text));
    let list = |items: Vec<AllowitValue>| AllowitValue::List(items.into_iter().collect());
    let payee = stored("payees", list(vec![address(USDC_DEVNET)])).unwrap();
    assert_eq!(payee[9..12], [4, 1, 0]);
    assert_eq!(payee[12..14], [3, USDC_DEVNET.len() as u8]);
    assert_eq!(&payee[14..], USDC_DEVNET.as_bytes());
    // A text that is no Solana address: the mint's text with one more character, with a
    // character that base58 does not have, and the empty text. And a key that no map of Core
    // holds.
    let longer = format!("{USDC_DEVNET}1");
    let outside = format!("0{}", &USDC_DEVNET[1..]);
    for text in [longer.as_str(), outside.as_str(), ""] {
        assert!(
            stored("payees", list(vec![address(text)])).is_err(),
            "{text:?}"
        );
    }
    assert!(stored("no key", AllowitValue::Int(1)).is_err());
}

#[test]
fn a_custom_vault_pays_through_its_check_program_which_refuses_on_chain() {
    let f = custom_fixture(20 * TOKEN);
    let i = f.installed();
    assert_eq!(f.config.kind(), WalletKind::Custom);
    let check = f.vault.check_program();
    assert_eq!(f.state().check_program, check.to_bytes());
    assert!(f.runtime.resources(&i).unwrap().code_present);

    // Three tokens of the day's five: the check program lets the payment through.
    let (prepared, first) = f.signed(&i, 1, 3 * TOKEN);
    let metadata = prepared
        .0
        .provider()
        .prepared_metadata(&prepared.0)
        .unwrap();
    assert_eq!(metadata.debit.recipient, f.payee_owner.to_string());
    f.runtime.broadcast(&first, NOW).unwrap();
    assert_eq!(f.runtime.status(&first).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 3 * TOKEN);
    assert_eq!(f.balance(&f.vault.token_account()), 17 * TOKEN);

    // Three more would be six: the server did not stop it here, the check program does.
    let (_, over) = f.signed(&i, 2, 3 * TOKEN);
    f.runtime.broadcast(&over, NOW).unwrap();
    assert_eq!(f.runtime.status(&over).unwrap(), Status::Failed);
    assert_eq!(f.balance(&f.payee), 3 * TOKEN);
    assert_eq!(f.balance(&f.vault.token_account()), 17 * TOKEN);
    // Two more are within the day's five.
    let (_, within) = f.signed(&i, 3, 2 * TOKEN);
    f.runtime.broadcast(&within, NOW).unwrap();
    assert_eq!(f.runtime.status(&within).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 5 * TOKEN);

    // The ledger no longer holds the code that the installation names: nothing is prepared, a
    // payment prepared before is not signed, and the wallet's code is reported absent.
    let (pending, _) = f.signed(&i, 4, TOKEN);
    let accounting = Accounting::default();
    let prepare = || {
        f.runtime
            .request(
                &i,
                [5; 32],
                Action::Transfer {
                    recipient: f.payee_owner.to_string(),
                    units: i128::from(TOKEN),
                },
                Some(&accounting),
            )
            .and_then(|request| {
                f.runtime.prepare(
                    &i,
                    &request,
                    &Terms::default(),
                    Some(&accounting),
                    f.validity(),
                )
            })
    };
    prepare().unwrap();
    let held = f.chain.0.lock().unwrap().programs[&check].unwrap();
    let set = |program: Option<Program>| {
        let mut state = f.chain.0.lock().unwrap();
        state.programs.insert(check, program);
    };
    for (changed, what) in [
        (
            Some(Program {
                digest: [9; 32],
                ..held
            }),
            "not the code that the installation names",
        ),
        (
            Some(Program {
                immutable: false,
                ..held
            }),
            "can still be changed",
        ),
        (None, "not deployed"),
    ] {
        set(changed);
        let error = prepare().unwrap_err();
        assert!(error.message.contains(what), "{}", error.message);
        assert!(f.runtime.revalidate(&i, &pending, NOW).is_err(), "{what}");
        assert!(
            f.runtime.sign(&i, &pending, &f.agent, NOW).is_err(),
            "{what}"
        );
    }
    assert!(!f.runtime.resources(&i).unwrap().code_present);
    set(Some(held));
    f.runtime.revalidate(&i, &pending, NOW).unwrap();

    // The owner's steps never call the check program: a pause and a close run without it.
    set(None);
    let pause = f
        .runtime
        .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 5_000, NOW)
        .unwrap();
    assert_eq!(owner_step(&f, &pause), Status::Confirmed);
    assert!(f.state().paused);
    // The values of a Custom wallet are in its check state, which its check program writes: no
    // update is prepared while the ledger does not hold that program.
    let update = allowit_core::vendor::runtime::ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: None,
        changes: BTreeMap::from([(
            "payment_limit".to_string(),
            allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(4 * TOKEN))),
        )]),
    };
    let error = f
        .runtime
        .prepare_params_update(&i, &update, 5_000, NOW)
        .unwrap_err();
    assert!(error.message.contains("not deployed"), "{}", error.message);
    // The close moves the balance to the owner's token account, which exists here.
    let owner_ata = f.vault.owner_token_account();
    {
        let mut state = f.chain.0.lock().unwrap();
        let account = token_account(&state.svm, &f.vault.mint, &address(&f.owner));
        state.svm.set_account(owner_ata, account).unwrap();
        // The vault refuses a close in the slot of its creation: the ledger moves on.
        let mut clock = state.svm.get_sysvar::<solana_clock::Clock>();
        clock.slot += 1;
        state.svm.set_sysvar(&clock);
    }
    let close = f.runtime.prepare_close(&i, 5_000, NOW).unwrap();
    assert_eq!(owner_step(&f, &close), Status::Confirmed);
    assert!(f.runtime.wallet_closed(&i, 0).unwrap().is_some());
    assert_eq!(f.balance(&owner_ata), 15 * TOKEN);
}

/// The server installs a Custom wallet before anything of it is on the ledger: the installation
/// names the vault, and with the code hash of the owner's build its check program.
fn installed_before_creation(f: &VaultFixture) -> Installation {
    use allowit_core::vendor::plugin::RailPlugin as _;
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    allowit_solana::PLUGIN
        .install(allowit_core::vendor::runtime::PolicyInstallation {
            description: allowit_core::vendor::profiles::Description {
                network: DEVNET.into(),
                wallet: String::new(),
                agent: f.config.agent.clone(),
                policy_id: "policy-1".into(),
                owner: f.config.owner.clone(),
                server: f.config.server.clone(),
                asset: USDC_DEVNET.into(),
                asset_symbol: "USDC".into(),
                source: f.config.policy_source.clone(),
                source_hash: String::new(),
                module_digest: hex(&f.config.module_digest),
                params: f.config.params.clone(),
            },
            policy_instance: f.config.policy_instance,
            tier: Tier::Custom,
            asset: allowit_core::vendor::input::asset::Asset::Token {
                code: "USDC".into(),
                issuer: Some(USDC_DEVNET.into()),
            },
            max_fee_units: 20_000,
        })
        .unwrap()
}

/// The owner's one creation transaction of a Custom wallet: it makes the program account at
/// the address of the owner and the instance, deploys the code from the buffer that the server
/// wrote and handed over, removes the upgrade authority, and creates the vault that pins the
/// program. The loader itself runs it here. Only the owner signs.
#[test]
fn the_owner_deploys_the_check_program_and_creates_the_custom_vault_in_one_transaction() {
    let f = fixture_of(Tier::Custom, 0, false);
    let i = installed_before_creation(&f);
    assert_eq!(WalletConfig::decode(i.native_document()).unwrap(), f.config);
    let (program, buffer_at) = (
        f.vault.check_program(),
        f.vault.check_buffer(&address(&f.server)),
    );
    let code = std::fs::read(deployed("daily_limits.so")).unwrap();
    let create = || {
        f.runtime.prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: code.clone(),
                units: 0,
                fee_asset_units: 0,
            },
            5_000,
            NOW,
        )
    };
    // The buffer as the server leaves it: the loader's buffer state, its authority, the code.
    let set_buffer = |authority: Option<Address>, code: &[u8]| {
        let mut data = vec![1, 0, 0, 0, u8::from(authority.is_some())];
        data.extend(authority.unwrap_or_default().to_bytes());
        data.extend_from_slice(code);
        let mut state = f.chain.0.lock().unwrap();
        let lamports = state.svm.minimum_balance_for_rent_exemption(data.len());
        state
            .svm
            .set_account(
                buffer_at,
                Account {
                    lamports,
                    data,
                    owner: vault::UPGRADEABLE_LOADER,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    };
    let refused = |what: &str| {
        let error = create().unwrap_err();
        assert!(error.message.contains(what), "{}", error.message);
    };
    // No buffer yet; a buffer that the server still holds, which could change before the owner
    // deploys it; and a buffer of other code than the installation names.
    refused("has not written");
    set_buffer(Some(address(&f.server)), &code);
    refused("not handed to the owner");
    set_buffer(None, &code);
    refused("not handed to the owner");
    let mut other = code.clone();
    *other.last_mut().unwrap() ^= 1;
    set_buffer(Some(address(&f.owner)), &other);
    refused("does not hold the code");
    // Lamports that someone sent to the program's address, or to the address of its code,
    // would make the creation fail on the ledger: it is not prepared.
    set_buffer(Some(address(&f.owner)), &code);
    for at in [program, allowit_solana::loader::program_data(&program)] {
        let funded = Account {
            lamports: 1_000_000,
            data: vec![],
            owner: Address::default(),
            executable: false,
            rent_epoch: 0,
        };
        f.chain
            .0
            .lock()
            .unwrap()
            .svm
            .set_account(at, funded)
            .unwrap();
        refused("holds another account already");
        let gone = Account {
            lamports: 0,
            data: vec![],
            owner: Address::default(),
            executable: false,
            rent_epoch: 0,
        };
        f.chain.0.lock().unwrap().svm.set_account(at, gone).unwrap();
    }

    set_buffer(Some(address(&f.owner)), &code);
    // The owner pays the deposit of the code too. The buffer's deposit goes back to the server.
    owner_sol_agrees(&f.chain, &f.owner, false, &create);
    {
        let owner = address(&f.owner);
        let hold = |account: Account| {
            let mut state = f.chain.0.lock().unwrap();
            state.svm.set_account(owner, account).unwrap();
        };
        let before = f.chain.0.lock().unwrap().svm.get_account(&owner).unwrap();
        let deposits = [
            allowit_solana::loader::PROGRAM_LEN,
            (allowit_solana::loader::PROGRAM_DATA_HEAD + code.len()) as u64,
            TOKEN_ACCOUNT_LEN,
        ]
        .map(|len| f.chain.deposit(len).unwrap());
        hold(Account {
            lamports: deposits.iter().sum::<u64>(),
            ..before.clone()
        });
        let low = create().unwrap_err();
        assert_eq!(low.api_code.as_deref(), Some("owner_balance_low"));
        assert!(
            low.message.contains(" SOL for account deposits, "),
            "{}",
            low.message
        );
        hold(before);
    }
    let step = create().unwrap();
    // One transaction that only the owner signs, within the size of a packet.
    let info = step.0.provider().owner_info(&step.0).unwrap();
    let message = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    assert_eq!(message[0], 1, "one required signature");
    assert!(1 + 64 + message.len() <= 1_232, "{} bytes", message.len());
    assert!(f.chain.program(&program).unwrap().is_none());
    assert_eq!(owner_step(&f, &step), Status::Confirmed);

    // The ledger holds the program at the derived address, immutable, with the code of the
    // installation, and the vault that pins it. The buffer is spent.
    let digest: [u8; 32] = Sha256::digest(&code).into();
    assert_eq!(
        f.chain.program(&program).unwrap(),
        Some(Program {
            immutable: true,
            digest
        })
    );
    assert_eq!(digest, f.config.module_digest);
    let state = f.state();
    assert_eq!(state.kind, vault::CUSTOM);
    assert_eq!(state.check_program, program.to_bytes());
    assert!(f.chain.buffer(&buffer_at).unwrap().is_none());
    // The creation is not complete: the ledger lacks the owner's values, so the wallet is not
    // present yet, and the creation goes on with a transaction of the owner that writes them.
    // This fixture's check program keeps its values in its code and takes no such write, so
    // the test puts the values there.
    assert!(!f.runtime.resources(&i).unwrap().wallet_present);
    let second = create().unwrap();
    let info = second.0.provider().owner_info(&second.0).unwrap();
    let message = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    assert_eq!(message[0], 1, "one required signature");
    hold_values(&f.chain, &f.vault, &f.config);
    assert!(f.runtime.resources(&i).unwrap().wallet_present);
    // The wallet exists: a second creation is refused, and so is one for a wallet whose
    // program the ledger holds with other code.
    refused("exists already");

    // A payment runs through the program that this transaction deployed, once the ledger has
    // moved to a later slot: a program is not callable in the slot of its deployment.
    {
        let mut state = f.chain.0.lock().unwrap();
        let slot = state.svm.get_sysvar::<solana_clock::Clock>().slot;
        state.svm.warp_to_slot(slot + 2);
        let mut clock = state.svm.get_sysvar::<solana_clock::Clock>();
        clock.unix_timestamp = NOW as i64;
        state.svm.set_sysvar(&clock);
    }
    mint_to_vault(&f.chain, &f.vault, &f.owner, 10 * TOKEN);
    let (_, paid) = f.signed(&i, 1, 3 * TOKEN);
    f.runtime.broadcast(&paid, NOW).unwrap();
    assert_eq!(f.runtime.status(&paid).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 3 * TOKEN);
    let (_, over) = f.signed(&i, 2, 3 * TOKEN);
    f.runtime.broadcast(&over, NOW).unwrap();
    assert_eq!(f.runtime.status(&over).unwrap(), Status::Failed);
}

/// The server's side of a Custom wallet's deployment, through the loader itself: the server
/// creates the buffer, writes the code in pieces of one packet each and hands the buffer to the
/// owner. A run that stopped goes on from what the ledger holds. The owner's creation returns
/// the buffer's deposit to the server, so the owner pays the program's deposit.
#[test]
fn the_server_writes_the_buffer_in_pieces_and_the_creation_returns_its_deposit() {
    use allowit_solana::loader::{self, WRITE_LEN};
    let f = fixture_of(Tier::Custom, 0, false);
    let i = installed_before_creation(&f);
    let code = std::fs::read(deployed("daily_limits.so")).unwrap();
    let (server, owner) = (address(&f.server), address(&f.owner));
    let buffer_at = f.vault.check_buffer(&server);
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .airdrop(&server, 2_000_000_000)
        .unwrap();
    let lamports = |at: &Address| {
        let state = f.chain.0.lock().unwrap();
        state
            .svm
            .get_account(at)
            .map_or(0, |account| account.lamports)
    };
    let plan = || f.runtime.check_buffer_upload(&f.config, &code).unwrap();

    // Only the code that the installation names is written.
    let mut other = code.clone();
    *other.last_mut().unwrap() ^= 1;
    let error = f
        .runtime
        .check_buffer_upload(&f.config, &other)
        .unwrap_err();
    assert!(
        error.message.contains("not the check program"),
        "{}",
        error.message
    );

    // Each answer is transactions of one packet that only the server signs.
    let packets = |steps: &[Vec<Instruction>]| {
        for ixs in steps {
            let message = Message::new_with_blockhash(ixs, Some(&server), &Default::default());
            assert_eq!(message.header.num_required_signatures, 1);
            assert!(1 + 64 + message.serialize().len() <= 1_232);
        }
    };
    // Nothing on the ledger: the creation of the buffer alone.
    let creation = plan();
    assert_eq!(creation.len(), 1);
    packets(&creation);
    send(&f.chain, &creation[0], &f.server);
    // Then one write a piece, and no hand-over beside a write. A write fills a packet.
    let writes = plan();
    let pieces = code.len().div_ceil(WRITE_LEN);
    assert_eq!(writes.len(), pieces);
    packets(&writes);
    let full = Message::new_with_blockhash(&writes[0], Some(&server), &Default::default());
    assert_eq!(
        1 + 64 + full.serialize().len(),
        1_232,
        "a write fills a packet"
    );

    // The run stops after half of the writes. The owner's creation is not prepared from a
    // buffer that the server still holds.
    let half = pieces / 2;
    for ixs in &writes[..half] {
        send(&f.chain, ixs, &f.server);
    }
    let create = || {
        f.runtime.prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: code.clone(),
                units: 0,
                fee_asset_units: 0,
            },
            5_000,
            NOW,
        )
    };
    let error = create().unwrap_err();
    assert!(
        error.message.contains("not handed to the owner"),
        "{}",
        error.message
    );
    // The next run sends only what the ledger does not hold yet.
    let rest = plan();
    assert_eq!(rest[..], writes[half..]);
    for ixs in &rest {
        send(&f.chain, ixs, &f.server);
    }
    // Every piece is written: the hand-over, alone. Then nothing.
    let last = plan();
    assert_eq!(
        last,
        vec![vec![loader::hand_over(&buffer_at, &server, &owner)]]
    );
    packets(&last);
    send(&f.chain, &last[0], &f.server);
    assert!(
        plan().is_empty(),
        "the owner holds the buffer with the code"
    );
    let buffer = f.chain.buffer(&buffer_at).unwrap().unwrap();
    assert_eq!(buffer.authority, Some(owner));
    assert_eq!(buffer.digest, f.config.module_digest);
    // The server cannot write the owner's buffer: other code there is refused, not written.
    let error = loader::upload(
        &server,
        &owner,
        &buffer_at,
        &f.vault.check_buffer_seed(),
        0,
        &other,
        loader::BufferAt::Loader(&f.chain.loader_account(&buffer_at).unwrap().unwrap().data),
    )
    .unwrap_err();
    assert!(error.contains("other code"), "{error}");

    // The owner's one transaction deploys from the buffer and returns its deposit to the
    // server: the server holds what it held before the upload, less the fees of its writes.
    // With a first deposit of tokens the creation is still one packet.
    let funded = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: code.clone(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            5_000,
            NOW,
        )
        .unwrap();
    let info = funded.0.provider().owner_info(&funded.0).unwrap();
    let message = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    assert!(1 + 64 + message.len() <= 1_232, "{} bytes", message.len());
    let deposit = lamports(&buffer_at);
    assert_eq!(
        deposit,
        f.chain
            .deposit((loader::BUFFER_HEAD + code.len()) as u64)
            .unwrap()
    );
    let before = lamports(&server);
    let step = create().unwrap();
    let info = step.0.provider().owner_info(&step.0).unwrap();
    let message = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    assert_eq!(message[0], 1, "one required signature");
    assert!(1 + 64 + message.len() <= 1_232, "{} bytes", message.len());
    // The owner's client signs only the creation that it builds itself, with the deployment as
    // its own endpoint's ledger gives it: the server chooses neither the code nor an amount.
    {
        use allowit_solana::vault_client::{check_creation, check_custom_creation};
        check_custom_creation(&f.runtime, &f.config, 0, &message).unwrap();
        assert!(check_custom_creation(&f.runtime, &f.config, TOKEN, &message).is_err());
        // The creation without the deployment is another message.
        assert!(check_creation(&f.config, 0, &message).is_err());
        // The server asks the owner to return one lamport more than the buffer holds.
        let more = Message::new_with_blockhash(
            &{
                let mut ixs = f.runtime.check_program_deployment(&f.config).unwrap();
                let last = ixs.len() - 1;
                ixs[last] = loader::transfer(&owner, &server, deposit + 1);
                ixs.push(
                    f.vault
                        .initialize(
                            f.config.kind(),
                            &address(&f.agent),
                            &server,
                            &f.config.stored_policy().unwrap(),
                        )
                        .unwrap(),
                );
                ixs.push(Instruction::new_with_bytes(
                    allowit_solana::native::MEMO_PROGRAM,
                    format!("allowit:owner:{}", "0".repeat(64)).as_bytes(),
                    vec![],
                ));
                ixs
            },
            Some(&owner),
            &Default::default(),
        );
        let refused = check_custom_creation(&f.runtime, &f.config, 0, &more.serialize());
        assert!(
            refused
                .unwrap_err()
                .message
                .contains("its instructions differ")
        );
        // The buffer's address is the same on every network, and there the server could give
        // the buffer more lamports for the owner to return here. An installation of another
        // network than the runtime's, and an endpoint of another network, are refused before
        // anything is read or compared.
        let mut elsewhere = f.config.clone();
        elsewhere.network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp".into();
        for refused in [
            check_custom_creation(&f.runtime, &elsewhere, 0, &message).map(|_| ()),
            f.runtime.check_program_deployment(&elsewhere).map(|_| ()),
            f.runtime.check_buffer_upload(&elsewhere, &code).map(|_| ()),
        ] {
            assert!(refused.unwrap_err().message.contains("another network"));
        }
        f.chain.0.lock().unwrap().genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
        let refused = check_custom_creation(&f.runtime, &f.config, 0, &message).unwrap_err();
        assert!(refused.config && refused.message.contains("serves another network"));
        f.chain.0.lock().unwrap().genesis = DEVNET_GENESIS.into();
        check_custom_creation(&f.runtime, &f.config, 0, &message).unwrap();
        // A Standard wallet deploys no check program.
        let standard = vault_fixture(0);
        assert!(check_custom_creation(&standard.runtime, &standard.config, 0, &message).is_err());
    }
    assert_eq!(owner_step(&f, &step), Status::Confirmed);
    assert_eq!(lamports(&server), before + deposit);
    assert_eq!(lamports(&buffer_at), 0);
    assert_eq!(
        f.chain.program(&f.vault.check_program()).unwrap(),
        Some(Program {
            immutable: true,
            digest: f.config.module_digest
        })
    );
    assert!(
        plan().is_empty(),
        "the program is deployed: nothing to write"
    );
}

/// Anyone can send lamports to the buffer's address before the server creates the buffer, since
/// the address is derived. The server takes such an account over: it adds what is missing of the
/// deposit and makes the account its buffer.
#[test]
fn the_server_takes_over_a_buffer_address_that_holds_lamports() {
    use allowit_solana::loader::{self, WRITE_LEN};
    let f = fixture_of(Tier::Custom, 0, false);
    let code = std::fs::read(deployed("daily_limits.so")).unwrap();
    let server = address(&f.server);
    let buffer_at = f.vault.check_buffer(&server);
    let deposit = f
        .chain
        .deposit((loader::BUFFER_HEAD + code.len()) as u64)
        .unwrap();
    let sent = Account {
        lamports: 1_000_000,
        data: vec![],
        owner: Address::default(),
        executable: false,
        rent_epoch: 0,
    };
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(buffer_at, sent)
        .unwrap();
    let plan = || f.runtime.check_buffer_upload(&f.config, &code).unwrap();
    let take = plan();
    assert_eq!(take.len(), 1);
    assert_eq!(
        take[0][0],
        loader::transfer(&server, &buffer_at, deposit - 1_000_000)
    );
    send(&f.chain, &take[0], &f.server);
    // The account is the server's buffer with the whole deposit and room for the code.
    let held = f.chain.loader_account(&buffer_at).unwrap().unwrap();
    assert_eq!(held.lamports, deposit);
    let buffer = loader::buffer(&held.data).unwrap();
    assert_eq!(buffer.authority, Some(server));
    assert_eq!(buffer.code_len, code.len() as u64);
    assert_eq!(plan().len(), code.len().div_ceil(WRITE_LEN));

    // An account at the address that is not only lamports cannot be taken over.
    let other = fixture_of(Tier::Custom, 0, false);
    let taken = Account {
        lamports: 1_000_000,
        data: vec![0; 8],
        owner: TOKEN_PROGRAM,
        executable: false,
        rent_epoch: 0,
    };
    other
        .chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(buffer_at, taken)
        .unwrap();
    let error = other
        .runtime
        .check_buffer_upload(&other.config, &code)
        .unwrap_err();
    assert!(
        error.message.contains("holds another account"),
        "{}",
        error.message
    );
}

/// The server's sending accounts of a test: one key, which signs whole messages.
struct OneKey(KeySigner);
impl allowit_core::vendor::runtime::SendingAccounts for OneKey {
    fn account(&self) -> Result<String> {
        Ok(self.0.identity().into())
    }
    fn sign(&self, _: &str, _: &[u8; 32]) -> Result<Vec<u8>> {
        Err(Error::unsupported("This rail signs whole messages"))
    }
    fn sign_bytes(&self, account: &str, bytes: &[u8]) -> Result<Vec<u8>> {
        assert_eq!(account, self.0.identity());
        self.0.sign_bytes(bytes)
    }
}

/// The upload as the server's engine runs it: it asks the rail for the next code transaction,
/// sends it as any signed operation, follows it to its receipt and asks again, until nothing is
/// left. The server's own key signs each one. Then the owner's creation deploys from the buffer.
#[test]
fn the_upload_runs_as_code_transactions_that_the_servers_key_signs() {
    use allowit_core::vendor::plugin::RailPlugin as _;
    use allowit_core::vendor::runtime::Kind;
    use allowit_solana::loader::WRITE_LEN;
    let f = fixture_of(Tier::Custom, 0, false);
    let i = installed_before_creation(&f);
    let code = std::fs::read(deployed("daily_limits.so")).unwrap();
    let server = address(&f.server);
    let buffer_at = f.vault.check_buffer(&server);
    let with = |key: KeySigner| {
        Runtime::new(DEVNET, f.chain.clone())
            .unwrap()
            .with_sender(Arc::new(OneKey(key)))
    };
    // A runtime without a sending account prepares none, and so does one whose account is not
    // the server's key: the buffer is an account of that key.
    let refused = f.runtime.prepare_code_within(&i, &code, 5_000, NOW);
    assert!(refused.unwrap_err().message.contains("no sending account"));
    let refused = with(signer(9)).prepare_code_within(&i, &code, 5_000, NOW);
    assert!(refused.unwrap_err().message.contains("server's own key"));
    let runtime = with(signer(3));
    assert_eq!(address(&signer(3)), server, "the fixture's server key");
    // The caller's time bound is the transaction's, at most one blockhash; a bound that is not
    // after its start signs nothing.
    let until = |now, expires_at| {
        runtime.prepare_code_until(&i, &code, 5_000, Validity { now, expires_at })
    };
    assert!(
        until(NOW, NOW)
            .unwrap_err()
            .message
            .contains("nothing was signed")
    );
    assert!(until(NOW, NOW - 1).is_err());
    let bound = |signed: &Signed| {
        signed
            .0
            .provider()
            .info(&signed.0, Kind::Signed)
            .unwrap()
            .expires_at
    };
    assert_eq!(bound(&until(NOW, NOW + 10).unwrap().unwrap()), NOW + 10);
    assert!(blockhash_end(bound(
        &until(NOW, NOW + 600).unwrap().unwrap()
    )));
    // A fee limit below one signature's fee prepares none; other code neither.
    assert!(runtime.prepare_code_within(&i, &code, 4_999, NOW).is_err());
    let mut other = code.clone();
    *other.last_mut().unwrap() ^= 1;
    assert!(runtime.prepare_code_within(&i, &other, 5_000, NOW).is_err());

    let mut ids = std::collections::BTreeSet::new();
    let mut first = None;
    // The caller uploads while the wallet's code is not present.
    assert!(!runtime.resources(&i).unwrap().code_present);
    while let Some(signed) = runtime.prepare_code_within(&i, &code, 5_000, NOW).unwrap() {
        assert!(!runtime.resources(&i).unwrap().code_present);
        // Each transaction is an operation of its own, named by its transaction hash, and the
        // retained bytes restore to the same one.
        let info = signed.0.provider().info(&signed.0, Kind::Signed).unwrap();
        assert_eq!(info.operation_id, info.transaction_hash);
        assert_eq!(info.wallet, f.config.wallet);
        assert!(blockhash_end(info.expires_at));
        assert!(
            ids.insert(info.operation_id),
            "another id for every transaction"
        );
        let raw = serde_json::value::RawValue::from_string(signed.0.document().get().to_owned());
        let restored = allowit_solana::PLUGIN
            .restore(Kind::Signed, raw.unwrap())
            .unwrap();
        assert_eq!(
            restored
                .provider()
                .info(&restored, Kind::Signed)
                .unwrap()
                .operation_id,
            info.operation_id
        );
        // It is needed until the ledger holds what it does; then it is not sent again.
        assert!(runtime.code_needed(&signed).unwrap());
        runtime.validate_signed(&signed, NOW).unwrap();
        assert!(runtime.validate_signed(&signed, NOW + 60).is_err());
        assert_eq!(runtime.broadcast(&signed, NOW).unwrap(), Status::Submitted);
        assert_eq!(runtime.status(&signed).unwrap(), Status::Confirmed);
        let receipt = runtime.observe(&signed).unwrap().unwrap();
        let seen = receipt.0.provider().receipt_info(&receipt.0).unwrap();
        assert_eq!(seen.status, Status::Confirmed);
        assert_eq!(seen.fee.native_units, 5_000);
        // The receipt is this transaction's, as the server's engine checks it before it reads
        // the receipt; it is no other code transaction's.
        let provider = receipt.0.provider();
        provider.verify_receipt(&receipt.0, &signed.0).unwrap();
        if let Some(earlier) = &first {
            let earlier: &Signed = earlier;
            assert!(provider.verify_receipt(&receipt.0, &earlier.0).is_err());
        }
        assert!(!runtime.code_needed(&signed).unwrap());
        first.get_or_insert(signed);
    }
    // The creation of the buffer, one write a piece, the hand-over.
    assert_eq!(ids.len(), 1 + code.len().div_ceil(WRITE_LEN) + 1);
    let buffer = f.chain.buffer(&buffer_at).unwrap().unwrap();
    assert_eq!(buffer.authority, Some(address(&f.owner)));
    assert_eq!(buffer.digest, f.config.module_digest);
    // The owner holds the buffer with the code: the code for the creation is present, and
    // the wallet is not yet.
    let resources = runtime.resources(&i).unwrap();
    assert!(resources.code_present && !resources.wallet_present);
    // The creation of the buffer is long done and no longer needed.
    assert!(!runtime.code_needed(&first.unwrap()).unwrap());

    // The owner's creation finds the buffer from the installation alone and deploys from it.
    let step = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: code.clone(),
                units: 0,
                fee_asset_units: 0,
            },
            5_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &step), Status::Confirmed);
    assert!(
        runtime
            .prepare_code_within(&i, &code, 5_000, NOW)
            .unwrap()
            .is_none(),
        "the program is deployed"
    );
    // The code is there, and the wallet once the ledger also holds the owner's values.
    let resources = runtime.resources(&i).unwrap();
    assert!(resources.code_present && !resources.wallet_present);
    hold_values(&f.chain, &f.vault, &f.config);
    let resources = runtime.resources(&i).unwrap();
    assert!(resources.code_present && resources.wallet_present);
}

/// The server closes a buffer that is still its own and takes the deposit back: an upload that
/// no creation follows. A buffer that the owner holds is not the server's to close.
#[test]
fn the_server_closes_its_own_buffer_and_takes_the_deposit_back() {
    use allowit_solana::loader;
    let f = fixture_of(Tier::Custom, 0, false);
    let code = std::fs::read(deployed("daily_limits.so")).unwrap();
    let (server, owner) = (address(&f.server), address(&f.owner));
    let buffer_at = f.vault.check_buffer(&server);
    let lamports = |at: &Address| {
        let state = f.chain.0.lock().unwrap();
        state
            .svm
            .get_account(at)
            .map_or(0, |account| account.lamports)
    };
    // No buffer: nothing to close.
    assert!(f.runtime.check_buffer_close(&f.config).unwrap().is_none());
    let plan = || f.runtime.check_buffer_upload(&f.config, &code).unwrap();
    send(&f.chain, &plan()[0], &f.server);
    send(&f.chain, &plan()[0], &f.server);
    let deposit = lamports(&buffer_at);
    let before = lamports(&server);
    let close = f.runtime.check_buffer_close(&f.config).unwrap().unwrap();
    assert_eq!(
        close,
        vec![loader::close_buffer(&buffer_at, &server, &server)]
    );
    send(&f.chain, &close, &f.server);
    assert!(f.chain.loader_account(&buffer_at).unwrap().is_none());
    assert_eq!(lamports(&server), before + deposit - 5_000, "less the fee");
    // The upload starts again from nothing.
    assert_eq!(plan().len(), 1);

    // After the hand-over the buffer is the owner's.
    loop {
        let steps = plan();
        if steps.is_empty() {
            break;
        }
        for ixs in &steps {
            send(&f.chain, ixs, &f.server);
        }
    }
    assert_eq!(
        f.chain.buffer(&buffer_at).unwrap().unwrap().authority,
        Some(owner)
    );
    assert!(f.runtime.check_buffer_close(&f.config).unwrap().is_none());
    // A Standard wallet has no buffer.
    let standard = vault_fixture(0);
    assert!(
        standard
            .runtime
            .check_buffer_close(&standard.config)
            .is_err()
    );
}

/// The owner's key as the owner's client holds it.
struct OwnerKey<'a>(&'a KeySigner, std::sync::atomic::AtomicUsize);
impl OwnerKey<'_> {
    /// How many messages the owner signed.
    fn signed(&self) -> usize {
        self.1.load(std::sync::atomic::Ordering::Relaxed)
    }
}
impl allowit_core::vendor::wallet::Signer for OwnerKey<'_> {
    fn network(&self) -> &str {
        DEVNET
    }
    fn address(&self) -> &str {
        self.0.identity()
    }
    fn sign_hash(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.0.sign_bytes(message)
    }
}

/// The owner's records of a deployment.
#[derive(Default)]
struct Kept(std::cell::RefCell<BTreeMap<String, serde_json::Value>>);
impl allowit_solana::client::Records for Kept {
    fn load(&self, name: &str) -> Result<Option<serde_json::Value>> {
        Ok(self.0.borrow().get(name).cloned())
    }
    fn save(&self, name: &str, record: &serde_json::Value) -> Result<()> {
        self.0.borrow_mut().insert(name.into(), record.clone());
        Ok(())
    }
}

/// What the test's server does wrong, if anything.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// The creation deposits one unit more than the owner asked for.
    OtherDeposit,
    /// The second step is the first one again.
    FirstStepAgain,
    /// The server fails before it sends the next signed transaction.
    FailsBeforeSending,
    /// The server refuses the next preparation.
    RefusesPreparation,
    /// The server refuses its third preparation.
    RefusesThirdPreparation,
}

/// A server that prepares each step of a Custom wallet's deployment with the rail's runtime, as
/// the engine does: the creation while the ledger holds no wallet, and the rail's own next
/// step while the wallet is not present. It sends what the owner signed and says that it
/// installed the wallet only once the wallet is present.
struct DeployServer<'a> {
    f: &'a VaultFixture,
    i: Installation,
    pending: std::cell::RefCell<Option<OwnerPacket>>,
    first: std::cell::RefCell<Option<serde_json::Value>>,
    calls: std::cell::RefCell<Vec<&'static str>>,
    fault: std::cell::Cell<Fault>,
}

impl DeployServer<'_> {
    fn installed(&self) -> serde_json::Value {
        let instance: String = self
            .f
            .config
            .policy_instance
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        serde_json::json!({"installed": true, "policyId": "policy-1",
            "installation": {"wallet": self.f.config.wallet, "policyInstance": instance}})
    }

    fn post(&self, path: &str, body: &serde_json::Value) -> Result<serde_json::Value> {
        assert_eq!(body["policyId"], "policy-1");
        match path {
            "/api/native/deploy/prepare" => {
                self.calls.borrow_mut().push("prepare");
                let prepared = self
                    .calls
                    .borrow()
                    .iter()
                    .filter(|call| **call == "prepare")
                    .count();
                if self.fault.get() == Fault::RefusesPreparation
                    || (self.fault.get() == Fault::RefusesThirdPreparation && prepared == 3)
                {
                    self.fault.set(Fault::None);
                    return Err(Error::uncertain("The server is away"));
                }
                // The ledger moves on between the owner's steps: a program is not called in
                // the slot of its deployment.
                {
                    let mut state = self.f.chain.0.lock().unwrap();
                    let slot = state.svm.get_sysvar::<solana_clock::Clock>().slot;
                    state.svm.warp_to_slot(slot + 2);
                    let mut clock = state.svm.get_sysvar::<solana_clock::Clock>();
                    clock.unix_timestamp = NOW as i64;
                    state.svm.set_sysvar(&clock);
                }
                if self.f.runtime.resources(&self.i)?.wallet_present {
                    return Ok(self.installed());
                }
                let tokens: u64 = body["amount"]
                    .as_str()
                    .map_or(0, |text| text.parse().unwrap());
                let mut units = i128::from(tokens * TOKEN);
                if self.fault.get() == Fault::OtherDeposit {
                    units += 1;
                }
                let step = self.f.runtime.prepare_owner(
                    &self.i,
                    OwnerAction::Create {
                        wasm: Vec::new(),
                        units,
                        fee_asset_units: 0,
                    },
                    10_000,
                    NOW,
                )?;
                let info = step.0.provider().owner_info(&step.0)?;
                let payload = String::from_utf8(info.signing_payload).unwrap();
                let message = STANDARD.decode(&payload).unwrap();
                let hash: String = allowit_solana::packets::message_hash(&message)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                let reply = serde_json::json!({"policyId": "policy-1",
                    "wallet": self.f.config.wallet,
                    "step": {"action": "create_wallet", "network": DEVNET,
                        "payload": payload, "transactionHash": hash}});
                if self.first.borrow().is_none() {
                    *self.first.borrow_mut() = Some(reply.clone());
                } else if self.fault.get() == Fault::FirstStepAgain {
                    return Ok(self.first.borrow().clone().unwrap());
                }
                *self.pending.borrow_mut() = Some(step);
                Ok(reply)
            }
            "/api/native/owner/submit" => {
                self.calls.borrow_mut().push("submit");
                if self.fault.get() == Fault::FailsBeforeSending {
                    self.fault.set(Fault::None);
                    return Err(Error::uncertain("The server is away"));
                }
                let packet = self.pending.borrow_mut().take().expect("a prepared step");
                let signed = self
                    .f
                    .runtime
                    .read_owner_signed(&packet, body["payload"].as_str().unwrap().as_bytes())?;
                self.f.runtime.validate_owner_signed(&signed, None, NOW)?;
                self.f.runtime.broadcast_owner(&signed, None, NOW)?;
                let receipt = self.f.runtime.observe_owner(&signed)?.expect("a receipt");
                let status = receipt.0.provider().receipt_info(&receipt.0)?.status;
                assert_eq!(status, Status::Confirmed);
                if self.f.runtime.resources(&self.i)?.wallet_present {
                    Ok(self.installed())
                } else {
                    // The engine's answer to a confirmed creation whose wallet it cannot install
                    // yet.
                    Err(Error::usage(
                        "The wallet creation confirmed, but its verification failed. Prepare the deployment again to verify and install the wallet.",
                    ))
                }
            }
            other => panic!("the deployment asked {other}"),
        }
    }
}

/// A Custom wallet that nothing on the ledger holds yet, of the check program built from
/// `programs/check` with its sample policy: the fixture, the program's code, the draft that the
/// owner deploys, and the server.
struct CustomDeployment {
    f: VaultFixture,
    code: Vec<u8>,
    draft: Vec<u8>,
}

fn custom_deployment() -> CustomDeployment {
    custom_deployment_with(0)
}

/// [`custom_deployment`] with `notes` more values of the owner, texts of 100 bytes that the
/// policy does not read: with eight of them the stored values take two staged parts.
fn custom_deployment_with(notes: usize) -> CustomDeployment {
    CHECK.set("authored_policy.so");
    VALUES.set(false);
    SOURCE.set(include_str!("../../../programs/check/policy/policy.rs"));
    let int = |units: u64| allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(units)));
    let mut f = fixture_of(Tier::Custom, 0, false);
    f.config.params = BTreeMap::from([
        ("payment_limit".to_string(), int(5 * TOKEN)),
        ("daily_spending_limit".to_string(), int(5 * TOKEN)),
        ("daily_volume_limit".to_string(), int(6 * TOKEN)),
        ("payment_cap".to_string(), int(3 * TOKEN)),
        ("day_payments".to_string(), int(3)),
    ]);
    for note in 0..notes {
        f.config.params.insert(
            format!("note_{note}"),
            allowit_core::policy::PolicyValue(AllowitValue::Str(allowit_core::String::from(
                format!("{note}").repeat(100).as_str(),
            ))),
        );
    }
    f.config.validate().unwrap();
    let code = std::fs::read(deployed("authored_policy.so")).unwrap();
    custom_deployment_of(f, code)
}

/// The deployment of the Custom wallet of `f`, whose check program is `code`: the owner holds
/// 10 tokens for the first deposit.
fn custom_deployment_of(f: VaultFixture, code: Vec<u8>) -> CustomDeployment {
    {
        let mut state = f.chain.0.lock().unwrap();
        let mut account = token_account(&state.svm, &f.vault.mint, &address(&f.owner));
        account.data[64..72].copy_from_slice(&(10 * TOKEN).to_le_bytes());
        state
            .svm
            .set_account(f.vault.owner_token_account(), account)
            .unwrap();
    }
    let draft = custom_draft(&f.config);
    CustomDeployment { f, code, draft }
}

/// The draft of a new Custom wallet that the owner's client deploys as `config`.
fn custom_draft(config: &WalletConfig) -> Vec<u8> {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let hash = hex(&config.source_hash);
    serde_json::to_vec(&serde_json::json!({
        "id": "policy-1", "revision": 1, "network": DEVNET, "code": config.policy_source,
        "sourceHash": hash, "walletKind": "custom",
        "runtime": {"instanceBinding": {"route": "vault", "template": true,
            "tier": "custom", "policyInstance": hex(&config.policy_instance),
            "asset": USDC_DEVNET, "assetIssuer": USDC_DEVNET, "assetSymbol": "USDC",
            "maxFeeUnits": 20_000,
            "portable": {"sourceHash": hash, "unresolved": [], "params": config.params}}},
    }))
    .unwrap()
}

impl CustomDeployment {
    fn server(&self) -> DeployServer<'_> {
        DeployServer {
            f: &self.f,
            i: installed_before_creation(&self.f),
            pending: Default::default(),
            first: Default::default(),
            calls: Default::default(),
            fault: std::cell::Cell::new(Fault::None),
        }
    }

    /// The buffer as the server leaves it after its upload: the owner holds it with the code.
    fn hand_over_the_buffer(&self) {
        let owner = address(&self.f.owner);
        let mut data = vec![1, 0, 0, 0, 1];
        data.extend(owner.to_bytes());
        data.extend_from_slice(&self.code);
        let mut state = self.f.chain.0.lock().unwrap();
        let lamports = state.svm.minimum_balance_for_rent_exemption(data.len());
        state
            .svm
            .set_account(
                self.f.vault.check_buffer(&address(&self.f.server)),
                Account {
                    lamports,
                    data,
                    owner: vault::UPGRADEABLE_LOADER,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    }

    /// Run the owner's deployment of `tokens` under `request_id` through `server`.
    fn deploy(
        &self,
        server: &DeployServer<'_>,
        key: &OwnerKey<'_>,
        kept: &Kept,
        request_id: &str,
        tokens: &str,
        runtime: Option<&Runtime>,
    ) -> Result<serde_json::Value> {
        let post = |path: &str, body: &serde_json::Value| server.post(path, body);
        allowit_solana::vault_client::deploy_with(
            &allowit_solana::vault_client::Host {
                server: &post,
                records: kept,
                signer: key,
                runtime,
            },
            DEVNET,
            &self.f.config.server,
            allowit_core::vendor::owner::Deploy {
                draft: &self.draft,
                agent: &self.f.config.agent,
                server: &self.f.config.server,
                executable: &self.code,
                request_id,
                fee_limit: "10000",
                amount: Some(tokens),
                fee_asset_amount: None,
            },
        )
    }
}

/// The owner's client deploys a Custom wallet in the two transactions of its creation. It tells
/// them apart by its own endpoint's ledger and signs each only as the rail builds it: the
/// first deploys the check program from the buffer and creates the vault with the deposit, the
/// second writes the owner's values. The server's refusal after the first one does not stop
/// the deployment, and the same request signs nothing twice.
#[test]
fn the_owners_client_deploys_a_custom_vault_in_two_transactions() {
    let d = custom_deployment();
    let f = &d.f;
    // The client derives the server's installation from the draft and the built code.
    let draft: serde_json::Value = serde_json::from_slice(&d.draft).unwrap();
    assert_eq!(
        allowit_solana::vault_client::installation(
            &draft,
            &f.config.owner,
            &f.config.agent,
            &f.config.server,
            &d.code
        )
        .unwrap(),
        f.config
    );
    let server = d.server();
    let key = OwnerKey(&f.owner, Default::default());
    let kept = Kept::default();
    let run = |id: &str, tokens: &str| d.deploy(&server, &key, &kept, id, tokens, Some(&f.runtime));

    // A Custom wallet's deployment reads the ledger: without the owner's endpoint nothing is
    // asked of the server. Before the server wrote the buffer the server prepares nothing.
    let error = d
        .deploy(&server, &key, &kept, "deploy-1", "2", None)
        .unwrap_err();
    assert!(error.message.contains("RPC endpoint"), "{}", error.message);
    assert!(server.calls.borrow().is_empty());
    let error = run("deploy-1", "2").unwrap_err();
    assert!(
        error.message.contains("has not written"),
        "{}",
        error.message
    );
    assert_eq!((key.signed(), kept.0.borrow().len()), (0, 0));

    d.hand_over_the_buffer();
    server.calls.borrow_mut().clear();
    let done = run("deploy-1", "2").unwrap();
    assert_eq!(done["installed"], true);
    assert_eq!(done["wallet"], f.config.wallet.as_str());
    // The outcome names the reviewed policy under `selection`, as a later params update reads
    // it: its source is the installation's.
    assert_eq!(done["selection"]["policy"], draft);
    assert_eq!(
        done["selection"]["policy"]["code"],
        done["configuration"]["policySource"]
    );
    assert_eq!(
        *server.calls.borrow(),
        ["prepare", "submit", "prepare", "submit"]
    );
    assert_eq!((key.signed(), kept.0.borrow().len()), (2, 2));
    // The ledger holds the program as the installation names it, the vault with the deposit,
    // and the owner's values.
    let program = f.chain.program(&f.vault.check_program()).unwrap().unwrap();
    assert!(program.immutable);
    assert_eq!(program.digest, f.config.module_digest);
    assert_eq!(f.state().kind, vault::CUSTOM);
    assert_eq!(f.balance(&f.vault.token_account()), 2 * TOKEN);
    assert_eq!(f.balance(&f.vault.owner_token_account()), 8 * TOKEN);
    assert!(f.runtime.resources(&server.i).unwrap().wallet_present);

    // The same request again signs nothing: the server says that the wallet is installed. A
    // new request finds the wallet whole as well.
    for id in ["deploy-1", "deploy-2"] {
        server.calls.borrow_mut().clear();
        assert_eq!(run(id, "2").unwrap()["installed"], true);
        assert_eq!(*server.calls.borrow(), ["prepare"]);
    }
    assert_eq!(key.signed(), 2);
    // The request ID of this deployment deploys no other funding.
    let error = run("deploy-1", "3").unwrap_err();
    assert!(
        error.message.contains("use a new request ID"),
        "{}",
        error.message
    );
}

/// The owner signs neither a creation that differs from the rail's own nor, as the second
/// transaction, anything but the write of the installation's values.
#[test]
fn the_owners_client_signs_no_other_step_of_a_custom_deployment() {
    let d = custom_deployment();
    let f = &d.f;
    d.hand_over_the_buffer();
    let server = d.server();
    let key = OwnerKey(&f.owner, Default::default());
    let kept = Kept::default();
    let run = |id: &str| d.deploy(&server, &key, &kept, id, "2", Some(&f.runtime));

    server.fault.set(Fault::OtherDeposit);
    let error = run("deploy-1").unwrap_err();
    assert!(
        error.message.contains("Nothing was signed"),
        "{}",
        error.message
    );
    assert_eq!((key.signed(), kept.0.borrow().len()), (0, 0));
    assert!(f.chain.program(&f.vault.check_program()).unwrap().is_none());
    server.fault.set(Fault::FirstStepAgain);
    *server.first.borrow_mut() = None;
    let error = run("deploy-1").unwrap_err();
    assert!(
        error.message.contains("Nothing was signed"),
        "{}",
        error.message
    );
    // The creation ran, and the second step was refused: the wallet is not present.
    assert_eq!((key.signed(), kept.0.borrow().len()), (1, 1));
    assert_eq!(f.state().kind, vault::CUSTOM);
    assert!(!f.runtime.resources(&server.i).unwrap().wallet_present);

    // The deployment goes on with a new request ID: the creation is on the ledger.
    server.fault.set(Fault::None);
    server.calls.borrow_mut().clear();
    assert_eq!(run("deploy-2").unwrap()["installed"], true);
    assert_eq!(*server.calls.borrow(), ["prepare", "submit"]);
    assert_eq!(key.signed(), 2);
    assert!(f.runtime.resources(&server.i).unwrap().wallet_present);
}

/// A deployment that stopped goes on with the same request ID and sends the same signed
/// transaction again: a server that failed before it sent the creation, and a server that
/// refused the preparation of the second transaction.
#[test]
fn a_stopped_custom_deployment_goes_on_with_the_same_request() {
    let d = custom_deployment();
    let f = &d.f;
    d.hand_over_the_buffer();
    let server = d.server();
    let key = OwnerKey(&f.owner, Default::default());
    let kept = Kept::default();
    let run = || d.deploy(&server, &key, &kept, "deploy-1", "2", Some(&f.runtime));

    server.fault.set(Fault::FailsBeforeSending);
    let error = run().unwrap_err();
    assert!(error.message.contains("away"), "{}", error.message);
    assert_eq!((key.signed(), kept.0.borrow().len()), (1, 1));
    assert!(f.chain.program(&f.vault.check_program()).unwrap().is_none());

    // The retained creation is sent again as it is, with no new preparation; then the server
    // refuses the preparation of the second transaction.
    server.fault.set(Fault::RefusesPreparation);
    server.calls.borrow_mut().clear();
    let error = run().unwrap_err();
    assert!(error.message.contains("away"), "{}", error.message);
    assert_eq!(*server.calls.borrow(), ["submit", "prepare"]);
    assert_eq!((key.signed(), kept.0.borrow().len()), (1, 1));
    assert_eq!(f.state().kind, vault::CUSTOM);

    server.calls.borrow_mut().clear();
    assert_eq!(run().unwrap()["installed"], true);
    assert_eq!(*server.calls.borrow(), ["prepare", "submit"]);
    assert_eq!(key.signed(), 2);
    assert_eq!(f.balance(&f.vault.token_account()), 2 * TOKEN);
}

/// The stored values of the check state of `f`'s wallet, where the ledger holds them.
fn values_on_the_ledger(f: &VaultFixture) -> Option<Vec<u8>> {
    let state = f.chain.0.lock().unwrap();
    state
        .svm
        .get_account(&f.vault.check_state())
        .filter(|account| account.owner == f.vault.check_program())
        .map(|account| {
            vault::check_state_parts(&account.data, &f.vault.state())
                .unwrap()
                .values
                .to_vec()
        })
}

/// The account at `at`, where the ledger holds one with lamports.
fn account_on_the_ledger(f: &VaultFixture, at: &Address) -> Option<Account> {
    let state = f.chain.0.lock().unwrap();
    state
        .svm
        .get_account(at)
        .filter(|account| account.lamports > 0)
}

/// Values that do not fit one transaction: the owner's client stages them in parts and commits
/// them, each transaction prepared by the server and checked against the ledger. The check
/// state holds exactly the values of the installation, the staging account is closed, and a
/// payment runs through the check program with those values.
#[test]
fn the_owners_client_stages_values_that_do_not_fit_one_transaction() {
    let d = custom_deployment_with(8);
    let f = &d.f;
    let stored = vault::check_values(&f.config.params).unwrap();
    assert!(
        stored.len() > vault::STAGED_PART
            && stored.len() <= vault::FIRST_STAGED_PART + vault::STAGED_PART
    );
    d.hand_over_the_buffer();
    let server = d.server();
    let key = OwnerKey(&f.owner, Default::default());
    let kept = Kept::default();

    // The creation, two parts and the commit: four transactions of the owner.
    let done = d
        .deploy(&server, &key, &kept, "deploy-1", "5", Some(&f.runtime))
        .unwrap();
    assert_eq!(done["installed"], true);
    assert_eq!(
        *server.calls.borrow(),
        [
            "prepare", "submit", "prepare", "submit", "prepare", "submit", "prepare", "submit"
        ]
    );
    assert_eq!((key.signed(), kept.0.borrow().len()), (4, 4));
    assert_eq!(values_on_the_ledger(f), Some(stored));
    assert!(account_on_the_ledger(f, &f.vault.check_staging()).is_none());
    assert!(f.runtime.resources(&server.i).unwrap().wallet_present);
    // Every transaction of the owner fits one packet.
    for record in kept.0.borrow().values() {
        let wire = STANDARD.decode(record["signed"].as_str().unwrap()).unwrap();
        assert!(wire.len() <= 1_232, "{} bytes", wire.len());
    }

    // A payment runs through the check program with the committed values: one token passes,
    // and four are over the owner's cap of three.
    let i = f.installed();
    {
        let mut state = f.chain.0.lock().unwrap();
        let slot = state.svm.get_sysvar::<solana_clock::Clock>().slot;
        state.svm.warp_to_slot(slot + 2);
        let mut clock = state.svm.get_sysvar::<solana_clock::Clock>();
        clock.unix_timestamp = NOW as i64;
        state.svm.set_sysvar(&clock);
    }
    let (_, paid) = f.signed(&i, 1, TOKEN);
    f.runtime.broadcast(&paid, NOW).unwrap();
    assert_eq!(f.runtime.status(&paid).unwrap(), Status::Confirmed);
    let (_, over) = f.signed(&i, 2, 4 * TOKEN);
    f.runtime.broadcast(&over, NOW).unwrap();
    assert_eq!(f.runtime.status(&over).unwrap(), Status::Failed);
}

/// A staged deployment that stopped leaves the wallet without values, and a deployment of
/// other values starts the staging again from what the ledger holds: the wallet takes the
/// values of the installation that completes.
#[test]
fn a_stopped_staging_goes_on_and_other_values_start_it_again() {
    let mut d = custom_deployment_with(8);
    d.hand_over_the_buffer();
    let kept = Kept::default();
    let signed = std::sync::atomic::AtomicUsize::new(0);
    // The server answers the creation and the first part, then refuses a preparation.
    {
        let server = d.server();
        server.fault.set(Fault::RefusesThirdPreparation);
        let key = OwnerKey(&d.f.owner, Default::default());
        let error = d
            .deploy(&server, &key, &kept, "deploy-1", "5", Some(&d.f.runtime))
            .unwrap_err();
        assert!(error.message.contains("away"), "{}", error.message);
        assert_eq!(key.signed(), 2);
        signed.fetch_add(key.signed(), std::sync::atomic::Ordering::Relaxed);
        let staged = account_on_the_ledger(&d.f, &d.f.vault.check_staging()).unwrap();
        let stored = vault::check_values(&d.f.config.params).unwrap();
        assert_eq!(
            vault::staged(&staged.data),
            Some((
                d.f.state().created_slot,
                vault::staging_id(&stored),
                stored.len(),
                &stored[..vault::FIRST_STAGED_PART]
            ))
        );
        assert_eq!(values_on_the_ledger(&d.f), None);
        assert!(!d.f.runtime.resources(&server.i).unwrap().wallet_present);
    }

    // The owner deploys the same policy with other values of the same length: the first part
    // is staged again from the start, over what the account held.
    for note in 0..8 {
        d.f.config.params.insert(
            format!("note_{note}"),
            allowit_core::policy::PolicyValue(AllowitValue::Str(allowit_core::String::from(
                "x".repeat(100).as_str(),
            ))),
        );
    }
    d.f.config.validate().unwrap();
    d.draft = custom_draft(&d.f.config);
    let server = d.server();
    let key = OwnerKey(&d.f.owner, Default::default());
    let done = d
        .deploy(&server, &key, &kept, "deploy-2", "5", Some(&d.f.runtime))
        .unwrap();
    assert_eq!(done["installed"], true);
    // Two parts and the commit of the other values.
    assert_eq!(key.signed(), 3);
    assert_eq!(
        values_on_the_ledger(&d.f),
        Some(vault::check_values(&d.f.config.params).unwrap())
    );
    assert!(account_on_the_ledger(&d.f, &d.f.vault.check_staging()).is_none());
    assert!(d.f.runtime.resources(&server.i).unwrap().wallet_present);
}

/// Only the wallet's owner stages and commits, a part continues exactly where the last one
/// ended, and nothing is committed before the staging holds the whole values.
#[test]
fn the_check_program_takes_staged_values_only_whole_and_only_from_the_owner() {
    CHECK.set("authored_policy.so");
    VALUES.set(false);
    SOURCE.set(include_str!("../../../programs/check/policy/policy.rs"));
    let int = |units: u64| allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(units)));
    let mut f = custom_fixture(10 * TOKEN);
    f.config.params = BTreeMap::from([
        ("daily_spending_limit".to_string(), int(5 * TOKEN)),
        ("daily_volume_limit".to_string(), int(6 * TOKEN)),
        ("payment_cap".to_string(), int(3 * TOKEN)),
        ("day_payments".to_string(), int(3)),
    ]);
    f.config.validate().unwrap();
    let stored = vault::check_values(&f.config.params).unwrap();
    let total = stored.len() as u16;
    let half = stored.len() / 2;
    let deposit = |at: &Address, len: usize, payer: &KeySigner| {
        allowit_solana::loader::transfer(&address(payer), at, f.chain.deposit(len as u64).unwrap())
    };
    let staging = f.vault.check_staging();
    let fund_staging =
        |payer: &KeySigner| deposit(&staging, vault::CHECK_STAGING_HEAD + stored.len(), payer);
    let fund_state = |payer: &KeySigner| {
        deposit(
            &f.vault.check_state(),
            vault::check_state_len(&f.config.policy_source, stored.len()).unwrap(),
            payer,
        )
    };
    let id = vault::staging_id(&stored);
    // Another id: the one of other values of the same length.
    let other_id = vault::staging_id(&stored.iter().rev().copied().collect::<Vec<_>>());
    let stage_of = |id: &[u8; 32], offset: usize, end: usize| {
        f.vault.stage_check_values(
            f.state().created_slot,
            id,
            total,
            offset as u16,
            &stored[offset..end],
        )
    };
    let stage = |offset: usize, end: usize| stage_of(&id, offset, end);
    let staged_now = || {
        account_on_the_ledger(&f, &staging).and_then(|held| {
            vault::staged(&held.data).map(|(_, of, len, part)| {
                assert_eq!(of, id);
                (len, part.to_vec())
            })
        })
    };
    // Another key than the owner's stages nothing.
    let mut by_server = stage(0, half);
    by_server.accounts[1] = AccountMeta::new(address(&f.server), true);
    assert!(!try_send(
        &f.chain,
        &[fund_staging(&f.server), by_server],
        &f.server
    ));
    // A part that does not start the staging needs what came before it, and a part past the
    // whole length is refused.
    assert!(!try_send(
        &f.chain,
        &[fund_staging(&f.owner), stage(half, stored.len())],
        &f.owner
    ));
    let mut long = stage(0, half);
    // The whole length follows the first byte, the creation slot and the id.
    long.data[41..43].copy_from_slice(&((half - 1) as u16).to_le_bytes());
    assert!(!try_send(
        &f.chain,
        &[fund_staging(&f.owner), long],
        &f.owner
    ));
    assert_eq!(staged_now(), None);

    assert!(try_send(
        &f.chain,
        &[fund_staging(&f.owner), stage(0, half)],
        &f.owner
    ));
    assert_eq!(staged_now(), Some((stored.len(), stored[..half].to_vec())));
    // Nothing is committed before the staging is whole, and a part that leaves a gap is
    // refused.
    let commit_of = |id: &[u8; 32]| {
        vec![
            fund_state(&f.owner),
            f.vault
                .commit_check_values(f.state().created_slot, f.state().version, id),
        ]
    };
    let commit = || commit_of(&id);
    assert!(!try_send(&f.chain, &commit(), &f.owner));
    // A part of another id continues no staging of this one.
    assert!(!try_send(
        &f.chain,
        &[stage_of(&other_id, half, stored.len())],
        &f.owner
    ));
    assert!(!try_send(
        &f.chain,
        &[stage(half + 1, stored.len())],
        &f.owner
    ));
    // A part at offset 0 starts the staging again: the account holds that part alone.
    assert!(try_send(&f.chain, &[stage(0, 1)], &f.owner));
    assert_eq!(staged_now(), Some((stored.len(), stored[..1].to_vec())));
    assert!(try_send(&f.chain, &[stage(1, stored.len())], &f.owner));
    assert_eq!(staged_now(), Some((stored.len(), stored.clone())));
    assert_eq!(values_on_the_ledger(&f), None);
    // A commit takes only the staging that it names: the owner's signature of a commit is for
    // the values of its id, whatever parts reached the account before it. A commit without an
    // id is no commit.
    assert!(!try_send(&f.chain, &commit_of(&other_id), &f.owner));
    let mut bare = commit();
    bare[1].data.truncate(1);
    assert!(!try_send(&f.chain, &bare, &f.owner));
    assert_eq!(values_on_the_ledger(&f), None);
    // The server commits nothing.
    let mut by_server = commit();
    by_server[0] = fund_state(&f.server);
    by_server[1].accounts[1] = AccountMeta::new(address(&f.server), true);
    assert!(!try_send(&f.chain, &by_server, &f.server));
    assert_eq!(values_on_the_ledger(&f), None);
    // The owner's commit writes the values and closes the staging account.
    assert!(try_send(&f.chain, &commit(), &f.owner));
    assert_eq!(values_on_the_ledger(&f), Some(stored.clone()));
    assert!(account_on_the_ledger(&f, &staging).is_none());
    // Nothing is left to commit.
    assert!(!try_send(&f.chain, &commit(), &f.owner));
}

/// The sample policy of the white paper, as Core holds it: a copy, byte for byte, of
/// `crates/allowit-core/tests/fixtures/derive/sample-mandate.rs` at Core `b829961`. It has the
/// owner's limits, which the chain enforces again, and the evidence and the assessment, which
/// only the server runs.
const PAPER_SAMPLE: &str = include_str!("fixtures/sample-mandate.rs");

/// The rail's build hook compiles the on-chain part of the white paper's sample policy, the
/// owner's client deploys a wallet of it, and the wallet's check program enforces the owner's
/// limits on the ledger: a payment to an approved seller within the limits passes, and a
/// payment over the limit of one report, one over the day's limit, and one that the agent and
/// the server did not sign, fail on the ledger. The sample's values do not fit one transaction:
/// the client stages and commits them.
///
/// It needs Docker and the network, so it runs only when asked (`cargo test -- --ignored`).
#[test]
#[ignore = "needs Docker and the network: the build hook compiles the paper's sample"]
fn a_wallet_of_the_papers_sample_pays_and_refuses_on_the_ledger() {
    use allowit_core::vendor::custom_build::CustomWalletBuild as _;
    let work = std::env::temp_dir().join("allowit-solana-paper-sample");
    let built = allowit_solana::custom_build::CUSTOM_BUILD
        .build(DEVNET, PAPER_SAMPLE, &work)
        .unwrap();
    println!("{} bytes; {}", built.code.len(), built.toolchain);
    // The fixture reads a wallet's check program from the folder of the built programs.
    std::fs::write(
        deployed("authored_policy.so").with_file_name("paper_sample.so"),
        &built.code,
    )
    .unwrap();
    CHECK.set("paper_sample.so");
    VALUES.set(false);
    SOURCE.set(PAPER_SAMPLE);
    let mut f = fixture_of(Tier::Custom, 0, false);
    assert_eq!(f.config.module_digest, built.code_hash);

    let value = allowit_core::policy::PolicyValue;
    let int = |units: u64| value(AllowitValue::Int(i128::from(units)));
    let text = |text: &str| value(AllowitValue::Str(allowit_core::String::from(text)));
    let at = |address: &Address| {
        AllowitValue::Addr(allowit_core::Address::new(address.to_string().as_str()))
    };
    let key = |seed: u8| at(&Address::new_from_array([seed; 32]));
    let list = |items: Vec<AllowitValue>| value(AllowitValue::List(items.into()));
    let mint: Address = USDC_DEVNET.parse().unwrap();
    f.config.params = [
        (
            "operations",
            list(
                ["transfer", "swap", "redeem"]
                    .map(|name| AllowitValue::Str(allowit_core::String::from(name)))
                    .to_vec(),
            ),
        ),
        ("tokens", list(vec![at(&mint)])),
        ("expires_at", int(NOW + 30 * 86_400)),
        ("lifetime_spending_limit", int(1_000 * TOKEN)),
        ("daily_spending_limit", int(5 * TOKEN)),
        ("daily_volume_limit", int(6 * TOKEN)),
        // The fixture's payee and one more approved seller.
        ("evidence_sellers", list(vec![at(&f.payee_owner), key(8)])),
        ("report_limit", int(3 * TOKEN)),
        ("swap_venues", list(vec![key(9)])),
        ("swap_token", value(key(10))),
        ("swap_limit", int(3 * TOKEN)),
        ("reserved_volume", int(TOKEN)),
        ("swap_output_floor", int(1)),
        ("vaults", list(vec![key(11)])),
        ("share_limit", int(0)),
        ("redeem_output_floor", int(0)),
        ("deny_below", int(3_000)),
        ("allow_above", int(7_000)),
        ("catalog_query", text("independent reports about the vault")),
        (
            "report_url",
            text("https://reports.example.com/vaults/devnet-usdc/latest"),
        ),
        (
            "report_key",
            text("ed25519:7f3a9c1d2b4e6f8091a2b3c4d5e6f708192a3b4c5d6e7f80"),
        ),
        ("web_query", text("devnet usdc vault incident news")),
        (
            "report_purchase",
            text("Does this report answer whether the vault is solvent and redeemable?"),
        ),
        (
            "position_review",
            text("Do the latest facts support keeping this position?"),
        ),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value))
    .collect();
    f.config.validate().unwrap();
    let stored = vault::check_values(&f.config.params).unwrap();
    println!("the sample's values: {} stored bytes", stored.len());
    assert!(stored.len() > vault::STAGED_PART);

    let d = custom_deployment_of(f, built.code);
    let f = &d.f;
    d.hand_over_the_buffer();
    let server = d.server();
    let owner = OwnerKey(&f.owner, Default::default());
    let kept = Kept::default();
    let done = d
        .deploy(&server, &owner, &kept, "deploy-1", "10", Some(&f.runtime))
        .unwrap();
    assert_eq!(done["installed"], true);
    // The creation, two parts and the commit.
    assert_eq!(owner.signed(), 4);
    assert_eq!(values_on_the_ledger(f), Some(stored));

    let i = f.installed();
    {
        let mut state = f.chain.0.lock().unwrap();
        let slot = state.svm.get_sysvar::<solana_clock::Clock>().slot;
        state.svm.warp_to_slot(slot + 2);
        let mut clock = state.svm.get_sysvar::<solana_clock::Clock>();
        clock.unix_timestamp = NOW as i64;
        state.svm.set_sysvar(&clock);
    }
    let pay = |id: u8, units: u64| {
        let (_, signed) = f.signed(&i, id, units);
        f.runtime.broadcast(&signed, NOW).unwrap();
        f.runtime.status(&signed).unwrap()
    };
    // A report of two tokens from an approved seller passes. One of four is over the limit of
    // a report. Two more pass, and then two are over the five of a day.
    assert_eq!(pay(1, 2 * TOKEN), Status::Confirmed);
    assert_eq!(pay(2, 4 * TOKEN), Status::Failed);
    assert_eq!(pay(3, 2 * TOKEN), Status::Confirmed);
    assert_eq!(pay(4, 2 * TOKEN), Status::Failed);
    assert_eq!(f.balance(&f.payee), 4 * TOKEN);
    // A request within every limit that the agent and the server did not sign fails on the
    // ledger: the owner sends the vault's payment with neither signature.
    let mut unsigned = f.vault.execute(
        &address(&f.agent),
        &address(&f.server),
        &f.payee,
        TOKEN / 2,
        vault::Bound::from(&f.state()),
        NOW as i64 + 60,
        Some((&f.vault.check_program(), Some(&f.vault.check_state()))),
    );
    for at in [1, 2] {
        unsigned.accounts[at].is_signer = false;
    }
    assert!(!try_send(&f.chain, &[unsigned], &f.owner));
    assert_eq!(f.balance(&f.payee), 4 * TOKEN);
}

/// An update of an installed Custom wallet to values that do not fit one transaction: the owner
/// first stages the parts, in steps that are not the update and move no version, and the
/// wallet pays on with its earlier values. The last step is the update: it moves the version
/// and commits the staged values together. It commits only the values that the owner signed it
/// for: where parts of other values reach the staging account before it, it fails and moves
/// nothing.
#[test]
fn an_update_to_values_that_do_not_fit_one_transaction_stages_them_first() {
    use allowit_solana::vault_runtime::{STAGE_PARAMS, UPDATE_PARAMS};
    CHECK.set("authored_policy.so");
    VALUES.set(false);
    SOURCE.set(include_str!("../../../programs/check/policy/policy.rs"));
    let int = |units: u64| allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(units)));
    let mut f = custom_fixture(40 * TOKEN);
    f.config.params = BTreeMap::from([
        ("payment_limit".to_string(), int(5 * TOKEN)),
        ("daily_spending_limit".to_string(), int(5 * TOKEN)),
        ("daily_volume_limit".to_string(), int(6 * TOKEN)),
        ("payment_cap".to_string(), int(3 * TOKEN)),
        ("day_payments".to_string(), int(3)),
    ]);
    // Eight short texts that the policy does not read: an update changes the values of the
    // installation's own params.
    let note = |text: String| {
        allowit_core::policy::PolicyValue(AllowitValue::Str(allowit_core::String::from(
            text.as_str(),
        )))
    };
    for at in 0..8 {
        f.config
            .params
            .insert(format!("note_{at}"), note(format!("{at}")));
    }
    f.config.validate().unwrap();
    let i = f.installed();
    // The creation's second transaction writes the first values with one instruction, which
    // returns nothing to the owner.
    owner_sol_agrees(&f.chain, &f.owner, true, &|| {
        f.runtime.prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: Vec::new(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
    });
    let second = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: Vec::new(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &second), Status::Confirmed);
    let first = vault::check_values(&f.config.params).unwrap();
    assert!(first.len() <= vault::DIRECT_VALUES);
    assert_eq!(values_on_the_ledger(&f), Some(first.clone()));
    let pay = |i: &Installation, id: u8, units: u64| {
        let (_, signed) = f.signed(i, id, units * TOKEN);
        f.runtime.broadcast(&signed, NOW).unwrap();
        f.runtime.status(&signed).unwrap()
    };

    // The new values: a cap of one token, and each text a hundred times as long.
    let mut changes = f.config.params.clone();
    changes.insert("payment_cap".to_string(), int(TOKEN));
    for at in 0..8 {
        changes.insert(format!("note_{at}"), note(format!("{at}").repeat(100)));
    }
    let stored = vault::check_values(&changes).unwrap();
    assert!(stored.len() > vault::STAGED_PART);
    let update = allowit_core::vendor::runtime::ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: Some(0),
        changes: changes.clone(),
    };
    let mut approved = f.config.clone();
    approved.params = changes.clone();
    // Other values of the same length, which the owner signed parts for at another time: a
    // server that kept those transactions back can send them again.
    let mut abandoned = changes.clone();
    for at in 0..8 {
        abandoned.insert(format!("note_{at}"), note("x".repeat(100)));
    }
    let abandoned = vault::check_values(&abandoned).unwrap();
    assert_eq!(abandoned.len(), stored.len());
    let mut replayed = false;
    let mut actions = Vec::new();
    for round in 0..8u8 {
        let step = f
            .runtime
            .prepare_params_update(&i, &update, 10_000, NOW)
            .unwrap();
        let info = step.0.provider().owner_info(&step.0).unwrap();
        // A staged part returns nothing. The commit returns the deposit of the staging account.
        let stages = info.action == STAGE_PARAMS;
        owner_sol_agrees(&f.chain, &f.owner, stages, &|| {
            f.runtime.prepare_params_update(&i, &update, 10_000, NOW)
        });
        let message = STANDARD
            .decode(String::from_utf8(info.signing_payload).unwrap())
            .unwrap();
        assert!(1 + 64 + message.len() <= 1_232, "{} bytes", message.len());
        // Each part has room for the price of zero, which keeps a wallet from adding its own.
        let decoded: Message = wincode::deserialize(&message).unwrap();
        assert_eq!(
            decoded.account_keys[usize::from(decoded.instructions[0].program_id_index)],
            allowit_solana::native::COMPUTE_BUDGET_PROGRAM
        );
        // The owner's client signs each step only as the rail builds it for the approved values.
        allowit_solana::vault_client::check_custom_update(
            &f.runtime, &f.config, &approved, &message,
        )
        .unwrap();
        actions.push(info.action.clone());
        if info.action == UPDATE_PARAMS && !replayed {
            // The update is prepared and checked. Before it is sent, the parts of the
            // abandoned values reach the staging account, whole. The update commits only the
            // staging of the values that it names: it fails, the version stays, and the
            // wallet keeps its earlier values.
            replayed = true;
            let id = vault::staging_id(&abandoned);
            let total = abandoned.len() as u16;
            for (from, to) in [
                (0, vault::STAGED_PART),
                (vault::STAGED_PART, abandoned.len()),
            ] {
                let part = f.vault.stage_check_values(
                    f.state().created_slot,
                    &id,
                    total,
                    from as u16,
                    &abandoned[from..to],
                );
                assert!(try_send(&f.chain, &[part], &f.owner));
            }
            let signed = owner_signs(&f, &step);
            let _ = f.runtime.broadcast_owner(&signed, None, NOW);
            assert_eq!(
                account_on_the_ledger(&f, &f.vault.check_staging())
                    .and_then(|held| vault::staged(&held.data).map(|(_, of, _, _)| of)),
                Some(id)
            );
            assert_eq!(f.state().version, 0);
            assert_eq!(values_on_the_ledger(&f), Some(first.clone()));
            // The rail stages the approved values again from the start.
            continue;
        }
        assert_eq!(owner_step(&f, &step), Status::Confirmed);
        if info.action == UPDATE_PARAMS {
            break;
        }
        // A staged part changes nothing that a payment reads: the version and the values stay,
        // and the wallet pays with the earlier values.
        assert_eq!(info.action, STAGE_PARAMS);
        assert_eq!(f.state().version, 0);
        assert_eq!(values_on_the_ledger(&f), Some(first.clone()));
        if round == 0 {
            assert_eq!(pay(&i, 1, 2), Status::Confirmed);
        }
    }
    assert_eq!(
        actions,
        [
            STAGE_PARAMS,
            STAGE_PARAMS,
            UPDATE_PARAMS,
            STAGE_PARAMS,
            STAGE_PARAMS,
            UPDATE_PARAMS
        ]
    );
    assert_eq!(f.state().version, 1);
    assert_eq!(values_on_the_ledger(&f), Some(stored));
    assert!(account_on_the_ledger(&f, &f.vault.check_staging()).is_none());

    // The wallet pays with the new values: two tokens are over the new cap of one.
    let i = Installation {
        config: serde_json::value::RawValue::from_string(serde_json::to_string(&approved).unwrap())
            .unwrap(),
        ..i
    };
    assert_eq!(pay(&i, 2, 2), Status::Failed);
    assert_eq!(pay(&i, 3, 1), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 3 * TOKEN);
}

/// The instructions of `message` before the owner's tag, without the compute-unit price.
fn unpriced_instructions(message: &Message) -> Vec<Instruction> {
    let mut ixs: Vec<Instruction> = message
        .instructions
        .iter()
        .map(|ix| {
            let metas = ix
                .accounts
                .iter()
                .map(|at| {
                    let at = usize::from(*at);
                    AccountMeta {
                        pubkey: message.account_keys[at],
                        is_signer: message.is_signer(at),
                        is_writable: message.is_maybe_writable_with_reserved_addresses(
                            at,
                            None::<&std::collections::HashSet<Address>>,
                        ),
                    }
                })
                .collect();
            Instruction::new_with_bytes(
                message.account_keys[usize::from(ix.program_id_index)],
                &ix.data,
                metas,
            )
        })
        .collect();
    assert_eq!(
        ixs.remove(0).program_id,
        allowit_solana::native::COMPUTE_BUDGET_PROGRAM
    );
    ixs.pop().expect("the owner's tag");
    ixs
}

/// The owner's client deploys a Custom wallet of long values through a server of an earlier
/// release: each step names no price, and the parts take 632 and then 760 bytes. A step that an
/// earlier client signed and kept under its own record is sent again and not signed twice.
#[test]
fn the_owners_client_deploys_long_values_through_an_earlier_server() {
    use sha2::Digest as _;
    let d = custom_deployment_with(12);
    let f = &d.f;
    let stored = vault::check_values(&f.config.params).unwrap();
    assert!(stored.len() > 632 + 760, "{}", stored.len());
    d.hand_over_the_buffer();
    let server = d.server();
    let kept = Kept::default();
    let parts = std::cell::RefCell::new(Vec::new());
    let away = std::cell::Cell::new(false);
    // The due step of the current server, rewritten as the earlier one prepared it.
    let post = |path: &str, body: &serde_json::Value| -> Result<serde_json::Value> {
        if path == "/api/native/deploy/prepare" {
            let mut reply = server.post(path, body)?;
            let Some(payload) = reply["step"]["payload"].as_str() else {
                return Ok(reply);
            };
            let current: Message =
                wincode::deserialize(&STANDARD.decode(payload).unwrap()).unwrap();
            let mut ixs = unpriced_instructions(&current);
            let last = ixs.last_mut().unwrap();
            if last.program_id == f.vault.check_program()
                && last.data[0] == vault::STAGE_CHECK_VALUES
            {
                let head = 1 + vault::CHECK_STAGING_HEAD;
                let from = usize::from(u16::from_le_bytes(
                    last.data[head - 2..head].try_into().unwrap(),
                ));
                let to = stored.len().min(from + if from == 0 { 632 } else { 760 });
                last.data.truncate(head);
                last.data.extend_from_slice(&stored[from..to]);
                parts.borrow_mut().push(to - from);
            }
            let memo = current.instructions.last().unwrap().data.clone();
            ixs.push(Instruction::new_with_bytes(
                allowit_solana::native::MEMO_PROGRAM,
                &memo,
                vec![],
            ));
            let message = Message::new_with_blockhash(
                &ixs,
                Some(&address(&f.owner)),
                &current.recent_blockhash,
            )
            .serialize();
            reply["step"]["payload"] = STANDARD.encode(&message).into();
            reply["step"]["transactionHash"] = allowit_solana::packets::message_hash(&message)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
                .into();
            return Ok(reply);
        }
        if away.get() && !parts.borrow().is_empty() {
            return Err(Error::uncertain("The server is away"));
        }
        let wire = STANDARD.decode(body["payload"].as_str().unwrap()).unwrap();
        assert!(wire.len() <= 1_232, "{} bytes", wire.len());
        let signature: [u8; 64] = wire[1..65].try_into().unwrap();
        f.chain
            .0
            .lock()
            .unwrap()
            .svm
            .send_transaction(Transaction {
                signatures: vec![Signature::from(signature)],
                message: wincode::deserialize(&wire[65..]).unwrap(),
            })
            .unwrap();
        if f.runtime.resources(&server.i)?.wallet_present {
            Ok(server.installed())
        } else {
            Err(Error::usage("The wallet is not whole yet"))
        }
    };
    let deploy = |key: &OwnerKey<'_>| {
        allowit_solana::vault_client::deploy_with(
            &allowit_solana::vault_client::Host {
                server: &post,
                records: &kept,
                signer: key,
                runtime: Some(&f.runtime),
            },
            DEVNET,
            &f.config.server,
            allowit_core::vendor::owner::Deploy {
                draft: &d.draft,
                agent: &f.config.agent,
                server: &f.config.server,
                executable: &d.code,
                request_id: "deploy-1",
                fee_limit: "10000",
                amount: Some("5"),
                fee_asset_amount: None,
            },
        )
    };

    // The creation is sent; the first part is signed and kept, and the server does not send it.
    away.set(true);
    let key = OwnerKey(&f.owner, Default::default());
    let error = deploy(&key).unwrap_err();
    assert!(error.message.contains("away"), "{}", error.message);
    assert_eq!(key.signed(), 2);
    // An earlier client kept that part under the name of its own split.
    {
        let mut records = kept.0.borrow_mut();
        let name = records
            .keys()
            .find(|name| name.starts_with("vault-values-"))
            .unwrap()
            .clone();
        let record = records.remove(&name).unwrap();
        let wire = STANDARD.decode(record["signed"].as_str().unwrap()).unwrap();
        let message: Message = wincode::deserialize(&wire[65..]).unwrap();
        let mut due = Sha256::new();
        for ix in &message.instructions[..message.instructions.len() - 1] {
            due.update(message.account_keys[usize::from(ix.program_id_index)]);
            due.update((ix.data.len() as u64).to_le_bytes());
            due.update(&ix.data);
        }
        let due: String = due.finalize()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let earlier = format!("vault-values-{due}{}", &name["vault-values-".len() + 16..]);
        assert_ne!(earlier, name);
        records.insert(earlier, record);
    }
    // The same request sends the kept part, then signs the 760 bytes, the rest and the commit.
    away.set(false);
    let key = OwnerKey(&f.owner, Default::default());
    let done = deploy(&key).unwrap();
    assert_eq!(done["installed"], true);
    assert_eq!(*parts.borrow(), [632, 760, stored.len() - 632 - 760]);
    assert_eq!(key.signed(), 3);
    assert_eq!(values_on_the_ledger(f), Some(stored.clone()));
    assert!(account_on_the_ledger(f, &f.vault.check_staging()).is_none());
}

/// A server of an earlier release writes up to 600 bytes of values directly, stages parts of 760
/// bytes and names no price. The owner's client takes exactly those steps, so that it can be
/// updated before the server and the server can go back; it takes no other split.
#[test]
fn the_owners_client_takes_the_split_of_an_earlier_server() {
    use allowit_solana::vault_client::{check_custom_update, check_custom_values};
    CHECK.set("authored_policy.so");
    VALUES.set(false);
    SOURCE.set(include_str!("../../../programs/check/policy/policy.rs"));
    let int = |units: u64| allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(units)));
    let note = |text: String| {
        allowit_core::policy::PolicyValue(AllowitValue::Str(allowit_core::String::from(
            text.as_str(),
        )))
    };
    let mut f = custom_fixture(40 * TOKEN);
    f.config.params = BTreeMap::from([
        ("payment_limit".to_string(), int(5 * TOKEN)),
        ("daily_spending_limit".to_string(), int(5 * TOKEN)),
        ("daily_volume_limit".to_string(), int(6 * TOKEN)),
        ("payment_cap".to_string(), int(3 * TOKEN)),
        ("day_payments".to_string(), int(3)),
    ]);
    for at in 0..8 {
        f.config
            .params
            .insert(format!("note_{at}"), note(format!("{at}").repeat(100)));
    }
    f.config.validate().unwrap();
    let owner = address(&f.owner);
    let message = |ixs: &[Instruction]| {
        let mut ixs = ixs.to_vec();
        ixs.push(Instruction::new_with_bytes(
            allowit_solana::native::MEMO_PROGRAM,
            format!("allowit:owner:{}", "0".repeat(64)).as_bytes(),
            vec![],
        ));
        let message = Message::new_with_blockhash(&ixs, Some(&owner), &Default::default());
        assert!(1 + 64 + message.serialize().len() <= 1_232);
        message.serialize()
    };
    let staging_deposit = |stored: &[u8]| {
        allowit_solana::loader::transfer(
            &owner,
            &f.vault.check_staging(),
            f.chain
                .deposit((vault::CHECK_STAGING_HEAD + stored.len()) as u64)
                .unwrap(),
        )
    };
    let part = |stored: &[u8], from: usize, to: usize| {
        f.vault.stage_check_values(
            f.state().created_slot,
            &vault::staging_id(stored),
            stored.len() as u16,
            from as u16,
            &stored[from..to],
        )
    };

    // The creation: a first part of 632 bytes, the rest, and the commit.
    let stored = vault::check_values(&f.config.params).unwrap();
    assert!(stored.len() > 760 && stored.len() <= 632 + 760);
    let first = |to: usize| {
        vec![
            f.vault.first_values_guard(None),
            staging_deposit(&stored),
            part(&stored, 0, to),
        ]
    };
    check_custom_values(&f.runtime, &f.config, &message(&first(632))).unwrap();
    check_custom_values(
        &f.runtime,
        &f.config,
        &message(&first(vault::FIRST_STAGED_PART)),
    )
    .unwrap();
    for to in [600, 631] {
        let refused = check_custom_values(&f.runtime, &f.config, &message(&first(to))).unwrap_err();
        assert!(refused.message.contains("differ"), "{}", refused.message);
    }
    let mut other = f.config.clone();
    other.params.insert("payment_cap".to_string(), int(TOKEN));
    assert!(check_custom_values(&f.runtime, &other, &message(&first(632))).is_err());
    // Without the assertion of the creation's first write it is another step.
    assert!(check_custom_values(&f.runtime, &f.config, &message(&first(632)[1..])).is_err());
    assert!(try_send(&f.chain, &first(632), &f.owner));
    let rest = [part(&stored, 632, stored.len())];
    check_custom_values(&f.runtime, &f.config, &message(&rest)).unwrap();
    assert!(try_send(&f.chain, &rest, &f.owner));
    let i = f.installed();
    let commit = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: Vec::new(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &commit), Status::Confirmed);
    assert_eq!(values_on_the_ledger(&f), Some(stored));

    // An update to other long values: a first part of 760 bytes.
    let mut updated = f.config.clone();
    for at in 0..8 {
        updated
            .params
            .insert(format!("note_{at}"), note("x".repeat(100)));
    }
    let stored = vault::check_values(&updated.params).unwrap();
    let staged = |to: usize| message(&[staging_deposit(&stored), part(&stored, 0, to)]);
    for to in [760, vault::STAGED_PART] {
        check_custom_update(&f.runtime, &f.config, &updated, &staged(to)).unwrap();
    }
    assert!(check_custom_update(&f.runtime, &f.config, &updated, &staged(700)).is_err());

    // An update to values that the earlier server writes directly and this rail stages.
    let mut direct = f.config.clone();
    let mut length = 0;
    while vault::check_values(&direct.params).unwrap().len() > 600 {
        for at in 0..8 {
            direct
                .params
                .insert(format!("note_{at}"), note("y".repeat(60 - length)));
        }
        length += 1;
    }
    let stored = vault::check_values(&direct.params).unwrap();
    assert!(stored.len() > vault::DIRECT_VALUES, "{}", stored.len());
    let next = f.state().version + 1;
    let write = |values: &[u8]| {
        message(&[
            f.vault.update_policy(
                next,
                &address(&f.agent),
                &address(&f.server),
                &direct.stored_policy().unwrap(),
            ),
            vault::bind_check_values_update(f.vault.set_check_values(
                f.state().created_slot,
                next,
                values,
            )),
        ])
    };
    check_custom_update(&f.runtime, &f.config, &direct, &write(&stored)).unwrap();
    let mut wrong = stored.clone();
    *wrong.last_mut().unwrap() ^= 1;
    assert!(check_custom_update(&f.runtime, &f.config, &direct, &write(&wrong)).is_err());
}

/// A Custom wallet that its owner closed and creates again is a new wallet at the same
/// addresses: the vault, the check program and the check state all follow from the owner and
/// the instance. The check state of the closed wallet stays on the ledger, and it is not the
/// new wallet's: the check state names the slot of its vault's creation. The owner's client
/// writes the new values, the ledger holds them and no kept state of the closed wallet, and
/// only then is the wallet present.
#[test]
fn a_wallet_created_again_does_not_keep_the_closed_wallets_check_state() {
    let mut d = custom_deployment();
    d.hand_over_the_buffer();
    let kept_bytes = |f: &VaultFixture| {
        let state = f.chain.0.lock().unwrap();
        let account = state.svm.get_account(&f.vault.check_state()).unwrap();
        vault::check_state_parts(&account.data, &f.vault.state())
            .unwrap()
            .kept
            .to_vec()
    };
    let old = {
        let f = &d.f;
        let server = d.server();
        let key = OwnerKey(&f.owner, Default::default());
        let kept = Kept::default();
        let done = d
            .deploy(&server, &key, &kept, "deploy-1", "2", Some(&f.runtime))
            .unwrap();
        assert_eq!(done["installed"], true);
        let old = values_on_the_ledger(f).unwrap();
        assert_eq!(old, vault::check_values(&f.config.params).unwrap());
        {
            let mut state = f.chain.0.lock().unwrap();
            let slot = state.svm.get_sysvar::<solana_clock::Clock>().slot;
            state.svm.warp_to_slot(slot + 2);
            let mut clock = state.svm.get_sysvar::<solana_clock::Clock>();
            clock.unix_timestamp = NOW as i64;
            state.svm.set_sysvar(&clock);
        }
        // A payment: the policy keeps its own state in the check state.
        let (_, signed) = f.signed(&server.i, 1, TOKEN);
        f.runtime.broadcast(&signed, NOW).unwrap();
        assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
        assert!(!vault::kept_state(&kept_bytes(f)).unwrap().is_empty());
        // The owner closes both the wallet and its check state. Keep a copy to exercise
        // what the program reads if an earlier account's data is present.
        let left = account_on_the_ledger(f, &f.vault.check_state()).unwrap();
        let close = f.runtime.prepare_close(&server.i, 10_000, NOW).unwrap();
        let created = f.state().created_slot;
        assert_eq!(owner_step(f, &close), Status::Confirmed);
        assert!(account_on_the_ledger(f, &f.vault.state()).is_none());
        assert!(account_on_the_ledger(f, &f.vault.check_state()).is_none());
        // Without the vault the wallet is not present.
        assert!(!f.runtime.resources(&server.i).unwrap().wallet_present);
        (old, created, left)
    };
    let (old, old_slot, left) = old;
    {
        let mut state = d.f.chain.0.lock().unwrap();
        let slot = state.svm.get_sysvar::<solana_clock::Clock>().slot;
        state.svm.warp_to_slot(slot + 2);
    }
    // The same draft with a lower cap: the owner reviews and deploys the new values.
    let int = |units: u64| allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(units)));
    d.f.config
        .params
        .insert("payment_cap".to_string(), int(TOKEN));
    d.f.config.validate().unwrap();
    d.draft = custom_draft(&d.f.config);
    let f = &d.f;
    let new = vault::check_values(&f.config.params).unwrap();
    assert_ne!(old, new);
    let server = d.server();
    let key = OwnerKey(&f.owner, Default::default());
    let kept = Kept::default();
    let done = d
        .deploy(&server, &key, &kept, "deploy-2", "2", Some(&f.runtime))
        .unwrap();
    assert_eq!(done["installed"], true);
    // The vault's creation, with no deployment (the program is there), and the values.
    assert_eq!(key.signed(), 2);
    assert_eq!(values_on_the_ledger(f), Some(new.clone()));
    assert!(vault::kept_state(&kept_bytes(f)).unwrap().is_empty());
    assert!(f.runtime.resources(&server.i).unwrap().wallet_present);

    // What the owner signed for the closed wallet writes nothing to this one: the check program
    // takes an instruction only for the vault of the creation that the instruction names.
    assert_ne!(f.state().created_slot, old_slot);
    let staging = f.vault.check_staging();
    let fund = allowit_solana::loader::transfer(
        &address(&f.owner),
        &staging,
        f.chain
            .deposit((vault::CHECK_STAGING_HEAD + old.len()) as u64)
            .unwrap(),
    );
    let id = vault::staging_id(&old);
    for late in [
        vec![f.vault.set_check_values(old_slot, f.state().version, &old)],
        vec![
            fund,
            f.vault
                .stage_check_values(old_slot, &id, old.len() as u16, 0, &old),
        ],
        vec![
            f.vault
                .commit_check_values(old_slot, f.state().version, &id),
        ],
    ] {
        assert!(!try_send(&f.chain, &late, &f.owner));
    }
    assert_eq!(values_on_the_ledger(f), Some(new.clone()));
    assert!(account_on_the_ledger(f, &staging).is_none());

    // A staging that the closed wallet left names its creation. An instruction that names this
    // wallet's creation does not continue it and does not commit it. The same staging of this
    // wallet's creation is continued: the slot in the account alone decides.
    let new_slot = f.state().created_slot;
    // The values of this wallet are written once at a version: a commit after the creation's
    // write is the owner's update, which moves the vault to its next version first.
    let next = f.state().version + 1;
    let roles = f.config.roles().unwrap();
    let update = f.vault.update_policy(
        next,
        &roles.agent,
        &roles.server,
        &f.config.stored_policy().unwrap(),
    );
    let total = old.len() as u16;
    let half = old.len() / 2;
    let leave = |slot: u64, written: usize| {
        let mut data = slot.to_le_bytes().to_vec();
        data.extend_from_slice(&id);
        data.extend_from_slice(&total.to_le_bytes());
        data.extend_from_slice(&(written as u16).to_le_bytes());
        data.extend_from_slice(&old[..written]);
        data.resize(vault::CHECK_STAGING_HEAD + old.len(), 0);
        let mut state = f.chain.0.lock().unwrap();
        let account = Account {
            lamports: 10_000_000,
            data,
            owner: f.vault.check_program(),
            executable: false,
            rent_epoch: 0,
        };
        state.svm.set_account(staging, account).unwrap();
    };
    let go_on = || {
        f.vault
            .stage_check_values(new_slot, &id, total, half as u16, &old[half..])
    };
    leave(old_slot, half);
    assert!(!try_send(&f.chain, &[go_on()], &f.owner));
    leave(old_slot, old.len());
    assert!(!try_send(
        &f.chain,
        &[
            update.clone(),
            vault::bind_check_values_update(f.vault.commit_check_values(new_slot, next, &id))
        ],
        &f.owner
    ));
    assert_eq!(values_on_the_ledger(f), Some(new.clone()));
    leave(new_slot, half);
    assert!(try_send(&f.chain, &[go_on()], &f.owner));
    assert_eq!(values_on_the_ledger(f), Some(new.clone()));

    // On the ledger itself the check state of the closed wallet is not this wallet's: a
    // payment that meets it is refused by the check program and moves nothing. With the
    // wallet's own check state the next payment passes.
    {
        let mut state = f.chain.0.lock().unwrap();
        let slot = state.svm.get_sysvar::<solana_clock::Clock>().slot;
        state.svm.warp_to_slot(slot + 2);
        let mut clock = state.svm.get_sysvar::<solana_clock::Clock>();
        clock.unix_timestamp = NOW as i64;
        state.svm.set_sysvar(&clock);
    }
    let own = account_on_the_ledger(f, &f.vault.check_state()).unwrap();
    assert_eq!(
        vault::check_state_parts(&left.data, &f.vault.state())
            .unwrap()
            .created_slot,
        old_slot
    );
    let put = |account: &Account| {
        let mut state = f.chain.0.lock().unwrap();
        state
            .svm
            .set_account(f.vault.check_state(), account.clone())
            .unwrap();
    };
    let before = f.balance(&f.payee);
    let (_, stale) = f.signed(&server.i, 2, TOKEN);
    put(&left);
    let sent = f.runtime.broadcast(&stale, NOW);
    assert!(sent.is_err() || f.runtime.status(&stale).unwrap() == Status::Failed);
    assert_eq!(f.balance(&f.payee), before);
    put(&own);
    let (_, paid) = f.signed(&server.i, 3, TOKEN);
    f.runtime.broadcast(&paid, NOW).unwrap();
    assert_eq!(f.runtime.status(&paid).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), before + TOKEN);

    // The staging of this creation, made whole above, is committed with an update: the commit
    // names this creation. A commit at the version of the creation's write is refused.
    assert!(!try_send(
        &f.chain,
        &[f.vault.commit_check_values(new_slot, next - 1, &id)],
        &f.owner
    ));
    assert!(try_send(
        &f.chain,
        &[
            update,
            vault::bind_check_values_update(f.vault.commit_check_values(new_slot, next, &id))
        ],
        &f.owner
    ));
    assert_eq!(values_on_the_ledger(f), Some(old.clone()));
    assert!(account_on_the_ledger(f, &staging).is_none());
}

/// A custom-policy source whose on-chain part a rules plan expresses: the operations, the day's
/// spending, a transfer to the owner's sellers within the limit of one report, and the owner's
/// decision thresholds, read and compared.
const PLAN_SOURCE: &str = "use allowit::prelude::*;
const SELLERS: &str = \"sellers\";
const REPORT_LIMIT: &str = \"report_limit\";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let operation = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS].ok())?;
    allowit::daily_spending_limit(ctx, &ctx.params[allowit::DAILY_SPENDING_LIMIT].ok())?;
    match operation {
        \"transfer\" => {
            allowit::destinations(ctx, &ctx.params[SELLERS].ok())?;
            allowit::payment_limit(ctx, &ctx.params[REPORT_LIMIT].ok())?;
        }
        _ => return Err(AllowitError::OperationNotAllowed),
    }
    let deny_below: u32 = ctx.params[\"deny_below\"].ok();
    let allow_above: u32 = ctx.params[\"allow_above\"].ok();
    assert!(deny_below <= allow_above && allow_above <= 10_000);
    Ok(())
}
";

/// A custom-policy wallet whose policy has a rules plan calls the shared rules program of the
/// network, which nobody deploys for it: the wallet's check program is that program, the
/// creation uploads nothing, and the owner writes the plan with the values. The program runs
/// the plan on chain and refuses what the policy refuses. The wallet is of the vault program of
/// new wallets.
#[test]
fn a_custom_policy_wallet_of_a_rules_plan_pays_through_the_shared_rules_program() {
    let f = a_rules_wallet_is_created_pays_refuses_and_closes();
    assert_eq!(f.vault.program, vault::DEVNET_PROGRAM);
}

/// The Custom draft of the second live run on Devnet asks its owner above a threshold. Its
/// wallet runs the plan of its on-chain part in the shared rules program: a payment above the
/// threshold within the payment limit pays (the server asks the owner first), and one over the
/// payment limit is refused on chain.
#[test]
fn a_policy_that_asks_its_owner_pays_and_refuses_through_the_shared_rules_program() {
    const OWNER_DECISION: &str = include_str!("fixtures/owner-decision.rs");
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(OWNER_DECISION);
    let mut f = custom_fixture(10 * TOKEN);
    let value = |value: AllowitValue| allowit_core::policy::PolicyValue(value);
    let list = |item: AllowitValue| value(AllowitValue::List(vec![item].into_iter().collect()));
    let int = |units: u64| value(AllowitValue::Int(i128::from(units)));
    f.config.params = BTreeMap::from([
        (
            "operations".into(),
            list(AllowitValue::Str(allowit_core::String::from("transfer"))),
        ),
        (
            "tokens".into(),
            list(AllowitValue::Addr(allowit_core::Address::new(
                USDC_DEVNET.to_string(),
            ))),
        ),
        ("payment_limit".into(), int(TOKEN)),
        ("daily_spending_limit".into(), int(5 * TOKEN)),
        (
            "destinations".into(),
            list(AllowitValue::Addr(allowit_core::Address::new(
                f.payee_owner.to_string(),
            ))),
        ),
        ("approval_threshold".into(), int(TOKEN / 2)),
    ]);
    f.config.validate().unwrap();
    hold_values(&f.chain, &f.vault, &f.config);
    let i = f.installed();
    let (_, signed) = f.signed(&i, 1, TOKEN * 8 / 10);
    assert_eq!(ledger_error(&f, &signed), None);
    assert_eq!(f.balance(&f.payee), TOKEN * 8 / 10);
    let (_, signed) = f.signed(&i, 2, TOKEN + 1);
    let denial = ledger_error(&f, &signed).expect("the rules program refuses the payment");
    assert!(denial.contains("Custom("), "{denial}");
    assert_eq!(f.balance(&f.payee), TOKEN * 8 / 10);
}

/// The server's descriptor of a vault carries no approval: the import reads the vault on the
/// ledger, and a descriptor whose params are not the ones on the ledger is refused.
#[test]
fn a_vault_imports_from_the_servers_descriptor_only_with_the_params_on_the_ledger() {
    let f = vault_fixture(5 * TOKEN);
    let descriptor = descriptor_of(&f.config, None);
    let i = f
        .runtime
        .import(&f.authority, &serde_json::to_vec(&descriptor).unwrap())
        .unwrap();
    assert_eq!(i.description.wallet, f.config.wallet);
    let profile = PublicProfile::decode(&serde_json::to_vec(&descriptor).unwrap()).unwrap();
    assert_eq!(profile.config().kind(), WalletKind::Standard);
    let mut other = f.config.clone();
    let limit = other.params.values_mut().next().unwrap();
    *limit = allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(6 * TOKEN)));
    let Err(error) = f.runtime.import(
        &f.authority,
        &serde_json::to_vec(&descriptor_of(&other, None)).unwrap(),
    ) else {
        panic!("a descriptor of other params is imported");
    };
    assert!(
        error.message.contains("differs from the installation"),
        "{}",
        error.message
    );
    // A vault's descriptor carries no approval of its source.
    let approved = descriptor_of(&f.config, Some(&f.owner));
    assert!(
        f.runtime
            .import(&f.authority, &serde_json::to_vec(&approved).unwrap())
            .is_err()
    );
}

/// A Custom vault keeps its params in its check state, which the vault state does not name: the
/// server's descriptor of one is imported only while the check state holds exactly its values,
/// and not before the owner wrote them. The owner's signed profile is imported as before.
#[test]
fn a_custom_vault_imports_from_the_servers_descriptor_only_with_the_values_on_the_ledger() {
    let f = custom_fixture(5 * TOKEN);
    let descriptor =
        |config: &WalletConfig| serde_json::to_vec(&descriptor_of(config, None)).unwrap();
    let i = f
        .runtime
        .import(&f.authority, &descriptor(&f.config))
        .unwrap();
    assert_eq!(i.description.wallet, f.config.wallet);
    let mut other = f.config.clone();
    let limit = other.params.get_mut("payment_limit").unwrap();
    *limit = allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(6 * TOKEN)));
    other.validate().unwrap();
    let Err(error) = f.runtime.import(&f.authority, &descriptor(&other)) else {
        panic!("a descriptor of other values than the check state's is imported");
    };
    assert!(
        error
            .message
            .contains("not the values that the installation names"),
        "{}",
        error.message
    );

    VALUES.set(false);
    let f = custom_fixture(5 * TOKEN);
    let Err(error) = f.runtime.import(&f.authority, &descriptor(&f.config)) else {
        panic!("a descriptor is imported before the owner wrote its values");
    };
    assert!(
        error
            .message
            .contains("has not written the wallet's values"),
        "{}",
        error.message
    );
    // The owner's own profile carries the owner's consent to these params.
    f.installed();
}

#[test]
fn conditional_recovery_skips_the_wallet_asset_mint() {
    CHECK.set("allowit_rules.so");
    SOURCE.set(PLAN_SOURCE);
    VALUES.set(false);
    let f = custom_fixture(0);
    let listed: Vec<Address> = allowit_solana::networks::test_vault_states(DEVNET)
        .iter()
        .map(|state| state.parse().unwrap())
        .collect();
    let wallet = Vault {
        instance: [6; 32],
        mint: vault::Tokenized::of(&listed[0], &f.vault.mint).share_mint,
        ..f.vault
    };
    let create = wallet
        .initialize(
            WalletKind::Custom,
            &address(&f.agent),
            &address(&f.server),
            &f.config.stored_policy().unwrap(),
        )
        .unwrap();
    send(&f.chain, &[create], &f.owner);
    {
        let mut state = f.chain.0.lock().unwrap();
        let mut asset = state.svm.get_account(&wallet.token_account()).unwrap();
        asset.data[64..72].copy_from_slice(&TOKEN.to_le_bytes());
        state
            .svm
            .set_account(wallet.token_account(), asset)
            .unwrap();
        state.svm.warp_to_slot(510);
    }

    // The helper must still accept an already prepared close that includes the asset mint.
    let helper = wallet.check_program();
    let mut accounts = wallet.recover_shares(&wallet.mint, u64::MAX).accounts;
    accounts.extend([
        AccountMeta::new_readonly(vault::ASSOCIATED_TOKEN_PROGRAM, false),
        AccountMeta::new_readonly(allowit_solana::native::SYSTEM_PROGRAM, false),
        AccountMeta::new_readonly(wallet.program, false),
    ]);
    send(
        &f.chain,
        &[Instruction::new_with_bytes(helper, &[5], accounts)],
        &f.owner,
    );
    assert_eq!(f.balance(&wallet.token_account()), TOKEN);

    let created = VaultState::decode(
        &f.chain
            .0
            .lock()
            .unwrap()
            .svm
            .get_account(&wallet.state())
            .unwrap()
            .data,
    )
    .unwrap()
    .created_slot;
    for helper in [Some(helper), None] {
        let close = wallet
            .close_step_with_recovery(1, created, false, &listed, helper)
            .unwrap();
        assert!(close.iter().all(|ix| {
            !(ix.data == [5] || (ix.program_id == wallet.program && ix.data[0] == 8))
                || ix.accounts[2].pubkey != wallet.mint
        }));
        if helper.is_none() {
            send(&f.chain, &close, &f.owner);
        }
    }
    assert_eq!(f.balance(&wallet.owner_token_account()), TOKEN);
    assert!(
        f.chain
            .0
            .lock()
            .unwrap()
            .svm
            .get_account(&wallet.token_account())
            .is_none()
    );
}

/// The shared rules program takes an existing wallet of the earlier vault program too: its
/// pending values write, payments, refusals and close. The close has no recovery of shares.
#[test]
fn a_rules_wallet_of_the_earlier_vault_program_pays_refuses_and_closes() {
    let file = earlier_program();
    EARLIER.set(Some(file));
    let f = a_rules_wallet_is_created_pays_refuses_and_closes();
    assert_eq!(f.vault.program, vault::DEVNET_EARLIER_PROGRAM);
}

/// A wallet on the earlier deployment with the owner's reviewed source and the setup's plan.
fn legacy_rules_fixture(source: &str, plan_source: &str) -> Option<VaultFixture> {
    let Some(rules_file) = std::env::var_os("EARLIER_RULES_SO") else {
        eprintln!("Set EARLIER_RULES_SO to exercise the earlier rules deployment");
        return None;
    };
    let vault_file = earlier_program();
    let code = std::fs::read(rules_file).unwrap();
    let digest: [u8; 32] = Sha256::digest(&code).into();
    assert_eq!(digest, vault::RULES_DEVNET_EARLIER_SHA256);
    EARLIER.set(Some(vault_file));
    SOURCE.set(PLAN_SOURCE);
    let mut f = fixture_of(Tier::Custom, 0, false);
    f.config.policy_source = source.to_owned();
    f.config.source_hash = source_hash(&f.config.policy_source);
    f.vault.rules = Some(vault::RULES_DEVNET_EARLIER);
    f.config.module_digest = digest;
    f.config.params = plan_params(AllowitValue::Int(3_000), &f.payee_owner);
    let check = f.vault.check_program();
    {
        let mut ledger = f.chain.0.lock().unwrap();
        ledger.svm.add_program(check, &code).unwrap();
        ledger.programs.insert(
            check,
            Some(Program {
                immutable: true,
                digest,
            }),
        );
    }
    // Set up a wallet as it was created by the earlier deployment. Its write carried the
    // creation slot followed by values, without a vault version.
    let roles = f.config.roles().unwrap();
    let policy = StoredPolicy {
        check_program: check.to_bytes(),
        ..f.config.stored_policy().unwrap()
    };
    let create = f
        .vault
        .initialize(WalletKind::Custom, &roles.agent, &roles.server, &policy)
        .unwrap();
    send(
        &f.chain,
        &[create, f.vault.open_owner_token_account()],
        &f.owner,
    );
    mint_to_vault(&f.chain, &f.vault, &f.owner, 10 * TOKEN);
    let steps = allowit_solana::custom_plan::plan(plan_source)
        .unwrap()
        .unwrap();
    let params = vault::check_values(&f.config.params).unwrap();
    let values = allowit_solana::custom_plan::values_blob(&steps, &params).unwrap();
    let mut write = f.vault.set_check_values(f.state().created_slot, 0, &values);
    write.data.drain(9..13);
    let check_state = f.vault.check_state();
    let rent = f
        .chain
        .deposit((vault::EARLIER_CHECK_STATE_HEAD + values.len() + 4) as u64)
        .unwrap();
    let fund = allowit_solana::loader::transfer(&roles.owner, &check_state, rent);
    send(&f.chain, &[fund, write], &f.owner);
    let stored = account_on_the_ledger(&f, &check_state).unwrap();
    assert_eq!(stored.data[0], vault::EARLIER_CHECK_STATE_LAYOUT);
    Some(f)
}

#[test]
fn legacy_rules_wallet_refuses_a_plan_for_a_different_limit() {
    let other = PLAN_SOURCE.replace(
        "&ctx.params[REPORT_LIMIT]",
        "&ctx.params[\"payment_limit\"]",
    );
    let Some(f) = legacy_rules_fixture(PLAN_SOURCE, &other) else {
        return;
    };
    let installation = f.installed();
    let accounting = Accounting::default();
    let action = Action::Transfer {
        recipient: f.payee_owner.to_string(),
        units: i128::from(TOKEN),
    };
    let request = f
        .runtime
        .request(&installation, [1; 32], action, Some(&accounting))
        .unwrap();
    let result = f.runtime.prepare(
        &installation,
        &request,
        &Terms::default(),
        Some(&accounting),
        f.validity(),
    );
    assert!(result.is_err_and(|error| error.message.contains("rules plan")));
}

/// Run with `EARLIER_RULES_SO` pointing to the deployed rules program's earlier bytes.
#[test]
fn legacy_rules_wallet_can_pay_with_a_different_fallback_error() {
    let source = PLAN_SOURCE.replace(
        "_ => return Err(AllowitError::OperationNotAllowed)",
        "_ => return Err(AllowitError::PaymentLimitExceeded)",
    );
    let Some(f) = legacy_rules_fixture(&source, PLAN_SOURCE) else {
        return;
    };
    let roles = f.config.roles().unwrap();
    let check_state = f.vault.check_state();

    let installation = f.installed();
    assert!(f.runtime.resources(&installation).unwrap().wallet_present);
    let (_, payment) = f.signed(&installation, 1, TOKEN);
    f.runtime.broadcast(&payment, NOW).unwrap();
    assert_eq!(f.runtime.status(&payment).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), TOKEN);

    let owner_token = vault::associated_token_account(&roles.owner, &roles.mint);
    let withdrawal = f
        .runtime
        .prepare_owner(
            &installation,
            OwnerAction::Recover {
                units: Some(i128::from(TOKEN)),
                recipient: Some(owner_token.to_string()),
            },
            10_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &withdrawal), Status::Confirmed);
    assert_eq!(f.balance(&owner_token), TOKEN);

    f.chain.0.lock().unwrap().svm.warp_to_slot(510);
    let close = f.runtime.prepare_close(&installation, 10_000, NOW).unwrap();
    assert_eq!(owner_step(&f, &close), Status::Confirmed);
    assert_eq!(f.balance(&owner_token), 9 * TOKEN);
    assert!(f.runtime.wallet_closed(&installation, 0).unwrap().is_some());
    assert!(account_on_the_ledger(&f, &check_state).is_none());
}

#[test]
fn legacy_rules_wallet_pays_with_assert_eq_in_fallback() {
    let source = PLAN_SOURCE.replace(
        "_ => return Err(AllowitError::OperationNotAllowed)",
        "_ => { assert_eq!(ctx.request.amount, 0); }",
    );
    let Some(f) = legacy_rules_fixture(&source, PLAN_SOURCE) else {
        return;
    };
    let (_, payment) = f.signed(&f.installed(), 1, TOKEN);
    f.runtime.broadcast(&payment, NOW).unwrap();
    assert_eq!(f.runtime.status(&payment).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), TOKEN);
}

#[test]
fn refuses_to_create_a_legacy_rules_wallet_before_funding() {
    let vault_file = earlier_program();
    EARLIER.set(Some(vault_file));
    CHECK.set("allowit_rules.so");
    SOURCE.set(PLAN_SOURCE);
    let mut f = fixture_of(Tier::Custom, 0, false);
    f.config.params = plan_params(AllowitValue::Int(3_000), &f.payee_owner);
    let installation = installed_before_creation(&f);
    f.config.module_digest = vault::RULES_DEVNET_EARLIER_SHA256;
    let vault = f.config.vault().unwrap().unwrap();
    f.chain.0.lock().unwrap().programs.insert(
        vault.check_program(),
        Some(Program {
            immutable: true,
            digest: f.config.module_digest,
        }),
    );
    let installation = Installation {
        config: serde_json::value::to_raw_value(&f.config).unwrap(),
        ..installation
    };
    let error = f
        .runtime
        .prepare_owner(
            &installation,
            OwnerAction::Create {
                wasm: Vec::new(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
        .unwrap_err();
    assert!(
        error.message.contains("earlier shared rules program"),
        "{}",
        error.message
    );
    assert!(f.chain.account(&vault.state()).unwrap().is_none());
}

#[test]
fn refuses_new_rules_wallet_under_earlier_vault_program() {
    CHECK.set("allowit_rules.so");
    SOURCE.set(PLAN_SOURCE);
    let mut f = fixture_of(Tier::Custom, 0, false);
    f.config.params = plan_params(AllowitValue::Int(3_000), &f.payee_owner);
    let mut installation = installed_before_creation(&f);
    f.vault.program = vault::DEVNET_EARLIER_PROGRAM;
    f.config.wallet = f.vault.state().to_string();
    installation.config = serde_json::value::to_raw_value(&f.config).unwrap();
    f.chain.0.lock().unwrap().programs.insert(
        f.vault.check_program(),
        Some(Program {
            immutable: true,
            digest: f.config.module_digest,
        }),
    );
    assert!(f.chain.account(&f.vault.state()).unwrap().is_none());
    let error = f
        .runtime
        .prepare_owner(
            &installation,
            OwnerAction::Create {
                wasm: allowit_solana::custom_build::plan_code(PLAN_SOURCE)
                    .unwrap()
                    .unwrap(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
        .unwrap_err();
    assert!(error.message.contains("current vault program"), "{error}");
    let owner_error =
        allowit_solana::vault_client::check_custom_creation(&f.runtime, &f.config, TOKEN, &[])
            .unwrap_err();
    assert!(
        owner_error.message.contains("current vault program"),
        "{owner_error}"
    );
}

#[test]
fn a_write_cannot_change_values_at_an_already_payable_version() {
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let mut f = custom_fixture(20 * TOKEN);
    f.config.params = plan_params(AllowitValue::Int(3_000), &f.payee_owner);
    hold_values(&f.chain, &f.vault, &f.config);
    send(&f.chain, &[f.vault.set_pause(true, 1)], &f.owner);
    send(&f.chain, &[f.vault.set_pause(false, 2)], &f.owner);
    let state = f.state();
    let mut updated = f.config.clone();
    updated.params.get_mut("report_limit").unwrap().0 = AllowitValue::Int(i128::from(TOKEN));
    let values = updated.check_values().unwrap();
    let write = f
        .vault
        .set_check_values(state.created_slot, state.version, &values);
    assert!(!try_send(&f.chain, &[write], &f.owner));
    let id = vault::staging_id(&values);
    let staging_rent = f
        .chain
        .deposit((vault::CHECK_STAGING_HEAD + values.len()) as u64)
        .unwrap();
    let fund_staging = allowit_solana::loader::transfer(
        &address(&f.owner),
        &f.vault.check_staging(),
        staging_rent,
    );
    let stage =
        f.vault
            .stage_check_values(state.created_slot, &id, values.len() as u16, 0, &values);
    send(&f.chain, &[fund_staging, stage], &f.owner);
    let commit = f
        .vault
        .commit_check_values(state.created_slot, state.version, &id);
    assert!(!try_send(
        &f.chain,
        &[vault::bind_check_values_update(commit)],
        &f.owner
    ));
    assert_eq!(
        values_on_the_ledger(&f).unwrap(),
        f.config.check_values().unwrap()
    );
    let (_, signed) = f.signed(&f.installed(), 1, 2 * TOKEN);
    assert_eq!(ledger_error(&f, &signed), None);
}

#[test]
fn a_write_rejects_a_non_boolean_assertion_operand() {
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let f = custom_fixture(TOKEN);
    let state = f.state();
    // assert!(amount == 1 || 0), with an empty parameter map.
    let mut plan = vec![1, 1, 2, 5, 3, 4, 2, 0, 0];
    plan.extend(1_i128.to_le_bytes());
    plan.push(0);
    plan.extend(0_i128.to_le_bytes());
    let mut blob = (plan.len() as u16).to_le_bytes().to_vec();
    blob.extend(plan);
    blob.extend(vault::check_values(&BTreeMap::new()).unwrap());
    let rent = f
        .chain
        .deposit((vault::CHECK_STATE_HEAD + blob.len() + 4) as u64)
        .unwrap();
    let fund = allowit_solana::loader::transfer(&address(&f.owner), &f.vault.check_state(), rent);
    let write = f
        .vault
        .set_check_values(state.created_slot, state.version, &blob);
    assert!(!try_send(&f.chain, &[fund, write], &f.owner));
    assert!(values_on_the_ledger(&f).is_none());
}

#[test]
fn a_rules_write_rejects_mixed_integer_comparison_types() {
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let f = custom_fixture(TOKEN);
    let state = f.state();
    // The version-1 encoding of `request.amount < cap`, with `cap` read as u32.
    let plan = [1, 1, 2, 3, 0, 2, 0, 1, 2, 3, b'c', b'a', b'p'];
    let mut blob = (plan.len() as u16).to_le_bytes().to_vec();
    blob.extend(plan);
    blob.extend(
        vault::check_values(&BTreeMap::from([(
            "cap".into(),
            allowit_core::policy::PolicyValue(AllowitValue::Int(10)),
        )]))
        .unwrap(),
    );
    let rent = f
        .chain
        .deposit((vault::CHECK_STATE_HEAD + blob.len() + 4) as u64)
        .unwrap();
    let fund = allowit_solana::loader::transfer(&address(&f.owner), &f.vault.check_state(), rent);
    let write = f
        .vault
        .set_check_values(state.created_slot, state.version, &blob);
    assert!(!try_send(&f.chain, &[fund, write], &f.owner));
    assert!(values_on_the_ledger(&f).is_none());
}

#[test]
fn abi3_rules_enforce_policy_expiry_at_ledger_time() {
    const SOURCE_WITH_EXPIRY: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::expires_at(ctx, &ctx.params[\"end\"].ok())?;
    Ok(())
}";
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(SOURCE_WITH_EXPIRY);
    let mut f = custom_fixture(3 * TOKEN);
    let end = NOW + 10;
    f.config.params = BTreeMap::from([(
        "end".into(),
        allowit_core::policy::PolicyValue(AllowitValue::Int(end.into())),
    )]);
    hold_values(&f.chain, &f.vault, &f.config);
    let installed = f.installed();
    // Both requests have the normal rail validity window. The vault enforces that deadline,
    // and passes the ledger time to the rules program for the policy's own cutoff.
    let (prepared, signed) = f.signed(&installed, 1, TOKEN);
    let metadata = prepared
        .0
        .provider()
        .prepared_metadata(&prepared.0)
        .unwrap();
    assert!(metadata.expires_at > end);
    assert_eq!(ledger_error(&f, &signed), None);
    let (_, signed) = f.signed(&installed, 2, TOKEN);
    {
        // The ledger's own clock too: a payment with an assertion sets the bank's time from it.
        let mut state = f.chain.0.lock().unwrap();
        state.clock = end;
        let mut clock = state.svm.get_sysvar::<solana_clock::Clock>();
        clock.unix_timestamp = end as i64;
        state.svm.set_sysvar(&clock);
    }
    let denial = ledger_error(&f, &signed).expect("the rules program denies at the policy cutoff");
    assert!(denial.contains("Custom(3001)"), "{denial}");
    assert_eq!(f.balance(&f.payee), TOKEN);
}

/// The shared rules program takes no vault state of a program that its code does not name: a
/// Custom vault of the vault program's code at another address, which pins the rules program,
/// gets no values, and the rail names no such wallet.
#[test]
fn the_shared_rules_program_refuses_a_vault_of_another_program() {
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let mut f = custom_fixture(TOKEN);
    f.config.params = plan_params(AllowitValue::Int(3_000), &f.payee_owner);
    let other = Vault {
        program: Address::new_from_array([42; 32]),
        ..f.vault
    };
    assert!(vault::rules_serve(DEVNET, &other.program).is_err());
    vault::rules_serve(DEVNET, &f.vault.program).unwrap();
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .add_program_from_file(other.program, program_file())
        .unwrap();
    let policy = StoredPolicy {
        check_program: vault::RULES_DEVNET.to_bytes(),
        ..f.config.stored_policy().unwrap()
    };
    let create = other
        .initialize(
            WalletKind::Custom,
            &address(&f.agent),
            &address(&f.server),
            &policy,
        )
        .unwrap();
    send(&f.chain, &[create], &f.owner);
    // The ledger's error of the owner's transaction of `ixs`, or `None` when it ran.
    let error = |ixs: &[Instruction]| {
        let mut state = f.chain.0.lock().unwrap();
        state.svm.expire_blockhash();
        let message = Message::new_with_blockhash(
            ixs,
            Some(&address(&f.owner)),
            &state.svm.latest_blockhash(),
        );
        let signature: [u8; 64] = f
            .owner
            .sign_bytes(&message.serialize())
            .unwrap()
            .try_into()
            .unwrap();
        state
            .svm
            .send_transaction(Transaction {
                signatures: vec![Signature::from(signature)],
                message,
            })
            .err()
            .map(|failed| format!("{:?}", failed.err))
    };
    let blob = f.config.check_values().unwrap();
    let deposit = f
        .chain
        .deposit((vault::CHECK_STATE_HEAD + blob.len() + 4) as u64)
        .unwrap();
    let created = |vault: &Vault| {
        let state = f.chain.0.lock().unwrap();
        let data = state.svm.get_account(&vault.state()).unwrap().data;
        u64::from_le_bytes(data[168..176].try_into().unwrap())
    };
    let version = |vault: &Vault| {
        let state = f.chain.0.lock().unwrap();
        let data = state.svm.get_account(&vault.state()).unwrap().data;
        u32::from_le_bytes(data[4..8].try_into().unwrap())
    };
    let write = |vault: &Vault| {
        error(&[
            allowit_solana::loader::transfer(&address(&f.owner), &vault.check_state(), deposit),
            vault.set_check_values(created(vault), version(vault), &blob),
        ])
    };
    let refused = write(&other).expect("a vault of another program gets no values");
    assert!(refused.contains("InvalidAccountOwner"), "{refused}");
    let refused = error(&[other.close_check_values(created(&other))]).unwrap();
    assert!(refused.contains("InvalidAccountOwner"), "{refused}");
    // The same write for the wallet of the network's vault program runs.
    assert_eq!(write(&f.vault), None);
    assert_eq!(values_on_the_ledger(&f).unwrap(), blob);
}

/// The journey of a wallet of the shared rules program under the vault program of this test
/// ([`EARLIER`]): the owner writes the plan with the values, the wallet pays and refuses by
/// the plan, and the owner's one close returns every deposit within one packet.
fn a_rules_wallet_is_created_pays_refuses_and_closes() -> VaultFixture {
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let int = |value: i128| allowit_core::policy::PolicyValue(AllowitValue::Int(value));
    let list = |items: Vec<AllowitValue>| {
        allowit_core::policy::PolicyValue(AllowitValue::List(items.into_iter().collect()))
    };
    let mut f = custom_fixture(40 * TOKEN);
    let payee_owner = allowit_core::Address::new(f.payee_owner.to_string());
    f.config.params = BTreeMap::from([
        ("payment_limit".to_string(), int(i128::from(5 * TOKEN))),
        (
            "operations".to_string(),
            list(vec![AllowitValue::Str(allowit_core::String::from(
                "transfer",
            ))]),
        ),
        (
            "daily_spending_limit".to_string(),
            int(i128::from(5 * TOKEN)),
        ),
        (
            "sellers".to_string(),
            list(vec![AllowitValue::Addr(payee_owner.clone())]),
        ),
        ("report_limit".to_string(), int(i128::from(3 * TOKEN))),
        ("deny_below".to_string(), int(3_000)),
        ("allow_above".to_string(), int(7_000)),
    ]);
    f.config.validate().unwrap();
    // The wallet's check program is the network's shared rules program, not one of its own.
    assert_eq!(f.vault.rules, Some(vault::RULES_DEVNET));
    assert_eq!(f.vault.check_program(), vault::RULES_DEVNET);
    assert_ne!(f.vault.own_check_program(), vault::RULES_DEVNET);
    let i = f.installed();
    // Nothing to upload: the code is on the ledger already.
    assert!(f.runtime.resources(&i).unwrap().code_present);
    // The code that the build gives such a source is its rules plan: the code hooks take it, and
    // upload nothing, also on a runtime with no sending account; another plan is refused.
    {
        use allowit_core::vendor::custom_build::CustomWalletBuild as _;
        let built = allowit_solana::custom_build::CUSTOM_BUILD
            .build(DEVNET, PLAN_SOURCE, std::path::Path::new("."))
            .unwrap();
        assert_eq!(built.code_hash, f.config.module_digest);
        assert!(
            f.runtime
                .check_buffer_upload(&f.config, &built.code)
                .unwrap()
                .is_empty()
        );
        assert!(
            f.runtime
                .prepare_code_within(&i, &built.code, 5_000, NOW)
                .unwrap()
                .is_none()
        );
        assert!(
            f.runtime
                .prepare_code_until(&i, &built.code, 5_000, f.validity())
                .unwrap()
                .is_none()
        );
        let other = allowit_solana::custom_build::plan_code(repeated_allowlist(2))
            .unwrap()
            .unwrap();
        for code in [other.as_slice(), b"not a plan"] {
            let refused = f.runtime.check_buffer_upload(&f.config, code).unwrap_err();
            assert!(
                refused.message.contains("rules plan"),
                "{}",
                refused.message
            );
            assert!(f.runtime.prepare_code_within(&i, code, 5_000, NOW).is_err());
        }
    }
    let error = f
        .runtime
        .prepare(
            &i,
            &f.runtime
                .request(
                    &i,
                    [1; 32],
                    Action::Transfer {
                        recipient: f.payee_owner.to_string(),
                        units: i128::from(TOKEN),
                    },
                    Some(&Accounting::default()),
                )
                .unwrap(),
            &Terms::default(),
            Some(&Accounting::default()),
            f.validity(),
        )
        .unwrap_err();
    assert!(
        error.message.contains("has not written"),
        "{}",
        error.message
    );

    // The code of the creation is the plan of the installation's source: the plan of another
    // source maps to the same program, and is refused.
    let other = PLAN_SOURCE.replace("<= 10_000", "<= 9_000");
    let refused = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Create {
                wasm: allowit_solana::custom_build::plan_code(&other)
                    .unwrap()
                    .unwrap(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
        .unwrap_err();
    assert!(
        refused.message.contains("another policy"),
        "{}",
        refused.message
    );

    // The creation's next transaction writes the plan and the values: the owner's client takes
    // exactly the write that it builds from its own installation.
    let step = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Create {
                // The code that the engine holds from the owner's build: the plan.
                wasm: allowit_solana::custom_build::plan_code(PLAN_SOURCE)
                    .unwrap()
                    .unwrap(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
        .unwrap();
    let info = step.0.provider().owner_info(&step.0).unwrap();
    let message = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    allowit_solana::vault_client::check_custom_values(&f.runtime, &f.config, &message).unwrap();
    // A second review of the creation's values, with a wider report limit, which the owner also
    // signed before either landed. The write that lands second fails: both name the vault's
    // version, and the check program writes the values once at a version.
    let narrow = f.config.clone();
    f.config
        .params
        .insert("report_limit".to_string(), int(i128::from(30 * TOKEN)));
    let wide = f
        .runtime
        .prepare_owner(
            &f.installed(),
            OwnerAction::Create {
                wasm: allowit_solana::custom_build::plan_code(PLAN_SOURCE)
                    .unwrap()
                    .unwrap(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            10_000,
            NOW,
        )
        .unwrap();
    let wide = owner_signs(&f, &wide);
    f.config = narrow;
    let before = f.state().version;
    assert_eq!(owner_step(&f, &step), Status::Confirmed);
    assert_eq!(f.state().version, before);
    f.runtime.broadcast_owner(&wide, None, NOW).unwrap();
    let receipt = f.runtime.observe_owner(&wide).unwrap().unwrap();
    assert_eq!(
        receipt
            .0
            .provider()
            .receipt_info(&receipt.0)
            .unwrap()
            .status,
        Status::Failed
    );
    let stored = {
        let state = f.chain.0.lock().unwrap();
        let account = state.svm.get_account(&f.vault.check_state()).unwrap();
        assert_eq!(account.owner, vault::RULES_DEVNET);
        vault::check_state_parts(&account.data, &f.vault.state())
            .unwrap()
            .values
            .to_vec()
    };
    assert_eq!(stored, f.config.check_values().unwrap());
    let plan = allowit_solana::custom_plan::plan(PLAN_SOURCE)
        .unwrap()
        .unwrap();
    let encoded = allowit_solana::custom_plan::encode(&plan).unwrap();
    assert_eq!(&stored[2..2 + encoded.len()], &encoded[..]);
    assert!(f.runtime.resources(&i).unwrap().wallet_present);

    // The program keeps the plan for the wallet's life: the owner's update writes the same plan
    // with its values again, and no other plan; and no values that lack a key that the plan
    // reads. A write after the creation's is an update's, at the vault's next version.
    let created = f.state().created_slot;
    let values = vault::check_values(&f.config.params).unwrap();
    let roles = f.config.roles().unwrap();
    let policy = f.config.stored_policy().unwrap();
    let write = |blob: &[u8]| {
        let next = f.state().version + 1;
        try_send(
            &f.chain,
            &[
                f.vault
                    .update_policy(next, &roles.agent, &roles.server, &policy),
                vault::bind_check_values_update(f.vault.set_check_values(created, next, blob)),
            ],
            &f.owner,
        )
    };
    let shorter =
        allowit_solana::custom_plan::values_blob(&plan[..plan.len() - 1], &values).unwrap();
    assert!(!write(&shorter));
    let mut fewer = f.config.params.clone();
    fewer.remove("deny_below");
    let lacking =
        allowit_solana::custom_plan::values_blob(&plan, &vault::check_values(&fewer).unwrap())
            .unwrap();
    assert!(!write(&lacking));
    assert!(write(&f.config.check_values().unwrap()));
    assert_eq!(f.state().version, 1);
    // A write that names a version that is gone, as a second attempt of the creation's write
    // that lands after the update, changes nothing; nor does a second write at this version.
    for named in [0, 1] {
        assert!(!try_send(
            &f.chain,
            &[f.vault
                .set_check_values(created, named, &f.config.check_values().unwrap())],
            &f.owner,
        ));
    }

    let pay = |i: &Installation, nonce, units: u64| {
        let (_, signed) = f.signed(i, nonce, units * TOKEN);
        f.runtime.broadcast(&signed, NOW).unwrap();
        f.runtime.status(&signed).unwrap()
    };
    // Four tokens are within the server's five a payment and over the report limit of three:
    // the program runs the plan's `payment_limit` on the owner's `report_limit` and refuses.
    assert_eq!(pay(&i, 3, 4), Status::Failed);
    assert_eq!(f.balance(&f.payee), 0);
    // Three pass; three more would be six of the day's five.
    assert_eq!(pay(&i, 4, 3), Status::Confirmed);
    assert_eq!(pay(&i, 5, 3), Status::Failed);
    assert_eq!(pay(&i, 6, 2), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 5 * TOKEN);

    // The owner closes the wallet: the check state's deposit returns with the vault's own, and
    // nobody else can close it.
    let lamports = |at: &Address| {
        let state = f.chain.0.lock().unwrap();
        state
            .svm
            .get_account(at)
            .map_or(0, |account| account.lamports)
    };
    let held = lamports(&f.vault.check_state());
    assert!(held > 0);
    let created = f.state().created_slot;
    let mut by_server = f.vault.close_check_values(created);
    by_server.accounts[1] = AccountMeta::new(address(&f.server), true);
    assert!(!try_send(&f.chain, &[by_server], &f.server));
    // The vault takes no close in the slot of its creation.
    f.chain.0.lock().unwrap().svm.warp_to_slot(510);
    // The program closes the check state only of a paused wallet: not alone, and not before the
    // vault's own close.
    assert!(!try_send(
        &f.chain,
        &[f.vault.close_check_values(created)],
        &f.owner
    ));
    assert!(!try_send(
        &f.chain,
        &[
            f.vault.open_owner_token_account(),
            f.vault.close_check_values(created),
            f.vault.close(f.state().version + 1),
        ],
        &f.owner,
    ));
    assert!(lamports(&f.vault.check_state()) == held && !f.state().paused);
    // Someone sent the wallet shares of the first vault that the rail lists, and the owner
    // staged a part of other values: the close leaves neither behind.
    let listed: Vec<vault::Tokenized> = allowit_solana::networks::test_vault_states(DEVNET)
        .iter()
        .map(|state| vault::Tokenized::of(&state.parse().unwrap(), &f.vault.mint))
        .collect();
    assert_eq!(listed.len(), 3);
    let recovers = vault::runs_vault_ops(&f.vault.program);
    if recovers {
        let mut state = f.chain.0.lock().unwrap();
        let mut shares = token_account(&state.svm, &listed[0].share_mint, &f.vault.state());
        shares.data[64..72].copy_from_slice(&(7 * TOKEN).to_le_bytes());
        state
            .svm
            .set_account(f.vault.share_account(&listed[0].share_mint), shares)
            .unwrap();
    }
    let staging = f.vault.check_staging();
    let part = [9u8; 64];
    let staged = f.chain.deposit(1_024).unwrap();
    assert!(try_send(
        &f.chain,
        &[
            allowit_solana::loader::transfer(&address(&f.owner), &staging, staged),
            f.vault.stage_check_values(created, &[8; 32], 512, 0, &part),
        ],
        &f.owner,
    ));
    assert!(lamports(&staging) > 0);
    // The rail's close recovers the shares of every listed vault, opens the owner's token
    // account, pauses the wallet, closes its check state and closes the vault, in one
    // transaction of one packet.
    let before = lamports(&address(&f.owner));
    let close = f.runtime.prepare_close(&i, 10_000, NOW).unwrap();
    let info = close.0.provider().owner_info(&close.0).unwrap();
    let message = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    // The signed transaction: one signature, then the message.
    let size = 1 + 64 + message.len();
    eprintln!(
        "The close of a rules wallet of the vault program {}: {size} bytes",
        f.vault.program
    );
    assert!(size <= 1_232, "{size} bytes");
    let decoded: Message = wincode::deserialize(&message).unwrap();
    let instructions = decoded.instructions.len();
    // The price of zero, the creation assertion, the recovery of three vaults, the owner's token
    // account, the pause, the check state's close, the vault's close and the memo.
    assert_eq!(instructions, if recovers { 3 + 7 } else { 7 });
    assert_eq!(owner_step(&f, &close), Status::Confirmed);
    assert_eq!(lamports(&f.vault.check_state()), 0);
    assert_eq!(lamports(&staging), 0);
    assert_eq!(lamports(&f.vault.state()), 0);
    assert_eq!(lamports(&f.vault.token_account()), 0);
    for tv in &listed {
        assert_eq!(lamports(&f.vault.share_account(&tv.share_mint)), 0);
    }
    if recovers {
        assert_eq!(
            f.balance(&f.vault.owner_share_account(&listed[0].share_mint)),
            7 * TOKEN
        );
    }
    // The owner pays for the asset account and, if there were shares, for the receiving share account.
    let opened = if recovers { 2 } else { 1 } * f.chain.deposit(165).unwrap();
    assert!(lamports(&address(&f.owner)) + opened > before + held + staged - 10_000);
    assert!(f.runtime.wallet_closed(&i, 0).unwrap().is_some());
    f
}

/// The values of the wallet of [`PLAN_SOURCE`]: a payee that the sellers hold, three tokens a
/// report, five a day, and the thresholds `deny_below` and 7,000.
fn plan_params(
    deny_below: AllowitValue,
    payee: &Address,
) -> BTreeMap<String, allowit_core::policy::PolicyValue> {
    let int = |value: i128| AllowitValue::Int(value);
    let list = |items: Vec<AllowitValue>| AllowitValue::List(items.into_iter().collect());
    [
        ("payment_limit", int(i128::from(5 * TOKEN))),
        (
            "operations",
            list(vec![AllowitValue::Str(allowit_core::String::from(
                "transfer",
            ))]),
        ),
        ("daily_spending_limit", int(i128::from(5 * TOKEN))),
        (
            "sellers",
            list(vec![AllowitValue::Addr(allowit_core::Address::new(
                payee.to_string(),
            ))]),
        ),
        ("report_limit", int(i128::from(3 * TOKEN))),
        ("deny_below", deny_below),
        ("allow_above", int(7_000)),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), allowit_core::policy::PolicyValue(value)))
    .collect()
}

/// Send the signed payment `signed` and give the ledger's error of it, or `None` when it ran.
fn ledger_error(f: &VaultFixture, signed: &Signed) -> Option<String> {
    let ran = |f: &VaultFixture| -> Vec<[u8; 64]> {
        f.chain
            .0
            .lock()
            .unwrap()
            .finalized
            .keys()
            .copied()
            .collect()
    };
    let before = ran(f);
    f.runtime.broadcast(signed, NOW).unwrap();
    let id = ran(f)
        .into_iter()
        .find(|id| !before.contains(id))
        .expect("the ledger took the payment");
    let state = f.chain.0.lock().unwrap();
    match state.svm.get_transaction(&Signature::from(id)).unwrap() {
        Ok(_) => None,
        Err(failed) => Some(format!("{:?}", failed.err)),
    }
}

/// A plan is the wallet's code. Within one life of the wallet it changes only when the owner
/// closes the check state and writes it again, and the program closes the check state only of a
/// paused wallet. So a payment that the agent and the server signed under one plan never runs
/// under another: the wallet pays again only after a resume, which moves its version.
#[test]
fn a_payment_that_was_signed_under_one_plan_never_runs_under_another() {
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let mut f = custom_fixture(40 * TOKEN);
    f.config.params = plan_params(AllowitValue::Int(3_000), &f.payee_owner);
    f.config.validate().unwrap();
    hold_values(&f.chain, &f.vault, &f.config);
    let i = f.installed();
    // Four tokens are over the plan's three a report: the wallet refuses this payment.
    let (_, signed) = f.signed(&i, 1, 4 * TOKEN);
    // The plan of the same policy without its limit of a report would let the payment through.
    let looser = PLAN_SOURCE.replace(
        "            allowit::payment_limit(ctx, &ctx.params[REPORT_LIMIT].ok())?;\n",
        "",
    );
    let plan = allowit_solana::custom_plan::plan(&looser).unwrap().unwrap();
    assert_ne!(
        plan,
        allowit_solana::custom_plan::plan(PLAN_SOURCE)
            .unwrap()
            .unwrap()
    );
    let other = allowit_solana::custom_plan::values_blob(
        &plan,
        &vault::check_values(&f.config.params).unwrap(),
    )
    .unwrap();
    let created = f.state().created_slot;
    let version = f.state().version;
    // The owner's transactions of this test name the blockhash that the signed payment names:
    // whether the ledger took `ixs`.
    let sent = |ixs: &[Instruction]| {
        let mut state = f.chain.0.lock().unwrap();
        let message = Message::new_with_blockhash(
            ixs,
            Some(&address(&f.owner)),
            &state.svm.latest_blockhash(),
        );
        let signature: [u8; 64] = f
            .owner
            .sign_bytes(&message.serialize())
            .unwrap()
            .try_into()
            .unwrap();
        state
            .svm
            .send_transaction(Transaction {
                signatures: vec![Signature::from(signature)],
                message,
            })
            .is_ok()
    };
    // The owner cannot write it over the wallet's plan, nor close the check state of the wallet
    // while it pays: a pause after the close, in the same transaction, is too late.
    let roles = f.config.roles().unwrap();
    let policy = f.config.stored_policy().unwrap();
    assert!(!sent(&[
        f.vault
            .update_policy(version + 1, &roles.agent, &roles.server, &policy),
        vault::bind_check_values_update(f.vault.set_check_values(created, version + 1, &other)),
    ]));
    assert!(!sent(&[
        f.vault.close_check_values(created),
        f.vault.set_pause(true, version + 1),
    ]));
    // Paused, the check state closes, and the next write starts it again with the other plan.
    // A close for another creation of the wallet closes nothing.
    assert!(sent(&[f.vault.set_pause(true, version + 1)]));
    assert!(!sent(&[f.vault.close_check_values(created + 1)]));
    assert!(sent(&[f.vault.close_check_values(created)]));
    assert!(values_on_the_ledger(&f).is_none());
    let deposit = f
        .chain
        .deposit((vault::CHECK_STATE_HEAD + other.len() + 4) as u64)
        .unwrap();
    assert!(sent(&[
        allowit_solana::loader::transfer(&address(&f.owner), &f.vault.check_state(), deposit),
        f.vault.set_check_values(created, version + 1, &other),
    ]));
    assert_eq!(values_on_the_ledger(&f).unwrap(), other);
    // The wallet pays nothing while it is paused, and its resume moves its version: the payment
    // that was signed under the first plan is refused, where the other plan would have paid it.
    assert!(sent(&[f.vault.set_pause(false, version + 2)]));
    let state = f.state();
    assert_eq!((state.version, state.paused), (version + 2, false));
    assert!(ledger_error(&f, &signed).is_some());
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Failed);
    assert_eq!(f.balance(&f.payee), 0);
}

/// A stop of the plan is the stop of a compiled policy. The ledger gives one error for a false
/// assertion and for a read of another type in the shared rules program, and the same one for a
/// read of another type in a program that was compiled from a source: the program did not
/// complete. A rule that refuses is another error in both: the program's denial.
#[test]
fn the_shared_rules_program_stops_as_a_compiled_policy_stops() {
    let int = |value: i128| allowit_core::policy::PolicyValue(AllowitValue::Int(value));
    let text = |text: &str| AllowitValue::Str(allowit_core::String::from(text));
    // The ledger's error of a payment of `units` tokens from a wallet with these values.
    let paid = |f: &mut VaultFixture,
                params: BTreeMap<String, allowit_core::policy::PolicyValue>,
                units: u64| {
        f.config.params = params;
        f.config.validate().unwrap();
        hold_values(&f.chain, &f.vault, &f.config);
        let i = f.installed();
        ledger_error(f, &f.signed(&i, 1, units * TOKEN).1)
    };

    // A program of the wallet's own, compiled from the sample policy, which reads `payment_cap`
    // as a number and refuses a payment over it.
    let compiled = |cap: AllowitValue, units: u64| {
        CHECK.set("authored_policy.so");
        VALUES.set(false);
        SOURCE.set(include_str!("../../../programs/check/policy/policy.rs"));
        let mut f = custom_fixture(40 * TOKEN);
        let params = BTreeMap::from([
            ("payment_limit".to_string(), int(i128::from(5 * TOKEN))),
            (
                "daily_spending_limit".to_string(),
                int(i128::from(5 * TOKEN)),
            ),
            ("daily_volume_limit".to_string(), int(i128::from(6 * TOKEN))),
            (
                "payment_cap".to_string(),
                allowit_core::policy::PolicyValue(cap),
            ),
            ("day_payments".to_string(), int(3)),
        ]);
        paid(&mut f, params, units)
    };
    let cap = AllowitValue::Int(i128::from(3 * TOKEN));
    assert_eq!(compiled(cap.clone(), 1), None);
    let compiled_denial = compiled(cap, 4).expect("a payment over the cap");
    let compiled_stop = compiled(text("three"), 1).expect("a cap that is no number");

    // The shared rules program with the plan of a source.
    let planned = |deny_below: AllowitValue, units: u64| {
        CHECK.set("allowit_rules.so");
        VALUES.set(false);
        SOURCE.set(PLAN_SOURCE);
        let mut f = custom_fixture(40 * TOKEN);
        let params = plan_params(deny_below, &f.payee_owner);
        paid(&mut f, params, units)
    };
    assert_eq!(planned(AllowitValue::Int(3_000), 1), None);
    let denial = planned(AllowitValue::Int(3_000), 4).expect("a payment over the report limit");
    let false_assertion = planned(AllowitValue::Int(8_000), 1).expect("thresholds out of order");
    let mistyped = planned(text("low"), 1).expect("a threshold that is no number");
    let out_of_range = planned(AllowitValue::Int(-1), 1).expect("a threshold below zero");

    assert!(denial.contains("Custom(3001)"), "{denial}");
    assert_eq!(denial, compiled_denial);
    assert!(
        compiled_stop.contains("ProgramFailedToComplete"),
        "{compiled_stop}"
    );
    for stop in [false_assertion, mistyped, out_of_range] {
        assert_eq!(stop, compiled_stop);
    }
}

/// The shared rules program takes no write that the rail could not serve: a plan of at most
/// 768 bytes, and values that make a check state of at most 2,048 bytes, which are staged only
/// within that bound.
#[test]
fn the_shared_rules_program_holds_a_write_to_the_rails_bounds() {
    use allowit_solana::custom_plan::{Step, encode, values_blob};
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let f = custom_fixture(TOKEN);
    let created = f.state().created_slot;
    let value = |value: AllowitValue| allowit_core::policy::PolicyValue(value);
    let key = "k".repeat(32);
    let rules = |count: usize| -> Vec<Step> {
        (0..count)
            .map(|_| Step::Rule {
                rule: "payment_limit",
                key: key.clone(),
            })
            .collect()
    };
    // The values: the param that the plan reads, and texts of `notes` bytes in all.
    let values = |notes: usize| {
        let mut params = BTreeMap::from([(key.clone(), value(AllowitValue::Int(5)))]);
        for (at, len) in (0..notes).step_by(256).enumerate() {
            let text = "n".repeat((notes - len).min(256));
            params.insert(
                format!("note_{at}"),
                value(AllowitValue::Str(allowit_core::String::from(text.as_str()))),
            );
        }
        vault::check_values(&params).unwrap()
    };
    // A transaction that funds the account at `at` for `len` bytes and then runs `writes`.
    let funded = |at: Address, len: usize, writes: Vec<Instruction>| {
        let deposit = f.chain.deposit(len as u64).unwrap();
        let held = account_on_the_ledger(&f, &at).map_or(0, |account| account.lamports);
        let fund = allowit_solana::loader::transfer(
            &address(&f.owner),
            &at,
            deposit.saturating_sub(held).max(1),
        );
        try_send(&f.chain, &[vec![fund], writes].concat(), &f.owner)
    };
    let version = f.state().version;
    let written = |blob: &[u8]| {
        funded(
            f.vault.check_state(),
            vault::CHECK_STATE_HEAD + blob.len() + 4,
            vec![f.vault.set_check_values(created, version, blob)],
        )
    };
    // A rule on a key of 32 bytes is 35 bytes: 21 of them and the plan's two first bytes are
    // 737 bytes, and 22 are 772.
    let (most, over) = (rules(21), rules(22));
    assert_eq!(encode(&most).unwrap().len(), 737);
    assert_eq!(encode(&over).unwrap().len(), 772);
    assert!(!written(&values_blob(&over, &values(0)).unwrap()));
    assert!(values_on_the_ledger(&f).is_none());
    let short = values_blob(&most, &values(0)).unwrap();
    assert!(written(&short));
    assert_eq!(values_on_the_ledger(&f).unwrap(), short);

    // A check state of 2,048 bytes: the head, the values, and the kept state's four bytes.
    let room = vault::MAX_CHECK_STATE - vault::CHECK_STATE_HEAD - 4;
    let sized = |len: usize| {
        // The notes that make the blob `len` bytes: each is ten bytes beside its text.
        let notes = len - short.len();
        let texts = notes - 10 * notes.div_ceil(266);
        let blob = values_blob(&most, &values(texts)).unwrap();
        assert_eq!(blob.len(), len);
        blob
    };
    let staged = |blob: &[u8], from: usize| {
        let end = blob.len().min(from + vault::STAGED_PART);
        funded(
            f.vault.check_staging(),
            vault::CHECK_STAGING_HEAD + blob.len(),
            vec![f.vault.stage_check_values(
                created,
                &vault::staging_id(blob),
                blob.len() as u16,
                from as u16,
                &blob[from..end],
            )],
        )
    };
    // One byte more than the room is not staged.
    assert!(!staged(&sized(room + 1), 0));
    assert!(account_on_the_ledger(&f, &f.vault.check_staging()).is_none());
    // Exactly the room is staged in three parts and committed: the check state is 2,048 bytes.
    let full = sized(room);
    for from in (0..full.len()).step_by(vault::STAGED_PART) {
        assert!(staged(&full, from), "{from}");
    }
    // The commit after the first write is the owner's update, at the vault's next version.
    let roles = f.config.roles().unwrap();
    assert!(funded(
        f.vault.check_state(),
        vault::MAX_CHECK_STATE,
        vec![
            f.vault.update_policy(
                version + 1,
                &roles.agent,
                &roles.server,
                &f.config.stored_policy().unwrap(),
            ),
            vault::bind_check_values_update(f.vault.commit_check_values(
                created,
                version + 1,
                &vault::staging_id(&full)
            )),
        ],
    ));
    assert_eq!(values_on_the_ledger(&f).unwrap(), full);
    assert_eq!(
        account_on_the_ledger(&f, &f.vault.check_state())
            .unwrap()
            .data
            .len(),
        vault::MAX_CHECK_STATE
    );
}

/// A source whose plan is at the bounds of a plan: 32 steps and 63 of its 64 conditions, 36 of
/// them reads of a param, in 760 of its 768 bytes.
fn largest_plan_source() -> String {
    let mut body = String::new();
    for at in 0..4 {
        body += &format!("    let limit_{at}: i128 = ctx.params[\"limit_{at}\"].ok();\n");
    }
    for at in 0..9 {
        let (a, b, c) = (at % 4, (at + 1) % 4, (at + 2) % 4);
        body += &format!("    assert!(limit_{a} <= limit_{b} && limit_{b} <= limit_{c});\n");
    }
    for _ in 0..19 {
        body += "    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;\n";
    }
    format!(
        "use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {{\n{body}    Ok(())\n}}\n"
    )
}

/// The heap of a program is 32 KiB, and a program frees nothing. The commit of the largest plan
/// with values at Core's bounds (three lists four deep of 61 flags are 64 values each, and the
/// params' size is at Core's limit) runs within it, and so does every payment after: the program
/// decodes the plan and the values once, and checks the values where they are.
#[test]
fn the_largest_plan_and_values_run_within_the_heap_of_the_program() {
    let source: &'static str = Box::leak(largest_plan_source().into_boxed_str());
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(source);
    let plan = allowit_solana::custom_plan::plan(source).unwrap().unwrap();
    let stored = allowit_solana::custom_plan::encode(&plan).unwrap();
    assert_eq!((plan.len(), stored.len()), (32, 760));

    let mut f = custom_fixture(40 * TOKEN);
    let value = |value: AllowitValue| allowit_core::policy::PolicyValue(value);
    let mut params = BTreeMap::from([(
        "payment_limit".to_string(),
        value(AllowitValue::Int(i128::from(5 * TOKEN))),
    )]);
    for at in 0..4 {
        params.insert(format!("limit_{at}"), value(AllowitValue::Int(7)));
    }
    for at in 0..3 {
        let mut list = AllowitValue::List(vec![AllowitValue::Bool(true); 61].into_iter().collect());
        for _ in 0..3 {
            list = AllowitValue::List(vec![list].into_iter().collect());
        }
        params.insert(format!("flags_{at}"), value(list));
    }
    f.config.params = params.clone();
    f.config.validate().unwrap();
    // One number more is over Core's limit of the params' size.
    params.insert("more".into(), value(AllowitValue::Int(1)));
    assert!(vault::check_values(&params).is_err());

    // The owner stages the plan and the values and commits them.
    let blob = f.config.check_values().unwrap();
    assert!(blob.len() > vault::STAGED_PART && blob.len() <= 2 * vault::STAGED_PART);
    let created = f.state().created_slot;
    let id = vault::staging_id(&blob);
    let fund = |at: Address, len: usize| {
        allowit_solana::loader::transfer(
            &address(&f.owner),
            &at,
            f.chain.deposit(len as u64).unwrap(),
        )
    };
    send(
        &f.chain,
        &[
            fund(
                f.vault.check_staging(),
                vault::CHECK_STAGING_HEAD + blob.len(),
            ),
            f.vault.stage_check_values(
                created,
                &id,
                blob.len() as u16,
                0,
                &blob[..vault::STAGED_PART],
            ),
        ],
        &f.owner,
    );
    send(
        &f.chain,
        &[f.vault.stage_check_values(
            created,
            &id,
            blob.len() as u16,
            vault::STAGED_PART as u16,
            &blob[vault::STAGED_PART..],
        )],
        &f.owner,
    );
    send(
        &f.chain,
        &[
            fund(
                f.vault.check_state(),
                vault::CHECK_STATE_HEAD + blob.len() + 4,
            ),
            f.vault.commit_check_values(created, f.state().version, &id),
        ],
        &f.owner,
    );
    assert_eq!(values_on_the_ledger(&f).unwrap(), blob);

    // Payments run the whole plan on those values.
    let i = f.installed();
    assert_eq!(ledger_error(&f, &f.signed(&i, 1, TOKEN).1), None);
    assert_eq!(ledger_error(&f, &f.signed(&i, 2, 2 * TOKEN).1), None);
    assert_eq!(f.balance(&f.payee), 3 * TOKEN);
}

/// The plan's assertion runs on chain: values whose thresholds the policy asserts against stop
/// every payment, as the compiled source stops. Here the ledger holds such values, written
/// around the owner's client, which refuses them.
#[test]
fn the_shared_rules_program_runs_the_plans_assertion_on_chain() {
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let int = |value: i128| allowit_core::policy::PolicyValue(AllowitValue::Int(value));
    let list = |items: Vec<AllowitValue>| {
        allowit_core::policy::PolicyValue(AllowitValue::List(items.into_iter().collect()))
    };
    let values = |deny_below: i128, payee: &Address| {
        BTreeMap::from([
            ("payment_limit".to_string(), int(i128::from(5 * TOKEN))),
            (
                "operations".to_string(),
                list(vec![AllowitValue::Str(allowit_core::String::from(
                    "transfer",
                ))]),
            ),
            (
                "daily_spending_limit".to_string(),
                int(i128::from(5 * TOKEN)),
            ),
            (
                "sellers".to_string(),
                list(vec![AllowitValue::Addr(allowit_core::Address::new(
                    payee.to_string(),
                ))]),
            ),
            ("report_limit".to_string(), int(i128::from(3 * TOKEN))),
            ("deny_below".to_string(), int(deny_below)),
            ("allow_above".to_string(), int(7_000)),
        ])
    };
    // The test writes the values straight to the ledger: a payee that the sellers hold, and
    // thresholds in order. One payment passes.
    let mut f = custom_fixture(40 * TOKEN);
    f.config.params = values(3_000, &f.payee_owner);
    f.config.validate().unwrap();
    hold_values(&f.chain, &f.vault, &f.config);
    let i = f.installed();
    let pay = |i: &Installation, nonce, units: u64| {
        let (_, signed) = f.signed(i, nonce, units * TOKEN);
        f.runtime.broadcast(&signed, NOW).unwrap();
        f.runtime.status(&signed).unwrap()
    };
    assert_eq!(pay(&i, 1, 1), Status::Confirmed);
    // Thresholds out of order on the ledger: the assertion is false and the program stops.
    // The rail signs no payment while the ledger's values differ from the installation's, so
    // the payment is signed first and the values change after, as values that reached the
    // ledger around the owner's client would.
    let (_, signed) = f.signed(&i, 2, TOKEN);
    let mut bad = f.config.clone();
    bad.params = values(8_000, &f.payee_owner);
    hold_values(&f.chain, &f.vault, &bad);
    f.runtime.broadcast(&signed, NOW).unwrap();
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Failed);
    assert_eq!(f.balance(&f.payee), TOKEN);
}

#[test]
fn vault_receipt_omits_unverified_spending_counters() {
    use allowit_core::{
        DAILY_SPENDING_LIMIT,
        policy::PolicyValue,
        vendor::{
            execution::{LimitReport, Limits, Quantity},
            input::asset::AssetDisplay,
        },
    };
    use allowit_solana::client::{Backend, Client, Sent};
    use common::paid::{Kept as Journal, Server};
    use std::time::Duration;

    struct Reporting<'a>(Server<'a>, LimitReport);
    impl Backend for Reporting<'_> {
        fn origin(&self) -> &str {
            self.0.origin()
        }

        fn post(&self, path: &str, body: &serde_json::Value) -> Result<Sent> {
            let reply = self.0.post(path, body)?;
            let Sent::Reply(200, ref bytes) = reply else {
                return Ok(reply);
            };
            let mut document: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            if !document["receipt"].is_null() {
                document[Limits::KEY] = serde_json::json!([&self.1]);
            }
            Ok(Sent::Reply(200, serde_json::to_vec(&document).unwrap()))
        }
    }

    let mut f = fixture_of(Tier::Standard, 0, false);
    f.config.policy_source = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::daily_spending_limit(ctx, &ctx.params[allowit::DAILY_SPENDING_LIMIT])?;
    Ok(())
}
"
    .into();
    f.config.source_hash = source_hash(&f.config.policy_source);
    f.config.rules = vec![DAILY_SPENDING_LIMIT.into()];
    f.config.params.insert(
        DAILY_SPENDING_LIMIT.into(),
        PolicyValue(AllowitValue::Int(i128::from(2 * TOKEN))),
    );
    let create = f
        .vault
        .initialize(
            f.config.kind(),
            &address(&f.agent),
            &address(&f.server),
            &f.config.stored_policy().unwrap(),
        )
        .unwrap();
    send(&f.chain, &[create], &f.owner);
    mint_to_vault(&f.chain, &f.vault, &f.owner, 5 * TOKEN);

    let profile = serde_json::from_slice(&f.bundle()).unwrap();
    let amount = |units| {
        Quantity::new(
            i128::from(units),
            AssetDisplay {
                symbol: "USDC".into(),
                name: "USDC".into(),
                decimals: DECIMALS,
                native: false,
            },
        )
    };
    let backend = Reporting(
        Server::new(&f.runtime, f.installed(), &f.server),
        LimitReport {
            param: DAILY_SPENDING_LIMIT.into(),
            limit: amount(10 * TOKEN),
            spent: amount(TOKEN),
            remaining: amount(9 * TOKEN),
        },
    );
    let journal = Journal::default();
    let client = Client {
        backend: &backend,
        records: &journal,
        profile: &profile,
        agent: &f.agent,
        clock: &|| Ok(NOW),
        chain: Some(&f.runtime),
        sleep: &|_| {},
    };
    let executed = client
        .execute(
            "standard-payment",
            &f.payee_owner.to_string(),
            TOKEN,
            Duration::ZERO,
        )
        .unwrap();
    let readback = client.status("standard-payment", Duration::ZERO).unwrap();
    assert_eq!(f.state().figures.day_spent, i128::from(TOKEN));
    for outcome in [executed, readback] {
        assert_eq!(outcome.status, Status::Confirmed);
        assert_eq!(
            outcome.document["settlement"]["amount"]["units"],
            TOKEN.to_string()
        );
        assert!(
            outcome.document.get(Limits::KEY).is_none(),
            "{}",
            outcome.document
        );
    }
}

/// A contract wallet pays a seller that takes the proof of a settled transfer: the server sends
/// its transfer to the seller's wallet address, and the proof names the settled transaction. An
/// x402 `exact` offer is not for it: the refusal names the wallet kind that pays one, before
/// the server hears of the payment.
#[test]
fn a_contract_wallet_pays_a_seller_by_the_proof_of_a_settled_transfer() {
    use allowit_core::vendor::paid_service::SettledBy;
    use common::paid::{Kept as Journal, Seller, Server};
    use std::time::Duration;
    const PRICE: u64 = 20_000;
    for tier in [Tier::Simple, Tier::Standard] {
        let f = fixture(tier, 10 * TOKEN);
        let profile: PublicProfile = serde_json::from_slice(&f.bundle()).unwrap();
        let journal = Journal::default();
        let server = Server::new(&f.runtime, f.installed(), &f.server);
        let client = allowit_solana::client::Client {
            backend: &server,
            records: &journal,
            profile: &profile,
            agent: &f.agent,
            clock: &|| Ok(NOW),
            chain: Some(&f.runtime),
            sleep: &|_| {},
        };
        // The seller offers both forms, as the Devnet test sellers do.
        let seller = Seller {
            pay_to: f.payee_owner,
            units: PRICE,
            challenge_id: "northwind.0.1800000000.a1b2c3",
            issued_at: NOW,
            expires_at: NOW + 30,
            facilitator: Some(address(&signer(40))),
            settled: true,
            timeout: 600,
        };
        let challenge = seller.challenge().unwrap();
        assert_eq!(challenge.settled_by, SettledBy::Payer);
        let context = challenge.context();
        let outcome = client
            .pay_seller("call-0001", &context, None, None, Duration::ZERO)
            .unwrap();
        assert_eq!(outcome.status, Status::Confirmed, "{tier:?}");
        assert_eq!(f.balance(&f.payee), PRICE);
        assert_eq!(f.balance(&f.vault.token_account()), 10 * TOKEN - PRICE);
        // The request is the wallet's transfer to the seller's wallet address, which the vault
        // checks on the ledger; the preparation names what it buys.
        let calls = server.calls.borrow().clone();
        assert_eq!(server.phases(), ["prepare", "submit"]);
        assert_eq!(calls[0]["request"]["recipient"], f.payee_owner.to_string());
        assert_eq!(
            calls[0]["request"]["purchase"]["guard"]["expiresAt"],
            NOW + 30
        );
        assert_eq!(
            serde_json::to_value(&server.prepared.borrow()["call-0001"]).unwrap()["vault"]["expiresAt"],
            NOW + 30
        );
        assert_eq!(calls[0]["paidService"]["challengeId"], seller.challenge_id);
        assert_eq!(outcome.document["paidService"], serde_json::json!(context));
        assert_eq!(
            outcome.document["settlement"]["amount"]["units"],
            PRICE.to_string()
        );
        let proof = allowit_solana::x402::proof(&challenge, &outcome.document).unwrap();
        assert_eq!(proof.header, "X-PAYMENT");
        seller.takes_settled(&f.chain, &proof, NOW).unwrap();
        // The same request ID reads the payment and pays nothing more.
        let again = client
            .pay_seller("call-0001", &context, None, None, Duration::ZERO)
            .unwrap();
        assert_eq!(again.document["signature"], outcome.document["signature"]);
        assert_eq!(f.balance(&f.payee), PRICE);

        // A seller that offers x402 `exact` only.
        let exact = Seller {
            settled: false,
            challenge_id: "quickfx.1.1800000000.0a0b0c",
            ..seller
        };
        let offer = exact.challenge().unwrap();
        assert_eq!(offer.settled_by, SettledBy::Seller);
        let asked = server.calls.borrow().len();
        let refused = client
            .pay_seller("call-0002", &offer.context(), None, None, Duration::ZERO)
            .err()
            .unwrap();
        assert_eq!(refused.message, allowit_solana::packets::EXACT_NEEDS_NATIVE);
        assert!(refused.message.contains("Native wallet"));
        let (fee_payer, memo, settle_within) =
            allowit_solana::x402::facilitated(&offer, "call-0002").unwrap();
        let named = allowit_solana::packets::Facilitator {
            fee_payer: fee_payer.to_string(),
            memo,
            settle_within,
        };
        let refused = client
            .pay_seller(
                "call-0002",
                &offer.context(),
                Some(named),
                None,
                Duration::ZERO,
            )
            .err()
            .unwrap();
        assert_eq!(refused.message, allowit_solana::packets::EXACT_NEEDS_NATIVE);
        assert_eq!(server.calls.borrow().len(), asked, "nothing was asked");
        assert_eq!(f.balance(&f.payee), PRICE);

        // A long offer still uses the server's shorter preparation lifetime.
        let late_offer = Seller {
            expires_at: NOW + 70,
            ..seller
        }
        .challenge()
        .unwrap();
        let late = client
            .pay_seller(
                "call-0003",
                &late_offer.context(),
                None,
                None,
                Duration::ZERO,
            )
            .unwrap();
        assert_eq!(late.status, Status::Confirmed, "{tier:?}");
        assert!(blockhash_end(
            server.prepared.borrow()["call-0003"]
                .metadata()
                .unwrap()
                .expires_at
        ));
        assert_eq!(f.balance(&f.payee), 2 * PRICE);

        // Hold a separately signed transfer until the short offer ends on the ledger's clock.
        let rt = &f.runtime;
        let i = f.installed();
        let mut request: allowit_solana::packets::Request =
            serde_json::from_value(calls[0]["request"].clone()).unwrap();
        request.nonce = [42; 32];
        let request = rt
            .read_request(&i, &serde_json::to_vec(&request).unwrap())
            .unwrap();
        let prepared = rt
            .prepare(
                &i,
                &request,
                &Terms::default(),
                Some(&Accounting::default()),
                f.validity(),
            )
            .unwrap();
        let signatures = [
            rt.sign(&i, &prepared, &f.agent, NOW).unwrap(),
            rt.sign(&i, &prepared, &f.server, NOW).unwrap(),
        ];
        let signed = rt.authorize(&i, &prepared, &signatures, NOW).unwrap();
        // The harness sets the Clock from its ledger time when Lighthouse runs.
        f.chain.0.lock().unwrap().clock = NOW + 30;
        rt.broadcast(&signed, NOW).unwrap();
        assert_eq!(rt.status(&signed).unwrap(), Status::Failed);
        assert_eq!(f.balance(&f.payee), 2 * PRICE);
    }
}
#[test]
fn the_local_owner_funds_pauses_resumes_returns_and_closes_each_vault_kind() {
    use allowit_core::vendor::owner::{WalletStep, WalletStepAction::*};
    use allowit_solana::owner_client::{
        params::verify_on,
        steps::{fund_on, wallet_step_on},
    };
    use std::cell::Cell;

    for tier in [Tier::Simple, Tier::Standard, Tier::Custom] {
        if tier == Tier::Custom {
            CHECK.set("authored_policy.so");
        }
        let f = fixture(tier, 3 * TOKEN);
        {
            let mut state = f.chain.0.lock().unwrap();
            let slot = state.svm.get_sysvar::<solana_clock::Clock>().slot;
            state.svm.warp_to_slot(slot + 1);
        }
        let book = Book::default();
        let confirmations = Cell::new(0);
        let confirm = |statement: &str| {
            assert!(statement.contains(&f.config.wallet));
            confirmations.set(confirmations.get() + 1);
            Ok(())
        };
        let step = |request_id, action| {
            let r = || WalletStep {
                document: b"",
                request_id,
                fee_limit: "5000",
                action,
                confirm: &confirm,
            };
            wallet_step_on(&f.runtime, &book, &f.owner, &f.config, r()).unwrap_err();
            let kept = book.load(request_id).unwrap().unwrap();
            let result = wallet_step_on(&f.runtime, &book, &f.owner, &f.config, r()).unwrap();
            assert_eq!(
                result["transactions"][0]["transactionHash"],
                bs58::encode(kept.signature).into_string()
            );
        };
        let read = || verify_on(&f.runtime, &f.config, &serde_json::Value::Null).unwrap();
        assert!(read().matches);
        let owner_ata = f.vault.owner_token_account();
        let mut source = token_account(
            &f.chain.0.lock().unwrap().svm,
            &f.vault.mint,
            &f.vault.owner,
        );
        source.data[64..72].copy_from_slice(&(2 * TOKEN).to_le_bytes());
        f.chain
            .0
            .lock()
            .unwrap()
            .svm
            .set_account(owner_ata, source)
            .unwrap();
        let balance = f.balance(&owner_ata);
        let fund = || fund_on(&f.runtime, &book, &f.owner, &f.config, "fund", TOKEN);
        fund().unwrap_err();
        fund().unwrap();
        assert_eq!(f.balance(&owner_ata), balance - TOKEN);
        assert_eq!(f.balance(&f.vault.token_account()), 4 * TOKEN);
        step("pause", Pause);
        assert!(read().state.paused);
        step("resume", Resume);
        assert!(!read().state.paused);

        // The engine's return prepares the same kind of withdrawal without closing the vault.
        let packet = f
            .runtime
            .prepare_owner(
                &f.installed(),
                OwnerAction::Recover {
                    units: None,
                    recipient: None,
                },
                5_000,
                NOW,
            )
            .unwrap();
        assert_eq!(
            packet.0.provider().owner_info(&packet.0).unwrap().action,
            "withdraw"
        );
        step("some", Withdraw { amount: Some("1") });
        step("all", Withdraw { amount: None });
        assert_eq!(f.balance(&owner_ata), balance + 3 * TOKEN);
        assert!(read().matches);
        step("close", Close);
        assert!(!read().matches);
        let bank = f.chain.0.lock().unwrap();
        assert!(bank.svm.get_account(&f.vault.state()).is_none());
        if tier == Tier::Custom {
            assert!(bank.svm.get_account(&f.vault.check_state()).is_none());
        }
        assert_eq!(confirmations.get(), 5);
    }
}

#[test]
fn a_simple_vault_updates_its_version_and_keeps_policy_values_on_the_server() {
    use allowit_core::vendor::runtime::ParamsUpdate;

    let f = fixture(Tier::Simple, 3 * TOKEN);
    let version = f.state().version;
    let update = ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: Some(u64::from(version)),
        changes: BTreeMap::from([(
            "payment_limit".into(),
            allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(TOKEN))),
        )]),
    };
    let packet = f
        .runtime
        .prepare_params_update(&f.installed(), &update, 5_000, NOW)
        .unwrap();
    assert_eq!(owner_step(&f, &packet), Status::Confirmed);
    let state = f.state();
    assert_eq!(state.version, version + 1);
    assert!(state.params.is_empty());
    assert_eq!(f.balance(&f.vault.token_account()), 3 * TOKEN);
}

#[test]
fn legacy_layout3_custom_vault_closes() {
    // This check fixture has no owner cleanup instruction, even when layout-3 values exist.
    let f = custom_fixture(3 * TOKEN);
    let created = f.state().created_slot;
    let (before, vault_rent) = {
        let mut bank = f.chain.0.lock().unwrap();
        assert_eq!(
            bank.svm.get_account(&f.vault.check_state()).unwrap().data[0],
            vault::CHECK_STATE_LAYOUT,
        );
        bank.svm.warp_to_slot(created + 1);
        let rent = bank.svm.get_balance(&f.vault.state()).unwrap()
            + bank.svm.get_balance(&f.vault.token_account()).unwrap();
        (bank.svm.get_balance(&f.vault.owner).unwrap(), rent)
    };
    let close = f.runtime.prepare_close(&f.installed(), 5_000, NOW).unwrap();
    assert_eq!(owner_step(&f, &close), Status::Confirmed);
    assert_eq!(f.balance(&f.vault.owner_token_account()), 3 * TOKEN);
    let bank = f.chain.0.lock().unwrap();
    assert!(bank.svm.get_account(&f.vault.state()).is_none());
    assert!(bank.svm.get_account(&f.vault.token_account()).is_none());
    assert!(bank.svm.get_account(&f.vault.check_state()).is_some());
    let owner_accounts = 1 + allowit_solana::networks::test_vault_states(DEVNET).len();
    let opened = owner_accounts as u64 * bank.svm.minimum_balance_for_rent_exemption(165);
    assert_eq!(
        bank.svm.get_balance(&f.vault.owner).unwrap() + opened + 5_000,
        before + vault_rent
    );
}

/// A Custom wallet of the earlier vault program that the earlier shared rules deployment
/// serves, with its values installed (`EARLIER_RULES_SO` names that deployment's executable).
fn legacy_shared_rules_fixture() -> VaultFixture {
    let earlier = earlier_program();
    let archived = PathBuf::from(
        std::env::var_os("EARLIER_RULES_SO")
            .expect("Set EARLIER_RULES_SO to the archived rules executable"),
    );
    let file_digest = |file: &PathBuf| -> [u8; 32] {
        Sha256::digest(std::fs::read(file).unwrap_or_else(|error| {
            panic!(
                "Cannot read archived executable {}: {error}",
                file.display()
            )
        }))
        .into()
    };
    assert_eq!(file_digest(&earlier), vault::DEVNET_EARLIER_PROGRAM_SHA256);
    EARLIER.set(Some(earlier));
    SOURCE.set(PLAN_SOURCE);
    VALUES.set(false);
    let mut f = custom_fixture(3 * TOKEN);
    let program: Address = "35sfAzdJE4nxHBL3Ev4aHX9Nxf3s61GNbrXHvq4mLZBx"
        .parse()
        .unwrap();
    let digest = allowit_solana::config::hex32::decode(
        "4d2301e91688f2616ed19cdc9469af7503854650a6d85e8a95c6ec59916e20b4",
    )
    .unwrap();
    assert_eq!(file_digest(&archived), digest);
    let mut held = f.state();
    held.check_program = program.to_bytes();
    {
        let mut bank = f.chain.0.lock().unwrap();
        bank.svm.add_program_from_file(program, archived).unwrap();
        bank.programs.insert(
            program,
            Some(Program {
                immutable: true,
                digest,
            }),
        );
        let mut account = bank.svm.get_account(&f.vault.state()).unwrap();
        account.data = borsh::to_vec(&held).unwrap();
        bank.svm.set_account(f.vault.state(), account).unwrap();
        bank.svm.warp_to_slot(held.created_slot + 1);
    }
    f.config.module_digest = digest;
    f.config.params = plan_params(AllowitValue::Int(1), &f.payee_owner);
    f.vault.rules = Some(program);
    hold_values(&f.chain, &f.vault, &f.config);
    f
}

#[test]
#[ignore = "requires archived earlier vault and rules executables"]
fn legacy_shared_rules_vault_closes() {
    let f = legacy_shared_rules_fixture();
    // Both check accounts are funded, in addition to the vault and its token account.
    hold_partial_check_write(&f);
    let accounts = [
        f.vault.state(),
        f.vault.token_account(),
        f.vault.check_state(),
        f.vault.check_staging(),
    ];
    let (before, returned, opened) = {
        let bank = f.chain.0.lock().unwrap();
        (
            bank.svm.get_balance(&f.vault.owner).unwrap(),
            accounts
                .iter()
                .map(|at| bank.svm.get_balance(at).unwrap())
                .sum::<u64>(),
            bank.svm.minimum_balance_for_rent_exemption(165),
        )
    };
    let close = f.runtime.prepare_close(&f.installed(), 5_000, NOW).unwrap();
    assert_eq!(owner_step(&f, &close), Status::Confirmed);
    assert_eq!(f.balance(&f.vault.owner_token_account()), 3 * TOKEN);
    let bank = f.chain.0.lock().unwrap();
    assert!(accounts.iter().all(|at| bank.svm.get_account(at).is_none()));
    assert_eq!(
        bank.svm.get_balance(&f.vault.owner).unwrap() + opened + 5_000,
        before + returned
    );
}

/// Verify reads the values of a wallet of the earlier shared rules deployment past the plan
/// that its check state holds before them, as it reads those of the current deployment.
#[test]
#[ignore = "requires archived earlier vault and rules executables"]
fn verify_reads_earlier_shared_rules_values() {
    use allowit_core::policy::PolicyValue;
    use allowit_solana::owner_client::params::verify_on;

    let f = legacy_shared_rules_fixture();
    let result = verify_on(&f.runtime, &f.config, &serde_json::Value::Null).unwrap();
    assert_eq!(result.state.params, f.config.params);
    assert_eq!(
        result.state.params["payment_limit"],
        PolicyValue(AllowitValue::Int(5_000_000))
    );
    assert_eq!(
        result.state.params["deny_below"],
        PolicyValue(AllowitValue::Int(1))
    );
}

#[test]
fn custom_close_refuses_wrong_executable_digest() {
    CHECK.set("authored_policy.so");
    let f = custom_fixture(3 * TOKEN);
    hold_partial_check_write(&f);
    let mut config = f.config.clone();
    config.module_digest = [0x55; 32];
    let installed = Installation {
        config: serde_json::value::to_raw_value(&config).unwrap(),
        ..f.installed()
    };
    let error = f.runtime.prepare_close(&installed, 5_000, NOW).unwrap_err();
    assert!(
        error
            .message
            .contains("not the code that the installation names")
    );
}

#[test]
fn verify_reports_observed_vault_kind_on_mismatch() {
    use allowit_core::vendor::kinds::WalletKind;
    use allowit_solana::owner_client::params::verify_on;

    let f = vault_fixture(3 * TOKEN);
    let mut reviewed = f.config.clone();
    reviewed.tier = Some(Tier::Simple);
    reviewed.rules.clear();
    let result = verify_on(&f.runtime, &reviewed, &serde_json::Value::Null).unwrap();
    assert!(!result.matches);
    assert_eq!(result.state.wallet_kind, Some(WalletKind::Standard));
    assert_eq!(result.state.params, f.config.params);
    assert!(result.state.counters.is_some());
}

#[test]
fn verify_reads_observed_custom_params_on_kind_mismatch() {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::kinds::WalletKind;
    use allowit_solana::owner_client::params::verify_on;

    let f = custom_fixture(3 * TOKEN);
    let mut ledger = f.config.clone();
    ledger.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(i128::from(TOKEN))),
    );
    hold_values(&f.chain, &f.vault, &ledger);
    let mut reviewed = f.config.clone();
    reviewed.tier = Some(Tier::Simple);
    reviewed.rules.clear();
    reviewed.module_digest = vault::DEVNET_PROGRAM_SHA256;
    let result = verify_on(&f.runtime, &reviewed, &serde_json::Value::Null).unwrap();
    assert!(!result.matches);
    assert_eq!(result.state.wallet_kind, Some(WalletKind::Custom));
    assert_eq!(result.state.params, ledger.params);
}

#[test]
fn legacy_custom_vault_closes_without_calling_check_program() {
    let f = custom_fixture(3 * TOKEN);
    let check = f.vault.check_state();
    let created = f.state().created_slot;
    let (before, vault_rent) = {
        let mut bank = f.chain.0.lock().unwrap();
        let mut account = bank.svm.get_account(&check).unwrap();
        account.data[0] = 2;
        bank.svm.set_account(check, account).unwrap();
        bank.svm.warp_to_slot(created + 1);
        let rent = bank.svm.get_balance(&f.vault.state()).unwrap()
            + bank.svm.get_balance(&f.vault.token_account()).unwrap();
        (bank.svm.get_balance(&f.vault.owner).unwrap(), rent)
    };
    let close = f.runtime.prepare_close(&f.installed(), 5_000, NOW).unwrap();
    let info = close.info().unwrap();
    let message: Message =
        wincode::deserialize(&STANDARD.decode(info.signing_payload).unwrap()).unwrap();
    assert!(!message.account_keys.contains(&f.vault.check_program()));
    assert_eq!(owner_step(&f, &close), Status::Confirmed);
    assert_eq!(f.balance(&f.vault.owner_token_account()), 3 * TOKEN);
    let bank = f.chain.0.lock().unwrap();
    assert!(bank.svm.get_account(&f.vault.state()).is_none());
    assert!(bank.svm.get_account(&f.vault.token_account()).is_none());
    let owner_accounts = 1 + allowit_solana::networks::test_vault_states(DEVNET).len();
    let opened = owner_accounts as u64 * bank.svm.minimum_balance_for_rent_exemption(165);
    assert_eq!(
        bank.svm.get_balance(&f.vault.owner).unwrap() + opened + 5_000,
        before + vault_rent
    );
}

#[test]
fn custom_close_recovers_staging_created_after_preparation() {
    CHECK.set("authored_policy.so");
    VALUES.set(false);
    let f = custom_fixture(3 * TOKEN);
    let staging = f.vault.check_staging();
    assert!(f.chain.account(&staging).unwrap().is_none());
    assert!(f.chain.account(&f.vault.check_state()).unwrap().is_none());
    let created = f.state().created_slot;
    f.chain.0.lock().unwrap().svm.warp_to_slot(created + 1);
    let close = f.runtime.prepare_close(&f.installed(), 5_000, NOW).unwrap();
    hold_partial_check_write(&f);
    assert_eq!(owner_step(&f, &close), Status::Confirmed);
    assert!(f.chain.account(&staging).unwrap().is_none());
}

/// The creation's own write of a Custom wallet's values is bound to the check state as it was
/// read: values that were written for the same creation after the step was prepared stay, and
/// the step fails. They change only by an update, which moves the version.
#[test]
fn custom_first_write_refuses_values_installed_after_preparation() {
    CHECK.set("authored_policy.so");
    VALUES.set(false);
    SOURCE.set(include_str!("../../../programs/check/policy/policy.rs"));
    let int = |units: u64| allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(units)));
    let values = |cap: u64| {
        BTreeMap::from([
            ("daily_spending_limit".to_string(), int(5 * TOKEN)),
            ("daily_volume_limit".to_string(), int(6 * TOKEN)),
            ("payment_cap".to_string(), int(cap * TOKEN)),
            ("day_payments".to_string(), int(3)),
        ])
    };
    let mut f = custom_fixture(10 * TOKEN);
    f.config.params = values(5);
    f.config.validate().unwrap();
    let created = f.state().created_slot;
    f.chain.0.lock().unwrap().svm.warp_to_slot(created + 1);
    let create = |f: &VaultFixture, now| {
        f.runtime.prepare_owner(
            &f.installed(),
            OwnerAction::Create {
                wasm: Vec::new(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            5_000,
            now,
        )
    };
    let first = create(&f, NOW).unwrap();
    // The values with a cap of 1 token are written for the same creation before the step runs,
    // as the check program writes them.
    let mut other = f.config.clone();
    other.params = values(1);
    let one = other.check_values().unwrap();
    hold_values(&f.chain, &f.vault, &other);
    assert_eq!(owner_step(&f, &first), Status::Failed);
    assert_eq!(values_on_the_ledger(&f), Some(one));
    // The rail prepares no other write of the creation's values: the wallet has them.
    assert!(create(&f, NOW + 1).is_err());
}

/// The first staged part of a Custom creation locks the staging account's deposit. It is bound
/// to the check state as it was read, as the creation's own write is: values that were installed
/// for the same creation after the step was prepared make it fail, and no staging deposit is
/// locked. The part, its deposit, the assertion and the owner's tag fit one packet.
#[test]
fn custom_first_stage_refuses_values_installed_after_preparation() {
    CHECK.set("authored_policy.so");
    VALUES.set(false);
    SOURCE.set(include_str!("../../../programs/check/policy/policy.rs"));
    let int = |units: u64| allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(units)));
    let mut f = custom_fixture(10 * TOKEN);
    f.config.params = BTreeMap::from([
        ("daily_spending_limit".to_string(), int(5 * TOKEN)),
        ("daily_volume_limit".to_string(), int(6 * TOKEN)),
        ("payment_cap".to_string(), int(3 * TOKEN)),
        ("day_payments".to_string(), int(3)),
    ]);
    for at in 0..3 {
        f.config.params.insert(
            format!("note_{at}"),
            allowit_core::policy::PolicyValue(AllowitValue::Str(allowit_core::String::from(
                format!("{at}").repeat(240).as_str(),
            ))),
        );
    }
    f.config.validate().unwrap();
    let stored = f.config.check_values().unwrap();
    assert!(stored.len() > vault::DIRECT_VALUES);
    let created = f.state().created_slot;
    f.chain.0.lock().unwrap().svm.warp_to_slot(created + 1);
    let first = f
        .runtime
        .prepare_owner(
            &f.installed(),
            OwnerAction::Create {
                wasm: Vec::new(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            5_000,
            NOW,
        )
        .unwrap();
    let bytes = STANDARD
        .decode(first.info().unwrap().signing_payload)
        .unwrap();
    assert!(1 + 64 + bytes.len() <= 1_232, "{} bytes", bytes.len());
    let message: Message = wincode::deserialize(&bytes).unwrap();
    // The step stages the first part, after the assertion of the check state.
    let stage = &message.instructions[message.instructions.len() - 2];
    assert_eq!(
        message.account_keys[usize::from(stage.program_id_index)],
        f.vault.check_program()
    );
    assert_eq!(stage.data[0], vault::STAGE_CHECK_VALUES);
    // The price of zero comes first, then the assertion.
    assert_eq!(
        message.account_keys[usize::from(message.instructions[1].program_id_index)],
        allowit_solana::native::LIGHTHOUSE_PROGRAM
    );
    // The same values are installed for this creation before the step runs.
    hold_values(&f.chain, &f.vault, &f.config);
    assert_eq!(owner_step(&f, &first), Status::Failed);
    assert!(account_on_the_ledger(&f, &f.vault.check_staging()).is_none());
    assert_eq!(values_on_the_ledger(&f), Some(stored));
}

/// The creation's own write of a Custom wallet's values takes the place of the check state of
/// a closed wallet at the address, which names an earlier creation: the data assertion holds
/// that earlier creation, and the write runs.
#[test]
fn custom_first_write_replaces_the_check_state_of_an_earlier_creation() {
    CHECK.set("authored_policy.so");
    VALUES.set(false);
    SOURCE.set(include_str!("../../../programs/check/policy/policy.rs"));
    let int = |units: u64| allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(units)));
    let mut f = custom_fixture(10 * TOKEN);
    f.config.params = BTreeMap::from([
        ("daily_spending_limit".to_string(), int(5 * TOKEN)),
        ("daily_volume_limit".to_string(), int(6 * TOKEN)),
        ("payment_cap".to_string(), int(3 * TOKEN)),
        ("day_payments".to_string(), int(3)),
    ]);
    let created = f.state().created_slot;
    // The check state of the closed wallet: its values, of the creation one slot before.
    hold_values(&f.chain, &f.vault, &f.config);
    {
        let mut bank = f.chain.0.lock().unwrap();
        let mut account = bank.svm.get_account(&f.vault.check_state()).unwrap();
        account.data[33..41].copy_from_slice(&(created - 1).to_le_bytes());
        bank.svm
            .set_account(f.vault.check_state(), account)
            .unwrap();
        bank.svm.warp_to_slot(created + 1);
    }
    let first = f
        .runtime
        .prepare_owner(
            &f.installed(),
            OwnerAction::Create {
                wasm: Vec::new(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            5_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &first), Status::Confirmed);
    let account = account_on_the_ledger(&f, &f.vault.check_state()).unwrap();
    assert_eq!(account.data[33..41], created.to_le_bytes());
    assert_eq!(
        values_on_the_ledger(&f),
        Some(f.config.check_values().unwrap())
    );
}

fn hold_partial_check_write(f: &VaultFixture) {
    let created = f.state().created_slot;
    let mut bank = f.chain.0.lock().unwrap();
    let mut data = vec![0; vault::CHECK_STAGING_HEAD + 200];
    data[..8].copy_from_slice(&created.to_le_bytes());
    data[8..40].fill(8);
    data[40..42].copy_from_slice(&200u16.to_le_bytes());
    data[42..44].copy_from_slice(&64u16.to_le_bytes());
    data[44..108].fill(9);
    let lamports = bank.svm.minimum_balance_for_rent_exemption(data.len());
    bank.svm
        .set_account(
            f.vault.check_staging(),
            Account {
                lamports,
                data,
                owner: f.vault.check_program(),
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
}

#[test]
fn custom_initial_values_refuse_out_of_range_u32() {
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let mut f = custom_fixture(3 * TOKEN);
    f.config.params = plan_params(AllowitValue::Int(-1), &f.payee_owner);
    let error = f.runtime.check_program_deployment(&f.config).unwrap_err();
    assert!(
        error
            .message
            .contains("\"deny_below\" must fit its U32 read")
    );
    let create = |f: &VaultFixture| {
        f.runtime.prepare_owner(
            &f.installed(),
            OwnerAction::Create {
                wasm: Vec::new(),
                units: i128::from(TOKEN),
                fee_asset_units: 0,
            },
            5_000,
            NOW,
        )
    };
    assert_eq!(create(&f).unwrap_err().message, error.message);
    f.config.params = plan_params(AllowitValue::Int(1), &f.payee_owner);
    create(&f).unwrap();
}

#[test]
fn check_custom_update_refuses_out_of_range_u32() {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::runtime::ParamsUpdate;
    use allowit_solana::vault_client::check_custom_update;

    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(PLAN_SOURCE);
    let mut f = custom_fixture(3 * TOKEN);
    f.config.params = plan_params(AllowitValue::Int(1), &f.payee_owner);
    hold_values(&f.chain, &f.vault, &f.config);
    let update = |units| ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: Some(u64::from(f.state().version)),
        changes: BTreeMap::from([("deny_below".into(), PolicyValue(AllowitValue::Int(units)))]),
    };
    let prepare = |update: &ParamsUpdate| {
        f.runtime
            .prepare_params_update(&f.installed(), update, 5_000, NOW)
    };
    let valid = update(2);
    let packet = prepare(&valid).unwrap();
    let message = STANDARD
        .decode(packet.info().unwrap().signing_payload)
        .unwrap();
    let mut reviewed = f.config.clone();
    reviewed.params = valid.apply(&f.config.params).unwrap();
    check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap();
    for units in [-1, i128::from(u32::MAX) + 1] {
        let invalid = update(units);
        reviewed.params = invalid.apply(&f.config.params).unwrap();
        let err = check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap_err();
        assert!(err.message.contains("\"deny_below\" must fit its"));
        assert_eq!(prepare(&invalid).unwrap_err().message, err.message);
    }
}

/// A custom-policy source that no rules plan expresses (an assertion with arithmetic), whose
/// wallet takes a check program of its own: it reads the owner's `retries` as a `u32`.
const DEDICATED_U32_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let retries: u32 = ctx.params[\"retries\"].ok();
    assert!(retries + 1 > 1);
    Ok(())
}
";

/// A wallet with a check program of its own takes no value that the program's typed read
/// refuses: the client refuses the update before anything is signed, as it does for a wallet
/// of the shared rules program.
#[test]
fn dedicated_custom_update_refuses_out_of_range_u32() {
    dedicated_update_refuses_out_of_range_u32(DEDICATED_U32_SOURCE, 1, 2, U32_READ);
}

/// The refusal of a value that the typed read of `retries` cannot hold.
const U32_READ: &str = "\"retries\" must fit its U32 read";

/// A source that reads the owner's `retries` as a `u32` by `allowit::param`, whose binding names
/// the type of the read.
const PARAM_HELPER_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let retries: u32 = allowit::param(ctx, \"retries\");
    assert!(retries + 1 > 3);
    Ok(())
}
";

/// `allowit::param` reads the param as the type of its binding, as `ok` does: an update keeps
/// the value of `retries` in the range of a `u32`.
#[test]
fn dedicated_custom_update_refuses_out_of_range_param_helper() {
    dedicated_update_refuses_out_of_range_u32(PARAM_HELPER_SOURCE, 3, 4, U32_READ);
}

/// `allowit::param` with its key in a local binding reads the param that the binding names:
/// an update keeps the value of `retries` in the range of a `u32`.
#[test]
fn dedicated_custom_update_refuses_out_of_range_locally_bound_key() {
    const SOURCE_TEXT: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let retry_key = \"retries\";
    let retries: u32 = allowit::param(ctx, retry_key);
    assert!(retries + 1 > 3);
    Ok(())
}
";
    dedicated_update_refuses_out_of_range_u32(SOURCE_TEXT, 3, 4, U32_READ);
}

/// `allowit::param` with its key copied from another local binding reads the param that the
/// first binding names: an update keeps the value of `retries` in the range of a `u32`.
#[test]
fn dedicated_custom_update_refuses_out_of_range_aliased_key() {
    const SOURCE_TEXT: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let key = \"retries\";
    let alias = key;
    let retries: u32 = allowit::param(ctx, alias);
    assert!(retries + 1 > 3);
    Ok(())
}
";
    dedicated_update_refuses_out_of_range_u32(SOURCE_TEXT, 3, 4, U32_READ);
}

/// A local binding of the canonical constant `allowit::PAYMENT_LIMIT`, or a constant that names
/// it, gives a read the key `payment_limit`: an update keeps the payment limit in the range of
/// the `u32` read that takes it, as the payment would refuse a larger one at that read.
#[test]
fn dedicated_custom_update_refuses_out_of_range_canonical_key_alias() {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::runtime::ParamsUpdate;
    use allowit_solana::vault_client::check_custom_update;

    const BOUND: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let key = allowit::PAYMENT_LIMIT;
    let limit = allowit::param::<u32>(ctx, key);
    assert!(limit > 0);
    Ok(())
}
";
    const CONSTANT: &str = "use allowit::prelude::*;
const KEY: &str = allowit::PAYMENT_LIMIT;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let limit = allowit::param::<u32>(ctx, KEY);
    assert!(limit > 0);
    Ok(())
}
";
    for source in [BOUND, CONSTANT] {
        CHECK.set("authored_policy.so");
        SOURCE.set(source);
        assert!(!allowit_solana::custom_plan::has_plan(source));
        let mut f = custom_fixture(3 * TOKEN);
        assert!(f.vault.rules.is_none());
        f.config.params.insert(
            "payment_limit".into(),
            PolicyValue(AllowitValue::Int(3_000_000)),
        );
        hold_values(&f.chain, &f.vault, &f.config);
        let update = |units| ParamsUpdate {
            policy_id: "policy-1".into(),
            expected_revision: Some(u64::from(f.state().version)),
            changes: BTreeMap::from([(
                "payment_limit".into(),
                PolicyValue(AllowitValue::Int(units)),
            )]),
        };
        let prepare = |update: &ParamsUpdate| {
            f.runtime
                .prepare_params_update(&f.installed(), update, 5_000, NOW)
        };
        let valid = update(4_000_000);
        let packet = prepare(&valid).unwrap();
        let message = STANDARD
            .decode(packet.info().unwrap().signing_payload)
            .unwrap();
        let mut reviewed = f.config.clone();
        reviewed.params = valid.apply(&f.config.params).unwrap();
        check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap();
        let invalid = update(4_294_967_296);
        let err = prepare(&invalid).unwrap_err();
        assert!(
            err.message
                .contains("\"payment_limit\" must fit its U32 read"),
            "{}",
            err.message
        );
        reviewed.params = invalid.apply(&f.config.params).unwrap();
        let checked = check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap_err();
        assert_eq!(checked.message, err.message);
    }
}

/// A helper reads a `u32` param by a key that the source passes to it: the check cannot tell
/// which key the read takes, so it refuses every update of the wallet's values, also one that
/// the read would take, and an update to 4_294_967_296 is never written.
#[test]
fn dedicated_custom_update_refuses_out_of_range_key_passed_to_a_helper() {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::runtime::ParamsUpdate;
    use allowit_solana::vault_client::check_custom_update;

    const HELPER: &str = "use allowit::prelude::*;
fn limit(ctx: &AllowitContext, key: &str) -> u32 { allowit::param::<u32>(ctx, key) }
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    assert!(limit(ctx, allowit::PAYMENT_LIMIT) > 0);
    Ok(())
}
";
    CHECK.set("authored_policy.so");
    SOURCE.set(HELPER);
    assert!(!allowit_solana::custom_plan::has_plan(HELPER));
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    f.config.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(3_000_000)),
    );
    hold_values(&f.chain, &f.vault, &f.config);
    // No update is prepared, so the check has no signed message: it refuses before reading it.
    let message = Vec::<u8>::new();
    for units in [4_000_000, 4_294_967_296] {
        let update = ParamsUpdate {
            policy_id: "policy-1".into(),
            expected_revision: Some(u64::from(f.state().version)),
            changes: BTreeMap::from([(
                "payment_limit".into(),
                PolicyValue(AllowitValue::Int(units)),
            )]),
        };
        let err = f
            .runtime
            .prepare_params_update(&f.installed(), &update, 5_000, NOW)
            .unwrap_err();
        assert!(
            err.message.contains("a key that the check cannot tell"),
            "{}",
            err.message
        );
        let mut reviewed = f.config.clone();
        reviewed.params = update.apply(&f.config.params).unwrap();
        let checked = check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap_err();
        assert_eq!(checked.message, err.message);
    }
}

/// Two blocks bind the same name to the keys of a `u32` read and a `bool` read: each read takes
/// the key of the binding in scope, so an update of `retries` from 3 to 4 with `enabled` true is
/// prepared and checked.
#[test]
fn dedicated_custom_update_resolves_keys_in_scope() {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::runtime::ParamsUpdate;
    use allowit_solana::vault_client::check_custom_update;

    const SOURCE_TEXT: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    {
        let key = \"retries\";
        let retries: u32 = allowit::param(ctx, key);
        assert!(retries + 1 > 3);
    }
    {
        let key = \"enabled\";
        let enabled: bool = allowit::param(ctx, key);
        assert!(enabled);
    }
    Ok(())
}
";
    CHECK.set("authored_policy.so");
    SOURCE.set(SOURCE_TEXT);
    assert!(!allowit_solana::custom_plan::has_plan(SOURCE_TEXT));
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    f.config
        .params
        .insert("retries".into(), PolicyValue(AllowitValue::Int(3)));
    f.config
        .params
        .insert("enabled".into(), PolicyValue(AllowitValue::Bool(true)));
    hold_values(&f.chain, &f.vault, &f.config);
    let update = |units| ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: Some(u64::from(f.state().version)),
        changes: BTreeMap::from([("retries".into(), PolicyValue(AllowitValue::Int(units)))]),
    };
    let valid = update(4);
    let packet = f
        .runtime
        .prepare_params_update(&f.installed(), &valid, 5_000, NOW)
        .unwrap();
    let message = STANDARD
        .decode(packet.info().unwrap().signing_payload)
        .unwrap();
    let mut reviewed = f.config.clone();
    reviewed.params = valid.apply(&f.config.params).unwrap();
    check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap();
    let invalid = update(-1);
    let err = f
        .runtime
        .prepare_params_update(&f.installed(), &invalid, 5_000, NOW)
        .unwrap_err();
    assert!(err.message.contains(U32_READ), "{}", err.message);
}

/// A read whose type Rust infers from a later use may be compiled as any integer type that
/// `ok` reads: an update keeps its value in the range of all of them.
#[test]
fn dedicated_custom_update_refuses_out_of_range_inferred_u32() {
    dedicated_update_refuses_out_of_range_u32(INFERRED_U32_SOURCE, 3, 4, INFERRED_READ);
}

/// The refusal of an integer value of `retries` that a read of an inferred type may not hold.
const INFERRED_READ: &str = "\"retries\" is read with a type that the policy does not name";

/// A source that reads `retries` with a type that Rust infers from a later `u32` binding.
const INFERRED_U32_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let retries = ctx.params[\"retries\"].ok();
    let checked: u32 = retries;
    assert!(checked + 1 > 3);
    Ok(())
}
";

/// The first values of a wallet with a check program of its own hold no value for a read of an
/// inferred type, whatever its range: the creation is refused before its first transaction, and
/// the same read with its type named takes the values that fit it.
#[test]
fn dedicated_custom_first_write_refuses_out_of_range_inferred_u32() {
    use allowit_core::policy::PolicyValue;

    CHECK.set("authored_policy.so");
    SOURCE.set(INFERRED_U32_SOURCE);
    assert!(!allowit_solana::custom_plan::has_plan(INFERRED_U32_SOURCE));
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    for units in [-1, 0, 3, i128::from(u32::MAX), i128::from(u32::MAX) + 1] {
        f.config
            .params
            .insert("retries".into(), PolicyValue(AllowitValue::Int(units)));
        let error = f.runtime.check_program_deployment(&f.config).unwrap_err();
        assert!(
            error.message.contains(INFERRED_READ) && error.message.contains("first values"),
            "{}",
            error.message
        );
    }
    f.config.policy_source = DEDICATED_U32_SOURCE.into();
    for units in [0, 3, i128::from(u32::MAX)] {
        f.config
            .params
            .insert("retries".into(), PolicyValue(AllowitValue::Int(units)));
        if let Err(error) = f.runtime.check_program_deployment(&f.config) {
            assert!(!error.message.contains("retries"), "{}", error.message);
        }
    }
}

/// The first values supply each param that the policy reads, one read with a type that Rust
/// infers included: values without `retries` would stop every payment at its read, so the
/// creation is refused before its first transaction.
#[test]
fn dedicated_custom_first_write_refuses_missing_inferred_param() {
    use allowit_core::policy::PolicyValue;

    CHECK.set("authored_policy.so");
    SOURCE.set(INFERRED_U32_SOURCE);
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    f.config.params.remove("retries");
    f.config.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(5_000_000)),
    );
    let error = f.runtime.check_program_deployment(&f.config).unwrap_err();
    assert!(
        error
            .message
            .contains("reads the param \"retries\": the values must hold it"),
        "{}",
        error.message
    );
    f.config
        .params
        .insert("retries".into(), PolicyValue(AllowitValue::Int(3)));
    let error = f.runtime.check_program_deployment(&f.config).unwrap_err();
    assert!(error.message.contains(INFERRED_READ), "{}", error.message);
}

/// The first values hold no value for a read whose type Rust infers: the compiled read of
/// `retries` is a `u32`, which a flag cannot fill, so the creation is refused before its first
/// transaction, and a number too, which the check cannot tell a `u32` read from another.
#[test]
fn dedicated_custom_first_write_refuses_bool_for_inferred_u32() {
    use allowit_core::policy::PolicyValue;

    CHECK.set("authored_policy.so");
    SOURCE.set(INFERRED_U32_SOURCE);
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    f.config.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(5_000_000)),
    );
    f.config
        .params
        .insert("retries".into(), PolicyValue(AllowitValue::Bool(true)));
    let error = f.runtime.check_program_deployment(&f.config).unwrap_err();
    assert!(
        error.message.contains(INFERRED_READ) && error.message.contains("first values"),
        "{}",
        error.message
    );
    f.config
        .params
        .insert("retries".into(), PolicyValue(AllowitValue::Int(3)));
    let error = f.runtime.check_program_deployment(&f.config).unwrap_err();
    assert!(
        error.message.contains(INFERRED_READ) && error.message.contains("first values"),
        "{}",
        error.message
    );
}

/// Rust infers the type of `label` from the later `String` binding: a number in any integer
/// range is no value that the compiled read decodes, so the first values are refused.
#[test]
fn dedicated_custom_first_write_refuses_integer_for_inferred_string() {
    use allowit_core::policy::PolicyValue;

    const LABEL_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let label = allowit::param(ctx, \"label\");
    let checked: String = label;
    let _ = checked;
    Ok(())
}
";
    CHECK.set("authored_policy.so");
    SOURCE.set(LABEL_SOURCE);
    assert!(!allowit_solana::custom_plan::has_plan(LABEL_SOURCE));
    assert_eq!(
        allowit_solana::custom_plan::unnamed_reads(LABEL_SOURCE).unwrap(),
        ["label".to_owned()]
    );
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    f.config.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(5_000_000)),
    );
    f.config
        .params
        .insert("label".into(), PolicyValue(AllowitValue::Int(3)));
    let error = f.runtime.check_program_deployment(&f.config).unwrap_err();
    assert!(
        error
            .message
            .contains("\"label\" is read with a type that the policy does not name")
            && error.message.contains("first values"),
        "{}",
        error.message
    );
}

/// A canonical rule of a plan decodes its value first: `call_limit` takes a whole number of a
/// `u64`, so values that hold `allowed_calls` at -1 would stop every payment at the rule. The
/// first values and an update are refused before anything is signed. A source that no plan
/// expresses gives the same rule on its key, which a wallet of its own program holds alike.
#[test]
fn shared_custom_update_rejects_negative_aliased_call_limit() {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::runtime::ParamsUpdate;
    use allowit_solana::vault_client::check_custom_update;

    const CALLS_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::call_limit(ctx, &ctx.params[\"allowed_calls\"].ok())?;
    Ok(())
}
";
    const CALL_RULE: &str = "\"allowed_calls\" must be a value that its rule call_limit takes";
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(CALLS_SOURCE);
    assert!(allowit_solana::custom_plan::has_plan(CALLS_SOURCE));
    let mut f = custom_fixture(3 * TOKEN);
    let calls = |units: i128| {
        BTreeMap::from([(
            "allowed_calls".to_owned(),
            PolicyValue(AllowitValue::Int(units)),
        )])
    };
    f.config.params = calls(-1);
    let error = f.runtime.check_program_deployment(&f.config).unwrap_err();
    assert!(error.message.contains(CALL_RULE), "{}", error.message);
    f.config.params = calls(3);
    hold_values(&f.chain, &f.vault, &f.config);
    let update = |units| ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: Some(u64::from(f.state().version)),
        changes: calls(units),
    };
    let prepare = |update: &ParamsUpdate| {
        f.runtime
            .prepare_params_update(&f.installed(), update, 5_000, NOW)
    };
    let valid = update(4);
    let packet = prepare(&valid).unwrap();
    let message = STANDARD
        .decode(packet.info().unwrap().signing_payload)
        .unwrap();
    let mut reviewed = f.config.clone();
    reviewed.params = valid.apply(&f.config.params).unwrap();
    check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap();
    for units in [-1, i128::from(u64::MAX) + 1] {
        let invalid = update(units);
        reviewed.params = invalid.apply(&f.config.params).unwrap();
        let err = check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap_err();
        assert!(err.message.contains(CALL_RULE), "{}", err.message);
        assert_eq!(prepare(&invalid).unwrap_err().message, err.message);
    }
    let rules = allowit_solana::custom_plan::rule_reads(CALLS_SOURCE).unwrap();
    assert_eq!(rules, [("call_limit", "allowed_calls".to_owned())]);
    // The same rule in a source that no plan expresses.
    let dedicated = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::call_limit(ctx, &ctx.params[\"allowed_calls\"].ok())?;
    let retries: u32 = ctx.params[\"retries\"].ok();
    assert!(retries + 1 > 1);
    Ok(())
}
";
    assert!(!allowit_solana::custom_plan::has_plan(dedicated));
    assert_eq!(
        allowit_solana::custom_plan::rule_reads(dedicated).unwrap(),
        [("call_limit", "allowed_calls".to_owned())]
    );
}

/// A read whose type the source names as an `i128` takes any integer: an update of its value
/// from 3 to -1 is prepared and checked, and the payment limit that a canonical rule reads as
/// the value itself keeps its amount.
#[test]
fn dedicated_custom_update_accepts_signed_offset() {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::runtime::ParamsUpdate;
    use allowit_solana::vault_client::check_custom_update;

    const SOURCE_TEXT: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let offset: i128 = ctx.params[\"offset\"].ok();
    assert!(offset + 1 > -5);
    Ok(())
}
";
    CHECK.set("authored_policy.so");
    SOURCE.set(SOURCE_TEXT);
    assert!(!allowit_solana::custom_plan::has_plan(SOURCE_TEXT));
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    f.config
        .params
        .insert("offset".into(), PolicyValue(AllowitValue::Int(3)));
    f.config.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(i128::from(u32::MAX) + 1)),
    );
    hold_values(&f.chain, &f.vault, &f.config);
    let update = ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: Some(u64::from(f.state().version)),
        changes: BTreeMap::from([("offset".into(), PolicyValue(AllowitValue::Int(-1)))]),
    };
    let packet = f
        .runtime
        .prepare_params_update(&f.installed(), &update, 5_000, NOW)
        .unwrap();
    let message = STANDARD
        .decode(packet.info().unwrap().signing_payload)
        .unwrap();
    let mut reviewed = f.config.clone();
    reviewed.params = update.apply(&f.config.params).unwrap();
    check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap();
}

/// The same read with its key in parentheses, as Rust compiles it: the update keeps the
/// value in the range of the read.
#[test]
fn dedicated_custom_update_refuses_out_of_range_u32_for_parenthesized_key() {
    const SOURCE_TEXT: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let retries: u32 = ctx.params[(\"retries\")].ok();
    assert!(retries + 1 > 2);
    Ok(())
}
";
    dedicated_update_refuses_out_of_range_u32(SOURCE_TEXT, 3, 4, U32_READ);
}

/// A read whose type Rust infers from a later `Vec<Address>` binding takes a list of addresses
/// only: an update that keeps the list but puts a flag in it is refused before anything is
/// signed, by the preparation and by the owner's check alike.
#[test]
fn dedicated_custom_update_refuses_non_address_items_for_inferred_read() {
    refuses_non_address_items_for_inferred_read(false);
}

/// A list installed empty may be read as a `Vec<Address>` as well: an update keeps it a list of
/// addresses only.
#[test]
fn dedicated_custom_update_refuses_non_address_items_for_inferred_read_of_empty_list() {
    refuses_non_address_items_for_inferred_read(true);
}

fn refuses_non_address_items_for_inferred_read(installed_empty: bool) {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::runtime::ParamsUpdate;
    use allowit_solana::vault_client::check_custom_update;

    const SOURCE_TEXT: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let suppliers = allowit::param(ctx, \"suppliers\");
    let approved: Vec<Address> = suppliers;
    let _ = approved;
    Ok(())
}
";
    CHECK.set("authored_policy.so");
    SOURCE.set(SOURCE_TEXT);
    assert!(!allowit_solana::custom_plan::has_plan(SOURCE_TEXT));
    assert_eq!(
        allowit_solana::custom_plan::unnamed_reads(SOURCE_TEXT).unwrap(),
        ["suppliers".to_owned()]
    );
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    let owner = AllowitValue::Addr(allowit_core::Address::new(f.config.owner.clone()));
    let list = |items: Vec<AllowitValue>| PolicyValue(AllowitValue::List(items.into()));
    let installed = if installed_empty {
        vec![]
    } else {
        vec![owner.clone()]
    };
    f.config.params.insert("suppliers".into(), list(installed));
    hold_values(&f.chain, &f.vault, &f.config);
    let update = |value: PolicyValue| ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: Some(u64::from(f.state().version)),
        changes: BTreeMap::from([("suppliers".into(), value)]),
    };
    let prepare = |update: &ParamsUpdate| {
        f.runtime
            .prepare_params_update(&f.installed(), update, 5_000, NOW)
    };
    let valid = update(list(vec![owner.clone(), owner.clone()]));
    let packet = prepare(&valid).unwrap();
    let message = STANDARD
        .decode(packet.info().unwrap().signing_payload)
        .unwrap();
    let mut reviewed = f.config.clone();
    reviewed.params = valid.apply(&f.config.params).unwrap();
    check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap();
    for items in [
        vec![AllowitValue::Bool(true)],
        vec![owner.clone(), AllowitValue::Str("x".into())],
    ] {
        let invalid = update(list(items));
        let err = prepare(&invalid).unwrap_err();
        assert!(
            err.message
                .contains("\"suppliers\" is read with a type that the policy does not name"),
            "{}",
            err.message
        );
        reviewed.params = invalid.apply(&f.config.params).unwrap();
        let checked = check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap_err();
        assert_eq!(checked.message, err.message);
    }
}

fn dedicated_update_refuses_out_of_range_u32(
    source: &'static str,
    initial: i128,
    valid: i128,
    refusal: &str,
) {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::runtime::ParamsUpdate;
    use allowit_solana::vault_client::check_custom_update;

    CHECK.set("authored_policy.so");
    SOURCE.set(source);
    assert!(!allowit_solana::custom_plan::has_plan(source));
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    f.config
        .params
        .insert("retries".into(), PolicyValue(AllowitValue::Int(initial)));
    hold_values(&f.chain, &f.vault, &f.config);
    let update = |units| ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: Some(u64::from(f.state().version)),
        changes: BTreeMap::from([("retries".into(), PolicyValue(AllowitValue::Int(units)))]),
    };
    let prepare = |update: &ParamsUpdate| {
        f.runtime
            .prepare_params_update(&f.installed(), update, 5_000, NOW)
    };
    let valid = update(valid);
    let packet = prepare(&valid).unwrap();
    let message = STANDARD
        .decode(packet.info().unwrap().signing_payload)
        .unwrap();
    let mut reviewed = f.config.clone();
    reviewed.params = valid.apply(&f.config.params).unwrap();
    check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap();
    for units in [-1, i128::from(u32::MAX) + 1] {
        let invalid = update(units);
        let err = prepare(&invalid).unwrap_err();
        assert!(err.message.contains(refusal), "{}", err.message);
        reviewed.params = invalid.apply(&f.config.params).unwrap();
        let checked = check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap_err();
        assert_eq!(checked.message, err.message);
    }
}

/// A source whose check program reads the owner's `suppliers` as a list of addresses.
const ADDRESS_LIST_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?;
    let suppliers: Vec<Address> = allowit::param(ctx, \"suppliers\");
    let _ = suppliers;
    Ok(())
}
";

/// A read of a `Vec<Address>` takes a list of addresses only: an update that keeps the list
/// but puts a flag in it is refused before anything is signed, as a value of another type is.
#[test]
fn dedicated_custom_update_refuses_non_address_list_items() {
    use allowit_core::policy::PolicyValue;
    use allowit_core::vendor::runtime::ParamsUpdate;
    use allowit_solana::vault_client::check_custom_update;

    CHECK.set("authored_policy.so");
    SOURCE.set(ADDRESS_LIST_SOURCE);
    assert!(!allowit_solana::custom_plan::has_plan(ADDRESS_LIST_SOURCE));
    let mut f = custom_fixture(3 * TOKEN);
    assert!(f.vault.rules.is_none());
    let owner = AllowitValue::Addr(allowit_core::Address::new(f.payee_owner.to_string()));
    let list = |items: Vec<AllowitValue>| PolicyValue(AllowitValue::List(items.into()));
    f.config
        .params
        .insert("suppliers".into(), list(vec![owner.clone()]));
    hold_values(&f.chain, &f.vault, &f.config);
    let update = |value: PolicyValue| ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: Some(u64::from(f.state().version)),
        changes: BTreeMap::from([("suppliers".into(), value)]),
    };
    let prepare = |update: &ParamsUpdate| {
        f.runtime
            .prepare_params_update(&f.installed(), update, 5_000, NOW)
    };
    let valid = update(list(vec![owner.clone(), owner]));
    let packet = prepare(&valid).unwrap();
    let message = STANDARD
        .decode(packet.info().unwrap().signing_payload)
        .unwrap();
    let mut reviewed = f.config.clone();
    reviewed.params = valid.apply(&f.config.params).unwrap();
    check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap();
    let invalid = update(list(vec![AllowitValue::Bool(true)]));
    let err = prepare(&invalid).unwrap_err();
    assert!(
        err.message
            .contains("\"suppliers\" must fit its Addresses read"),
        "{}",
        err.message
    );
    reviewed.params = invalid.apply(&f.config.params).unwrap();
    let checked = check_custom_update(&f.runtime, &f.config, &reviewed, &message).unwrap_err();
    assert_eq!(checked.message, err.message);
}

#[test]
fn custom_update_rejects_stale_installed_values() {
    use allowit_core::{policy::PolicyValue, vendor::runtime::ParamsUpdate};
    use allowit_solana::vault_client::check_custom_update;
    CHECK.set("authored_policy.so");
    let f = custom_fixture(3 * TOKEN);
    let mut reviewed = f.config.clone();
    reviewed.params.insert(
        "note".into(),
        PolicyValue(AllowitValue::Str("before".into())),
    );
    hold_values(&f.chain, &f.vault, &reviewed);
    let update = ParamsUpdate {
        policy_id: "policy-1".into(),
        expected_revision: None,
        changes: BTreeMap::from([(
            "note".into(),
            PolicyValue(AllowitValue::Str("after".into())),
        )]),
    };
    let installed = Installation {
        config: serde_json::value::to_raw_value(&reviewed).unwrap(),
        ..f.installed()
    };
    let step = f
        .runtime
        .prepare_params_update(&installed, &update, 5_000, NOW)
        .unwrap();
    let message = STANDARD
        .decode(step.info().unwrap().signing_payload)
        .unwrap();
    let updated = allowit_solana::config::with_params_of(&reviewed, &update).unwrap();
    let mut ledger = reviewed.clone();
    ledger.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(i128::from(TOKEN))),
    );
    hold_values(&f.chain, &f.vault, &ledger);
    let error = check_custom_update(&f.runtime, &reviewed, &updated, &message).unwrap_err();
    assert!(
        error.message.contains("another update changed them"),
        "{}",
        error.message
    );
}

#[test]
fn custom_resume_refuses_stale_installed_values() {
    use allowit_core::policy::PolicyValue;
    let f = custom_fixture(10 * TOKEN);
    let mut state = f.chain.0.lock().unwrap();
    let mut paused = state.svm.get_account(&f.vault.state()).unwrap();
    let mut decoded = vault::VaultState::decode(&paused.data).unwrap();
    decoded.paused = true;
    paused.data = borsh::to_vec(&decoded).unwrap();
    state.svm.set_account(f.vault.state(), paused).unwrap();
    drop(state);
    let mut reviewed = f.config.clone();
    reviewed.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(i128::from(TOKEN))),
    );
    let installed = Installation {
        config: serde_json::value::to_raw_value(&reviewed).unwrap(),
        ..f.installed()
    };
    let action = || OwnerAction::SetPause { paused: false };
    assert!(
        f.runtime
            .prepare_owner(&f.installed(), action(), 5_000, NOW)
            .is_ok()
    );
    let error = f
        .runtime
        .prepare_owner(&installed, action(), 5_000, NOW)
        .unwrap_err();
    assert!(error.message.contains("values on the ledger"));
}

#[test]
fn custom_fund_refuses_stale_installed_values() {
    use allowit_core::policy::PolicyValue;
    use allowit_solana::owner_client::steps::fund_on;

    let f = custom_fixture(10 * TOKEN);
    let mut reviewed = f.config.clone();
    reviewed.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(i128::from(TOKEN))),
    );
    let book = Book::default();
    let error = fund_on(&f.runtime, &book, &f.owner, &reviewed, "fund", 10 * TOKEN).unwrap_err();
    assert!(
        error.message.contains("values on the ledger"),
        "{}",
        error.message
    );
    assert!(book.load("fund").unwrap().is_none());
    assert_eq!(f.chain.0.lock().unwrap().submissions, 0);
}

#[test]
fn return_all_refuses_a_stale_balance() {
    let f = vault_fixture(7 * TOKEN);
    let prepare = |now| {
        f.runtime
            .prepare_owner(
                &f.installed(),
                OwnerAction::Recover {
                    units: None,
                    recipient: None,
                },
                5_000,
                now,
            )
            .unwrap()
    };
    let packet = prepare(NOW);
    let token = f.vault.token_account();
    {
        let mut bank = f.chain.0.lock().unwrap();
        let mut held = bank.svm.get_account(&token).unwrap();
        held.data[64..72].copy_from_slice(&(10 * TOKEN).to_le_bytes());
        bank.svm.set_account(token, held).unwrap();
    }
    assert_eq!(owner_step(&f, &packet), Status::Failed);
    assert_eq!(f.balance(&token), 10 * TOKEN);
    assert!(
        f.chain
            .0
            .lock()
            .unwrap()
            .svm
            .get_account(&f.vault.owner_token_account())
            .is_none()
    );
    assert_eq!(owner_step(&f, &prepare(NOW + 1)), Status::Confirmed);
    assert_eq!(f.balance(&token), 0);
    assert_eq!(f.balance(&f.vault.owner_token_account()), 10 * TOKEN);
    assert!(!f.state().paused);
}

#[test]
fn custom_resume_refuses_wrong_executable_digest() {
    let f = custom_fixture(10 * TOKEN);
    let pause = f
        .runtime
        .prepare_owner(
            &f.installed(),
            OwnerAction::SetPause { paused: true },
            5_000,
            NOW,
        )
        .unwrap();
    assert_eq!(owner_step(&f, &pause), Status::Confirmed);
    let resume = || OwnerAction::SetPause { paused: false };
    assert!(
        f.runtime
            .prepare_owner(&f.installed(), resume(), 5_000, NOW)
            .is_ok()
    );

    let mut reviewed = f.config.clone();
    reviewed.module_digest = [0x55; 32];
    let installed = Installation {
        config: serde_json::value::to_raw_value(&reviewed).unwrap(),
        ..f.installed()
    };
    let error = f
        .runtime
        .prepare_owner(&installed, resume(), 5_000, NOW)
        .unwrap_err();
    assert!(
        error
            .message
            .contains("not the code that the installation names")
    );
}

#[test]
fn verify_reads_custom_values_and_counters_from_ledger() {
    use allowit_core::policy::PolicyValue;
    use allowit_solana::owner_client::params::verify_on;
    let f = custom_fixture(10 * TOKEN);
    let i = f.installed();
    for nonce in [1, 2] {
        let (_, signed) = f.signed(&i, nonce, TOKEN);
        f.runtime.broadcast(&signed, NOW).unwrap();
        assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
    }
    let mut ledger = f.config.clone();
    ledger.params.insert(
        "payment_limit".into(),
        PolicyValue(AllowitValue::Int(i128::from(TOKEN))),
    );
    hold_values(&f.chain, &f.vault, &ledger);
    let verification = verify_on(&f.runtime, &f.config, &serde_json::Value::Null).unwrap();
    assert!(!verification.matches);
    assert_eq!(verification.state.params, ledger.params);
    assert_eq!(verification.state.counters_from, "ledger");
    let counters = verification.state.counters.unwrap();
    assert_eq!((counters.calls, counters.nonce), (2, 2));
}

/// The owner stages `blob` in parts and commits it to a check state of `size` bytes; whether
/// the ledger took the commit.
fn write_staged(f: &VaultFixture, blob: &[u8], size: usize) -> bool {
    let created = f.state().created_slot;
    let id = vault::staging_id(blob);
    let total = blob.len() as u16;
    let staging = allowit_solana::loader::transfer(
        &address(&f.owner),
        &f.vault.check_staging(),
        f.chain
            .deposit((vault::CHECK_STAGING_HEAD + blob.len()) as u64)
            .unwrap(),
    );
    for (at, part) in blob.chunks(760).enumerate() {
        let stage = f
            .vault
            .stage_check_values(created, &id, total, (at * 760) as u16, part);
        let ixs = if at == 0 {
            vec![staging.clone(), stage]
        } else {
            vec![stage]
        };
        assert!(try_send(&f.chain, &ixs, &f.owner));
    }
    let state = allowit_solana::loader::transfer(
        &address(&f.owner),
        &f.vault.check_state(),
        f.chain.deposit(size as u64).unwrap(),
    );
    try_send(
        &f.chain,
        &[
            state,
            f.vault.commit_check_values(created, f.state().version, &id),
        ],
        &f.owner,
    )
}

/// A plan may repeat a rule: 32 `operations` steps on one list of 23 custom calls of the System
/// Program, each of the longest function name, and `transfer`, as much as the check state holds.
/// A rule answers from the request and its value alone, so the program runs a rule that an
/// earlier step already passed only once, and the payment stays within its compute budget.
#[test]
fn repeated_operations_rules_allow_transfer_within_payment_budget() {
    let mut source = String::from(
        "use allowit::prelude::*;
const OPS: &str = \"ops\";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
",
    );
    for _ in 0..allowit_solana::custom_plan::MAX_STEPS {
        source.push_str("    allowit::operations(ctx, &ctx.params[OPS].ok())?;\n");
    }
    source.push_str("    Ok(())\n}\n");
    let source: &'static str = Box::leak(source.into_boxed_str());
    let steps = allowit_solana::custom_plan::plan(source).unwrap().unwrap();
    assert_eq!(steps.len(), allowit_solana::custom_plan::MAX_STEPS);
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(source);
    let mut f = custom_fixture(40 * TOKEN);
    let mut ops: Vec<AllowitValue> = (0..23)
        .map(|at| {
            AllowitValue::Str(allowit_core::String::from(
                format!(
                    "custom:11111111111111111111111111111111.f{at:02}{}",
                    "a".repeat(29)
                )
                .as_str(),
            ))
        })
        .collect();
    ops.push(AllowitValue::Str(allowit_core::String::from("transfer")));
    f.config.params = BTreeMap::from([(
        "ops".to_string(),
        allowit_core::policy::PolicyValue(AllowitValue::List(ops.into_iter().collect())),
    )]);
    f.config.validate().unwrap();
    let blob = f.config.check_values().unwrap();
    let size = vault::check_state_len(source, blob.len()).unwrap();
    assert!(size > vault::MAX_CHECK_STATE - 100, "{size}");
    assert!(write_staged(&f, &blob, size));
    assert_eq!(values_on_the_ledger(&f), Some(blob));
    let i = f.installed();
    let (_, signed) = f.signed(&i, 1, TOKEN);
    assert_eq!(ledger_error(&f, &signed), None);
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), TOKEN);
}

/// A source of `steps` statements: the rule on the operations, then the rule on the sellers
/// again and again. Each of its steps reads the longest list that the wallet holds.
fn repeated_allowlist(steps: usize) -> &'static str {
    let mut source = String::from(
        "use allowit::prelude::*;
const SELLERS: &str = \"sellers\";
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::operations(ctx, &ctx.params[allowit::OPERATIONS].ok())?;
",
    );
    for _ in 1..steps {
        source.push_str("    allowit::destinations(ctx, &ctx.params[SELLERS].ok())?;\n");
    }
    source.push_str("    Ok(())\n}\n");
    Box::leak(source.into_boxed_str())
}

/// The heaviest plan pays within the shared rules program's heap, which the program never frees:
/// 32 steps, 31 of them the rule on a list of sellers as long as the check state holds, the
/// payee last; the program reads the list where it is and runs the repeated rule once, as a
/// compiled source of these calls takes no copy of it either (`crates/policy/tests/heap.rs`). One step more is no plan: the rail
/// makes none, and the program refuses its bytes at the write, so no payment ever meets it.
#[test]
fn the_heaviest_rules_plan_pays_and_one_step_more_is_refused_at_the_write() {
    let source = repeated_allowlist(allowit_solana::custom_plan::MAX_STEPS);
    let steps = allowit_solana::custom_plan::plan(source).unwrap().unwrap();
    assert_eq!(steps.len(), allowit_solana::custom_plan::MAX_STEPS);
    let more = repeated_allowlist(allowit_solana::custom_plan::MAX_STEPS + 1);
    assert!(allowit_solana::custom_plan::plan(more).unwrap().is_err());
    CHECK.set("allowit_rules.so");
    VALUES.set(false);
    SOURCE.set(source);
    let mut f = custom_fixture(40 * TOKEN);
    let list = |items: Vec<AllowitValue>| {
        allowit_core::policy::PolicyValue(AllowitValue::List(items.into_iter().collect()))
    };
    let seller = |key: Address| AllowitValue::Addr(allowit_core::Address::new(key.to_string()));
    // Other sellers of 44 characters each, as many as the check state holds, then the payee.
    let sellers = |count: u8| {
        let mut sellers: Vec<AllowitValue> = (0..)
            .map(|at: u8| Address::new_from_array([at.wrapping_add(100); 32]))
            .filter(|key| key.to_string().len() == 44)
            .take(usize::from(count))
            .map(seller)
            .collect();
        sellers.push(seller(f.payee_owner));
        list(sellers)
    };
    let params = |count: u8| {
        BTreeMap::from([
            (
                "operations".to_string(),
                list(vec![AllowitValue::Str(allowit_core::String::from(
                    "transfer",
                ))]),
            ),
            ("sellers".to_string(), sellers(count)),
        ])
    };
    let fits = |count: u8| {
        let mut config = f.config.clone();
        config.params = params(count);
        config
            .check_values()
            .and_then(|blob| vault::check_state_len(source, blob.len()))
            .is_ok()
    };
    let count = (1..64).take_while(|count| fits(*count)).last().unwrap();
    f.config.params = params(count);
    f.config.validate().unwrap();
    let blob = f.config.check_values().unwrap();
    let size = vault::check_state_len(source, blob.len()).unwrap();
    assert!(size > vault::MAX_CHECK_STATE - 46, "{size}");
    eprintln!(
        "The heaviest plan: {} steps on {} sellers, a check state of {size} bytes",
        steps.len(),
        count + 1
    );

    // The owner stages the values in parts and commits them: a write is the commit's.
    let write = |blob: &[u8]| write_staged(&f, blob, size);
    // One step more, with one seller less so that the check state holds it: the program takes
    // no plan of 33 steps.
    let mut plan = allowit_solana::custom_plan::encode(&steps).unwrap();
    plan[1] += 1;
    plan.extend_from_slice(&[0, 5, 7]);
    plan.extend_from_slice(b"sellers");
    let mut longer = (plan.len() as u16).to_le_bytes().to_vec();
    longer.extend_from_slice(&plan);
    longer.extend_from_slice(&vault::check_values(&params(count - 1)).unwrap());
    assert!(vault::check_state_len(source, longer.len()).unwrap() <= vault::MAX_CHECK_STATE);
    assert!(!write(&longer));
    assert_eq!(values_on_the_ledger(&f), None);
    // The heaviest plan is taken, and the wallet pays by it.
    assert!(write(&blob));
    assert_eq!(values_on_the_ledger(&f), Some(blob));
    let i = f.installed();
    let (_, signed) = f.signed(&i, 1, TOKEN);
    assert_eq!(ledger_error(&f, &signed), None);
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), TOKEN);
}
