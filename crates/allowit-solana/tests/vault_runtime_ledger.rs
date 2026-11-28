//! The rail's runtime with a vault wallet on a ledger: LiteSVM runs the vault program (built by
//! `scripts/build-sbf.sh`) with SPL Token, Compute Budget and Memo behind the runtime's `Chain`.
//! A server and an agent take a payment of a Standard vault through every step of
//! `RuntimeProvider`; the vault enforces its rules again on chain.
mod common;
use allowit_core::{
    AllowitValue,
    vendor::{kinds::WalletKind, runtime::Tier},
};
use allowit_solana::vault::{self, StoredPolicy, Vault, VaultState};
use common::*;
use std::path::PathBuf;

fn program_file() -> PathBuf {
    [
        std::env::var_os("SBF_OUT_DIR").map(PathBuf::from),
        std::env::var_os("CARGO_TARGET_DIR").map(|dir| PathBuf::from(dir).join("deploy")),
        Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy")),
    ]
    .into_iter()
    .flatten()
    .map(|dir| dir.join("allowit_vault.so"))
    .find(|file| file.exists())
    .expect("the vault program: run scripts/build-sbf.sh, or set SBF_OUT_DIR to its folder")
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
    let mut svm = LiteSVM::new();
    svm.add_program_from_file(vault::DEVNET_PROGRAM, program_file())
        .unwrap();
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
    let payee_owner = Address::new_from_array([7; 32]);
    let payee = Address::new_from_array([8; 32]);
    let account = token_account(&svm, &mint, &payee_owner);
    svm.set_account(payee, account).unwrap();
    let source = "pub async fn evaluate(ctx:&Context)->PolicyResult{Ok(())}";
    let mut config = WalletConfig {
        network: DEVNET.into(),
        policy_instance: [5; 32],
        wallet: String::new(),
        owner: address(&owner).to_string(),
        agent: address(&agent).to_string(),
        server: address(&server).to_string(),
        route: Route::Vault,
        tier: Some(Tier::Standard),
        rules: vec!["payment_limit".into()],
        mint: USDC_DEVNET.into(),
        asset_symbol: "USDC".into(),
        decimals: DECIMALS,
        policy_source: source.into(),
        source_hash: source_hash(source),
        module_digest: [0; 32],
        params: BTreeMap::from([(
            "payment_limit".to_string(),
            allowit_core::policy::PolicyValue(AllowitValue::Int(i128::from(5 * TOKEN))),
        )]),
        max_fee_lamports: 20_000,
    };
    let vault = config.vault().unwrap().unwrap();
    config.wallet = vault.state().to_string();
    config.validate().unwrap();
    let chain = Arc::new(Svm(Mutex::new(State {
        svm,
        height: 1_000,
        lose: false,
        submissions: 0,
        finalized: BTreeMap::new(),
        named: BTreeMap::new(),
    })));
    let policy: StoredPolicy = config.stored_policy().unwrap();
    let create = vault
        .initialize(
            WalletKind::Standard,
            &address(&agent),
            &address(&server),
            &policy,
        )
        .unwrap();
    send(&chain, &[create], &owner);
    // Fixture: the mint authority mints the balance to the vault's token account.
    let mut data = vec![7u8];
    data.extend_from_slice(&balance.to_le_bytes());
    let mint_to = Instruction::new_with_bytes(
        TOKEN_PROGRAM,
        &data,
        vec![
            AccountMeta::new(mint, false),
            AccountMeta::new(vault.token_account(), false),
            AccountMeta::new_readonly(address(&owner), true),
        ],
    );
    send(&chain, &[mint_to], &owner);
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
            recipient: self.payee.to_string(),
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

use allowit_core::vendor::runtime::{Prepared, Signed};

#[test]
fn a_vault_payment_passes_every_step_and_settles_what_the_vault_moved() {
    let f = vault_fixture(10 * TOKEN);
    let i = f.installed();
    assert!(!f.runtime.wallet_closed(&i).unwrap());
    let resources = f.runtime.resources(&i).unwrap();
    assert!(resources.code_present && resources.wallet_present);
    let accounting = Accounting::default();
    let snapshot = f.runtime.snapshot(&i, Some(&accounting)).unwrap();
    assert!(!snapshot.paused);

    // The policy evaluates the owner of the destination, as the vault's rules read it.
    let request = f
        .runtime
        .request(
            &i,
            [4; 32],
            Action::Transfer {
                recipient: f.payee.to_string(),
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
    assert_eq!(metadata.expires_at, NOW + 60);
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
                recipient: f.payee.to_string(),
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
                recipient: f.payee.to_string(),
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
            recipient: f.payee.to_string(),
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
