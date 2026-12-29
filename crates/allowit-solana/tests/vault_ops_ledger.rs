//! A contract wallet's deposit into, and redeem from, a tokenized vault on a ledger: LiteSVM runs
//! the vault program and the test vault program (`programs/test-vault`, at its Devnet address)
//! with SPL Token, Associated Token, Compute Budget and Memo behind the runtime's `Chain`. A
//! server and an agent take each operation through every step of `RuntimeProvider`; the vault
//! program enforces the minimum, the conversion bound and a Standard wallet's rules on chain.
mod common;
use allowit_core::{
    AllowitValue,
    policy::PolicyValue,
    vendor::{
        kinds::WalletKind,
        runtime::{Expense, ExpenseBound, FeeCeiling, OwnerPacket, Prepared, Signed, Tier, Usage},
    },
};
use allowit_solana::client::{Backend, Client, Record, Records, STATUS_PATH, Sent};
use allowit_solana::networks::{TEST_VAULT_DEVNET, TEST_VAULT_STATE_DEVNET};
use allowit_solana::packets::{self, OpKind, ReceiptDoc, SignedDoc, VAULT_OP_BUDGET, VaultOp};
use allowit_solana::vault::{self, TOKENIZED_VAULT_PROGRAM, Tokenized, Vault, VaultState};
use common::*;
use serde_json::{Value, json};
use sha2::Digest as _;
use std::path::PathBuf;
use std::time::Duration;

/// A program that `scripts/build-sbf.sh` built, or the test vault program that its README builds.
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

/// The vault program's refusal of a request that a rule or a check of the operation denies.
const POLICY_DENIED: u32 = 18;
/// The admin of the Devnet test vault `devnet-usdc` (`programs/test-vault/README.md`).
const DEVNET_ADMIN: &str = "FEEfPYaQ31HwrcAdoDtXg9SUVpMTbT7JotQDSkYivwuA";
/// One share at one asset unit a share unit: the test vault's price of one USDC a share.
const PAR: u64 = 1_000_000;

const STANDARD_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    Ok(())
}
";
const DESTINATIONS_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::destinations(ctx, &ctx.params[allowit::DESTINATIONS])?;
    Ok(())
}
";
const SIMPLE_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    Ok(())
}
";

fn rent(svm: &LiteSVM, len: usize) -> u64 {
    svm.minimum_balance_for_rent_exemption(len)
}

fn token_account(svm: &LiteSVM, mint: &Address, holder: &Address, amount: u64) -> Account {
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(holder.as_ref());
    data[64..72].copy_from_slice(&amount.to_le_bytes());
    data[108] = 1;
    Account {
        lamports: rent(svm, 165),
        data,
        owner: TOKEN_PROGRAM,
        executable: false,
        rent_epoch: 0,
    }
}

/// A test vault of `admin` named `name` for Devnet USDC at `price`, as its program's
/// `Initialize` writes it: the state, the share mint and the vault's asset account.
fn tokenized_vault(svm: &mut LiteSVM, admin: &Address, name: &str, price: u64) -> Tokenized {
    let program = TOKENIZED_VAULT_PROGRAM;
    let mut label = [0u8; 32];
    label[..name.len()].copy_from_slice(name.as_bytes());
    let (state, bump) =
        Address::find_program_address(&[b"allowit-test-vault", admin.as_ref(), &label], &program);
    let (share_mint, shares_bump) =
        Address::find_program_address(&[b"shares", state.as_ref()], &program);
    let mint: Address = USDC_DEVNET.parse().unwrap();
    let mut data = Vec::with_capacity(148);
    data.extend_from_slice(b"alwtvlt\x01");
    data.extend_from_slice(&[bump, shares_bump, DECIMALS, DECIMALS]);
    data.extend_from_slice(admin.as_ref());
    data.extend_from_slice(mint.as_ref());
    data.extend_from_slice(share_mint.as_ref());
    data.extend_from_slice(&label);
    data.extend_from_slice(&price.to_le_bytes());
    let account = Account {
        lamports: rent(svm, 148),
        data,
        owner: program,
        executable: false,
        rent_epoch: 0,
    };
    svm.set_account(state, account).unwrap();
    // The share mint: the state is its mint authority, and it has no freeze authority.
    let mut data = vec![0u8; 82];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..36].copy_from_slice(state.as_ref());
    data[44] = DECIMALS;
    data[45] = 1;
    let account = Account {
        lamports: rent(svm, 82),
        data,
        owner: TOKEN_PROGRAM,
        executable: false,
        rent_epoch: 0,
    };
    svm.set_account(share_mint, account).unwrap();
    let tokenized = Tokenized::of(&state, &mint);
    assert_eq!(tokenized.share_mint, share_mint);
    let account = token_account(svm, &mint, &state, 0);
    svm.set_account(tokenized.assets, account).unwrap();
    tokenized
}

struct Ops {
    chain: Arc<Svm>,
    runtime: Runtime,
    owner: KeySigner,
    agent: KeySigner,
    server: KeySigner,
    vault: Vault,
    config: WalletConfig,
    authority: ServerAuthority,
    /// The Devnet test vault `devnet-usdc`, at its Devnet address.
    tv: Tokenized,
    /// Another test vault of the same program and asset.
    other: Tokenized,
    /// The vaults that the rail knows on Devnet, in its order: `devnet-usdc`, `-b` and `-c`.
    listed: [Tokenized; 3],
}

/// A Devnet USDC wallet of `tier` with the policy `source` and `params` that holds `balance`.
fn fixture(tier: Tier, source: &str, params: BTreeMap<String, PolicyValue>, balance: u64) -> Ops {
    fixture_of(None, tier, source, params, balance)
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

/// [`fixture`] for a wallet of the vault program `earlier` when it names the earlier program's
/// file, else of the current program. The ledger holds both programs.
fn fixture_of(
    earlier: Option<PathBuf>,
    tier: Tier,
    source: &str,
    params: BTreeMap<String, PolicyValue>,
    balance: u64,
) -> Ops {
    let mut svm = LiteSVM::new();
    lighthouse::install(&mut svm);
    svm.add_program_from_file(vault::DEVNET_PROGRAM, deployed("allowit_vault.so"))
        .unwrap();
    let recovery = std::fs::read(deployed("allowit_rules.so")).unwrap();
    let digest: [u8; 32] = sha2::Sha256::digest(&recovery).into();
    assert_eq!(digest, vault::RULES_DEVNET_SHA256);
    svm.add_program(vault::RULES_DEVNET, &recovery).unwrap();
    if let Some(file) = &earlier {
        assert_eq!(
            <[u8; 32]>::from(sha2::Sha256::digest(std::fs::read(file).unwrap())),
            vault::DEVNET_EARLIER_PROGRAM_SHA256,
            "{}",
            file.display()
        );
        svm.add_program_from_file(vault::DEVNET_EARLIER_PROGRAM, file)
            .unwrap();
    }
    svm.add_program_from_file(TOKENIZED_VAULT_PROGRAM, deployed("allowit_test_vault.so"))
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
    let account = Account {
        lamports: rent(&svm, 82),
        data,
        owner: TOKEN_PROGRAM,
        executable: false,
        rent_epoch: 0,
    };
    svm.set_account(mint, account).unwrap();
    let tv = tokenized_vault(&mut svm, &DEVNET_ADMIN.parse().unwrap(), "devnet-usdc", PAR);
    let other = tokenized_vault(&mut svm, &address(&signer(9)), "other-usdc", PAR);
    // The other vaults that the rail knows on Devnet, of the same admin.
    let listed = [
        tv,
        tokenized_vault(
            &mut svm,
            &DEVNET_ADMIN.parse().unwrap(),
            "devnet-usdc-b",
            PAR,
        ),
        tokenized_vault(
            &mut svm,
            &DEVNET_ADMIN.parse().unwrap(),
            "devnet-usdc-c",
            PAR,
        ),
    ];
    let rules = if tier == Tier::Standard {
        vault::standard_rules(source).unwrap()
    } else {
        Vec::new()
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
        rules,
        mint: USDC_DEVNET.into(),
        asset_symbol: "USDC".into(),
        decimals: DECIMALS,
        policy_source: source.into(),
        source_hash: source_hash(source),
        module_digest: vault::DEVNET_PROGRAM_SHA256,
        params,
        max_fee_lamports: 20_000,
    };
    let mut vault = config.vault().unwrap().unwrap();
    if earlier.is_some() {
        vault.program = vault::DEVNET_EARLIER_PROGRAM;
        config.module_digest = vault::DEVNET_EARLIER_PROGRAM_SHA256;
    }
    config.wallet = vault.state().to_string();
    config.validate().unwrap();
    // The document names its wallet, and its wallet names its program.
    assert_eq!(config.vault().unwrap().unwrap(), vault);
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
        programs: BTreeMap::from([(
            vault::RULES_DEVNET,
            Some(allowit_solana::runtime::Program {
                immutable: true,
                digest,
            }),
        )]),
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
    let create = vault
        .initialize(
            config.kind(),
            &address(&agent),
            &address(&server),
            &config.stored_policy().unwrap(),
        )
        .unwrap();
    send(&chain, &[create], &owner);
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
    Ops {
        runtime: Runtime::new(DEVNET, chain.clone()).unwrap(),
        chain,
        owner,
        agent,
        server,
        vault,
        config,
        authority,
        tv,
        other,
        listed,
    }
}

fn standard(balance: u64) -> Ops {
    fixture(
        Tier::Standard,
        STANDARD_SOURCE,
        BTreeMap::from([(
            "payment_limit".to_string(),
            PolicyValue(AllowitValue::Int(i128::from(5 * TOKEN))),
        )]),
        balance,
    )
}

fn simple(balance: u64) -> Ops {
    fixture(Tier::Simple, SIMPLE_SOURCE, BTreeMap::new(), balance)
}

/// Send `ixs` as `payer`, outside the runtime.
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

fn deposit(tv: &Tokenized, assets: u64, min_shares: u64) -> Action {
    Action::Deposit {
        vault: tv.state.to_string(),
        assets: i128::from(assets),
        min_shares: i128::from(min_shares),
    }
}

fn redeem(tv: &Tokenized, shares: u64, min_assets: u64) -> Action {
    Action::Redeem {
        vault: tv.state.to_string(),
        shares: i128::from(shares),
        min_assets: i128::from(min_assets),
    }
}

/// The server's fee ceiling: the fee of a payment, priced at 7 units of the asset.
fn ceiling() -> FeeCeiling {
    FeeCeiling {
        max_fee_units: 10_001,
        gas_units: 7,
        observed_height: 1_000,
        day: NOW / 86_400,
    }
}

/// The terms that the server prepares with after its evaluation of `bound`.
fn terms(bound: &ExpenseBound) -> Terms {
    Terms {
        expense: Some(Expense {
            gas_units: bound.gas_units,
            conversion_units: bound.conversion_units,
            spent_units: bound.spent_units,
            max_fee_units: u64::try_from(bound.max_fee_units).unwrap(),
            observed_height: bound.observed_height,
            day: bound.day,
        }),
        ..Terms::default()
    }
}

/// A server's terms that bound the conversion at `conversion`.
fn terms_with(conversion: u64) -> Terms {
    terms(&ExpenseBound {
        gas_units: 0,
        conversion_units: i128::from(conversion),
        spent_units: i128::from(conversion),
        max_fee_units: 10_001,
        observed_height: 1_000,
        day: NOW / 86_400,
    })
}

impl Ops {
    fn bundle(&self) -> Vec<u8> {
        let payload = consent_payload(
            &self.config,
            "policy-1",
            1,
            "ir",
            "portable",
            &self.config.rules,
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
        amount_of(&self.chain.0.lock().unwrap().svm, at).map_or(0, |(_, amount)| amount)
    }
    fn state(&self) -> VaultState {
        let state = self.chain.0.lock().unwrap();
        VaultState::decode(&state.svm.get_account(&self.vault.state()).unwrap().data).unwrap()
    }
    fn exists(&self, at: &Address) -> bool {
        self.chain
            .0
            .lock()
            .unwrap()
            .svm
            .get_account(at)
            .is_some_and(|account| account.lamports > 0)
    }
    fn validity(&self) -> Validity {
        Validity {
            now: NOW,
            expires_at: NOW + 600,
        }
    }
    /// The admin moves the price of `tv` (its `SetSharePrice`, written in place).
    fn price(&self, tv: &Tokenized, price: u64) {
        let mut state = self.chain.0.lock().unwrap();
        let mut account = state.svm.get_account(&tv.state).unwrap();
        account.data[140..148].copy_from_slice(&price.to_le_bytes());
        state.svm.set_account(tv.state, account).unwrap();
    }
    /// The request, the server's expense bound and the prepared operation of `action`.
    fn prepare(
        &self,
        i: &Installation,
        id: u8,
        action: Action,
    ) -> Result<(Prepared, ExpenseBound)> {
        let accounting = Accounting::default();
        let request = self
            .runtime
            .request(i, [id; 32], action, Some(&accounting))?;
        let action = self.runtime.action(i, &request)?;
        let bound = self.runtime.expense(i, &action, &ceiling())?;
        let prepared = self.runtime.prepare(
            i,
            &request,
            &terms(&bound),
            Some(&accounting),
            self.validity(),
        )?;
        Ok((prepared, bound))
    }
    /// Both signatures of `prepared`, authorized.
    fn sign(&self, i: &Installation, prepared: &Prepared) -> Signed {
        let by_agent = self.runtime.sign(i, prepared, &self.agent, NOW).unwrap();
        let by_server = self.runtime.sign(i, prepared, &self.server, NOW).unwrap();
        self.runtime
            .authorize(i, prepared, &[by_agent, by_server], NOW)
            .unwrap()
    }
    /// The compute units that the ledger takes for `signed`, by a simulation.
    fn units(&self, signed: &Signed) -> u64 {
        let doc: SignedDoc = serde_json::from_str(signed.0.document().get()).unwrap();
        let wire = STANDARD.decode(&doc.wire).unwrap();
        let tx = wincode::deserialize::<Transaction>(&wire).unwrap();
        let state = self.chain.0.lock().unwrap();
        state
            .svm
            .simulate_transaction(tx)
            .unwrap()
            .meta
            .compute_units_consumed
    }
    /// The vault program's refusal code of `signed`, by a simulation: `None` when it runs.
    fn refusal(&self, signed: &Signed) -> Option<u32> {
        let doc: SignedDoc = serde_json::from_str(signed.0.document().get()).unwrap();
        let wire = STANDARD.decode(&doc.wire).unwrap();
        let tx = wincode::deserialize::<Transaction>(&wire).unwrap();
        let state = self.chain.0.lock().unwrap();
        // The error as the ledger states it: `InstructionError(index, Custom(code))`.
        let failed = state.svm.simulate_transaction(tx).err()?;
        let text = format!("{:?}", failed.err);
        let code = text
            .split_once("Custom(")
            .and_then(|(_, rest)| rest.split_once(')'))
            .and_then(|(code, _)| code.parse().ok());
        Some(code.unwrap_or_else(|| panic!("{text}")))
    }
    /// Send `signed` and read its status and receipt.
    fn run(&self, signed: &Signed) -> (Status, allowit_core::vendor::runtime::Receipt) {
        assert_eq!(
            self.runtime.broadcast(signed, NOW).unwrap(),
            Status::Submitted
        );
        let status = self.runtime.status(signed).unwrap();
        let receipt = self.runtime.observe(signed).unwrap().unwrap();
        receipt
            .0
            .provider()
            .verify_receipt(&receipt.0, &signed.0)
            .unwrap();
        (status, receipt)
    }
    /// The owner signs and sends an owner step: whether the ledger ran it.
    fn owner_step(&self, packet: &OwnerPacket) -> Status {
        let info = packet.0.provider().owner_info(&packet.0).unwrap();
        let message = STANDARD
            .decode(String::from_utf8(info.signing_payload).unwrap())
            .unwrap();
        let signature = self.owner.sign_bytes(&message).unwrap();
        let mut wire = vec![1u8];
        wire.extend_from_slice(&signature);
        wire.extend_from_slice(&message);
        let signed = self
            .runtime
            .read_owner_signed(packet, STANDARD.encode(wire).as_bytes())
            .unwrap();
        self.runtime.broadcast_owner(&signed, None, NOW).unwrap();
        let receipt = self.runtime.observe_owner(&signed).unwrap().unwrap();
        receipt
            .0
            .provider()
            .receipt_info(&receipt.0)
            .unwrap()
            .status
    }
}

fn receipt_doc(receipt: &allowit_core::vendor::runtime::Receipt) -> ReceiptDoc {
    serde_json::from_str(receipt.0.document().get()).unwrap()
}

#[test]
fn the_agent_reports_redeem_proceeds_only_from_its_own_ledger_read() {
    struct StatusReply {
        record: Value,
        reply: Vec<u8>,
    }
    impl Backend for StatusReply {
        fn origin(&self) -> &str {
            "https://allowit.example"
        }
        fn post(&self, path: &str, _: &Value) -> Result<Sent> {
            assert_eq!(path, STATUS_PATH);
            Ok(Sent::Reply(200, self.reply.clone()))
        }
    }
    impl Records for StatusReply {
        fn load(&self, _: &str) -> Result<Option<Value>> {
            Ok(Some(self.record.clone()))
        }
        fn save(&self, _: &str, _: &Value) -> Result<()> {
            unreachable!("a status read does not change the request")
        }
    }

    let f = simple(2 * TOKEN);
    let i = f.installed();
    let (deposit_step, _) = f.prepare(&i, 1, deposit(&f.tv, TOKEN, TOKEN)).unwrap();
    assert_eq!(f.run(&f.sign(&i, &deposit_step)).0, Status::Confirmed);

    let profile = serde_json::from_slice(&f.bundle()).unwrap();
    let id = "redeem-1";
    let request = allowit_solana::agent::operation(
        &profile,
        id,
        &f.tv.state.to_string(),
        TOKEN,
        Some(VaultOp {
            kind: OpKind::Redeem,
            min_out: TOKEN,
        }),
    )
    .unwrap();
    let read = f
        .runtime
        .read_request(&i, &serde_json::to_vec(&request).unwrap())
        .unwrap();
    let prepared = f
        .runtime
        .prepare(
            &i,
            &read,
            &terms_with(0),
            Some(&Accounting::default()),
            f.validity(),
        )
        .unwrap();
    let agent_signature = f.runtime.sign(&i, &prepared, &f.agent, NOW).unwrap();
    let signed = f.sign(&i, &prepared);
    let (status, receipt) = f.run(&signed);
    assert_eq!(status, Status::Confirmed);
    let signed_doc: SignedDoc = serde_json::from_str(signed.0.document().get()).unwrap();
    let backend = StatusReply {
        record: serde_json::to_value(Record {
            version: 1,
            origin: "https://allowit.example".into(),
            request_id: id.into(),
            profile: profile.clone(),
            request,
            prepared: Some(signed_doc.prepared.clone()),
            agent_signature: Some(bs58::encode(agent_signature.bytes).into_string()),
            paid_service: None,
            server_paid_service: None,
            offer_expires_at: None,
            settlement: None,
            valid_at: None,
            signed_at: None,
            legacy_read_at: None,
        })
        .unwrap(),
        reply: serde_json::to_vec(&json!({
            "prepared": prepared, "signedOperation": signed, "receipt": receipt,
            "operation": {"status": status},
        }))
        .unwrap(),
    };
    // Even a well-formed receipt matching all the signed bytes is only a backend claim.
    for (chain, status) in [
        (None, Status::SubmissionUnknown),
        (Some(&f.runtime), Status::Confirmed),
    ] {
        let client = Client {
            backend: &backend,
            records: &backend,
            profile: &profile,
            agent: &f.agent,
            clock: &|| Ok(NOW),
            chain,
            sleep: &|_| {},
        };
        let outcome = client.status(id, Duration::ZERO).unwrap();
        assert_eq!(outcome.status, status);
        if chain.is_some() {
            assert_eq!(
                outcome.document["settlement"]["amount"]["units"],
                TOKEN.to_string()
            );
        } else {
            assert!(outcome.document.get("settlement").is_none());
        }
    }
}

#[test]
fn the_rail_knows_the_devnet_test_vault_at_its_address() {
    let f = simple(TOKEN);
    assert_eq!(f.tv.state.to_string(), TEST_VAULT_STATE_DEVNET);
    // The vaults of the rail's list are the ones that their admin and names derive.
    assert_eq!(
        f.listed.map(|tv| tv.state.to_string()),
        allowit_solana::networks::test_vault_states(DEVNET)
    );
    assert_eq!(
        f.tv.share_mint.to_string(),
        "92GMPXzzKP87niMArjnQMSecPickDEYSDFJpnoBvqBsG"
    );
    assert_eq!(
        f.tv.assets.to_string(),
        "BRCfCf544WLEjz5aJg3ePCFzx6WGBuszwkdJYMhKHPS8"
    );
    assert_eq!(TOKENIZED_VAULT_PROGRAM.to_string(), TEST_VAULT_DEVNET);
}

/// A Standard wallet deposits into the Devnet test vault and redeems from it through every step
/// of the runtime; the vault counts each conversion bound as spent, and the server's
/// settlement counts the same.
#[test]
fn a_standard_wallet_deposits_and_redeems_through_every_step() {
    let f = standard(10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();

    // A deposit of 2 USDC for at least 1.9 shares: the shares redeem for 1.9 USDC now, so the
    // conversion may lose 0.1 USDC, which the wallet counts as spent. The server's key pays the
    // fee: no gas.
    let (prepared, bound) = f
        .prepare(&i, 1, deposit(&f.tv, 2 * TOKEN, 1_900_000))
        .unwrap();
    assert_eq!(
        (bound.gas_units, bound.conversion_units, bound.spent_units),
        (0, 100_000, 100_000)
    );
    let metadata = prepared
        .0
        .provider()
        .prepared_metadata(&prepared.0)
        .unwrap();
    assert_eq!(metadata.debit_units, i128::from(2 * TOKEN));
    assert_eq!(metadata.debit.kind, "deposit");
    assert_eq!(metadata.debit.recipient, f.tv.state.to_string());
    assert_eq!(metadata.debit.token, USDC_DEVNET);
    let usage = Usage {
        amount_units: i128::from(2 * TOKEN),
        gas_units: 0,
        spent_units: 100_000,
        unpriced: false,
    };
    assert_eq!(f.runtime.usage(&prepared).unwrap(), Some(usage));
    f.runtime.revalidate(&i, &prepared, NOW).unwrap();
    let signed = f.sign(&i, &prepared);
    let units = f.units(&signed);
    eprintln!("Standard deposit: {units} compute units");
    assert!(units < u64::from(VAULT_OP_BUDGET.units), "{units}");
    let (status, receipt) = f.run(&signed);
    assert_eq!(status, Status::Confirmed);
    let share_account = f.vault.share_account(&f.tv.share_mint);
    assert_eq!(f.balance(&f.vault.token_account()), 8 * TOKEN);
    assert_eq!(f.balance(&share_account), 2 * TOKEN);
    assert_eq!(f.balance(&f.tv.assets), 2 * TOKEN);
    let state = f.state();
    assert_eq!(state.nonce, 1);
    assert_eq!(
        (
            state.figures.calls,
            state.figures.spent,
            state.figures.day_total
        ),
        (1, 100_000, i128::from(2 * TOKEN))
    );
    let doc = receipt_doc(&receipt);
    let received = doc.received.as_ref().unwrap();
    assert_eq!(
        (received.mint.as_str(), received.units),
        (f.tv.share_mint.to_string().as_str(), 2 * TOKEN)
    );
    let info = receipt.0.provider().receipt_info(&receipt.0).unwrap();
    assert_eq!(info.debits[0].kind, "deposit");
    assert_eq!(info.debits[0].units, i128::from(2 * TOKEN));
    // Two signatures and one lamport of priority fee, as a payment.
    assert_eq!(info.fee.native_units, 10_001);
    let settlement = f
        .runtime
        .settle_receipt(&prepared, &signed, &receipt, Some(&accounting), 0)
        .unwrap();
    assert_eq!(settlement.outcome, OperationOutcome::Executed);
    assert_eq!(settlement.usage, Some(usage));
    assert_eq!(settlement.usage_for(metadata.debit_units), Some(usage));
    assert_eq!(settlement.fee_units, 0);
    assert_eq!(settlement.host_fee_units, Some(10_001));
    // The vault refuses a replay by itself: the server keeps no nonce of it.
    assert_eq!(settlement.next_nonce, None);
    assert_eq!(
        f.runtime
            .settle_receipt(&prepared, &signed, &receipt, None, 0)
            .unwrap()
            .next_nonce,
        None
    );
    // A receipt that names fewer shares than the minimum, or none, is not this operation's.
    let verify = |doc: &ReceiptDoc| {
        let packet = packets::receipt(doc).unwrap();
        packet.0.provider().verify_receipt(&packet.0, &signed.0)
    };
    let mut short = doc.clone();
    short.received.as_mut().unwrap().units = 1_899_999;
    assert!(verify(&short).is_err());
    let mut silent = doc.clone();
    silent.received = None;
    assert!(verify(&silent).is_err());
    let mut other = doc.clone();
    other.transfer.as_mut().unwrap().units = TOKEN;
    assert!(verify(&other).is_err());

    // The shares are worth 2 USDC now.
    assert_eq!(
        f.runtime
            .redeemable(&i, &f.tv.state.to_string(), i128::from(TOKEN))
            .unwrap(),
        i128::from(TOKEN)
    );
    // A redeem of 1 share for at least 0.9 USDC may lose 0.1 USDC.
    let (prepared, bound) = f.prepare(&i, 2, redeem(&f.tv, TOKEN, 900_000)).unwrap();
    assert_eq!(
        (bound.conversion_units, bound.spent_units),
        (100_000, 100_000)
    );
    let metadata = prepared
        .0
        .provider()
        .prepared_metadata(&prepared.0)
        .unwrap();
    // A redeem debits shares, of the share mint.
    assert_eq!(metadata.debit_units, i128::from(TOKEN));
    assert_eq!(metadata.debit.kind, "redeem");
    assert_eq!(metadata.debit.token, f.tv.share_mint.to_string());
    let signed = f.sign(&i, &prepared);
    let units = f.units(&signed);
    eprintln!("Standard redeem: {units} compute units");
    assert!(units < u64::from(VAULT_OP_BUDGET.units), "{units}");
    let (status, receipt) = f.run(&signed);
    assert_eq!(status, Status::Confirmed);
    assert_eq!(f.balance(&f.vault.token_account()), 9 * TOKEN);
    assert_eq!(f.balance(&share_account), TOKEN);
    let state = f.state();
    assert_eq!(state.nonce, 2);
    // The redeem's amount for the day is its least assets.
    assert_eq!(
        (
            state.figures.calls,
            state.figures.spent,
            state.figures.day_total
        ),
        (2, 200_000, i128::from(2 * TOKEN + 900_000))
    );
    let doc = receipt_doc(&receipt);
    assert_eq!(
        doc.transfer.as_ref().unwrap().mint,
        f.tv.share_mint.to_string()
    );
    assert_eq!(doc.received.as_ref().unwrap().units, TOKEN);
    let settlement = f
        .runtime
        .settle_receipt(&prepared, &signed, &receipt, Some(&accounting), 0)
        .unwrap();
    assert_eq!(
        settlement.usage,
        Some(Usage {
            amount_units: 900_000,
            gas_units: 0,
            spent_units: 100_000,
            unpriced: false,
        })
    );

    // A redeem of more shares than the wallet holds is refused before it is prepared.
    assert!(f.prepare(&i, 3, redeem(&f.tv, 2 * TOKEN, TOKEN)).is_err());
    // A deposit over the payment limit: the server did not stop it here, the vault does.
    let (prepared, _) = f.prepare(&i, 4, deposit(&f.tv, 6 * TOKEN, TOKEN)).unwrap();
    let signed = f.sign(&i, &prepared);
    assert_eq!(f.refusal(&signed), Some(POLICY_DENIED));
    let (status, _) = f.run(&signed);
    assert_eq!(status, Status::Failed);
    assert_eq!(f.state().nonce, 2);
}

/// A Simple wallet keeps Core's standard figures of its vault operations itself.
#[test]
fn a_simple_wallet_deposits_and_redeems() {
    let f = simple(10 * TOKEN);
    let i = f.installed();
    let (prepared, bound) = f
        .prepare(&i, 1, deposit(&f.tv, 3 * TOKEN, 3 * TOKEN))
        .unwrap();
    assert_eq!(bound.spent_units, 0);
    let (status, _) = f.run(&f.sign(&i, &prepared));
    assert_eq!(status, Status::Confirmed);
    let (prepared, _) = f.prepare(&i, 2, redeem(&f.tv, TOKEN, 990_000)).unwrap();
    let (status, _) = f.run(&f.sign(&i, &prepared));
    assert_eq!(status, Status::Confirmed);
    let state = f.state();
    assert_eq!(state.nonce, 2);
    assert_eq!(
        (
            state.figures.calls,
            state.figures.spent,
            state.figures.day_total
        ),
        (2, 10_000, i128::from(3 * TOKEN + 990_000))
    );
    assert_eq!(f.balance(&f.vault.token_account()), 8 * TOKEN);
    assert_eq!(
        f.balance(&f.vault.share_account(&f.tv.share_mint)),
        2 * TOKEN
    );
}

/// The vault program refuses on chain what the price did after the agent and the server signed:
/// fewer shares or assets than the minimum, or a conversion that loses more than its bound.
#[test]
fn the_vault_refuses_on_chain_what_moved_after_signing() {
    let f = standard(10 * TOKEN);
    let i = f.installed();
    // A deposit for at least 2 shares at par; the price rises before it runs: 1.6 shares.
    let (prepared, _) = f
        .prepare(&i, 1, deposit(&f.tv, 2 * TOKEN, 2 * TOKEN))
        .unwrap();
    let signed = f.sign(&i, &prepared);
    f.price(&f.tv, 1_250_000);
    // Neither key signs it again: the vault would give less than its minimum.
    assert!(f.runtime.revalidate(&i, &prepared, NOW).is_err());
    assert_eq!(f.refusal(&signed), Some(POLICY_DENIED));
    let (status, receipt) = f.run(&signed);
    assert_eq!(status, Status::Failed);
    let settlement = f
        .runtime
        .settle_receipt(
            &prepared,
            &signed,
            &receipt,
            Some(&Accounting::default()),
            0,
        )
        .unwrap();
    assert_eq!(settlement.outcome, OperationOutcome::Failed);
    assert_eq!(settlement.usage_for(i128::from(2 * TOKEN)), None);
    assert_eq!(settlement.next_nonce, None);
    assert_eq!(f.balance(&f.vault.token_account()), 10 * TOKEN);
    assert_eq!(f.state().nonce, 0);
    // A new deposit at the new price for 2 shares is refused before it is prepared.
    assert!(
        f.prepare(&i, 2, deposit(&f.tv, 2 * TOKEN, 2 * TOKEN))
            .is_err()
    );

    // At three assets a share, 10 USDC mint 3.333333 shares, which redeem for 9.999999 USDC: the
    // conversion loses one unit. The server's bound is that unit; a bound of none is refused.
    f.price(&f.tv, 3 * PAR);
    let (_, bound) = f
        .prepare(&i, 3, deposit(&f.tv, 10 * TOKEN, 3_333_333))
        .unwrap();
    assert_eq!(bound.conversion_units, 1);
    let accounting = Accounting::default();
    let request = f
        .runtime
        .request(
            &i,
            [4; 32],
            deposit(&f.tv, 4 * TOKEN, 1_333_333),
            Some(&accounting),
        )
        .unwrap();
    let prepared = f
        .runtime
        .prepare(
            &i,
            &request,
            &terms_with(0),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    let signed = f.sign(&i, &prepared);
    assert_eq!(f.refusal(&signed), Some(POLICY_DENIED));
    let (status, _) = f.run(&signed);
    assert_eq!(
        status,
        Status::Failed,
        "4 USDC lose one unit, over a bound of none"
    );
    // The same deposit with the bound that the vault's price gives runs.
    let prepared = f
        .runtime
        .prepare(
            &i,
            &request,
            &terms_with(1),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    let (status, _) = f.run(&f.sign(&i, &prepared));
    assert_eq!(status, Status::Confirmed);
    assert_eq!(
        f.balance(&f.vault.share_account(&f.tv.share_mint)),
        1_333_333
    );
    // No terms, a negative bound, or a bound above the deposit is refused before preparing.
    let request = f
        .runtime
        .request(
            &i,
            [5; 32],
            deposit(&f.tv, TOKEN, 300_000),
            Some(&accounting),
        )
        .unwrap();
    for refused in [
        Terms::default(),
        terms(&ExpenseBound {
            conversion_units: -1,
            ..f.runtime
                .expense(&i, &deposit(&f.tv, TOKEN, 300_000), &ceiling())
                .unwrap()
        }),
        terms_with(TOKEN + 1),
    ] {
        assert!(
            f.runtime
                .prepare(&i, &request, &refused, Some(&accounting), f.validity())
                .is_err()
        );
    }

    // A redeem for at least what the shares pay now; the price falls before it runs.
    let (prepared, _) = f
        .prepare(&i, 6, redeem(&f.tv, 1_000_000, 3 * TOKEN))
        .unwrap();
    let signed = f.sign(&i, &prepared);
    f.price(&f.tv, 2 * PAR);
    assert_eq!(f.refusal(&signed), Some(POLICY_DENIED));
    let (status, _) = f.run(&signed);
    assert_eq!(status, Status::Failed);
    assert_eq!(
        f.balance(&f.vault.share_account(&f.tv.share_mint)),
        1_333_333
    );
}

/// A Standard wallet's `destinations` rule reads the tokenized vault as the recipient: the vault
/// program denies a deposit into a vault that the owner did not list.
#[test]
fn a_standard_destinations_rule_denies_another_vault() {
    let tv: Address = TEST_VAULT_STATE_DEVNET.parse().unwrap();
    let f = fixture(
        Tier::Standard,
        DESTINATIONS_SOURCE,
        BTreeMap::from([(
            "destinations".to_string(),
            PolicyValue(AllowitValue::List(
                vec![AllowitValue::Addr(allowit_core::Address::new(
                    tv.to_string(),
                ))]
                .into(),
            )),
        )]),
        10 * TOKEN,
    );
    assert_eq!(f.config.rules, ["destinations"]);
    let i = f.installed();
    // Another vault that the rail knows, which the owner did not list.
    let (prepared, _) = f
        .prepare(&i, 1, deposit(&f.listed[1], TOKEN, TOKEN))
        .unwrap();
    let signed = f.sign(&i, &prepared);
    assert_eq!(f.refusal(&signed), Some(POLICY_DENIED));
    let (status, _) = f.run(&signed);
    assert_eq!(status, Status::Failed);
    assert_eq!(f.balance(&f.vault.token_account()), 10 * TOKEN);
    let (prepared, _) = f.prepare(&i, 2, deposit(&f.tv, TOKEN, TOKEN)).unwrap();
    let (status, _) = f.run(&f.sign(&i, &prepared));
    assert_eq!(status, Status::Confirmed);
    assert_eq!(f.balance(&f.vault.token_account()), 9 * TOKEN);
}

/// The vault refuses anything but a state of the program that it pins, of its asset; a Custom
/// and a Native wallet make no vault operation.
#[test]
fn only_a_simple_or_standard_wallet_converts_and_only_with_a_vault_of_its_program() {
    let f = standard(10 * TOKEN);
    let i = f.installed();
    // Not a vault: the wallet's own state, a token account, an address without an account.
    for vault in [
        f.vault.state(),
        f.tv.assets,
        Address::new_from_array([9; 32]),
    ] {
        let action = Action::Deposit {
            vault: vault.to_string(),
            assets: i128::from(TOKEN),
            min_shares: 1,
        };
        assert!(f.prepare(&i, 1, action.clone()).is_err(), "{vault}");
        assert!(
            f.runtime.expense(&i, &action, &ceiling()).is_err(),
            "{vault}"
        );
    }
    // A redeem of shares that no vault values is refused before anything is bound.
    assert!(
        f.runtime
            .redeemable(&i, &Address::new_from_array([9; 32]).to_string(), 1)
            .is_err()
    );
    // A zero amount or minimum.
    assert!(f.prepare(&i, 2, deposit(&f.tv, 0, 1)).is_err());
    assert!(f.prepare(&i, 3, deposit(&f.tv, TOKEN, 0)).is_err());
    assert!(f.prepare(&i, 4, redeem(&f.tv, TOKEN, 0)).is_err());

    // A Custom wallet's check program reads transfers only.
    let mut custom = f.config.clone();
    custom.tier = Some(Tier::Custom);
    custom.rules.clear();
    assert_eq!(custom.kind(), WalletKind::Custom);
    let request = packets::Request {
        policy_instance: custom.policy_instance,
        nonce: [1; 32],
        recipient: f.tv.state.to_string(),
        units: TOKEN,
        operation: Some(packets::VaultOp {
            kind: packets::OpKind::Deposit,
            min_out: 1,
        }),
        purchase: None,
    };
    let refused = packets::check_request(&custom.roles().unwrap(), &custom, &request).unwrap_err();
    assert!(refused.message.contains("Custom"), "{}", refused.message);
    packets::check_request(&f.config.roles().unwrap(), &f.config, &request).unwrap();

    // A Native wallet makes transfers only.
    let native = common::fixture(10 * TOKEN, 10 * TOKEN);
    let n = native.installed();
    let accounting = Accounting::default();
    let action = deposit(&f.tv, TOKEN, 1);
    assert!(
        native
            .runtime
            .request(&n, [1; 32], action.clone(), Some(&accounting))
            .is_err()
    );
    assert!(native.runtime.expense(&n, &action, &ceiling()).is_err());
    assert!(
        native
            .runtime
            .redeemable(&n, &f.tv.state.to_string(), 1)
            .is_err()
    );
    let mut request = request.clone();
    request.policy_instance = native.config.policy_instance;
    assert!(packets::check_request(&native.wallet, &native.config, &request).is_err());
}

/// The owner's close recovers the wallet's shares of the vault that the rail knows first; the
/// shares of another vault, which the rail deposits nothing into, come back with a step of their
/// own.
#[test]
fn the_owner_recovers_the_shares_and_closes_the_wallet() {
    let f = simple(10 * TOKEN);
    let i = f.installed();
    let (prepared, _) = f
        .prepare(&i, 1, deposit(&f.tv, 2 * TOKEN, 2 * TOKEN))
        .unwrap();
    assert_eq!(f.run(&f.sign(&i, &prepared)).0, Status::Confirmed);
    // The rail deposits into no other vault: a close would leave its shares.
    let refused = f
        .prepare(&i, 2, deposit(&f.other, 2 * TOKEN, 2 * TOKEN))
        .unwrap_err();
    assert!(
        refused.message.contains("close of a wallet recovers"),
        "{}",
        refused.message
    );
    // A share account of the other vault that another client opened for the wallet, empty.
    let other_shares = f.vault.share_account(&f.other.share_mint);
    {
        let mut state = f.chain.0.lock().unwrap();
        let account = token_account(&state.svm, &f.other.share_mint, &f.vault.state(), 0);
        state.svm.set_account(other_shares, account).unwrap();
    }
    assert!(f.exists(&other_shares));
    assert_eq!(f.balance(&other_shares), 0);

    // The step for the other vault closes its empty share account; the lamports go to the owner.
    let owner_before = f
        .chain
        .0
        .lock()
        .unwrap()
        .svm
        .get_balance(&address(&f.owner))
        .unwrap();
    let step = f
        .runtime
        .vault_prepare_recover_shares(&i, &f.other.state.to_string(), 10_000, NOW)
        .unwrap();
    assert_eq!(
        step.0.provider().owner_info(&step.0).unwrap().action,
        "recover_shares"
    );
    assert_eq!(f.owner_step(&step), Status::Confirmed);
    assert!(!f.exists(&other_shares));
    let owner_after = f
        .chain
        .0
        .lock()
        .unwrap()
        .svm
        .get_balance(&address(&f.owner))
        .unwrap();
    assert!(owner_after > owner_before);
    // Nothing is left of that vault.
    assert!(
        f.runtime
            .vault_prepare_recover_shares(&i, &f.other.state.to_string(), 10_000, NOW)
            .is_err()
    );

    // The close moves the shares of the known vault to the owner's share account, then the
    // assets, and closes every account of the wallet.
    f.chain.0.lock().unwrap().svm.warp_to_slot(600);
    let close = f.runtime.prepare_close(&i, 10_000, NOW).unwrap();
    // A deposit lands after the close was prepared: the close recovers its shares too.
    let (prepared, _) = f.prepare(&i, 4, deposit(&f.tv, TOKEN, TOKEN)).unwrap();
    assert_eq!(f.run(&f.sign(&i, &prepared)).0, Status::Confirmed);
    assert_eq!(f.owner_step(&close), Status::Confirmed);
    let owner_shares = f.vault.owner_share_account(&f.tv.share_mint);
    assert_eq!(f.balance(&owner_shares), 3 * TOKEN);
    assert!(!f.exists(&f.vault.share_account(&f.tv.share_mint)));
    assert!(!f.exists(&f.vault.state()));
    assert!(!f.exists(&f.vault.token_account()));
    assert_eq!(f.balance(&f.vault.owner_token_account()), 7 * TOKEN);
    assert!(f.runtime.wallet_closed(&i, 0).unwrap().is_some());
}

/// The rail prepares a deposit only into a vault whose shares the close of a wallet recovers, and
/// only while the vault holds what its shares are worth at its price: at a price that its
/// reserves do not cover, a deposit could not be paid back.
#[test]
fn a_deposit_goes_only_into_a_listed_vault_that_holds_what_its_shares_are_worth() {
    let f = simple(10 * TOKEN);
    let i = f.installed();
    let refused = f
        .prepare(&i, 1, deposit(&f.other, TOKEN, TOKEN))
        .unwrap_err();
    assert!(
        refused.message.contains("close of a wallet recovers"),
        "{}",
        refused.message
    );
    let (prepared, _) = f
        .prepare(&i, 2, deposit(&f.tv, 2 * TOKEN, 2 * TOKEN))
        .unwrap();
    assert_eq!(f.run(&f.sign(&i, &prepared)).0, Status::Confirmed);
    // The admin doubles the price: two shares are worth four tokens, and the vault holds two.
    f.price(&f.tv, 2 * PAR);
    let refused = f.prepare(&i, 3, deposit(&f.tv, TOKEN, 1)).unwrap_err();
    assert!(
        refused.message.contains("could not be paid back"),
        "{}",
        refused.message
    );
    // At par again its reserves cover its shares.
    f.price(&f.tv, PAR);
    let (prepared, _) = f.prepare(&i, 4, deposit(&f.tv, TOKEN, TOKEN)).unwrap();
    assert_eq!(f.run(&f.sign(&i, &prepared)).0, Status::Confirmed);
}

/// The close step reads no share account: prepared while the wallet has none, it still
/// recovers the shares of a first deposit that lands before it runs.
#[test]
fn a_close_prepared_before_the_first_deposit_recovers_its_shares() {
    let f = simple(10 * TOKEN);
    let i = f.installed();
    f.chain.0.lock().unwrap().svm.warp_to_slot(600);
    let share_account = f.vault.share_account(&f.tv.share_mint);
    assert!(!f.exists(&share_account));
    let close = f.runtime.prepare_close(&i, 10_000, NOW).unwrap();
    // The step is the same whatever the ledger holds: a second preparation of it now is the
    // same instructions.
    let (prepared, _) = f
        .prepare(&i, 1, deposit(&f.tv, 2 * TOKEN, 2 * TOKEN))
        .unwrap();
    assert_eq!(f.run(&f.sign(&i, &prepared)).0, Status::Confirmed);
    assert_eq!(f.balance(&share_account), 2 * TOKEN);
    let again = f.runtime.prepare_close(&i, 10_000, NOW).unwrap();
    let body = |packet: &OwnerPacket| {
        let info = packet.0.provider().owner_info(&packet.0).unwrap();
        let bytes = STANDARD
            .decode(String::from_utf8(info.signing_payload).unwrap())
            .unwrap();
        // The message without its blockhash, which a second preparation may change.
        let message: Message = wincode::deserialize(&bytes).unwrap();
        (message.account_keys, message.instructions.len())
    };
    assert_eq!(body(&close), body(&again));
    assert_eq!(f.owner_step(&close), Status::Confirmed);
    assert_eq!(
        f.balance(&f.vault.owner_share_account(&f.tv.share_mint)),
        2 * TOKEN
    );
    assert!(!f.exists(&share_account));
    assert!(!f.exists(&f.vault.state()));
    assert_eq!(f.balance(&f.vault.owner_token_account()), 8 * TOKEN);
}

#[test]
fn a_close_without_shares_needs_only_the_signature_fee_with_an_existing_asset_account() {
    let g = standard(TOKEN);
    let i = g.installed();
    send(
        &g.chain,
        &[
            g.vault.open_owner_token_account(),
            g.vault
                .open_share_account(&address(&g.owner), &g.tv.share_mint),
        ],
        &g.owner,
    );
    {
        let owner = address(&g.owner);
        let mut ledger = g.chain.0.lock().unwrap();
        let mut account = ledger.svm.get_account(&owner).unwrap();
        account.lamports = 5_000;
        ledger.svm.set_account(owner, account).unwrap();
        ledger.svm.warp_to_slot(600);
    }
    let close = g.runtime.prepare_close(&i, 10_000, NOW).unwrap();
    assert_eq!(g.owner_step(&close), Status::Confirmed);
    for tv in g.listed {
        assert!(!g.exists(&g.vault.share_account(&tv.share_mint)));
        assert!(!g.exists(&g.vault.owner_share_account(&tv.share_mint)));
    }
    assert_eq!(g.balance(&g.vault.owner_token_account()), TOKEN);
    assert!(g.runtime.wallet_closed(&i, 0).unwrap().is_some());
}

/// The close counts the deposits that the recovery of the shares leaves to the owner: the one of
/// the owner's token account when the wallet has no share account, and first the one of the
/// owner's share account when the wallet holds shares.
#[test]
fn a_close_that_recovers_shares_needs_the_deposits_that_nothing_returns() {
    let f = standard(10 * TOKEN);
    let i = f.installed();
    f.chain.0.lock().unwrap().svm.warp_to_slot(600);
    let prepare = || f.runtime.prepare_close(&i, 10_000, NOW);
    // The owner's token account is closed, and no share account returns SOL before it opens.
    assert!(!f.exists(&f.vault.owner_token_account()));
    owner_sol_agrees(&f.chain, &f.owner, true, &prepare);
    {
        let owner = address(&f.owner);
        let mut ledger = f.chain.0.lock().unwrap();
        let before = ledger.svm.get_account(&owner).unwrap();
        let account = Account {
            lamports: 1_000_000,
            ..before.clone()
        };
        ledger.svm.set_account(owner, account).unwrap();
        drop(ledger);
        let refused = prepare().unwrap_err();
        assert!(
            refused
                .message
                .contains("holds 0.001 SOL, and this step needs 0.00214368 SOL"),
            "{}",
            refused.message
        );
        let mut ledger = f.chain.0.lock().unwrap();
        ledger.svm.set_account(owner, before).unwrap();
    }
    let (prepared, _) = f.prepare(&i, 1, deposit(&f.tv, TOKEN, TOKEN)).unwrap();
    assert_eq!(f.run(&f.sign(&i, &prepared)).0, Status::Confirmed);
    owner_sol_agrees(&f.chain, &f.owner, true, &prepare);
}

/// An update to a longer list of addresses only takes from the owner, so the owner keeps the
/// minimum of an account on top of the larger deposit. An update to a shorter list returns a part
/// of the deposit.
#[test]
fn an_update_that_makes_the_state_longer_needs_its_deposit_and_the_minimum() {
    let list = |ids: &[u8]| {
        PolicyValue(AllowitValue::List(
            ids.iter()
                .map(|id| {
                    AllowitValue::Addr(allowit_core::Address::new(
                        Address::new_from_array([*id; 32]).to_string(),
                    ))
                })
                .collect(),
        ))
    };
    for (ids, longer) in [(&[7, 8, 9][..], true), (&[7][..], false)] {
        let f = fixture(
            Tier::Standard,
            DESTINATIONS_SOURCE,
            BTreeMap::from([("destinations".to_string(), list(&[7, 8]))]),
            TOKEN,
        );
        let i = f.installed();
        let update = allowit_core::vendor::runtime::ParamsUpdate {
            policy_id: "policy-1".into(),
            expected_revision: Some(0),
            changes: BTreeMap::from([("destinations".to_string(), list(ids))]),
        };
        owner_sol_agrees(&f.chain, &f.owner, longer, &|| {
            f.runtime.prepare_params_update(&i, &update, 10_000, NOW)
        });
    }
}

/// The close of a wallet that holds shares of every vault that the rail lists recovers them all
/// in one transaction, which fits a packet.
#[test]
fn a_close_recovers_the_shares_of_every_listed_vault_in_one_packet() {
    let f = standard(10 * TOKEN);
    let i = f.installed();
    for (id, tv) in (1..).zip(f.listed) {
        let (prepared, _) = f.prepare(&i, id, deposit(&tv, TOKEN, TOKEN)).unwrap();
        assert_eq!(f.run(&f.sign(&i, &prepared)).0, Status::Confirmed);
    }
    f.chain.0.lock().unwrap().svm.warp_to_slot(600);
    let close = f.runtime.prepare_close(&i, 10_000, NOW).unwrap();
    let info = close.0.provider().owner_info(&close.0).unwrap();
    let message = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    // The signed transaction: one signature, then the message.
    let size = 1 + 64 + message.len();
    eprintln!("The close with three listed vaults: {size} bytes");
    assert!(size <= 1_232, "{size} bytes");
    assert_eq!(f.owner_step(&close), Status::Confirmed);
    for tv in f.listed {
        assert_eq!(
            f.balance(&f.vault.owner_share_account(&tv.share_mint)),
            TOKEN
        );
        assert!(!f.exists(&f.vault.share_account(&tv.share_mint)));
    }
    assert!(!f.exists(&f.vault.state()));
    assert_eq!(f.balance(&f.vault.owner_token_account()), 7 * TOKEN);
}

/// A wallet of the earlier vault program, which runs transfers only, keeps working: it pays,
/// its owner withdraws, pauses and closes it, and it refuses a deposit, a redeem and a share
/// recovery before anything is signed.
#[test]
fn a_wallet_of_the_earlier_program_pays_withdraws_and_closes() {
    let file = earlier_program();
    let f = fixture_of(
        Some(file),
        Tier::Standard,
        STANDARD_SOURCE,
        BTreeMap::from([(
            "payment_limit".to_string(),
            PolicyValue(AllowitValue::Int(i128::from(5 * TOKEN))),
        )]),
        10 * TOKEN,
    );
    assert_eq!(f.vault.program, vault::DEVNET_EARLIER_PROGRAM);
    let i = f.installed();
    assert!(f.runtime.resources(&i).unwrap().wallet_present);
    let accounting = Accounting::default();

    // A payment to a payee's wallet address.
    let payee = address(&signer(7));
    let account = token_account(
        &f.chain.0.lock().unwrap().svm,
        &USDC_DEVNET.parse().unwrap(),
        &payee,
        0,
    );
    let destination = vault::associated_token_account(&payee, &USDC_DEVNET.parse().unwrap());
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(destination, account)
        .unwrap();
    let request = f
        .runtime
        .request(
            &i,
            [1; 32],
            Action::Transfer {
                recipient: payee.to_string(),
                units: i128::from(2 * TOKEN),
            },
            Some(&accounting),
        )
        .unwrap();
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
    let signed = f.sign(&i, &prepared);
    let (status, receipt) = f.run(&signed);
    assert_eq!(status, Status::Confirmed);
    assert_eq!(f.balance(&destination), 2 * TOKEN);
    let settlement = f
        .runtime
        .settle_receipt(&prepared, &signed, &receipt, Some(&accounting), 0)
        .unwrap();
    assert_eq!(settlement.outcome, OperationOutcome::Executed);

    // No deposit, redeem or share recovery: refused before anything is built or signed.
    for action in [deposit(&f.tv, TOKEN, TOKEN), redeem(&f.tv, TOKEN, TOKEN)] {
        let refused = f
            .runtime
            .request(&i, [2; 32], action.clone(), Some(&accounting))
            .unwrap_err();
        assert!(refused.message.contains("earlier"), "{}", refused.message);
        assert!(f.runtime.expense(&i, &action, &ceiling()).is_err());
    }
    assert!(
        f.runtime
            .vault_prepare_recover_shares(&i, &f.tv.state.to_string(), 10_000, NOW)
            .is_err()
    );

    // The owner withdraws, pauses, resumes and closes, as before.
    // The owner's token account is opened first, as an owner does once.
    send(&f.chain, &[f.vault.open_owner_token_account()], &f.owner);
    let withdraw = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Recover {
                units: Some(i128::from(TOKEN)),
                recipient: Some(f.vault.owner_token_account().to_string()),
            },
            10_000,
            NOW,
        )
        .unwrap();
    assert_eq!(f.owner_step(&withdraw), Status::Confirmed);
    assert_eq!(f.balance(&f.vault.owner_token_account()), TOKEN);
    for paused in [true, false] {
        let step = f
            .runtime
            .prepare_owner(&i, OwnerAction::SetPause { paused }, 10_000, NOW)
            .unwrap();
        assert_eq!(f.owner_step(&step), Status::Confirmed);
    }
    f.chain.0.lock().unwrap().svm.warp_to_slot(600);
    let close = f.runtime.prepare_close(&i, 10_000, NOW).unwrap();
    // No share recovery: the earlier program has no RecoverShares.
    let info = close.0.provider().owner_info(&close.0).unwrap();
    let bytes = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    let message: Message = wincode::deserialize(&bytes).unwrap();
    assert_eq!(
        message.instructions.len(),
        5,
        "price of zero, assert creation, open, close, memo"
    );
    assert_eq!(f.owner_step(&close), Status::Confirmed);
    assert!(!f.exists(&f.vault.state()));
    assert_eq!(f.balance(&f.vault.owner_token_account()), 8 * TOKEN);
    assert!(f.runtime.wallet_closed(&i, 0).unwrap().is_some());
}

/// The vault program takes a share recovery from the owner alone, and never of the wallet's own
/// asset account.
#[test]
fn only_the_owner_recovers_shares_and_never_the_wallets_assets() {
    let f = simple(10 * TOKEN);
    let i = f.installed();
    let (prepared, _) = f
        .prepare(&i, 1, deposit(&f.tv, 2 * TOKEN, 2 * TOKEN))
        .unwrap();
    assert_eq!(f.run(&f.sign(&i, &prepared)).0, Status::Confirmed);
    let try_send = |ixs: &[Instruction], payer: &KeySigner| {
        let mut state = f.chain.0.lock().unwrap();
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
    };
    // The server in the owner's place, to its own share account.
    let mut stolen = f.vault.recover_shares(&f.tv.share_mint, TOKEN);
    let to = vault::associated_token_account(&address(&f.server), &f.tv.share_mint);
    stolen.accounts[1].pubkey = address(&f.server);
    stolen.accounts[4].pubkey = to;
    let open = Instruction::new_with_bytes(
        vault::ASSOCIATED_TOKEN_PROGRAM,
        &[1],
        vec![
            AccountMeta::new(address(&f.server), true),
            AccountMeta::new(to, false),
            AccountMeta::new_readonly(address(&f.server), false),
            AccountMeta::new_readonly(f.tv.share_mint, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new_readonly(TOKEN_PROGRAM, false),
        ],
    );
    assert!(try_send(&[open], &f.server));
    assert!(!try_send(&[stolen], &f.server));
    // The wallet's own asset account as a share account.
    let mint: Address = USDC_DEVNET.parse().unwrap();
    assert!(!try_send(
        &[
            f.vault.open_owner_token_account(),
            f.vault.recover_shares(&mint, TOKEN)
        ],
        &f.owner
    ));
    assert_eq!(f.balance(&f.vault.token_account()), 8 * TOKEN);
    // The owner moves part of the shares: the share account stays open.
    assert!(try_send(
        &[
            f.vault.open_owner_share_account(&f.tv.share_mint),
            f.vault.recover_shares(&f.tv.share_mint, TOKEN)
        ],
        &f.owner
    ));
    assert_eq!(f.balance(&f.vault.share_account(&f.tv.share_mint)), TOKEN);
    assert_eq!(
        f.balance(&f.vault.owner_share_account(&f.tv.share_mint)),
        TOKEN
    );
}

const SYSTEM_PROGRAM: Address = solana_address::address!("11111111111111111111111111111111");
