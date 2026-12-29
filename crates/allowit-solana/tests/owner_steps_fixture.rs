//! The fixture of owner steps that the browser package `npm/solana` ships
//! (`tests/fixtures/owner-steps.json`): for each wallet kind, the owner steps that this crate
//! makes, each with the owner's intent, with what the finalized bank answers for the reads of
//! the package's signing element and with the owner's signed bytes; and steps with a changed
//! amount, agent, recipient, value or action, each with a part of the text that the element
//! refuses it with. Each changed step names the honest step that it changes (`of`) and how
//! (`change`): `field`, that step with one signed field changed, under the same intent;
//! `operation`, that step with its one operation replaced by another operation of the same
//! wallet, under the same intent; or `request`, that step's own bytes under the intent of
//! another honest step of the same wallet. Only a `field` case shows that one signed field is
//! compared. A vault's step takes the memo of the honest step that it changes, so the memo is
//! no second change. The package's own tests and a host's browser tests of the real element
//! read it. The file is committed; this test fails when the crate no longer makes it, and
//! writes it anew with `ALLOWIT_WRITE_VECTORS=1`.
//!
//! The keys are test keys: account `n` is the key of the seed of 32 bytes `n`.

#[path = "common/lighthouse.rs"]
mod lighthouse;

use allowit_core::policy::PolicyValue;
use allowit_core::vendor::kinds::WalletKind;
use allowit_core::vendor::{KeyProvider, runtime::Signer};
use allowit_solana::{
    DEVNET, KEYS, KeySigner, USDC_DEVNET, custom_plan,
    native::{self, Address, MEMO_PROGRAM, OwnerStep, Prepared, TOKEN_PROGRAM, Wallet},
    packets::message_hash,
    vault::{self, Figures, StoredPolicy, Vault, VaultState},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use litesvm::LiteSVM;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use solana_account::Account;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_transaction::Transaction;
use std::{collections::BTreeMap, path::PathBuf};

/// The time of the fixture, in Unix seconds: its steps are prepared for it.
const NOW: u64 = 1_800_000_000;
/// The slot of the bank that answers every read, and of every settled step.
const SLOT: u64 = 4_242;
/// The block height of the block at `SLOT`: the ledger of every settled step. Slots were skipped
/// before it, so a slot named as the ledger is not this height.
const HEIGHT: u64 = SLOT - 42;
/// The slot of the creation of every vault.
const CREATED: u64 = SLOT - 1;
/// The public RPC endpoint of Solana Devnet, as a browser requests it.
const RPC: &str = "https://api.devnet.solana.com/";
/// The upgradeable loader, which owns a program and its data account.
const LOADER: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
const PROGRAM_DATA_HEAD: usize = 45;
const FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../npm/solana/tests/fixtures/owner-steps.json"
);
/// The deposit that the fixture's bank asks for every account.
const RENT: u64 = 1_500_000;
/// One policy source for every kind: one canonical check on the owner's param of its name, in
/// the form that the policy generator writes, so a host's source view can change its value.
const SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    Ok(())
}
";
/// Sources whose check state the browser package sizes as this crate does: the fixture's own,
/// which keeps no state, the sample of a check program of its own, which keeps two keys, and one
/// that keeps a key of a long name.
const KEPT_SOURCES: [&str; 3] = [
    SOURCE,
    include_str!("../../../programs/check/policy/policy.rs"),
    "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let count: i128 = allowit::get_state(ctx, \"payments_of_this_wallet_so_far\")?.unwrap_or(0);
    let most: i128 = ctx.params[\"most_payments\"].ok();
    if count >= most {
        return Err(AllowitError::CallLimitExceeded);
    }
    allowit::set_state(ctx, \"payments_of_this_wallet_so_far\", count + 1)?;
    Ok(())
}
",
];
/// The wallet of the fixture's owner: a function that registers a wallet with the page through
/// the Wallet Standard. A host's test calls it with `{owner, sign}` before the page loads.
const WALLET: &str = r#"({owner, sign}) => {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const key = text => {
    let value = 0n;
    for (const letter of text) value = value * 58n + BigInt(alphabet.indexOf(letter));
    const out = new Uint8Array(32);
    for (let i = 31; i >= 0; i--, value >>= 8n) out[i] = Number(value & 0xffn);
    return out;
  };
  const base64 = bytes => btoa(String.fromCharCode(...bytes));
  const chains = ['solana:devnet'];
  const account = {address: owner, publicKey: key(owner), chains, features: ['solana:signMessage', 'solana:signTransaction']};
  const wallet = {version: '1.0.0', name: 'Fixture wallet', icon: 'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=', chains, accounts: [account], features: {
    'standard:connect': {version: '1.0.0', connect: async () => ({accounts: [account]})},
    'standard:events': {version: '1.0.0', on: () => () => {}},
    'solana:signMessage': {version: '1.0.0', signMessage: async () => {throw new Error('The fixture wallet signs no message.');}},
    'solana:signTransaction': {version: '1.0.0', signTransaction: async input => {
      // The page gives the transaction with one empty signature: the count, 64 bytes, then the message.
      const signed = await sign(base64(Uint8Array.from(input.transaction).slice(65)));
      if (!signed) throw new Error('The fixture wallet signs no such transaction.');
      return [{signedTransaction: Uint8Array.from(atob(signed), letter => letter.charCodeAt(0))}];
    }},
  }};
  const register = api => api.register(wallet);
  window.addEventListener('wallet-standard:app-ready', event => register(event.detail));
  window.dispatchEvent(new CustomEvent('wallet-standard:register-wallet', {detail: register}));
}"#;

fn key(seed: u8) -> KeySigner {
    KeySigner(KEYS.derive(&[seed; 32]).unwrap())
}
fn at(signer: &KeySigner) -> Address {
    signer.identity().parse().unwrap()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether the network runs an account as a program, as the upgradeable loader marks it: a
/// program account (state 2) that it deployed. Its data account and a buffer are not.
fn executable(owner: &str, data: &[u8]) -> bool {
    owner == LOADER && data.get(..4) == Some(&2u32.to_le_bytes()[..])
}

/// What the finalized bank holds: each address with its account, or `None` for no account.
#[derive(Clone, Default)]
struct Bank(BTreeMap<String, Option<(u64, String, Vec<u8>)>>);
impl Bank {
    fn with(mut self, at: &Address, owner: &str, data: Vec<u8>) -> Self {
        self.0
            .insert(at.to_string(), Some((RENT, owner.to_string(), data)));
        self
    }
    fn without(mut self, at: &Address) -> Self {
        self.0.insert(at.to_string(), None);
        self
    }
    /// The reads of the bank, as the package's element asks them: each account, and the
    /// deposit of an account of each length in `lengths`.
    fn reads(&self, lengths: &[usize]) -> Value {
        let call = |method: &str, params: Value, result: Value| {
            json!({
                "url": RPC,
                "body": {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                "reply": {"jsonrpc": "2.0", "id": 1, "result": result},
            })
        };
        let mut reads: Vec<Value> = self
            .0
            .iter()
            .map(|(at, held)| {
                let value = held.as_ref().map(|(lamports, owner, data)| {
                    json!({"lamports": lamports, "owner": owner, "data": [STANDARD.encode(data), "base64"],
                        "executable": executable(owner, data), "rentEpoch": 0, "space": data.len()})
                });
                call(
                    "getAccountInfo",
                    json!([at, {"encoding": "base64", "commitment": "finalized"}]),
                    json!({"context": {"slot": SLOT}, "value": value}),
                )
            })
            .collect();
        reads.extend(lengths.iter().map(|length| {
            call(
                "getMinimumBalanceForRentExemption",
                json!([length, {"commitment": "finalized"}]),
                json!(RENT),
            )
        }));
        json!(reads)
    }
}

/// The state of a vault as the vault program writes it (`docs/vault-abi3.md`): the whole
/// state, its stored rules and values included.
fn vault_state(
    vault: &Vault,
    kind: u8,
    paused: bool,
    version: u32,
    agent: &Address,
    server: &Address,
    policy: &StoredPolicy,
) -> Vec<u8> {
    borsh::to_vec(&VaultState {
        abi: 3,
        bump: vault.state_and_bump().1,
        kind,
        paused,
        version,
        owner: vault.owner.to_bytes(),
        agent: agent.to_bytes(),
        server: server.to_bytes(),
        mint: vault.mint.to_bytes(),
        instance_id: vault.instance,
        created_slot: CREATED,
        source_hash: policy.source_hash,
        check_program: policy.check_program,
        nonce: 0,
        figures: Figures::default(),
        rules: policy.rules.clone(),
        params: policy.params.clone(),
    })
    .unwrap()
}

/// The honest step that a changed step of the case `name` changes: the step that it names
/// after "the step of", or the step of the case before the colon.
fn honest_of(kind: &str, name: &str) -> String {
    match name.split_once(": the step of ") {
        Some((_, of)) => of.to_string(),
        None => format!("{kind} {}", name.split(':').next().unwrap()),
    }
}

/// How the changed case `name` changes its honest step (see the head of this file).
fn change_of(name: &str) -> &'static str {
    if name.contains(": the step of ") {
        "request"
    } else if [": a resume", ": a pause", ": a revocation", ": a return"]
        .iter()
        .any(|operation| name.ends_with(operation))
    {
        "operation"
    } else {
        "field"
    }
}

/// The transaction of a case: the instructions of a vault's step, which take the memo of the
/// case's tag, or the message of a Native wallet's steps as the crate makes it.
enum Body {
    Instructions(Vec<Instruction>),
    Ready(Prepared),
}

/// One case of the fixture.
struct Case {
    name: String,
    /// The honest case whose step this case's step is, or changes in one field.
    of: String,
    action: &'static str,
    body: Body,
    intent: Value,
    bank: Bank,
    lengths: Vec<usize>,
    refusal: Option<&'static str>,
    /// The wallet's stored settings before a change of its values, as the page states them to
    /// the signing element (`data.installed`): the wallet, its revision and every installed param.
    installed: Option<Value>,
}

fn fixture(code: &[u8]) -> Value {
    let (owner, agent, server, other) = (key(1), key(2), key(3), key(4));
    let (owner_at, agent_at, server_at, other_at) =
        (at(&owner), at(&agent), at(&server), at(&other));
    let mint: Address = USDC_DEVNET.parse().unwrap();
    let blockhash = Hash::new_from_array([7; 32]);
    let source_hash: [u8; 32] = Sha256::digest(SOURCE.as_bytes()).into();
    let values = |units: i128| -> BTreeMap<String, PolicyValue> {
        [(
            "payment_limit".to_string(),
            PolicyValue(allowit_core::AllowitValue::Int(units)),
        )]
        .into()
    };
    let params = |units: i128| json!({"payment_limit": {"Int": units.to_string()}});
    let asset = json!({"symbol": "USDC", "issuer": USDC_DEVNET});
    let mut cases: Vec<Case> = Vec::new();

    // The vault kinds: one wallet of each, of the owner and an installation of its own.
    let rules = vault::standard_rules(SOURCE).unwrap();
    assert_eq!(rules, ["payment_limit"]);
    let plan = custom_plan::plan(SOURCE).unwrap().unwrap();
    let digest: [u8; 32] = Sha256::digest(code).into();
    assert_eq!(digest, vault::RULES_DEVNET_SHA256, "fixture rules code");
    let code_hash = hex(&digest);
    let rules_program = vault::RULES_DEVNET;
    let loader: Address = LOADER.parse().unwrap();
    let program_data = Address::find_program_address(&[rules_program.as_ref()], &loader).0;
    for (kind, name, instance) in [
        (WalletKind::Simple, "simple", [9u8; 32]),
        (WalletKind::Standard, "standard", [10; 32]),
        (WalletKind::Custom, "custom", [11; 32]),
    ] {
        let custom = kind == WalletKind::Custom;
        let held = Vault {
            program: vault::DEVNET_PROGRAM,
            owner: owner_at,
            instance,
            mint,
            rules: custom.then_some(rules_program),
        };
        let policy = |units: i128| {
            let (rules, params) = if kind == WalletKind::Standard {
                vault::standard_policy(&rules, &values(units)).unwrap()
            } else {
                (vec![], vec![])
            };
            StoredPolicy {
                source_hash,
                check_program: if custom {
                    rules_program.to_bytes()
                } else {
                    [0; 32]
                },
                rules,
                params,
            }
        };
        let byte = match kind {
            WalletKind::Simple => 1,
            WalletKind::Standard => 2,
            _ => 3,
        };
        let state = |paused: bool, version: u32| {
            vault_state(
                &held,
                byte,
                paused,
                version,
                &agent_at,
                &server_at,
                &policy(8_000_000),
            )
        };
        let wallet = held.state();
        let intent = |action: &str, more: Value| {
            let mut intent = json!({
                "action": action, "owner": owner_at.to_string(), "walletKind": name,
                "reviewed": {"source": SOURCE, "params": params(8_000_000), "asset": asset},
                "installation": hex(&instance), "agent": agent_at.to_string(),
            });
            if action != "create_wallet" {
                intent["wallet"] = json!(wallet.to_string());
            }
            // The page states the code of the owner's build of a Custom wallet with every step.
            if custom {
                intent["codeHash"] = json!(code_hash);
            }
            for (key, value) in more.as_object().cloned().unwrap_or_default() {
                intent[key] = value;
            }
            intent
        };
        // The rules program as the bank holds it for a Custom wallet: immutable, with the bytes
        // of the rules program built in the pinned image.
        let mut program = 2u32.to_le_bytes().to_vec();
        program.extend_from_slice(program_data.as_ref());
        let mut program_code = 3u32.to_le_bytes().to_vec();
        program_code.extend_from_slice(&SLOT.to_le_bytes());
        program_code.extend_from_slice(&[0; 33]);
        assert_eq!(program_code.len(), PROGRAM_DATA_HEAD);
        program_code.extend_from_slice(code);
        let none = Bank::default();
        let coded = || {
            Bank::default()
                .with(&rules_program, LOADER, program.clone())
                .with(&program_data, LOADER, program_code.clone())
        };
        // The values of a Custom wallet, in its check state: the plan, then the values.
        let blob = |units: i128| {
            custom_plan::values_blob(&plan, &vault::check_values(&values(units)).unwrap()).unwrap()
        };
        // The check state in its layout with the version of the last write: the creation's write
        // at version 0.
        let mut check_state = vec![vault::CHECK_STATE_LAYOUT];
        check_state.extend_from_slice(wallet.as_ref());
        check_state.extend_from_slice(&CREATED.to_le_bytes());
        check_state.extend_from_slice(&0u32.to_le_bytes());
        check_state.extend_from_slice(&(blob(8_000_000).len() as u16).to_le_bytes());
        check_state.extend_from_slice(&blob(8_000_000));
        // The state that the policy keeps, as the check program writes it at the first write: its
        // length (2), then its count of entries (0).
        check_state.extend_from_slice(&[2, 0, 0, 0]);
        // A wallet as the network holds it after its creation: a Custom wallet with its program
        // and its written values.
        let held_by = |bank: Bank| {
            if custom {
                let mut bank = bank;
                for (at, account) in &coded().0 {
                    bank.0.insert(at.clone(), account.clone());
                }
                bank.with(
                    &held.check_state(),
                    &rules_program.to_string(),
                    check_state.clone(),
                )
            } else {
                bank
            }
        };
        // The owner's associated token account is not open: a return opens it.
        let active = || {
            held_by(Bank::default().with(&wallet, &held.program.to_string(), state(false, 1)))
                .without(&held.owner_token_account())
        };
        let paused =
            || held_by(Bank::default().with(&wallet, &held.program.to_string(), state(true, 2)));
        // The settings that a deposit and a resume assert, as the runtime reads them: the state,
        // and for a Custom wallet the head and the values of its check state.
        let settings = |paused: bool, version: u32| -> VaultState {
            borsh::from_slice(&state(paused, version)).unwrap()
        };
        let prefix = || {
            custom.then(|| {
                vault::check_state_prefix(&check_state, &wallet)
                    .unwrap()
                    .to_vec()
            })
        };
        let create = |agent: &Address, units: i128, deposit: u64| {
            let mut ixs = vec![
                held.initialize(kind, agent, &server_at, &policy(units))
                    .unwrap(),
            ];
            if deposit > 0 {
                ixs.push(held.deposit(deposit));
            }
            ixs
        };
        let creation = |more: Value| {
            let mut stated = json!({"amount": "25"});
            for (key, value) in more.as_object().cloned().unwrap_or_default() {
                stated[key] = value;
            }
            intent("create_wallet", stated)
        };
        // A creation takes an address that holds no account yet.
        let created = || {
            if custom {
                coded().without(&held.check_state()).without(&wallet)
            } else {
                none.clone().without(&wallet)
            }
        };
        let mut add = |case: &str,
                       action: &'static str,
                       ixs: Vec<Instruction>,
                       intent: Value,
                       bank: Bank,
                       lengths: Vec<usize>,
                       refusal: Option<&'static str>| {
            let full = if case.is_empty() {
                format!("{name} {}", intent["action"].as_str().unwrap())
            } else {
                format!("{name} {case}")
            };
            cases.push(Case {
                of: if refusal.is_some() {
                    honest_of(name, case)
                } else {
                    full.clone()
                },
                name: full,
                action,
                body: Body::Instructions(ixs),
                intent,
                bank,
                lengths,
                refusal,
                installed: None,
            });
        };
        // The steps as the runtime makes them: a pause and a withdrawal bound to the creation
        // that was read, a return of the whole balance that opens the owner's token account and
        // asserts the balance, a deposit and a resume bound to the settings that were read.
        let pause = || vec![held.creation_guard(CREATED), held.set_pause(true, 2)];
        let to_owner = || {
            vec![
                held.creation_guard(CREATED),
                held.open_owner_token_account(),
                native::token_balance_guard(held.token_account(), 7_000_000),
                held.recover(7_000_000, &held.owner_token_account()),
            ]
        };
        let fund = |units: u64| {
            held.fund_step(&settings(false, 1), prefix().as_deref(), units)
                .unwrap()
        };
        let resume = |version: u32| {
            held.resume_step(&settings(true, version - 1), prefix().as_deref(), version)
                .unwrap()
        };
        add(
            "",
            "create_wallet",
            create(&agent_at, 8_000_000, 25_000_000),
            creation(json!({})),
            created(),
            vec![],
            None,
        );
        add(
            "",
            "fund",
            fund(1_500_000),
            intent("fund", json!({"amount": "1.5"})),
            active(),
            vec![],
            None,
        );
        add(
            "",
            "pause",
            pause(),
            intent("pause", json!({})),
            active(),
            vec![],
            None,
        );
        add(
            "",
            "resume",
            resume(3),
            intent("resume", json!({})),
            paused(),
            vec![],
            None,
        );
        add(
            "",
            "withdraw",
            to_owner(),
            intent("return", json!({})),
            active(),
            vec![],
            None,
        );
        // The close as the runtime makes it: the recovery of the shares of the vaults that the rail
        // knows, the owner's token account and, for a wallet of the shared rules program, its pause
        // and the close of its check state before the vault's own close.
        let known: Vec<Address> = allowit_solana::networks::test_vault_states(DEVNET)
            .iter()
            .map(|state| state.parse().unwrap())
            .collect();
        // The network holds the immutable rules program, so the close recovers the shares
        // through it, as the rail's runtime prepares it.
        let with_helper = || {
            let mut bank = active();
            for (at, account) in &coded().0 {
                bank.0.insert(at.clone(), account.clone());
            }
            bank
        };
        add(
            "",
            "close",
            held.close_step_with_recovery(2, CREATED, false, &known, Some(rules_program))
                .unwrap(),
            intent("close", json!({})),
            with_helper(),
            vec![],
            None,
        );
        add(
            &format!("close: the step of {name} pause"),
            "pause",
            pause(),
            intent("close", json!({})),
            active(),
            vec![],
            Some("Pause the wallet"),
        );
        add(
            "create_wallet: another agent",
            "create_wallet",
            create(&other_at, 8_000_000, 25_000_000),
            creation(json!({})),
            created(),
            vec![],
            Some("its agent key is not"),
        );
        add(
            "create_wallet: another amount",
            "create_wallet",
            create(&agent_at, 8_000_000, 25_000_001),
            creation(json!({})),
            created(),
            vec![],
            Some("its funding is not"),
        );
        add(
            "fund: another amount",
            "fund",
            fund(1_500_001),
            intent("fund", json!({"amount": "1.5"})),
            active(),
            vec![],
            Some("1.500001"),
        );
        add(
            &format!("pause: the step of {name} resume"),
            "resume",
            resume(3),
            intent("pause", json!({})),
            paused(),
            vec![],
            Some("Resume the wallet"),
        );
        add(
            &format!("resume: the step of {name} pause"),
            "pause",
            pause(),
            intent("resume", json!({})),
            active(),
            vec![],
            Some("Pause the wallet"),
        );
        // The return opens the owner's token account and moves the funds to another one: no
        // builder makes such a step, and the page reads it as nothing. A withdrawal to another
        // account that opens none is refused by the package's own tests.
        let stranger = vault::associated_token_account(&other_at, &mint);
        add(
            "return: another recipient",
            "withdraw",
            vec![
                held.creation_guard(CREATED),
                held.open_owner_token_account(),
                native::token_balance_guard(held.token_account(), 7_000_000),
                held.recover(7_000_000, &stranger),
            ],
            intent("return", json!({})),
            active(),
            vec![],
            Some("is no step of the wallet"),
        );
        add(
            &format!("pause: the step of {name} return"),
            "withdraw",
            to_owner(),
            intent("pause", json!({})),
            active(),
            vec![],
            Some("Move 7 USDC from the wallet"),
        );
        add(
            &format!("return: the step of {name} pause"),
            "pause",
            pause(),
            intent("return", json!({})),
            active(),
            vec![],
            Some("Pause the wallet"),
        );
        add(
            &format!("resume: the step of {name} fund"),
            "fund",
            fund(1_500_000),
            intent("resume", json!({})),
            paused(),
            vec![],
            Some("Move 1.5 USDC from your token account"),
        );
        add(
            &format!("fund: the step of {name} pause"),
            "pause",
            pause(),
            intent("fund", json!({"amount": "1.5"})),
            active(),
            vec![],
            Some("Pause the wallet"),
        );
        add(
            &format!("create_wallet: the step of {name} fund"),
            "fund",
            fund(1_500_000),
            creation(json!({})),
            created(),
            vec![],
            Some("Move 1.5 USDC from your token account"),
        );
        let changed = intent(
            "update_params",
            json!({"reviewed": {"source": SOURCE, "params": params(2_000_000), "asset": asset}}),
        );
        match kind {
            // A Simple wallet stores none of its values: a change of them moves the wallet to its
            // next version and writes the same source, roles and no rules. The values before the
            // change are the wallet's stored settings, which the page states beside the intent.
            WalletKind::Simple => {
                add(
                    "",
                    "update_params",
                    vec![
                        held.creation_guard(CREATED),
                        held.update_policy(2, &agent_at, &server_at, &policy(2_000_000)),
                    ],
                    changed.clone(),
                    active(),
                    vec![],
                    None,
                );
                cases.last_mut().unwrap().installed = Some(json!({
                    "wallet": wallet.to_string(), "revision": 1, "params": params(8_000_000),
                }));
            }
            WalletKind::Standard => {
                let update = |units: i128| {
                    vec![
                        held.creation_guard(CREATED),
                        held.update_policy(2, &agent_at, &server_at, &policy(units)),
                    ]
                };
                add(
                    "create_wallet: other values",
                    "create_wallet",
                    create(&agent_at, 9_000_000, 25_000_000),
                    creation(json!({})),
                    created(),
                    vec![],
                    Some("its set of values is not"),
                );
                add(
                    "",
                    "update_params",
                    update(2_000_000),
                    changed.clone(),
                    active(),
                    vec![],
                    None,
                );
                add(
                    "update_params: other values",
                    "update_params",
                    update(3_000_000),
                    changed.clone(),
                    active(),
                    vec![],
                    Some("its set of values is not"),
                );
            }
            _ => {
                // The owner writes the plan and the values after the creation, and an update writes
                // the values of the change with the same plan.
                let length = vault::CHECK_STATE_HEAD + blob(8_000_000).len() + 4;
                // The write of the creation names the version of the wallet that the creation
                // leaves, version 0: the rules program writes values once at a version, so a write
                // that lands after another one fails.
                let write = |units: i128| {
                    vec![
                        held.first_values_guard(None),
                        allowit_solana::loader::transfer(&owner_at, &held.check_state(), RENT),
                        held.set_check_values(CREATED, 0, &blob(units)),
                    ]
                };
                let unwritten = || {
                    held_by(Bank::default().with(
                        &wallet,
                        &held.program.to_string(),
                        state(false, 0),
                    ))
                    .without(&held.check_state())
                };
                let written = active;
                let update = |units: i128| {
                    vec![
                        held.update_policy(2, &agent_at, &server_at, &policy(units)),
                        vault::bind_check_values_update(held.set_check_values(
                            CREATED,
                            2,
                            &blob(units),
                        )),
                    ]
                };
                add(
                    "create_wallet values",
                    "create_wallet",
                    write(8_000_000),
                    creation(json!({})),
                    unwritten(),
                    vec![length],
                    None,
                );
                add(
                    "create_wallet values: other values",
                    "create_wallet",
                    write(9_000_000),
                    creation(json!({})),
                    unwritten(),
                    vec![length],
                    Some("its set of values is not"),
                );
                add(
                    "",
                    "update_params",
                    update(2_000_000),
                    changed.clone(),
                    written(),
                    vec![length],
                    None,
                );
                add(
                    "update_params: other values",
                    "update_params",
                    update(3_000_000),
                    changed.clone(),
                    written(),
                    vec![length],
                    Some("its set of values is not"),
                );
            }
        }
    }

    // The Native wallet: the owner's token account for the agent, with the delegate of the agent
    // and the server. It holds 7 USDC, of which its delegate may still spend 3. The owner's
    // associated token account of the token is open and holds 5 USDC: a return goes there, and a
    // refill moves its tokens from there.
    let native = Wallet {
        owner: owner_at,
        mint,
        agent: agent_at,
        server: server_at,
    };
    let token_account = |balance: u64, allowance: u64, delegate: Address| {
        let mut account = vec![0u8; 165];
        account[0..32].copy_from_slice(mint.as_ref());
        account[32..64].copy_from_slice(owner_at.as_ref());
        account[64..72].copy_from_slice(&balance.to_le_bytes());
        account[72..76].copy_from_slice(&1u32.to_le_bytes());
        account[76..108].copy_from_slice(delegate.as_ref());
        account[108] = 1;
        account[121..129].copy_from_slice(&allowance.to_le_bytes());
        account
    };
    let mut multisig = vec![0u8; 355];
    multisig[0..3].copy_from_slice(&[2, 2, 1]);
    multisig[3..35].copy_from_slice(agent_at.as_ref());
    multisig[35..67].copy_from_slice(server_at.as_ref());
    let home = vault::associated_token_account(&owner_at, &mint);
    let mut home_account = vec![0u8; 165];
    home_account[0..32].copy_from_slice(mint.as_ref());
    home_account[32..64].copy_from_slice(owner_at.as_ref());
    home_account[64..72].copy_from_slice(&5_000_000u64.to_le_bytes());
    home_account[108] = 1;
    // The wallet with `balance` in its account: the close takes an empty one. A paused wallet
    // keeps its allowance at the address of the pause, which a resume moves back.
    let bank = |balance: u64, paused: bool| {
        let delegate = if paused {
            native.paused_delegate()
        } else {
            native.delegate()
        };
        let bank = Bank::default()
            .with(
                &native.token_account(),
                &TOKEN_PROGRAM.to_string(),
                token_account(balance, 3_000_000, delegate),
            )
            .with(
                &native.delegate(),
                &TOKEN_PROGRAM.to_string(),
                multisig.clone(),
            )
            .with(&home, &TOKEN_PROGRAM.to_string(), home_account.clone());
        // The address of the pause holds no account: nobody can sign for it.
        if paused {
            bank.without(&native.paused_delegate())
        } else {
            bank
        }
    };
    let stranger = vault::associated_token_account(&other_at, &mint);
    let steps = |steps: &[OwnerStep]| {
        Body::Ready(
            native
                .owner_steps_tagged(steps, "allowit:owner:fixture", blockhash)
                .unwrap(),
        )
    };
    let intent = |action: &str, more: Value| {
        let mut intent = json!({
            "action": action, "owner": owner_at.to_string(), "walletKind": "native",
            "reviewed": {"source": SOURCE, "params": params(8_000_000), "asset": asset},
            "wallet": native.token_account().to_string(), "installation": hex(&[12; 32]), "agent": agent_at.to_string(),
        });
        for (key, value) in more.as_object().cloned().unwrap_or_default() {
            intent[key] = value;
        }
        intent
    };
    // A refill moves the amount of the request from the owner's associated token account into
    // the wallet and raises the allowance that the delegate may still spend (3 USDC) by it,
    // asserting that allowance; a pause moves that allowance to the address of the pause, which
    // names the agent and the server, so the wallet keeps naming its server. A return of the whole
    // balance opens the owner's token account if it is not open and asserts the balance.
    let fund = |amount: u64, allowance: u64| OwnerStep::Fund {
        amount,
        allowance,
        decimals: 6,
        paused: false,
    };
    let pause = OwnerStep::Pause {
        allowance: 3_000_000,
        decimals: 6,
    };
    let resume = OwnerStep::Resume {
        allowance: 3_000_000,
        decimals: 6,
    };
    let return_all = [
        OwnerStep::OpenOwnerTokenAccount,
        OwnerStep::RecoverAll {
            to: home,
            amount: 7_000_000,
            decimals: 6,
        },
    ];
    let recover = |to: Address| OwnerStep::Recover {
        to,
        amount: 7_000_000,
        decimals: 6,
    };
    let memo = format!("allowit:steps:{agent_at}:{server_at}:allowit:owner:fixture");
    // A close that sends the wallet's deposit to another account than the owner's: no step that
    // the rail makes.
    let close_to = |to: &Address| {
        Body::Instructions(vec![
            Instruction::new_with_bytes(
                TOKEN_PROGRAM,
                &[9],
                vec![
                    AccountMeta::new(native.token_account(), false),
                    AccountMeta::new(*to, false),
                    AccountMeta::new_readonly(owner_at, true),
                ],
            ),
            Instruction::new_with_bytes(MEMO_PROGRAM, memo.as_bytes(), vec![]),
        ])
    };
    // The return of the whole balance to another account than the owner's, with the instructions
    // of the honest return otherwise: no step that the rail makes, since a return to another
    // account asserts its owner as well.
    let return_to = |to: &Address| {
        let mut amount = vec![12];
        amount.extend_from_slice(&7_000_000u64.to_le_bytes());
        amount.push(6);
        Body::Instructions(vec![
            vault::open_associated_token_account(&owner_at, &mint),
            native::token_balance_guard(native.token_account(), 7_000_000),
            Instruction::new_with_bytes(
                TOKEN_PROGRAM,
                &amount,
                vec![
                    AccountMeta::new(native.token_account(), false),
                    AccountMeta::new_readonly(mint, false),
                    AccountMeta::new(*to, false),
                    AccountMeta::new_readonly(owner_at, true),
                ],
            ),
            Instruction::new_with_bytes(MEMO_PROGRAM, memo.as_bytes(), vec![]),
        ])
    };
    // The honest refill with its tokens taken from another token account than the owner's: no
    // step that the rail makes.
    let fund_from = |from: &Address| {
        let token = native.token_account();
        let checked = |tag: u8, units: u64| {
            let mut data = vec![tag];
            data.extend_from_slice(&units.to_le_bytes());
            data.push(6);
            data
        };
        let guard = |data: Vec<u8>| {
            Instruction::new_with_bytes(
                native::LIGHTHOUSE_PROGRAM,
                &data,
                vec![AccountMeta::new_readonly(token, false)],
            )
        };
        let delegate_guard = [&[9u8, 0, 3, 1][..], native.delegate().as_ref(), &[0]].concat();
        let allowance_guard = [&[9u8, 0, 6][..], &3_000_000u64.to_le_bytes(), &[0]].concat();
        Body::Instructions(vec![
            Instruction::new_with_bytes(
                TOKEN_PROGRAM,
                &checked(12, 1_500_000),
                vec![
                    AccountMeta::new(*from, false),
                    AccountMeta::new_readonly(mint, false),
                    AccountMeta::new(token, false),
                    AccountMeta::new_readonly(owner_at, true),
                ],
            ),
            guard(delegate_guard),
            guard(allowance_guard),
            Instruction::new_with_bytes(
                TOKEN_PROGRAM,
                &checked(13, 4_500_000),
                vec![
                    AccountMeta::new(token, false),
                    AccountMeta::new_readonly(mint, false),
                    AccountMeta::new_readonly(native.delegate(), false),
                    AccountMeta::new_readonly(owner_at, true),
                ],
            ),
            Instruction::new_with_bytes(MEMO_PROGRAM, memo.as_bytes(), vec![]),
        ])
    };
    for (case, action, body, intent, refusal) in [
        (
            "",
            "fund",
            steps(&[fund(1_500_000, 3_000_000)]),
            intent("fund", json!({"amount": "1.5"})),
            None,
        ),
        (
            "",
            "pause",
            steps(&[pause]),
            intent("pause", json!({})),
            None,
        ),
        (
            "",
            "resume",
            steps(&[resume]),
            intent("resume", json!({})),
            None,
        ),
        (
            "",
            "withdraw",
            steps(&return_all),
            intent("return", json!({})),
            None,
        ),
        (
            "",
            "close",
            steps(&[OwnerStep::Close]),
            intent("close", json!({})),
            None,
        ),
        // A refill's amount is both what it moves and part of what it approves, so no step of the
        // rail changes it in one instruction: the package's tests refuse another amount on their
        // own. Its source is one signed field.
        (
            ": another source",
            "fund",
            fund_from(&stranger),
            intent("fund", json!({"amount": "1.5"})),
            Some("is no step of the wallet"),
        ),
        // A revocation and a return in the place of the one instruction of a close. A revocation
        // in the place of a pause or of a refill is no step of the same size: the tests of the
        // package refuse it on their own.
        (
            ": a revocation",
            "close",
            steps(&[OwnerStep::Stop]),
            intent("close", json!({})),
            Some("Revoke the delegate of the wallet"),
        ),
        (
            ": a return",
            "close",
            steps(&[recover(home)]),
            intent("close", json!({})),
            Some("Move 7 USDC from the wallet"),
        ),
        (
            ": another destination",
            "withdraw",
            return_to(&stranger),
            intent("return", json!({})),
            Some("is no step of the wallet"),
        ),
        (
            ": another destination",
            "close",
            close_to(&other_at),
            intent("close", json!({})),
            Some("is no step of the wallet"),
        ),
        (
            ": the step of native return USDC",
            "withdraw",
            steps(&return_all),
            intent("pause", json!({})),
            Some("Move 7 USDC from the wallet"),
        ),
        (
            ": the step of native close USDC",
            "close",
            steps(&[OwnerStep::Close]),
            intent("return", json!({})),
            Some("Close the empty wallet"),
        ),
        (
            ": the step of native return USDC",
            "withdraw",
            steps(&return_all),
            intent("fund", json!({"amount": "1.5"})),
            Some("Move 7 USDC from the wallet"),
        ),
        (
            ": the step of native pause USDC",
            "pause",
            steps(&[pause]),
            intent("close", json!({})),
            Some("Pause the wallet"),
        ),
        (
            ": the step of native pause USDC",
            "pause",
            steps(&[pause]),
            intent("fund", json!({"amount": "1.5"})),
            Some("Pause the wallet"),
        ),
        // A resume asked for, and the pause of the wallet prepared in its place.
        (
            ": the step of native pause USDC",
            "pause",
            steps(&[pause]),
            intent("resume", json!({})),
            Some("Pause the wallet"),
        ),
    ] {
        let name = format!("native {} USDC{case}", intent["action"].as_str().unwrap());
        let of = match case.split_once(": the step of ") {
            Some((_, of)) => of.to_string(),
            None if refusal.is_some() => name.split(':').next().unwrap().to_string(),
            None => name.clone(),
        };
        let closing = intent["action"] == "close";
        cases.push(Case {
            name,
            of,
            action,
            body,
            intent,
            bank: bank(if closing { 0 } else { 7_000_000 }, action == "resume"),
            lengths: vec![],
            refusal,
            installed: None,
        });
    }

    let written: Vec<Value> = cases
        .into_iter()
        .map(|case| {
            // A vault's step ends with the memo of its tag: the tag of the honest step that it is
            // or changes. A Native wallet's steps hold theirs.
            let prepared = match case.body {
                Body::Ready(prepared) => prepared,
                Body::Instructions(mut ixs) => {
                    if ixs.last().is_none_or(|ix| ix.program_id != MEMO_PROGRAM) {
                        let tag = format!("allowit:owner:{}", hex(&Sha256::digest(case.of.as_bytes())));
                        ixs.push(Instruction::new_with_bytes(MEMO_PROGRAM, tag.as_bytes(), vec![]));
                    }
                    Prepared::owner_step(&ixs, &owner_at, blockhash).unwrap()
                }
            };
            let hash = hex(&message_hash(prepared.message_bytes()));
            let mut entry = Map::new();
            entry.insert("name".into(), json!(case.name));
            entry.insert("of".into(), json!(case.of));
            if case.refusal.is_some() {
                entry.insert("change".into(), json!(change_of(&case.name)));
            }
            entry.insert("step".into(), json!({"action": case.action, "payload": STANDARD.encode(prepared.message_bytes()), "hash": hash, "expiresAt": NOW + 240}));
            entry.insert("intent".into(), case.intent);
            if let Some(installed) = case.installed {
                entry.insert("installed".into(), installed);
            }
            let mut reads = case.bank.reads(&case.lengths);
            let accounts = reads.as_array_mut().unwrap();
            if entry["intent"]["walletKind"] == "custom" && matches!(case.action, "fund" | "resume") {
                // The values are read at or after the slot of the wallet's read, beside the read of
                // the settings that the step asserts.
                let bounded: Vec<Value> = accounts
                    .iter()
                    .filter(|read| {
                        read["reply"]["result"]["value"]["owner"] == vault::RULES_DEVNET.to_string()
                    })
                    .map(|read| {
                        let mut read = read.clone();
                        read["body"]["params"][1]["minContextSlot"] = json!(SLOT);
                        read
                    })
                    .collect();
                accounts.extend(bounded);
            }
            if entry["intent"]["walletKind"] == "native" {
                // A prior approval in the same browser may have finalized at this slot.
                if let Some(read) = accounts.iter().find(|read| read["body"]["params"][0] == entry["intent"]["wallet"]) {
                    let mut bounded = read.clone();
                    bounded["body"]["params"][1]["minContextSlot"] = json!(SLOT);
                    accounts.push(bounded);
                }
            }
            if case.refusal.is_none()
                && entry["intent"]["walletKind"] == "native"
                && matches!(case.action, "fund" | "pause" | "resume" | "set_up_wallet")
            {
                reads.as_array_mut().unwrap().push(json!({
                    "url": RPC,
                    "body": {"jsonrpc": "2.0", "id": 1, "method": "isBlockhashValid",
                        "params": [blockhash.to_string(), {"commitment": "confirmed"}]},
                    "reply": {"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": SLOT}, "value": true}},
                }));
            }
            entry.insert("reads".into(), reads);
            match case.refusal {
                Some(refusal) => {
                    entry.insert("refusal".into(), json!(refusal));
                }
                None => {
                    let signature = prepared.sign(&owner).unwrap();
                    let signed = prepared.wire(&[signature]).unwrap();
                    // The network names a transaction by its signature: the record of the settled step.
                    entry.insert("settled".into(), json!([{
                        "url": RPC,
                        "body": {"jsonrpc": "2.0", "id": 1, "method": "getSignatureStatuses",
                            "params": [[bs58::encode(&signed[1..65]).into_string()], {"searchTransactionHistory": true}]},
                        "reply": {"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": SLOT},
                            "value": [{"slot": SLOT, "confirmations": null, "err": null, "confirmationStatus": "finalized"}]}},
                    }, {
                        // Its ledger is the height of the block at that slot.
                        "url": RPC,
                        "body": {"jsonrpc": "2.0", "id": 1, "method": "getBlock",
                            "params": [SLOT, {"commitment": "finalized", "transactionDetails": "none",
                                "rewards": false, "maxSupportedTransactionVersion": 0}]},
                        "reply": {"jsonrpc": "2.0", "id": 1, "result": {"blockHeight": HEIGHT, "blockTime": null,
                            "blockhash": Hash::new_from_array([8; 32]).to_string(), "parentSlot": SLOT - 1}},
                    }]));
                    entry.insert("ledger".into(), json!(HEIGHT));
                    entry.insert("signed".into(), json!(STANDARD.encode(&signed)));
                }
            }
            Value::Object(entry)
        })
        .collect();
    json!({
        "about": "Owner steps of the tests of the owner-sign element. crates/allowit-solana/tests/owner_steps_fixture.rs writes this file (ALLOWIT_WRITE_VECTORS=1). The keys are test keys: account n is the key of the seed of 32 bytes n.",
        "network": DEVNET,
        "now": NOW,
        "owner": owner_at.to_string(),
        "accounts": {"owner": 1, "agent": 2, "server": 3, "other": 4},
        "codeHash": code_hash,
        "plan": hex(&custom_plan::encode(&plan).unwrap()),
        // The bytes of a check state after the owner's values, as this crate sizes it, for sources
        // that keep no state and that keep some: the package's translator must give the same.
        "kept": KEPT_SOURCES.iter().map(|source| json!({
            "source": source,
            "kept": vault::check_state_len(source, 0).unwrap() - vault::CHECK_STATE_HEAD,
        })).collect::<Vec<_>>(),
        "wallet": {"install": WALLET},
        "cases": written,
    })
}

#[test]
fn the_browser_package_ships_the_owner_steps_that_this_crate_makes() {
    let write = std::env::var_os("ALLOWIT_WRITE_VECTORS").is_some();
    let code = if write {
        let path = sbf_file("allowit_rules.so");
        std::fs::read(&path).unwrap_or_else(|err| {
            panic!("{}: {err}; build with scripts/build-sbf.sh", path.display())
        })
    } else {
        // Preserve the fixture's program snapshot when comparing the steps the crate makes.
        // The execution test below checks those exact bytes independently.
        rules_code(custom_write(&committed_fixture()))
    };
    let text = format!(
        "{}\n",
        serde_json::to_string_pretty(&fixture(&code)).unwrap()
    );
    if write {
        std::fs::write(FIXTURE_PATH, &text).unwrap();
    }
    let committed = std::fs::read_to_string(FIXTURE_PATH).expect(
        "npm/solana/tests/fixtures/owner-steps.json; write it with ALLOWIT_WRITE_VECTORS=1",
    );
    assert!(
        committed.replace("\r\n", "\n") == text,
        "npm/solana/tests/fixtures/owner-steps.json differs from what the crate makes"
    );
}

#[test]
fn the_bank_of_the_fixture_runs_the_rules_program_that_a_custom_step_invokes() {
    // The bank answers as the network does: the rules program that a Custom wallet's steps
    // invoke is an account that the network runs as a program, and its data account is not.
    let fixture = committed_fixture();
    let rules = vault::RULES_DEVNET.to_string();
    let mut held = 0;
    for case in fixture["cases"].as_array().unwrap() {
        if !case["name"].as_str().unwrap().starts_with("custom ") || case.get("refusal").is_some() {
            continue;
        }
        for read in case["reads"].as_array().unwrap() {
            let value = &read["reply"]["result"]["value"];
            if read["body"]["method"] != "getAccountInfo"
                || value.is_null()
                || value["owner"] != LOADER
            {
                continue;
            }
            let data = STANDARD.decode(value["data"][0].as_str().unwrap()).unwrap();
            let program = read["body"]["params"][0] == rules.as_str();
            assert_eq!(program, data[..4] == 2u32.to_le_bytes(), "{}", case["name"]);
            assert_eq!(value["executable"], program, "{}", case["name"]);
            held += usize::from(program);
        }
    }
    assert!(
        held >= 6,
        "{held} honest Custom steps read the rules program"
    );
}

fn sbf_file(name: &str) -> PathBuf {
    let dir = std::env::var_os("SBF_OUT_DIR").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy"),
        PathBuf::from,
    );
    dir.join(name)
}

fn committed_fixture() -> Value {
    serde_json::from_slice(&std::fs::read(FIXTURE_PATH).unwrap()).unwrap()
}

fn case_of<'a>(fixture: &'a Value, name: &str) -> &'a Value {
    fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()
}

fn custom_write(fixture: &Value) -> &Value {
    case_of(fixture, "custom create_wallet values")
}

#[test]
fn honest_vault_exists_at_fixture_read_slot() {
    let fixture = committed_fixture();
    let entry = custom_write(&fixture);
    let vault_read = entry["reads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|read| &read["reply"]["result"])
        .find(|result| result["value"]["owner"] == vault::DEVNET_PROGRAM.to_string())
        .unwrap();
    let data = STANDARD
        .decode(vault_read["value"]["data"][0].as_str().unwrap())
        .unwrap();
    let state: VaultState = borsh::from_slice(&data).unwrap();
    let slot = vault_read["context"]["slot"].as_u64().unwrap();
    assert!(
        state.created_slot <= slot,
        "vault created at {} was read at {slot}",
        state.created_slot
    );
}

fn rules_code(entry: &Value) -> Vec<u8> {
    let loader: Address = LOADER.parse().unwrap();
    let data_at = Address::find_program_address(&[vault::RULES_DEVNET.as_ref()], &loader).0;
    let read = entry["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|read| read["body"]["params"][0] == data_at.to_string())
        .unwrap();
    let value = &read["reply"]["result"]["value"];
    let data = STANDARD.decode(value["data"][0].as_str().unwrap()).unwrap();
    data[PROGRAM_DATA_HEAD..].to_vec()
}

#[test]
fn honest_custom_write_executes_on_fixture_bank() {
    let fixture = committed_fixture();
    let entry = custom_write(&fixture);
    let settled = &entry["settled"][0]["reply"]["result"]["value"][0];
    assert_eq!(settled["confirmationStatus"], "finalized");
    assert!(settled["err"].is_null());

    // Keep the fixture's exact signature and message. The fixture uses a fixed blockhash.
    let mut svm = LiteSVM::new().with_blockhash_check(false);
    // The write of the creation asserts the check state that it was prepared for.
    lighthouse::install(&mut svm);
    svm.warp_to_slot(SLOT);
    let owner = fixture["owner"].as_str().unwrap().parse().unwrap();
    svm.airdrop(&owner, 100_000_000).unwrap();
    svm.add_program_from_file(vault::DEVNET_PROGRAM, sbf_file("allowit_vault.so"))
        .expect("build the vault with scripts/build-sbf.sh or set SBF_OUT_DIR");
    let rules = vault::RULES_DEVNET;
    svm.add_program(rules, &rules_code(entry))
        .expect("the program-data account must hold runnable rules code");
    let mut check_state = None;
    for read in entry["reads"].as_array().unwrap() {
        if read["body"]["method"] != "getAccountInfo" {
            continue;
        }
        let at: Address = read["body"]["params"][0].as_str().unwrap().parse().unwrap();
        let value = &read["reply"]["result"]["value"];
        if value.is_null() {
            check_state = Some(at);
            continue;
        }
        if value["owner"] != LOADER {
            let data = STANDARD.decode(value["data"][0].as_str().unwrap()).unwrap();
            svm.set_account(
                at,
                Account {
                    lamports: value["lamports"].as_u64().unwrap(),
                    owner: value["owner"].as_str().unwrap().parse().unwrap(),
                    data,
                    executable: value["executable"].as_bool().unwrap(),
                    rent_epoch: 0,
                },
            )
            .unwrap();
        }
    }
    let wire = STANDARD.decode(entry["signed"].as_str().unwrap()).unwrap();
    let tx: Transaction = wincode::deserialize(&wire).unwrap();
    svm.send_transaction(tx).unwrap();
    let written = svm.get_account(&check_state.unwrap()).unwrap();
    assert_eq!(written.owner, rules);
    assert_eq!(written.data[0], vault::CHECK_STATE_LAYOUT);
}

#[test]
fn honest_custom_first_write_follows_fixture_creation() {
    // The write of the values is signed for the wallet that the creation leaves, and for no
    // state that a test states: the creation of the fixture runs first, and the write lands on
    // what it made.
    let fixture = committed_fixture();
    let (creation, write) = (
        case_of(&fixture, "custom create_wallet"),
        custom_write(&fixture),
    );
    let mut svm = LiteSVM::new().with_blockhash_check(false);
    lighthouse::install(&mut svm);
    svm.warp_to_slot(CREATED);
    let owner: Address = fixture["owner"].as_str().unwrap().parse().unwrap();
    svm.airdrop(&owner, 1_000_000_000).unwrap();
    svm.add_program_from_file(vault::DEVNET_PROGRAM, sbf_file("allowit_vault.so"))
        .expect("build the vault with scripts/build-sbf.sh or set SBF_OUT_DIR");
    svm.add_program(vault::RULES_DEVNET, &rules_code(write))
        .expect("the program-data account must hold runnable rules code");
    // The token of the wallet, and the owner's token account with the 25 USDC of the creation.
    let mint: Address = USDC_DEVNET.parse().unwrap();
    let mut data = vec![0u8; 82];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..36].copy_from_slice(owner.as_ref());
    data[44] = 6;
    data[45] = 1;
    let token = |svm: &LiteSVM, data: Vec<u8>| Account {
        lamports: svm.minimum_balance_for_rent_exemption(data.len()),
        data,
        owner: TOKEN_PROGRAM,
        executable: false,
        rent_epoch: 0,
    };
    let account = token(&svm, data);
    svm.set_account(mint, account).unwrap();
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(owner.as_ref());
    data[64..72].copy_from_slice(&25_000_000u64.to_le_bytes());
    data[108] = 1;
    let account = token(&svm, data);
    svm.set_account(vault::associated_token_account(&owner, &mint), account)
        .unwrap();
    let send = |svm: &mut LiteSVM, entry: &Value| {
        let wire = STANDARD.decode(entry["signed"].as_str().unwrap()).unwrap();
        let tx: Transaction = wincode::deserialize(&wire).unwrap();
        svm.send_transaction(tx)
            .unwrap_or_else(|err| panic!("{}: {err:?}", entry["name"]));
    };
    send(&mut svm, creation);

    // The wallet that the write's review reads is the wallet that the creation made.
    let held = Vault {
        program: vault::DEVNET_PROGRAM,
        owner,
        instance: [11; 32],
        mint,
        rules: Some(vault::RULES_DEVNET),
    };
    let wallet = held.state();
    let made = svm.get_account(&wallet).unwrap();
    let state: VaultState = borsh::from_slice(&made.data).unwrap();
    assert_eq!((state.version, state.created_slot), (0, CREATED));
    let read = write["reads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|read| read["body"]["params"][0] == wallet.to_string())
        .expect("the write reads the wallet");
    let reviewed = STANDARD
        .decode(
            read["reply"]["result"]["value"]["data"][0]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        reviewed, made.data,
        "the write is reviewed for another wallet state than the creation makes"
    );

    svm.warp_to_slot(SLOT);
    send(&mut svm, write);
    // The write moves no version: the check state records the version that it names.
    let state: VaultState = borsh::from_slice(&svm.get_account(&wallet).unwrap().data).unwrap();
    assert_eq!((state.version, state.paused), (0, false));
    let written = svm.get_account(&held.check_state()).unwrap();
    assert_eq!(written.owner, vault::RULES_DEVNET);
    assert_eq!(written.data[0], vault::CHECK_STATE_LAYOUT);
    assert_eq!(written.data[41..45], 0u32.to_le_bytes());
}
