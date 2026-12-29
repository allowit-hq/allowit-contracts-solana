//! The vectors that the browser package `npm/solana` is tested against: the addresses of a
//! wallet, the exact bytes of its owner transactions, its installation document and the text of
//! a policy approval, as this crate makes them. The file is committed; this test fails when the
//! crate no longer makes it, and writes it anew with `ALLOWIT_WRITE_VECTORS=1`.
use allowit_core::vendor::kinds::WalletKind;
use allowit_core::vendor::{KeyProvider, runtime::Signer};
use allowit_solana::{
    DEVNET, KEYS, KeySigner, USDC_DEVNET,
    native::{Address, Found, MEMO_PROGRAM, OwnerStep, Prepared, Wallet},
    owner_client::{self, Template},
    packets::message_hash,
    runtime::{consent_message, consent_payload},
    vault::{self, Operations, Param, StoredPolicy, Vault},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use solana_hash::Hash;
use solana_instruction::Instruction;

fn key(seed: u8) -> KeySigner {
    KeySigner(KEYS.derive(&[seed; 32]).unwrap())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn vectors() -> Value {
    let (owner, agent, server) = (key(1), key(2), key(3));
    let address = |signer: &KeySigner| -> Address { signer.identity().parse().unwrap() };
    let wallet = Wallet {
        owner: address(&owner),
        mint: USDC_DEVNET.parse().unwrap(),
        agent: address(&agent),
        server: address(&server),
    };
    let blockhash = Hash::new_from_array([7; 32]);
    let tag = "allowit:wallet-0123456789abcdef-1800000000";
    let message = |bytes: &[u8]| json!({"message": STANDARD.encode(bytes), "hash": hex(&message_hash(bytes))});
    let found = |found: Found| match found {
        Found::Nothing { deposit } => json!({"nothing": deposit}),
        Found::Funded { shortfall } => json!({"funded": shortfall}),
        Found::Ready => json!("ready"),
    };
    let setups: Vec<Value> = [
        (
            Found::Nothing { deposit: 1_488_440 },
            Found::Nothing { deposit: 2_810_840 },
        ),
        (Found::Nothing { deposit: 2_039_280 }, Found::Ready),
        (
            Found::Funded { shortfall: 1_000 },
            Found::Funded { shortfall: 0 },
        ),
        (Found::Ready, Found::Nothing { deposit: 3_361_680 }),
        (Found::Ready, Found::Ready),
    ]
    .into_iter()
    .map(|(token, delegate)| {
        let prepared = wallet
            .setup_tagged(5_000_000, 6, token, delegate, tag, blockhash)
            .unwrap();
        let mut vector = message(prepared.message_bytes());
        vector["token"] = found(token);
        vector["delegate"] = found(delegate);
        vector
    })
    .collect();
    // Funded setups: the same openings, and the wallet's first tokens from the owner's
    // associated token account.
    let funded_setups: Vec<Value> = [
        (
            Found::Nothing { deposit: 1_488_440 },
            Found::Nothing { deposit: 2_810_840 },
        ),
        (Found::Ready, Found::Ready),
    ]
    .into_iter()
    .map(|(token, delegate)| {
        let prepared = wallet
            .funded_setup_tagged(5_000_000, 6, 5_000_000, token, delegate, tag, blockhash)
            .unwrap();
        let mut vector = message(prepared.message_bytes());
        vector["token"] = found(token);
        vector["delegate"] = found(delegate);
        vector["funding"] = json!("5000000");
        vector
    })
    .collect();
    // The signed setup of the first case, as the owner's wallet returns it.
    let first = wallet
        .setup_tagged(
            5_000_000,
            6,
            Found::Nothing { deposit: 1_488_440 },
            Found::Nothing { deposit: 2_810_840 },
            tag,
            blockhash,
        )
        .unwrap();
    let signed = first.wire(&[first.sign(&owner).unwrap()]).unwrap();
    // The refill: 7 USDC from the owner's associated token account into the wallet, and the
    // allowance of 2.5 USDC that the delegate may still spend raised by them.
    let refill = wallet
        .owner_steps_tagged(
            &[OwnerStep::Fund {
                amount: 7_000_000,
                allowance: 2_500_000,
                decimals: 6,
                paused: false,
            }],
            "allowit:owner:fund",
            blockhash,
        )
        .unwrap();
    // A refill of a paused wallet, which resumes it with the kept allowance and the amount.
    let paused_refill = wallet
        .owner_steps_tagged(
            &[OwnerStep::Fund {
                amount: 1_000_000,
                allowance: 2_500_000,
                decimals: 6,
                paused: true,
            }],
            "allowit:owner:fund",
            blockhash,
        )
        .unwrap();
    // The other owner steps that the server prepares, alone and together.
    let recipient = address(&key(4));
    let recover = OwnerStep::Recover {
        to: recipient,
        amount: 2_500_000,
        decimals: 6,
    };
    let steps: Vec<Value> = [
        vec![OwnerStep::Stop],
        vec![recover],
        vec![OwnerStep::Close],
        vec![OwnerStep::Stop, recover, OwnerStep::Close],
        vec![OwnerStep::Pause {
            allowance: 2_500_000,
            decimals: 6,
        }],
        vec![OwnerStep::Resume {
            allowance: 2_500_000,
            decimals: 6,
        }],
    ]
    .iter()
    .map(|steps| {
        message(
            wallet
                .owner_steps_tagged(steps, "allowit:owner:steps", blockhash)
                .unwrap()
                .message_bytes(),
        )
    })
    .collect();
    let template = Template {
        mint: USDC_DEVNET.into(),
        symbol: "USDC".into(),
        decimals: 6,
        max_fee_lamports: 20_000,
    };
    let config = owner_client::installation(DEVNET, &wallet, &template).unwrap();
    let params = json!({"payment_limit": {"Int": "1000000"}});
    let payload = consent_payload(
        &config,
        "policy-1",
        3,
        &"ab".repeat(32),
        "allowit-portable-v1",
        &["payment_limit".to_owned()],
        &params,
        &"cd".repeat(32),
    );
    let consent = consent_message(&payload).unwrap();
    // The owner's steps of a vault, as the runtime prepares them: the step's instructions, then
    // the memo of its tag. The stored policies hold every type of value.
    let held = Vault {
        program: vault::DEVNET_PROGRAM,
        owner: address(&owner),
        instance: [9; 32],
        mint: USDC_DEVNET.parse().unwrap(),
        rules: None,
    };
    let owner_tag = format!("allowit:owner:{}", "5a".repeat(32));
    let step = |action: &str, mut ixs: Vec<Instruction>| {
        ixs.push(Instruction::new_with_bytes(
            MEMO_PROGRAM,
            owner_tag.as_bytes(),
            vec![],
        ));
        let prepared = Prepared::owner_step(&ixs, &held.owner, blockhash).unwrap();
        let mut vector = message(prepared.message_bytes());
        vector["action"] = json!(action);
        vector
    };
    let standard = StoredPolicy {
        source_hash: [6; 32],
        check_program: [0; 32],
        rules: vec![0, 4, 5, 7, 8],
        params: vec![
            Param::Amount(100_000),
            Param::Count(25),
            Param::Addresses(vec![recipient.to_bytes(), address(&agent).to_bytes()]),
            Param::Expiry(1_900_000_000),
            Param::Operations(Operations::Names(vec!["transfer".into()])),
        ],
    };
    let updated = StoredPolicy {
        source_hash: [6; 32],
        check_program: [0; 32],
        rules: vec![2, 8],
        params: vec![Param::Amount(8_000_000), Param::Operations(Operations::Any)],
    };
    let simple = StoredPolicy {
        source_hash: [6; 32],
        check_program: [0; 32],
        rules: vec![],
        params: vec![],
    };
    let standard_state = vault::VaultState {
        abi: vault::ABI,
        bump: held.state_and_bump().1,
        kind: vault::STANDARD,
        paused: false,
        version: 1,
        owner: held.owner.to_bytes(),
        agent: address(&agent).to_bytes(),
        server: address(&server).to_bytes(),
        mint: held.mint.to_bytes(),
        instance_id: held.instance,
        created_slot: 0,
        source_hash: standard.source_hash,
        check_program: standard.check_program,
        nonce: 0,
        figures: vault::Figures::default(),
        rules: standard.rules.clone(),
        params: standard.params.clone(),
    };
    let create = |kind, policy: &StoredPolicy| {
        held.initialize(kind, &address(&agent), &address(&server), policy)
            .unwrap()
    };
    let known: Vec<Address> = allowit_solana::networks::test_vault_states(DEVNET)
        .iter()
        .map(|state| state.parse().unwrap())
        .collect();
    // A wallet of the earlier program, which makes transfers only: its close has no recovery.
    let earlier = Vault {
        program: vault::DEVNET_EARLIER_PROGRAM,
        ..held
    };
    let earlier_step = |action: &str, mut ixs: Vec<Instruction>| {
        ixs.push(Instruction::new_with_bytes(
            MEMO_PROGRAM,
            owner_tag.as_bytes(),
            vec![],
        ));
        let prepared = Prepared::owner_step(&ixs, &earlier.owner, blockhash).unwrap();
        let mut vector = message(prepared.message_bytes());
        vector["action"] = json!(action);
        vector
    };
    let earlier_steps = vec![
        earlier_step(
            "close",
            earlier.close_step(4, CREATED, false, &known).unwrap(),
        ),
        earlier_step(
            "pause",
            vec![earlier.creation_guard(CREATED), earlier.set_pause(true, 2)],
        ),
        earlier_step(
            "withdraw",
            vec![
                earlier.creation_guard(CREATED),
                earlier.recover(2_500_000, &recipient),
            ],
        ),
    ];
    let vault_steps = vec![
        step(
            "create_wallet",
            vec![
                create(WalletKind::Standard, &standard),
                held.deposit(200_000),
            ],
        ),
        step("create_wallet", vec![create(WalletKind::Simple, &simple)]),
        step(
            "fund",
            held.fund_step(&standard_state, None, 1_500_000).unwrap(),
        ),
        // Pause and a withdrawal are bound to the vault's creation.
        step(
            "pause",
            vec![held.creation_guard(CREATED), held.set_pause(true, 2)],
        ),
        step(
            "resume",
            held.resume_step(
                &vault::VaultState {
                    version: 2,
                    paused: true,
                    ..standard_state.clone()
                },
                None,
                3,
            )
            .unwrap(),
        ),
        step(
            "withdraw",
            vec![
                held.creation_guard(CREATED),
                held.recover(2_500_000, &recipient),
            ],
        ),
        // The close of a wallet of the current program recovers the shares of the vaults that
        // the rail knows first.
        step("close", held.close_step(4, CREATED, false, &known).unwrap()),
        // A Standard update is bound to the vault's creation.
        step(
            "update_params",
            vec![
                held.creation_guard(CREATED),
                held.update_policy(5, &address(&agent), &address(&server), &updated),
            ],
        ),
    ];
    // The owner's steps of a Custom vault: the creation with the deployment of its check program
    // and without it, the write of the owner's values with one instruction, in staged parts and
    // by the commit, and an update. The values hold every type of a stored value.
    let check_program = held.check_program();
    let buffer = held.check_buffer(&address(&server));
    let custom = StoredPolicy {
        source_hash: [6; 32],
        check_program: check_program.to_bytes(),
        rules: vec![],
        params: vec![],
    };
    let value = allowit_core::policy::PolicyValue;
    let at = |key: &Address| {
        allowit_core::AllowitValue::Addr(allowit_core::Address::new(key.to_string().as_str()))
    };
    let values: std::collections::BTreeMap<String, allowit_core::policy::PolicyValue> = [
        (
            "daily_spending_limit",
            value(allowit_core::AllowitValue::Int(5_000_000)),
        ),
        ("flag", value(allowit_core::AllowitValue::Bool(true))),
        (
            "note",
            value(allowit_core::AllowitValue::Str(allowit_core::String::from(
                "a note",
            ))),
        ),
        ("payee", value(at(&recipient))),
        (
            "sellers",
            value(allowit_core::AllowitValue::List(
                vec![at(&recipient), at(&address(&agent))].into(),
            )),
        ),
        (
            "tiers",
            value(allowit_core::AllowitValue::List(
                vec![allowit_core::AllowitValue::List(
                    vec![allowit_core::AllowitValue::Int(-1)].into(),
                )]
                .into(),
            )),
        ),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect();
    let stored = vault::check_values(&values).unwrap();
    let id = vault::staging_id(&stored);
    let (total, half) = (stored.len() as u16, stored.len() / 2);
    let lamports = allowit_solana::loader::transfer;
    let create_custom = || create(WalletKind::Custom, &custom);
    let update_custom = || held.update_policy(5, &address(&agent), &address(&server), &custom);
    // The slot of the vault's creation, which every instruction of the check program names.
    const CREATED: u64 = 0x0102_0304_0506;
    // The vault's version that a write of the creation names; an update's write names the
    // version of the update, 5.
    const VERSION: u32 = 4;
    // The steps of a Custom wallet of the earlier program, which the rail serves with that
    // program: its check state is the check program's address of that program's state.
    let custom_earlier = || earlier.update_policy(5, &address(&agent), &address(&server), &custom);
    let earlier_custom_steps = vec![
        earlier_step(
            "update_params",
            vec![
                custom_earlier(),
                vault::bind_check_values_update(earlier.set_check_values(CREATED, 5, &stored)),
            ],
        ),
        earlier_step(
            "stage_params",
            vec![earlier.stage_check_values(CREATED, &id, total, half as u16, &stored[half..])],
        ),
    ];
    // The owner's recovery of the shares of the known vault: with the owner's share account
    // opened (the wallet holds shares), and without (its share account is empty).
    let share_mint = vault::Tokenized::of(&known[0], &held.mint).share_mint;
    let recover_steps = vec![
        step(
            "recover_shares",
            held.recover_shares_step(&share_mint, true),
        ),
        step(
            "recover_shares",
            held.recover_shares_step(&share_mint, false),
        ),
    ];
    let custom_steps = vec![
        step(
            "create_wallet",
            vec![
                allowit_solana::loader::create_program_account(
                    &held.owner,
                    &check_program,
                    &held.check_program_seed(),
                    1_141_440,
                ),
                allowit_solana::loader::deploy(&held.owner, &check_program, &buffer, 107_944),
                allowit_solana::loader::make_immutable(&held.owner, &check_program),
                lamports(&held.owner, &address(&server), 752_147_520),
                create_custom(),
                held.deposit(200_000),
            ],
        ),
        step("create_wallet", vec![create_custom()]),
        step(
            "create_wallet",
            vec![
                held.first_values_guard(None),
                lamports(&held.owner, &held.check_state(), 1_500_000),
                held.set_check_values(CREATED, VERSION, &stored),
            ],
        ),
        step(
            "create_wallet",
            // The creation's first part is bound as its own write is: to a check state that
            // holds no values of this creation.
            vec![
                held.first_values_guard(None),
                lamports(&held.owner, &held.check_staging(), 2_000_000),
                held.stage_check_values(CREATED, &id, total, 0, &stored[..half]),
            ],
        ),
        step(
            "create_wallet",
            vec![held.stage_check_values(CREATED, &id, total, half as u16, &stored[half..])],
        ),
        step(
            "create_wallet",
            vec![
                held.first_values_guard(Some(CREATED - 1)),
                lamports(&held.owner, &held.check_state(), 1_500_000),
                held.commit_check_values(CREATED, VERSION, &id),
            ],
        ),
        step(
            "update_params",
            vec![
                update_custom(),
                vault::bind_check_values_update(held.set_check_values(CREATED, 5, &stored)),
            ],
        ),
        step(
            "update_params",
            vec![
                lamports(&held.owner, &held.check_state(), 7),
                update_custom(),
                vault::bind_check_values_update(held.commit_check_values(CREATED, 5, &id)),
            ],
        ),
        step(
            "stage_params",
            vec![held.stage_check_values(CREATED, &id, total, half as u16, &stored[half..])],
        ),
    ];
    // The owner's steps of a custom-policy wallet of the shared rules program: the creation, which
    // deploys nothing, the write of the plan with the values, and the close as the runtime makes
    // it (`Vault::close_step`): the recovery of the shares of the vaults that the rail knows, the
    // owner's token account, then the check state's close before the vault's own, of a paused
    // wallet and of one that the close pauses first.
    let shared = Vault {
        rules: Some(vault::RULES_DEVNET),
        ..held
    };
    let shared_policy = StoredPolicy {
        check_program: vault::RULES_DEVNET.to_bytes(),
        ..custom.clone()
    };
    // A short source of a rule, a typed read and an assertion: its plan and values take the one
    // write (the paper's sample takes the staged writes of `custom`).
    const PLAN_SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[\"report_limit\"].ok())?;
    let floor: i128 = ctx.params[\"floor\"].ok();
    assert!(ctx.request.amount >= floor || floor == 0);
    Ok(())
}
";
    let plan = allowit_solana::custom_plan::plan(PLAN_SOURCE)
        .unwrap()
        .unwrap();
    let plan_bytes = allowit_solana::custom_plan::encode(&plan).unwrap();
    // The owner's values: every param that the plan reads, as the crate requires.
    let rules_values: std::collections::BTreeMap<String, allowit_core::policy::PolicyValue> = [
        (
            "report_limit",
            value(allowit_core::AllowitValue::Int(3_000_000)),
        ),
        ("floor", value(allowit_core::AllowitValue::Int(1_000))),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_string(), value))
    .collect();
    let keys: Vec<&str> = rules_values.keys().map(String::as_str).collect();
    assert_eq!(
        allowit_solana::custom_plan::missing_keys(&plan, &keys),
        Vec::<&str>::new()
    );
    let rules_stored = vault::check_values(&rules_values).unwrap();
    let blob = allowit_solana::custom_plan::values_blob(&plan, &rules_stored).unwrap();
    let rules_steps = vec![
        step(
            "create_wallet",
            vec![
                shared
                    .initialize(
                        WalletKind::Custom,
                        &address(&agent),
                        &address(&server),
                        &shared_policy,
                    )
                    .unwrap(),
            ],
        ),
        step(
            "create_wallet",
            vec![
                shared.first_values_guard(None),
                lamports(&shared.owner, &shared.check_state(), 1_500_000),
                shared.set_check_values(CREATED, VERSION, &blob),
            ],
        ),
        step(
            "close",
            shared.close_step(4, CREATED, true, &known).unwrap(),
        ),
        step(
            "close",
            shared.close_step(4, CREATED, false, &known).unwrap(),
        ),
    ];
    // A wallet of the shared rules program under the earlier vault program, which the rules
    // program takes too: the write of its values, and its close, which has no recovery.
    let shared_earlier = Vault {
        rules: Some(vault::RULES_DEVNET),
        ..earlier
    };
    let earlier_rules_steps = vec![
        earlier_step(
            "create_wallet",
            vec![
                shared_earlier.first_values_guard(None),
                lamports(
                    &shared_earlier.owner,
                    &shared_earlier.check_state(),
                    1_500_000,
                ),
                shared_earlier.set_check_values(CREATED, VERSION, &blob),
            ],
        ),
        earlier_step(
            "close",
            shared_earlier.close_step(4, CREATED, true, &known).unwrap(),
        ),
        earlier_step(
            "close",
            shared_earlier
                .close_step(4, CREATED, false, &known)
                .unwrap(),
        ),
    ];
    let mut out = json!({
        "network": DEVNET,
        "owner": owner.identity(),
        "agent": agent.identity(),
        "server": server.identity(),
        "mint": USDC_DEVNET,
        "tokenSeed": wallet.token_seed(),
        "delegateSeed": wallet.delegate_seed(),
        "tokenAccount": wallet.token_account().to_string(),
        "delegate": wallet.delegate().to_string(),
        "blockhash": blockhash.to_string(),
        "tag": tag,
        "allowance": "5000000",
        "setups": setups,
        "signedSetup": STANDARD.encode(&signed),
        "signedSetupSignature": bs58::encode(&signed[1..65]).into_string(),
        "refill": message(refill.message_bytes()),
        "recipient": recipient.to_string(),
        "ownerSteps": steps,
        "configuration": config,
        "consent": {
            "message": consent,
            "signature": STANDARD.encode(owner.sign_bytes(consent.as_bytes()).unwrap()),
        },
        "vault": {
            "program": held.program.to_string(),
            // Every vault program that the rail serves on each network, by the SHA-256 of its ELF.
            "codes": vault::programs(allowit_solana::networks::DEVNET)
                .unwrap()
                .iter()
                .map(|(program, digest)| serde_json::json!({
                    "network": allowit_solana::networks::DEVNET,
                    "program": program.to_string(),
                    "codeHash": hex(digest),
                }))
                .collect::<Vec<_>>(),
            "instance": hex(&held.instance),
            "wallet": held.state().to_string(),
            "bump": held.state_and_bump().1,
            "tokenAccount": held.token_account().to_string(),
            "ownerTokenAccount": held.owner_token_account().to_string(),
            "tag": owner_tag,
            "sourceHash": hex(&[6; 32]),
            "steps": vault_steps,
            "conditionalClose": step(
                "close",
                held.close_step_with_recovery(4, CREATED, false, &known, Some(vault::RULES_DEVNET)).unwrap(),
            ),
            "knownVaults": known.iter().map(|state| state.to_string()).collect::<Vec<_>>(),
            "shareMints": known
                .iter()
                .map(|state| vault::Tokenized::of(state, &held.mint).share_mint.to_string())
                .collect::<Vec<_>>(),
            "recoverShares": recover_steps,
            "earlier": {
                "program": earlier.program.to_string(),
                "wallet": earlier.state().to_string(),
                "tokenAccount": earlier.token_account().to_string(),
                "steps": earlier_steps,
            },
        },
        "custom": {
            "checkProgram": check_program.to_string(),
            "buffer": buffer.to_string(),
            "checkState": held.check_state().to_string(),
            "staging": held.check_staging().to_string(),
            "params": values,
            "stored": hex(&stored),
            "stagingId": hex(&id),
            "half": half,
            "steps": custom_steps,
            "earlier": {
                "wallet": earlier.state().to_string(),
                "checkState": earlier.check_state().to_string(),
                "staging": earlier.check_staging().to_string(),
                "steps": earlier_custom_steps,
            },
        },
        "rules": {
            "program": vault::RULES_DEVNET.to_string(),
            "codeHash": hex(&vault::RULES_DEVNET_SHA256),
            // Every shared rules program that the crate knows by its code, on each network.
            "codes": vault::rules_programs(allowit_solana::networks::DEVNET)
                .unwrap()
                .iter()
                .map(|code| serde_json::json!({
                    "network": allowit_solana::networks::DEVNET,
                    "program": code.program.to_string(),
                    "codeHash": hex(&code.sha256),
                    "vaults": code.vaults.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "writes": code.writes,
                }))
                .collect::<Vec<_>>(),
            "checkState": shared.check_state().to_string(),
            "plan": hex(&plan_bytes),
            "params": rules_values,
            "stored": hex(&blob),
            "created": CREATED.to_string(),
            "steps": rules_steps,
            "earlier": {
                "wallet": shared_earlier.state().to_string(),
                "checkState": shared_earlier.check_state().to_string(),
                "steps": earlier_rules_steps,
            },
        },
    });
    out["fundedSetups"] = json!(funded_setups);
    out["pausedRefill"] = message(paused_refill.message_bytes());
    out["ownerTokenAccount"] =
        json!(vault::associated_token_account(&wallet.owner, &wallet.mint).to_string());
    out
}

#[test]
fn the_browser_package_is_tested_against_what_this_crate_makes() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../npm/solana/tests/vectors.json"
    );
    let made = serde_json::to_string_pretty(&vectors()).unwrap() + "\n";
    if std::env::var_os("ALLOWIT_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
        std::fs::write(path, &made).unwrap();
    }
    let committed = std::fs::read_to_string(path)
        .expect("npm/solana/tests/vectors.json; write it with ALLOWIT_WRITE_VECTORS=1")
        .replace("\r\n", "\n");
    assert_eq!(
        committed, made,
        "npm/solana/tests/vectors.json differs from what the crate makes"
    );
}
