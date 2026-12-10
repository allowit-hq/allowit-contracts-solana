//! A Standard vault's whole life on Solana Devnet, against the immutable vault program, through
//! the rail's runtime only. Ignored by default: it needs a Devnet RPC endpoint and an owner key
//! that holds Devnet SOL and at least 0.2 Devnet USDC in its associated token account.
//!
//! ```sh
//! ALLOWIT_LIVE_RPC=https://api.devnet.solana.com \
//! ALLOWIT_LIVE_OWNER_SEED=<file with the owner's 32-byte seed as 64 hex characters> \
//!   cargo test -p allowit-solana --test live_vault_devnet -- --ignored --nocapture
//! ```
//!
//! The agent's and the server's keys derive from the owner's seed. The server installs a
//! Standard vault with a payment limit of 0.1 USDC; the owner creates it with 0.15 USDC and
//! deposits 0.05 USDC more; the agent
//! and the server pay 0.05 USDC back to the owner; a payment of 0.15 USDC, which the rail signs
//! without evaluating the policy, is refused by the vault in the RPC's simulation and lapses;
//! the owner pauses it, and no payment is prepared; the owner closes it and every token and
//! lamport returns. Every transaction is printed with its link.
use allowit_core::vendor::plugin::RailPlugin as _;
use allowit_core::{
    AllowitValue,
    policy::PolicyValue,
    vendor::{
        KeyProvider as _, RuntimeProvider as _,
        config::ServerAuthority,
        input::asset::Asset,
        profiles::Description,
        runtime::{
            Accounting, Action, Installation, OwnerAction, OwnerPacket, PolicyInstallation,
            Signer as _, Status, Terms, Tier, Validity,
        },
    },
};
use allowit_solana::{
    DEVNET, KEYS, KeySigner, PLUGIN, USDC_DEVNET,
    config::WalletConfig,
    native::{Address, TOKEN_PROGRAM},
    owner::Ledger as _,
    rpc::Rpc,
    runtime::{Bundle, Consent, Runtime, consent_message, consent_payload},
    vault::{self, VaultState},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use solana_address::address;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::Message;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SYSTEM_PROGRAM: Address = address!("11111111111111111111111111111111");
const USDC: u64 = 1_000_000;
/// The sample policy of `programs/check`, which `authored_policy.so` is built from.
const CHECK_SOURCE: &str = include_str!("../../../programs/check/policy/policy.rs");
const SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    Ok(())
}
";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn tx_link(signature: &[u8]) -> String {
    format!(
        "https://explorer.solana.com/tx/{}?cluster=devnet",
        bs58::encode(signature).into_string()
    )
}

/// `read` again after a pause while the public RPC refuses it, as it does under its rate limit.
fn retry<T>(mut read: impl FnMut() -> allowit_core::vendor::error::Result<T>) -> T {
    for _ in 0..8 {
        match read() {
            Ok(value) => return value,
            Err(error) => {
                println!("RPC: {} - again in 5 s", error.message);
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
    read().unwrap()
}

fn tokens(ledger: &Rpc, at: &Address) -> u64 {
    retry(|| ledger.account(at))
        .filter(|a| a.owner == TOKEN_PROGRAM && a.data.len() == 165)
        .map_or(0, |a| {
            u64::from_le_bytes(a.data[64..72].try_into().unwrap())
        })
}

/// The owner signs `packet` alone; the runtime sends it and reads its receipt.
fn owner_step(runtime: &Runtime, owner: &KeySigner, packet: &OwnerPacket, what: &str) -> Status {
    let info = packet.0.provider().owner_info(&packet.0).unwrap();
    let message = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    let signature = owner.sign_bytes(&message).unwrap();
    let mut wire = vec![1u8];
    wire.extend_from_slice(&signature);
    wire.extend_from_slice(&message);
    let signed = runtime
        .read_owner_signed(packet, STANDARD.encode(wire).as_bytes())
        .unwrap();
    runtime.broadcast_owner(&signed, None, now()).unwrap();
    for _ in 0..60 {
        if let Some(receipt) = retry(|| runtime.observe_owner(&signed)) {
            let status = receipt
                .0
                .provider()
                .receipt_info(&receipt.0)
                .unwrap()
                .status;
            println!("{what}: {status:?} {}", tx_link(&signature));
            return status;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    panic!("{what} was not finalized within two minutes");
}

/// The agent and the server pay `units` to the wallet address `to` through the runtime, into
/// its associated token account; the receipt's status.
fn pay(
    runtime: &Runtime,
    installed: &Installation,
    agent: &KeySigner,
    server: &KeySigner,
    to: &Address,
    units: u64,
    id: &str,
) -> Status {
    let accounting = Accounting::default();
    let request = retry(|| {
        runtime.request(
            installed,
            Sha256::digest(id).into(),
            Action::Transfer {
                recipient: to.to_string(),
                units: i128::from(units),
            },
            Some(&accounting),
        )
    });
    // Preparing and revalidating only read the ledger: they are asked again under a rate limit.
    let t = now();
    let prepared = retry(|| {
        runtime.prepare(
            installed,
            &request,
            &Terms::default(),
            Some(&accounting),
            Validity {
                now: t,
                expires_at: t + 60,
            },
        )
    });
    retry(|| runtime.revalidate(installed, &prepared, t));
    // Signing reads the vault first: a read that the public RPC refuses is asked again.
    let signatures = [
        retry(|| runtime.sign(installed, &prepared, agent, t)),
        retry(|| runtime.sign(installed, &prepared, server, t)),
    ];
    let signed = runtime
        .authorize(installed, &prepared, &signatures, t)
        .unwrap();
    runtime.broadcast(&signed, t).unwrap();
    for _ in 0..90 {
        match retry(|| runtime.status(&signed)) {
            // The RPC simulates before it takes a transaction: one that the vault refuses never
            // reaches the ledger and costs nothing. It lapses with its blockhash.
            Status::Prepared => {
                println!("{id}: refused before the ledger, lapsed with its blockhash");
                return Status::Prepared;
            }
            status @ (Status::Confirmed | Status::Failed) => {
                let receipt = retry(|| runtime.observe(&signed)).expect("a receipt");
                let info = receipt.0.provider().receipt_info(&receipt.0).unwrap();
                let wire = STANDARD
                    .decode(
                        serde_json::from_str::<serde_json::Value>(receipt.0.document().get())
                            .unwrap()["wire"]
                            .as_str()
                            .unwrap_or_default(),
                    )
                    .unwrap_or_default();
                println!(
                    "{id}: {status:?}, fee {} lamports {}",
                    info.fee.native_units,
                    wire.get(1..65).map(tx_link).unwrap_or_default()
                );
                return status;
            }
            _ => std::thread::sleep(Duration::from_secs(2)),
        }
    }
    panic!("{id} was neither finalized nor lapsed within three minutes");
}

/// The Standard vault of the run `run`: a payment limit of 0.1 USDC, an instance of its own.
fn installation(
    owner: &KeySigner,
    agent: &KeySigner,
    server: &KeySigner,
    run: u64,
) -> PolicyInstallation {
    installation_of(owner, agent, server, run, Tier::Standard, "", None)
}

/// What the Custom wallet of a live run is built from: the policy source of its check program
/// and the owner's values.
struct Sample {
    source: &'static str,
    params: Vec<(String, PolicyValue)>,
}

/// The sample policy of `programs/check` with the values that its check program reads from the
/// wallet's check state: the day's two limits, the cap of one payment and the most payments of
/// a day. Eight texts that the policy does not read are with them: so the stored values take
/// two staged parts and a commit.
fn repository_sample() -> Sample {
    Sample {
        source: CHECK_SOURCE,
        params: [
            ("daily_spending_limit", 5 * USDC),
            ("daily_volume_limit", 6 * USDC),
            ("payment_cap", 3 * USDC),
            ("day_payments", 3),
        ]
        .map(|(key, units)| {
            (
                key.to_string(),
                PolicyValue(AllowitValue::Int(i128::from(units))),
            )
        })
        .into_iter()
        .chain((0..8).map(|note| {
            (
                format!("note_{note}"),
                PolicyValue(AllowitValue::Str(allowit_core::String::from(
                    format!("{note}").repeat(100).as_str(),
                ))),
            )
        }))
        .collect(),
    }
}

/// The vault of the run `run` of `tier`; `code_hash` names a Custom vault's check program, and
/// `sample` its source and values.
fn installation_of(
    owner: &KeySigner,
    agent: &KeySigner,
    server: &KeySigner,
    run: u64,
    tier: Tier,
    code_hash: &str,
    sample: Option<&Sample>,
) -> PolicyInstallation {
    PolicyInstallation {
        description: Description {
            network: DEVNET.into(),
            wallet: String::new(),
            agent: agent.identity().into(),
            policy_id: format!("live-vault-{run}"),
            owner: owner.identity().into(),
            server: server.identity().into(),
            asset: USDC_DEVNET.into(),
            asset_symbol: "USDC".into(),
            source: sample.map_or(SOURCE, |sample| sample.source).into(),
            source_hash: String::new(),
            module_digest: code_hash.into(),
            params: match sample {
                Some(sample) => sample.params.iter().cloned().collect(),
                None => [(
                    "payment_limit".to_string(),
                    PolicyValue(AllowitValue::Int(i128::from(USDC / 10))),
                )]
                .into(),
            },
        },
        policy_instance: Sha256::digest(format!("live-vault-{run}")).into(),
        tier,
        asset: Asset::Token {
            code: "USDC".into(),
            issuer: Some(USDC_DEVNET.into()),
        },
        max_fee_units: 20_000,
    }
}

#[test]
#[ignore = "live: needs ALLOWIT_LIVE_RPC and ALLOWIT_LIVE_OWNER_SEED with Devnet SOL and USDC"]
fn a_standard_vault_lives_its_whole_life_on_devnet() {
    let endpoint = std::env::var("ALLOWIT_LIVE_RPC").expect("ALLOWIT_LIVE_RPC");
    let seed_file = std::env::var("ALLOWIT_LIVE_OWNER_SEED").expect("ALLOWIT_LIVE_OWNER_SEED");
    let text = std::fs::read_to_string(seed_file).unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&text.trim()[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let derive =
        |role: &str| -> [u8; 32] { Sha256::digest([&seed[..], role.as_bytes()].concat()).into() };
    let owner = KeySigner(KEYS.derive(&seed).unwrap());
    let agent = KeySigner(KEYS.derive(&derive("agent")).unwrap());
    let server = KeySigner(KEYS.derive(&derive("server")).unwrap());
    let key = |s: &KeySigner| -> Address { s.identity().parse().unwrap() };
    let transport = PLUGIN.connect(DEVNET, &endpoint).unwrap();
    let ledger = Rpc(transport.clone());
    let runtime = Runtime::new(DEVNET, Arc::new(Rpc(transport))).unwrap();
    let owner_ata = vault::associated_token_account(&key(&owner), &USDC_DEVNET.parse().unwrap());
    let held = tokens(&ledger, &owner_ata);
    assert!(
        held >= USDC / 5,
        "the owner {} needs 0.2 Devnet USDC in {owner_ata}: https://faucet.circle.com (it holds {held} units)",
        owner.identity()
    );

    // The server pays the vault payments' fees: give it some SOL from the owner if it has little.
    let server_lamports = ledger
        .account(&key(&server))
        .unwrap()
        .map_or(0, |a| a.lamports);
    if server_lamports < 5_000_000 {
        let mut data = vec![2u8, 0, 0, 0];
        data.extend_from_slice(&10_000_000u64.to_le_bytes());
        let ix = Instruction::new_with_bytes(
            SYSTEM_PROGRAM,
            &data,
            vec![
                AccountMeta::new(key(&owner), true),
                AccountMeta::new(key(&server), false),
            ],
        );
        let recent = ledger.recent().unwrap();
        let message = Message::new_with_blockhash(&[ix], Some(&key(&owner)), &recent.blockhash);
        let bytes = message.serialize();
        let signature = owner.sign_bytes(&bytes).unwrap();
        let mut wire = vec![1u8];
        wire.extend_from_slice(&signature);
        wire.extend_from_slice(&bytes);
        ledger.submit(&wire).unwrap();
        std::thread::sleep(Duration::from_secs(20));
        println!("server funded: {}", tx_link(&signature));
    }

    // The server installs a Standard vault of a new instance.
    let run = now();
    let installed = PLUGIN
        .install(installation(&owner, &agent, &server, run))
        .unwrap();
    let config = WalletConfig::decode(installed.native_document()).unwrap();
    let v = config.vault().unwrap().unwrap();
    println!("run    {run}");
    println!("owner  {}", owner.identity());
    println!("agent  {}", agent.identity());
    println!("server {}", server.identity());
    println!("vault  {} (token account {})", v.state(), v.token_account());
    assert!(runtime.resources(&installed).unwrap().code_present);

    // The owner creates it with 0.15 USDC in one transaction.
    let create = runtime
        .prepare_owner(
            &installed,
            OwnerAction::Create {
                wasm: vec![],
                units: i128::from(USDC * 3 / 20),
                fee_asset_units: 0,
            },
            10_000,
            now(),
        )
        .unwrap();
    assert_eq!(
        owner_step(&runtime, &owner, &create, "create"),
        Status::Confirmed
    );
    assert_eq!(tokens(&ledger, &v.token_account()), USDC * 3 / 20);
    // A deposit of 0.05 USDC more: the vault's check of its own state, then the transfer.
    let fund = runtime
        .prepare_owner(
            &installed,
            OwnerAction::Fund {
                units: i128::from(USDC / 20),
            },
            10_000,
            now(),
        )
        .unwrap();
    assert_eq!(
        owner_step(&runtime, &owner, &fund, "fund"),
        Status::Confirmed
    );
    assert_eq!(tokens(&ledger, &v.token_account()), USDC / 5);

    // The server imports it as the owner consented to its source.
    let payload = consent_payload(
        &config,
        &format!("live-vault-{run}"),
        1,
        "",
        "portable",
        &["payment_limit".into()],
        &serde_json::json!({}),
        "",
    );
    let signature = owner
        .sign_bytes(consent_message(&payload).unwrap().as_bytes())
        .unwrap();
    let bundle = serde_json::to_vec(&Bundle {
        version: 1,
        policy_id: format!("live-vault-{run}"),
        config: config.clone(),
        consent: Consent {
            payload,
            signature: bs58::encode(signature).into_string(),
        },
    })
    .unwrap();
    let authority =
        ServerAuthority::validated(DEVNET, "https://allowit.example", server.identity()).unwrap();
    let imported = runtime.import(&authority, &bundle).unwrap();

    // The agent and the server pay 0.05 USDC back to the owner.
    let before = tokens(&ledger, &owner_ata);
    let paid = pay(
        &runtime,
        &imported,
        &agent,
        &server,
        &key(&owner),
        USDC / 20,
        &format!("pay-{run}"),
    );
    assert_eq!(paid, Status::Confirmed);
    assert_eq!(tokens(&ledger, &owner_ata), before + USDC / 20);
    // Over the vault's payment limit: the vault refuses it, so the RPC's simulation keeps it
    // off the ledger, and it lapses. Nothing moves and nobody pays a fee.
    let over = pay(
        &runtime,
        &imported,
        &agent,
        &server,
        &key(&owner),
        USDC * 3 / 20,
        &format!("over-{run}"),
    );
    assert_eq!(over, Status::Prepared);
    assert_eq!(tokens(&ledger, &v.token_account()), USDC * 3 / 20);

    // The owner pauses it: no payment is prepared.
    let pause = runtime
        .prepare_owner(
            &imported,
            OwnerAction::SetPause { paused: true },
            10_000,
            now(),
        )
        .unwrap();
    assert_eq!(
        owner_step(&runtime, &owner, &pause, "pause"),
        Status::Confirmed
    );
    let state = VaultState::decode(&ledger.account(&v.state()).unwrap().unwrap().data).unwrap();
    assert!(state.paused);
    assert!(
        runtime
            .request(
                &imported,
                Sha256::digest(format!("paused-{run}")).into(),
                Action::Transfer {
                    recipient: key(&owner).to_string(),
                    units: 1,
                },
                Some(&Accounting::default()),
            )
            .is_err()
    );

    // The owner closes it: the balance and every lamport return.
    let close = runtime.prepare_close(&imported, 10_000, now()).unwrap();
    assert_eq!(
        owner_step(&runtime, &owner, &close, "close"),
        Status::Confirmed
    );
    assert!(retry(|| runtime.wallet_closed(&imported, 0)).is_some());
    // The 0.05 paid back and the 0.15 that the close returned: all 0.2 of the creation.
    assert_eq!(tokens(&ledger, &owner_ata), before + USDC / 5);
}

/// The owner's key of the run, and the agent's and the server's keys, which derive from it.
fn keys() -> (KeySigner, KeySigner, KeySigner) {
    let seed_file = std::env::var("ALLOWIT_LIVE_OWNER_SEED").expect("ALLOWIT_LIVE_OWNER_SEED");
    let text = std::fs::read_to_string(seed_file).unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&text.trim()[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let derive =
        |role: &str| -> [u8; 32] { Sha256::digest([&seed[..], role.as_bytes()].concat()).into() };
    (
        KeySigner(KEYS.derive(&seed).unwrap()),
        KeySigner(KEYS.derive(&derive("agent")).unwrap()),
        KeySigner(KEYS.derive(&derive("server")).unwrap()),
    )
}

/// `payer` signs and sends `ixs` as one transaction of the blockhash `recent`; its signature.
/// A send that the public RPC refuses under its rate limit is tried again.
fn send(
    ledger: &Rpc,
    payer: &KeySigner,
    ixs: &[Instruction],
    recent: &solana_hash::Hash,
) -> Vec<u8> {
    let key: Address = payer.identity().parse().unwrap();
    let bytes = Message::new_with_blockhash(ixs, Some(&key), recent).serialize();
    let signature = payer.sign_bytes(&bytes).unwrap();
    let mut wire = vec![1u8];
    wire.extend_from_slice(&signature);
    wire.extend_from_slice(&bytes);
    retry(|| ledger.submit(&wire));
    signature
}

/// A Custom wallet's deployment and first payments on Solana Devnet, through the rail's runtime
/// and, for the owner's creation, the owner's client
/// ([`allowit_solana::vault_client::deploy_with`]). `ALLOWIT_LIVE_CHECK_PROGRAM` names the built
/// check program of `programs/check` with its sample policy (`authored_policy.so`: at most
/// 5 USDC a day, 3 USDC a payment and 3 payments a day, from the owner's values in the wallet's
/// check state; it keeps the day's count and the largest payment there). The owner needs
/// 7 Devnet USDC and about 0.6 SOL: the program's deposit, about 0.27 SOL at the Devnet rent of
/// 2026-12-07, stays on the ledger for good, since the program is immutable, and so does the
/// small deposit of the check state; the server's deposit for the buffer, which the owner lends
/// it, returns to the server. A program that keeps its values in its code, such as the fixtures of
/// `sbf-tests/programs/custom-policy`, does not pass this test: it takes no write of the values.
///
/// The server, a key that derives from the owner's seed, installs the wallet, creates the
/// buffer, writes the code in about ninety transactions and hands the buffer to the owner. The
/// owner's client creates the wallet with 7 USDC in four transactions, each prepared by the
/// test's server and checked against this endpoint's ledger before the owner signs it. The
/// first deploys the program from the buffer, makes it immutable, returns the buffer's deposit
/// to the server and creates the vault; the wallet is not present yet. The owner's values,
/// with eight texts that the policy does not read, do not fit one transaction: the next two
/// stage them in the wallet's staging account, and the last commits them to the check state.
/// The agent and the server pay 3 USDC back to the owner through the check program; 3 USDC more
/// are over the day's 5, so the check program refuses them in the RPC's simulation and the
/// payment lapses. The owner closes the wallet and every token returns. The run is not repeated
/// for a wallet: each run is a new policy instance and a new program.
#[test]
#[ignore = "live: needs ALLOWIT_LIVE_RPC, ALLOWIT_LIVE_OWNER_SEED and ALLOWIT_LIVE_CHECK_PROGRAM; leaves the deposit of an immutable program on the ledger"]
fn a_custom_vault_is_deployed_from_the_servers_buffer_and_pays_on_devnet() {
    let code = std::fs::read(
        std::env::var("ALLOWIT_LIVE_CHECK_PROGRAM").expect("ALLOWIT_LIVE_CHECK_PROGRAM"),
    )
    .unwrap();
    let live = deployed_custom(code, &repository_sample());
    let Live {
        runtime,
        ledger,
        imported,
        owner,
        agent,
        server,
        vault: v,
        run,
    } = &live;
    let owner_ata = live.owner_ata();
    let key = |s: &KeySigner| -> Address { s.identity().parse().unwrap() };

    // 3 USDC back to the owner pass the check program. 3 more would be 6 a day: the check
    // program refuses, so the RPC's simulation keeps the payment off the ledger, and it lapses.
    let before = tokens(ledger, &owner_ata);
    let paid = pay(
        runtime,
        imported,
        agent,
        server,
        &key(owner),
        3 * USDC,
        &format!("pay-{run}"),
    );
    assert_eq!(paid, Status::Confirmed);
    assert_eq!(tokens(ledger, &owner_ata), before + 3 * USDC);
    // The check program kept the policy's own state on that payment, and the server reads it
    // in the wallet's snapshot.
    let snapshot = retry(|| runtime.snapshot(imported, Some(&Accounting::default())));
    println!("the policy's own state on the ledger: {:?}", snapshot.state);
    assert!(!snapshot.state.is_empty());
    let over = pay(
        runtime,
        imported,
        agent,
        server,
        &key(owner),
        3 * USDC,
        &format!("over-{run}"),
    );
    assert_eq!(over, Status::Prepared);
    assert_eq!(tokens(ledger, &v.token_account()), 4 * USDC);

    // The owner closes it: the balance returns to the owner. The program stays, immutable.
    let check_state = retry(|| ledger.account(&v.check_state())).map_or(0, |a| a.lamports);
    println!(
        "check program {}; check state {} holds {check_state} lamports",
        v.check_program(),
        v.check_state()
    );
    let close = retry(|| runtime.prepare_close(imported, 10_000, now()));
    assert_eq!(
        owner_step(runtime, owner, &close, "close"),
        Status::Confirmed
    );
    assert_eq!(tokens(ledger, &owner_ata), before + 7 * USDC);
    // The close of a wallet of the shared rules program closes its check state too: the deposit
    // returns to the owner.
    if v.rules.is_some() {
        assert!(retry(|| ledger.account(&v.check_state())).is_none());
        assert!(retry(|| ledger.account(&v.check_staging())).is_none());
    }
}

/// A Custom wallet that a live run deployed and the server imported, with 7 USDC in it.
struct Live {
    runtime: Runtime,
    ledger: Rpc,
    imported: Installation,
    owner: KeySigner,
    agent: KeySigner,
    server: KeySigner,
    vault: vault::Vault,
    run: u64,
}

impl Live {
    /// The owner's own token account, which the payments of a run pay into.
    fn owner_ata(&self) -> Address {
        vault::associated_token_account(
            &self.owner.identity().parse().unwrap(),
            &USDC_DEVNET.parse().unwrap(),
        )
    }
}

/// Deploys the Custom wallet of `sample`, whose built check program is `code`, with 7 USDC, as
/// the test above says it, and imports it on the server's side.
fn deployed_custom(code: Vec<u8>, sample: &Sample) -> Live {
    let endpoint = std::env::var("ALLOWIT_LIVE_RPC").expect("ALLOWIT_LIVE_RPC");
    // A source with a rules plan has the plan as its code and calls the shared rules program,
    // which is on the ledger: the server uploads nothing, and the module digest is the
    // program's.
    let shared = code.starts_with(allowit_solana::custom_build::PLAN_CODE);
    let code_hash: String = allowit_solana::custom_build::wallet_code_hash(DEVNET, &code)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let (owner, agent, server) = keys();
    let key = |s: &KeySigner| -> Address { s.identity().parse().unwrap() };
    let transport = PLUGIN.connect(DEVNET, &endpoint).unwrap();
    let ledger = Rpc(transport.clone());
    let runtime = Runtime::new(DEVNET, Arc::new(Rpc(transport))).unwrap();
    let lamports = |at: &Address| retry(|| ledger.account(at)).map_or(0, |a| a.lamports);
    let owner_ata = vault::associated_token_account(&key(&owner), &USDC_DEVNET.parse().unwrap());
    assert!(
        tokens(&ledger, &owner_ata) >= 7 * USDC,
        "the owner {} needs 7 Devnet USDC in {owner_ata}: https://faucet.circle.com",
        owner.identity()
    );

    // The run of an interrupted upload goes on: `ALLOWIT_LIVE_VAULT_RUN` names it.
    let run = std::env::var("ALLOWIT_LIVE_VAULT_RUN")
        .ok()
        .map_or_else(now, |run| run.parse().unwrap());
    let installed = PLUGIN
        .install(installation_of(
            &owner,
            &agent,
            &server,
            run,
            Tier::Custom,
            &code_hash,
            Some(sample),
        ))
        .unwrap();
    let config = WalletConfig::decode(installed.native_document()).unwrap();
    let v = config.vault().unwrap().unwrap();
    let buffer_at = v.check_buffer(&key(&server));
    println!("run     {run}");
    println!("owner   {}", owner.identity());
    println!("server  {}", server.identity());
    println!("vault   {}", v.state());
    println!("program {}", v.check_program());
    println!("buffer  {buffer_at}");
    println!("code    {} bytes, SHA-256 {code_hash}", code.len());

    // The server pays the buffer's deposit and the fees of its writes: the owner gives it SOL
    // for both where it has less.
    let deposit =
        retry(|| ledger.deposit((allowit_solana::loader::BUFFER_HEAD + code.len()) as u64));
    let need = deposit + 5_000_000;
    let server_before = lamports(&key(&server));
    if !shared && lamports(&buffer_at) == 0 && server_before < need {
        let ix =
            allowit_solana::loader::transfer(&key(&owner), &key(&server), need - server_before);
        let recent = retry(|| ledger.recent());
        let signature = send(&ledger, &owner, &[ix], &recent.blockhash);
        println!("server funded: {}", tx_link(&signature));
        std::thread::sleep(Duration::from_secs(25));
    }
    let server_start = lamports(&key(&server));

    // The server's upload, as the runtime orders it against the finalized ledger: every answer
    // is sent whole, and the next one is asked when it is final. What the node dropped is in
    // the next answer.
    let mut sent = 0;
    loop {
        let steps = if shared {
            Vec::new()
        } else {
            retry(|| runtime.check_buffer_upload(&config, &code))
        };
        if steps.is_empty() {
            break;
        }
        for group in steps.chunks(15) {
            let recent = retry(|| ledger.recent());
            for ixs in group {
                let signature = send(&ledger, &server, ixs, &recent.blockhash);
                sent += 1;
                if steps.len() == 1 {
                    println!("the server's step alone: {}", tx_link(&signature));
                }
                std::thread::sleep(Duration::from_millis(400));
            }
        }
        if steps.len() > 1 {
            println!("{} writes sent", steps.len());
        }
        std::thread::sleep(Duration::from_secs(25));
    }
    println!("the server sent {sent} transactions");
    // A run that goes on after the owner's first transaction finds the program on the ledger
    // and the buffer spent.
    let resumed = {
        use allowit_solana::runtime::Chain as _;
        retry(|| ledger.program(&v.check_program())).is_some()
    };
    if !resumed && !shared {
        let held = retry(|| runtime_buffer(&ledger, &buffer_at));
        assert_eq!(held.authority, Some(key(&owner)));
        assert_eq!(held.digest.to_vec(), Sha256::digest(&code).to_vec());
    }
    let server_uploaded = lamports(&key(&server));
    let buffer_lamports = if shared {
        0
    } else {
        lamports_of_buffer(&ledger, &buffer_at)
    };
    println!(
        "the upload cost the server {} lamports: {buffer_lamports} of deposit in the buffer, the rest fees",
        server_start - server_uploaded
    );

    // The owner's client deploys the wallet with 7 USDC through a server that prepares each
    // step with the runtime, as the engine does. The client tells the transactions of the
    // creation apart by this endpoint's ledger and signs each only as the rail builds it. The
    // first: the program account, the deployment, no upgrade authority, the deposit back to
    // the server, the vault, 7 USDC. The ledger then holds the program and the vault and not
    // yet the owner's values: the wallet is not present, and the server installs nothing. The
    // next ones stage the values in two parts and commit them, through the program that the
    // first one deployed. They move no tokens.
    let owner_before = lamports(&key(&owner));
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let policy_id = format!("live-vault-{run}");
    let draft = serde_json::to_vec(&serde_json::json!({
        "id": policy_id, "revision": 1, "network": DEVNET, "code": config.policy_source,
        "sourceHash": hex(&config.source_hash), "walletKind": "custom",
        "runtime": {"instanceBinding": {"route": "policyWallet", "template": true,
            "tier": "custom", "policyInstance": hex(&config.policy_instance),
            "asset": USDC_DEVNET, "assetIssuer": USDC_DEVNET, "assetSymbol": "USDC",
            "maxFeeUnits": config.max_fee_lamports,
            "portable": {"sourceHash": hex(&config.source_hash), "unresolved": [],
                "params": config.params}}},
    }))
    .unwrap();
    let installed_reply = || {
        serde_json::json!({"installed": true, "policyId": policy_id,
            "installation": {"wallet": config.wallet,
                "policyInstance": hex(&config.policy_instance)}})
    };
    let pending = std::cell::RefCell::new(None::<OwnerPacket>);
    let server_lamports = std::cell::Cell::new(0u64);
    let post = |path: &str,
                body: &serde_json::Value|
     -> allowit_core::vendor::error::Result<serde_json::Value> {
        match path {
            "/api/native/deploy/prepare" => {
                let resources = retry(|| runtime.resources(&installed));
                if resources.wallet_present {
                    return Ok(installed_reply());
                }
                let step = runtime.prepare_owner(
                    &installed,
                    OwnerAction::Create {
                        wasm: code.clone(),
                        units: i128::from(7 * USDC),
                        fee_asset_units: 0,
                    },
                    10_000,
                    now(),
                )?;
                let info = step.0.provider().owner_info(&step.0)?;
                let payload = String::from_utf8(info.signing_payload).unwrap();
                let message = STANDARD.decode(&payload).unwrap();
                *pending.borrow_mut() = Some(step);
                Ok(
                    serde_json::json!({"policyId": policy_id, "wallet": config.wallet,
                    "step": {"action": "create_wallet", "network": DEVNET, "payload": payload,
                        "transactionHash": hex(&allowit_solana::packets::message_hash(&message))}}),
                )
            }
            "/api/native/owner/submit" => {
                // The step stays prepared: the owner's client sends a retained transaction
                // again without a new preparation.
                let packet = pending.borrow();
                let packet = packet.as_ref().expect("a prepared step");
                let text = body["payload"].as_str().unwrap();
                let wire = STANDARD.decode(text).unwrap();
                let signed = runtime.read_owner_signed(packet, text.as_bytes())?;
                runtime.broadcast_owner(&signed, None, now())?;
                for _ in 0..60 {
                    if let Some(receipt) = retry(|| runtime.observe_owner(&signed)) {
                        let status = receipt.0.provider().receipt_info(&receipt.0)?.status;
                        println!("the owner's step: {status:?} {}", tx_link(&wire[1..65]));
                        assert_eq!(status, Status::Confirmed);
                        let resources = retry(|| runtime.resources(&installed));
                        if resources.wallet_present {
                            return Ok(installed_reply());
                        }
                        // The first transaction: the server has its deposit back, and the
                        // wallet is not present yet.
                        assert!(resources.code_present);
                        server_lamports.set(lamports(&key(&server)));
                        return Err(allowit_core::vendor::error::Error::usage(
                            "The wallet creation confirmed, but its verification failed. Prepare the deployment again to verify and install the wallet.",
                        ));
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
                Err(allowit_core::vendor::error::Error::uncertain(
                    "The owner's step was not finalized within two minutes",
                ))
            }
            other => panic!("the deployment asked {other}"),
        }
    };
    struct OwnerKey<'a>(&'a KeySigner);
    impl allowit_core::vendor::wallet::Signer for OwnerKey<'_> {
        fn network(&self) -> &str {
            DEVNET
        }
        fn address(&self) -> &str {
            self.0.identity()
        }
        fn sign_hash(&self, message: &[u8]) -> allowit_core::vendor::error::Result<Vec<u8>> {
            self.0.sign_bytes(message)
        }
    }
    #[derive(Default)]
    struct Kept(std::cell::RefCell<std::collections::BTreeMap<String, serde_json::Value>>);
    impl allowit_solana::client::Records for Kept {
        fn load(
            &self,
            name: &str,
        ) -> allowit_core::vendor::error::Result<Option<serde_json::Value>> {
            Ok(self.0.borrow().get(name).cloned())
        }
        fn save(
            &self,
            name: &str,
            record: &serde_json::Value,
        ) -> allowit_core::vendor::error::Result<()> {
            self.0.borrow_mut().insert(name.into(), record.clone());
            Ok(())
        }
    }
    let kept = Kept::default();
    // A read that the public RPC refuses stops the client; the same request ID goes on and
    // signs nothing twice.
    let mut attempts = 0;
    let done = loop {
        attempts += 1;
        match allowit_solana::vault_client::deploy_with(
            &allowit_solana::vault_client::Host {
                server: &post,
                records: &kept,
                signer: &OwnerKey(&owner),
                runtime: Some(&runtime),
            },
            DEVNET,
            server.identity(),
            allowit_core::vendor::owner::Deploy {
                draft: &draft,
                agent: agent.identity(),
                server: server.identity(),
                executable: &code,
                request_id: &format!("live-deploy-{run}"),
                fee_limit: "10000",
                amount: Some("7"),
                fee_asset_amount: None,
            },
        ) {
            Ok(done) => break done,
            Err(error) if attempts < 8 => {
                println!("the deployment stopped: {} - again in 10 s", error.message);
                std::thread::sleep(Duration::from_secs(10));
            }
            Err(error) => panic!("the deployment failed: {}", error.message),
        }
    };
    assert_eq!(done["installed"], true);
    assert_eq!(done["wallet"], config.wallet.as_str());
    assert!(retry(|| ledger.account(&v.check_staging())).is_none());
    if !resumed && !shared {
        assert_eq!(
            kept.0.borrow().len(),
            4,
            "the creation, two parts and the commit"
        );
        assert_eq!(server_lamports.get(), server_uploaded + buffer_lamports);
    }
    println!(
        "the creation and the values cost the owner {} lamports, the deposit of the check state {} among them; the server has its deposit back",
        owner_before - lamports(&key(&owner)),
        lamports(&v.check_state())
    );
    assert_eq!(tokens(&ledger, &v.token_account()), 7 * USDC);
    if !shared {
        assert!(retry(|| runtime.check_buffer_upload(&config, &code)).is_empty());
    }
    let resources = retry(|| runtime.resources(&installed));
    assert!(resources.code_present && resources.wallet_present);

    // The server imports it as the owner consented to its source.
    let payload = consent_payload(
        &config,
        &format!("live-vault-{run}"),
        1,
        "",
        "portable",
        &[],
        &serde_json::json!({}),
        "",
    );
    let signature = owner
        .sign_bytes(consent_message(&payload).unwrap().as_bytes())
        .unwrap();
    let bundle = serde_json::to_vec(&Bundle {
        version: 1,
        policy_id: format!("live-vault-{run}"),
        config: config.clone(),
        consent: Consent {
            payload,
            signature: bs58::encode(signature).into_string(),
        },
    })
    .unwrap();
    let authority =
        ServerAuthority::validated(DEVNET, "https://allowit.example", server.identity()).unwrap();
    let imported = retry(|| runtime.import(&authority, &bundle));
    Live {
        runtime,
        ledger,
        imported,
        owner,
        agent,
        server,
        vault: v,
        run,
    }
}

/// The sample policy of the white paper, as Core holds it: the copy of Core's
/// `sample-mandate.rs` that the ledger tests of this crate use.
const PAPER_SAMPLE: &str = include_str!("fixtures/sample-mandate.rs");

/// A wallet of the white paper's sample policy on Solana Devnet. The rail's build hook compiles
/// the sample's on-chain part in Docker; the server uploads that code and the owner's client
/// deploys the wallet as [`deployed_custom`] does, with the sample's values, which do not fit
/// one transaction. The owner is the approved seller of the reports, so the payments return to
/// the owner. Of 7 USDC in the wallet: a first report of 4 USDC is within the day's limits
/// (5 USDC of spending, 6 USDC of volume) and over the limit of a report (3 USDC) only; two
/// reports of 2 USDC pass; 2 USDC more would be 6 in a day, over the day's 5. The node's
/// simulation refuses the first and the last, so they never reach the ledger and lapse. The
/// test reads that they lapsed, not the node's reason: the amounts leave one limit to each.
/// A payment within every limit that the agent and the server did not sign
/// fails in the simulation of the vault program. The owner closes the wallet and every token
/// returns to the owner.
///
/// The owner needs 7 Devnet USDC and about 0.7 SOL. The program's deposit, about 0.3 SOL,
/// stays on the ledger for good, as in the test above.
#[test]
#[ignore = "live: needs Docker, ALLOWIT_LIVE_RPC and ALLOWIT_LIVE_OWNER_SEED; leaves the deposit of an immutable program on the ledger"]
fn a_wallet_of_the_papers_sample_pays_and_refuses_on_devnet() {
    use allowit_core::vendor::custom_build::CustomWalletBuild as _;
    let work = std::env::temp_dir().join("allowit-solana-paper-sample-live");
    let built = allowit_solana::custom_build::CUSTOM_BUILD
        .build(DEVNET, PAPER_SAMPLE, &work)
        .unwrap();
    println!(
        "the hook built {} bytes; {}",
        built.code.len(),
        built.toolchain
    );
    let key = |s: &KeySigner| -> Address { s.identity().parse().unwrap() };
    let (seller, _, _) = keys();

    let int = |units: u64| PolicyValue(AllowitValue::Int(i128::from(units)));
    let text = |text: &str| PolicyValue(AllowitValue::Str(allowit_core::String::from(text)));
    let at = |address: &Address| {
        AllowitValue::Addr(allowit_core::Address::new(address.to_string().as_str()))
    };
    let other = |seed: u8| at(&Address::new_from_array([seed; 32]));
    let list = |items: Vec<AllowitValue>| PolicyValue(AllowitValue::List(items.into()));
    let mint: Address = USDC_DEVNET.parse().unwrap();
    let params = [
        (
            "operations",
            list(
                ["transfer", "swap", "redeem"]
                    .map(|name| AllowitValue::Str(allowit_core::String::from(name)))
                    .to_vec(),
            ),
        ),
        ("tokens", list(vec![at(&mint)])),
        // A fixed time, 2030-03-17: a run that goes on after a stop has the same values.
        ("expires_at", int(1_900_000_000)),
        ("lifetime_spending_limit", int(1_000 * USDC)),
        ("daily_spending_limit", int(5 * USDC)),
        ("daily_volume_limit", int(6 * USDC)),
        // The owner, whom the run pays, and one more approved seller.
        ("evidence_sellers", list(vec![at(&key(&seller)), other(8)])),
        ("report_limit", int(3 * USDC)),
        ("swap_venues", list(vec![other(9)])),
        ("swap_token", PolicyValue(other(10))),
        ("swap_limit", int(3 * USDC)),
        ("reserved_volume", int(USDC)),
        ("swap_output_floor", int(1)),
        ("vaults", list(vec![other(11)])),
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

    let live = deployed_custom(
        built.code,
        &Sample {
            source: PAPER_SAMPLE,
            params,
        },
    );
    let Live {
        runtime,
        ledger,
        imported,
        owner,
        agent,
        server,
        vault: v,
        run,
    } = &live;
    let owner_ata = live.owner_ata();
    let before = tokens(ledger, &owner_ata);
    let report = |units: u64, id: &str| {
        pay(
            runtime,
            imported,
            agent,
            server,
            &key(owner),
            units,
            &format!("{id}-{run}"),
        )
    };
    assert_eq!(report(4 * USDC, "over-a-report"), Status::Prepared);
    assert_eq!(tokens(ledger, &owner_ata), before);
    assert_eq!(report(2 * USDC, "report"), Status::Confirmed);
    assert_eq!(report(2 * USDC, "second-report"), Status::Confirmed);
    assert_eq!(report(2 * USDC, "over-the-day"), Status::Prepared);
    assert_eq!(tokens(ledger, &owner_ata), before + 4 * USDC);
    assert_eq!(tokens(ledger, &v.token_account()), 3 * USDC);

    // Half a USDC, within every limit, that the agent and the server did not sign: the owner
    // signs the vault's payment alone, and the node's simulation of it against the finalized
    // bank fails. Nothing is sent.
    let state = VaultState::decode(&retry(|| ledger.account(&v.state())).unwrap().data).unwrap();
    let mut unsigned = v.execute(
        &key(agent),
        &key(server),
        &owner_ata,
        USDC / 2,
        vault::Bound::from(&state),
        now() as i64 + 60,
        Some((&v.check_program(), Some(&v.check_state()))),
    );
    for at in [1, 2] {
        unsigned.accounts[at].is_signer = false;
    }
    let recent = retry(|| ledger.recent());
    let bytes =
        Message::new_with_blockhash(&[unsigned], Some(&key(owner)), &recent.blockhash).serialize();
    let mut wire = vec![1u8];
    wire.extend_from_slice(&owner.sign_bytes(&bytes).unwrap());
    wire.extend_from_slice(&bytes);
    let simulated = retry(|| {
        ledger.0.call(
            "simulateTransaction",
            serde_json::json!([STANDARD.encode(&wire),
                {"encoding": "base64", "sigVerify": true, "commitment": "finalized"}]),
        )
    });
    println!(
        "without the agent's and the server's signatures: {} {}",
        simulated["value"]["err"], simulated["value"]["logs"]
    );
    assert_eq!(
        simulated["value"]["err"],
        serde_json::json!({"InstructionError": [0, "MissingRequiredSignature"]})
    );
    assert_eq!(tokens(ledger, &v.token_account()), 3 * USDC);

    // The owner closes it: the balance returns to the owner. The program stays, immutable.
    let check_state = retry(|| ledger.account(&v.check_state())).map_or(0, |a| a.lamports);
    println!(
        "check program {}; check state {} holds {check_state} lamports",
        v.check_program(),
        v.check_state()
    );
    let close = retry(|| runtime.prepare_close(imported, 10_000, now()));
    assert_eq!(
        owner_step(runtime, owner, &close, "close"),
        Status::Confirmed
    );
    assert_eq!(tokens(ledger, &owner_ata), before + 7 * USDC);
    // The close of a wallet of the shared rules program closes its check state too: the deposit
    // returns to the owner.
    if v.rules.is_some() {
        assert!(retry(|| ledger.account(&v.check_state())).is_none());
        assert!(retry(|| ledger.account(&v.check_staging())).is_none());
    }
}

/// The code buffer at `at`, which the finalized bank must hold.
fn runtime_buffer(
    ledger: &Rpc,
    at: &Address,
) -> allowit_core::vendor::error::Result<allowit_solana::loader::CodeBuffer> {
    use allowit_solana::runtime::Chain as _;
    Ok(ledger.buffer(at)?.expect("a buffer"))
}

/// The lamports of the loader's account at `at`, or zero where there is none.
fn lamports_of_buffer(ledger: &Rpc, at: &Address) -> u64 {
    use allowit_solana::runtime::Chain as _;
    retry(|| ledger.loader_account(at)).map_or(0, |held| held.lamports)
}

/// Close the vault that an interrupted run left: `ALLOWIT_LIVE_VAULT_RUN` names the run, as the
/// run prints it, or `ALLOWIT_LIVE_VAULT` names the vault's address, and the run of the last day
/// that made it is found. Its balance and lamports return to the owner.
#[test]
#[ignore = "live: needs ALLOWIT_LIVE_RPC, ALLOWIT_LIVE_OWNER_SEED and ALLOWIT_LIVE_VAULT_RUN or ALLOWIT_LIVE_VAULT"]
fn the_vault_of_an_interrupted_run_closes() {
    let endpoint = std::env::var("ALLOWIT_LIVE_RPC").expect("ALLOWIT_LIVE_RPC");
    let seed_file = std::env::var("ALLOWIT_LIVE_OWNER_SEED").expect("ALLOWIT_LIVE_OWNER_SEED");
    let text = std::fs::read_to_string(seed_file).unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&text.trim()[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let derive =
        |role: &str| -> [u8; 32] { Sha256::digest([&seed[..], role.as_bytes()].concat()).into() };
    let owner = KeySigner(KEYS.derive(&seed).unwrap());
    let agent = KeySigner(KEYS.derive(&derive("agent")).unwrap());
    let server = KeySigner(KEYS.derive(&derive("server")).unwrap());
    let runtime = Runtime::new(
        DEVNET,
        Arc::new(Rpc(PLUGIN.connect(DEVNET, &endpoint).unwrap())),
    )
    .unwrap();
    let install = |run: u64| {
        PLUGIN
            .install(installation(&owner, &agent, &server, run))
            .unwrap()
    };
    let run: u64 = match std::env::var("ALLOWIT_LIVE_VAULT_RUN") {
        Ok(run) => run.parse().unwrap(),
        Err(_) => {
            let vault = std::env::var("ALLOWIT_LIVE_VAULT")
                .expect("ALLOWIT_LIVE_VAULT_RUN or ALLOWIT_LIVE_VAULT");
            let end = now();
            (end - 86_400..=end)
                .rev()
                .find(|run| {
                    let config = WalletConfig::decode(install(*run).native_document()).unwrap();
                    config.vault().unwrap().unwrap().state().to_string() == vault
                })
                .expect("no run of the last day made this vault")
        }
    };
    let installed = install(run);
    if retry(|| runtime.wallet_closed(&installed, 0)).is_some() {
        println!("the vault of run {run} is closed already");
        return;
    }
    let close = runtime.prepare_close(&installed, 10_000, now()).unwrap();
    assert_eq!(
        owner_step(&runtime, &owner, &close, "close"),
        Status::Confirmed
    );
    assert!(retry(|| runtime.wallet_closed(&installed, 0)).is_some());
}
