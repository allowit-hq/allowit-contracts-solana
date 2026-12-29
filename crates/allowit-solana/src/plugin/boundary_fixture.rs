//! Registered payment and account replay used by shared server tests.
mod deploy;

use super::*;
use crate::{
    config::hex32,
    packets::{PreparedDoc, SignedDoc},
    vault,
};
use allowit_core::vendor::runtime::Tier;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::sync::{
    Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

const PAYMENT_UNITS: u64 = 1;
const RECEIPT_FEE: u64 = 10_001;
const RECEIPT_LEDGER: u64 = 190;
const ACCOUNT_LEDGER: u64 = 290;
const VALID_HEIGHT: usize = 250;

#[derive(Default)]
pub(super) struct Replay(Mutex<Option<Ledger>>);

impl Transport for Replay {
    fn call(&self, method: &str, params: Value) -> Result<Value> {
        match method {
            "allowitReplay_deployOutcome" => return deploy::outcome(),
            "allowitReplay_paymentFacts" => return Ok(payment_facts()),
            _ => {}
        }
        let mut fixture = self.0.lock().unwrap();
        match method {
            "allowitReplay_reservation" => {
                networks::network(params.as_str().unwrap_or_default())?;
                let ledger = Ledger::expired_reservation();
                let packets = ledger.call("allowitReplay_getPaymentFixture", Value::Null)?;
                *fixture = Some(ledger);
                Ok(json!({"prepared": packets["prepared"], "signed": packets["signed"]}))
            }
            "allowitReplay_preparePaymentFixture" => {
                *fixture = Some(Ledger::new(&params));
                Ok(Value::Null)
            }
            _ => match fixture.as_ref() {
                Some(ledger) => ledger.call(method, params),
                None => OfflineLedger.call(method, params),
            },
        }
    }
}

fn payment_facts() -> Value {
    json!({
        "amount": PAYMENT_UNITS,
        "paymentLimit": 100,
        "maxFee": 20_000,
        "lowFee": 5_000,
        "receiptFee": RECEIPT_FEE,
        "receiptLedger": RECEIPT_LEDGER,
        "accountLedger": ACCOUNT_LEDGER,
        "fundAmount": "0.5",
        "fundedOwnerBalance": 2_000_000,
        "shortOwnerBalance": 400_000,
    })
}

pub(super) struct Ledger {
    config: WalletConfig,
    fixture: Value,
    archival: AtomicBool,
    signature_error: AtomicBool,
    signature_failed: AtomicBool,
    signature_confirmed: AtomicBool,
    block_height: AtomicUsize,
    complete_history: AtomicBool,
    succeeded: AtomicBool,
    broadcasts: AtomicUsize,
    accounts: BTreeMap<String, Value>,
    /// Accounts that the ledger no longer holds, such as those of a wallet that its owner closed.
    absent: Mutex<Vec<String>>,
    /// Accounts that the ledger holds in place of the fixture's, or in addition to them.
    replaced: Mutex<BTreeMap<String, Value>>,
    /// The ledger dates an account read: it gives the block of the bank's slot.
    dated: AtomicBool,
    reservation: bool,
    wire: String,
    settled_at: u64,
    pre_balances: Value,
    post_balances: Value,
}

impl Transport for Ledger {
    fn call(&self, method: &str, params: Value) -> Result<Value> {
        match method {
            "allowitReplay_setReservationLapse" => {
                self.block_height.store(VALID_HEIGHT + 1, Ordering::Relaxed);
                self.dated.store(params == true, Ordering::Relaxed);
                Ok(Value::Null)
            }
            "allowitReplay_getPaymentFixture" => Ok(self.fixture.clone()),
            "allowitReplay_paymentBroadcasts" => Ok(json!(self.broadcasts.load(Ordering::Relaxed))),
            "allowitReplay_isPaymentStatusRead" => Ok(json!(params == "getSignatureStatuses")),
            "allowitReplay_setPaymentState" => {
                for (name, flag) in [
                    ("archival", &self.archival),
                    ("signatureError", &self.signature_error),
                    ("signatureFailed", &self.signature_failed),
                    ("signatureConfirmed", &self.signature_confirmed),
                    ("completeHistory", &self.complete_history),
                    ("succeeded", &self.succeeded),
                    ("dated", &self.dated),
                ] {
                    if let Some(value) = params[name].as_bool() {
                        flag.store(value, Ordering::Relaxed);
                    }
                }
                if params["pastExpiry"] == true {
                    self.block_height.store(VALID_HEIGHT + 1, Ordering::Relaxed);
                }
                if let Some(address) = params["removeWallet"].as_str() {
                    self.absent.lock().unwrap().push(address.to_owned());
                }
                if let Some(balance) = params["ownerBalance"].as_u64() {
                    let wallet = self.config.roles()?;
                    self.replaced.lock().unwrap().insert(
                        vault::associated_token_account(&wallet.owner, &wallet.mint).to_string(),
                        token_account(&wallet.owner, balance, None, 0),
                    );
                }
                if params["emptyPausedWallet"] == true {
                    let wallet = self.config.roles()?;
                    self.replaced.lock().unwrap().insert(
                        self.config.wallet.clone(),
                        token_account(&wallet.owner, 0, Some(&wallet.paused_delegate()), 1_000),
                    );
                }
                Ok(Value::Null)
            }
            "allowitReplay_paymentRequest" => Ok(json!({
                "policyInstance": hex32::encode(&self.config.policy_instance),
                "nonce": params["nonce"], "recipient": params["recipient"], "units": params["units"],
            })),
            "allowitReplay_signPaymentFixture" => {
                let prepared: PreparedDoc = serde_json::from_value(params)
                    .map_err(|_| Error::config("Invalid fixture preparation"))?;
                let signer = KeySigner(KEYS.derive(&[2; 32])?);
                let message = STANDARD
                    .decode(prepared.message)
                    .map_err(|_| Error::config("Invalid fixture message"))?;
                Ok(json!({"signer": signer.identity(), "signature": signer.sign_bytes(&message)?}))
            }
            "getGenesisHash" => Ok(json!("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG")),
            "getEpochInfo" => Ok(json!({
                "blockHeight": self.block_height.load(Ordering::Relaxed), "absoluteSlot": 300
            })),
            "getBlockTime" => Ok(json!(clock()?)),
            "getBlock" if params[0] == 90 => Ok(json!({"blockHeight": 80})),
            // The block of a transaction's slot: its height is the ledger of the receipt.
            "getBlock" if params[0] == 200 => Ok(json!({"blockHeight": RECEIPT_LEDGER})),
            // The block of the bank that answers an account read.
            "getBlock" if params[0] == 300 && self.dated.load(Ordering::Relaxed) => {
                Ok(json!({"blockHeight": ACCOUNT_LEDGER}))
            }
            "getBlock" if params[0] == 300 && self.reservation => {
                Ok(json!({"blockHeight": VALID_HEIGHT}))
            }
            "getSignaturesForAddress" if self.complete_history.load(Ordering::Relaxed) => {
                assert_eq!(params[1]["commitment"], "finalized");
                Ok(json!([{"slot": 90, "signature": "1".repeat(64)}]))
            }
            "getSignaturesForAddress" => Ok(json!([])),
            "getAccountInfo" => Ok(json!({"context": {"slot": 300},
                "value": params[0].as_str()
                    .filter(|key| !self.absent.lock().unwrap().iter().any(|gone| gone == key))
                    .and_then(|key| self.replaced.lock().unwrap().get(key).cloned()
                        .or_else(|| self.accounts.get(key).cloned()))})),
            "getLatestBlockhash" => Ok(json!({"context": {"slot": 300}, "value": {
                "blockhash": "11111111111111111111111111111111", "lastValidBlockHeight": VALID_HEIGHT
            }})),
            "getSignatureStatuses" if self.signature_error.load(Ordering::Relaxed) => {
                Err(Error::uncertain("Signature index unavailable"))
            }
            "getSignatureStatuses" if self.signature_failed.load(Ordering::Relaxed) => {
                Ok(json!({"context": {"slot": 300}, "value": [{
                    "slot": 200, "confirmationStatus": "finalized",
                    "err": {"InstructionError": [2, {"Custom": 1}]}
                }]}))
            }
            "getSignatureStatuses" if self.signature_confirmed.load(Ordering::Relaxed) => {
                Ok(json!({"context": {"slot": 300}, "value": [{
                    "slot": 200, "confirmationStatus": "confirmed", "err": null
                }]}))
            }
            "getSignatureStatuses" => Ok(json!({"context": {"slot": 300}, "value": [null]})),
            "sendTransaction" => {
                self.broadcasts.fetch_add(1, Ordering::Relaxed);
                Err(Error::uncertain("No reply"))
            }
            "getTransaction" if self.archival.load(Ordering::Relaxed) => {
                assert_eq!(params[1]["commitment"], "finalized");
                Ok(json!({
                "slot": 200, "blockTime": self.settled_at,
                "transaction": [&self.wire, "base64"],
                "meta": {
                    "err": if self.succeeded.load(Ordering::Relaxed) {
                        Value::Null
                    } else {
                        json!({"InstructionError": [2, {"Custom": 1}]})
                    },
                    "fee": RECEIPT_FEE,
                    "preTokenBalances": &self.pre_balances,
                    "postTokenBalances": &self.post_balances,
                }
                }))
            }
            "getTransaction" => Ok(Value::Null),
            _ => Err(Error::config(format!("Unexpected ledger call: {method}"))),
        }
    }
}

fn funded_vault_accounts(config: &WalletConfig, recipient: &str) -> BTreeMap<String, Value> {
    use crate::{native::TOKEN_PROGRAM, vault};

    let vault = config.vault().unwrap().unwrap();
    let roles = config.roles().unwrap();
    let (state, bump) = vault.state_and_bump();
    let payee = recipient.parse().unwrap();
    let account = |owner: String, data: &[u8]| json!({"owner": owner, "lamports": 3_000_000, "data": [STANDARD.encode(data), "base64"]});
    let token_account = |owner: &[u8], balance: u64| {
        let mut data = [0; 165];
        data[..32].copy_from_slice(roles.mint.as_ref());
        data[32..64].copy_from_slice(owner);
        data[64..72].copy_from_slice(&balance.to_le_bytes());
        data[108] = 1;
        account(TOKEN_PROGRAM.to_string(), &data)
    };
    let policy = config.stored_policy().unwrap();
    let kind = match config.tier {
        Some(Tier::Custom) => vault::CUSTOM,
        Some(Tier::Standard) => vault::STANDARD,
        _ => vault::SIMPLE,
    };
    let rules = [
        &(policy.rules.len() as u32).to_le_bytes()[..],
        &policy.rules[..],
    ]
    .concat();
    let params = stored_params(&policy.params);
    let fields: &[&[u8]] = &[
        &[vault::ABI, bump, kind, 0],
        &1u32.to_le_bytes(),
        roles.owner.as_ref(),
        roles.agent.as_ref(),
        roles.server.as_ref(),
        roles.mint.as_ref(),
        &config.policy_instance,
        &42u64.to_le_bytes(),
        &config.source_hash,
        &policy.check_program,
        &7u64.to_le_bytes(),
        &[0; 64],
        &rules,
        &params,
    ];
    let mut accounts = BTreeMap::from([
        (
            state.to_string(),
            account(vault.program.to_string(), &fields.concat()),
        ),
        (
            vault.token_account().to_string(),
            token_account(state.as_ref(), 1_000),
        ),
        (
            vault::associated_token_account(&payee, &roles.mint).to_string(),
            token_account(payee.as_ref(), 0),
        ),
    ]);
    // A second payee's ready token account, for a payment to an address outside a list.
    let other = other_payee().parse().unwrap();
    accounts.insert(
        vault::associated_token_account(&other, &roles.mint).to_string(),
        token_account(other.as_ref(), 0),
    );
    if config.tier == Some(Tier::Custom) {
        use crate::loader::{PROGRAM_DATA_HEAD, program_data};
        let program = vault.check_program();
        let data_address = program_data(&program);
        let loader = vault::UPGRADEABLE_LOADER.to_string();
        let data = [&2u32.to_le_bytes()[..], data_address.as_ref()].concat();
        accounts.insert(program.to_string(), account(loader.clone(), &data));
        let mut data = vec![0; PROGRAM_DATA_HEAD];
        data[0] = 3;
        data.extend_from_slice(b"fixture check program");
        accounts.insert(data_address.to_string(), account(loader, &data));
        let values = vault::check_values(&config.params).unwrap();
        let kept = 0u16.to_le_bytes();
        let data = [
            &[vault::CHECK_STATE_LAYOUT][..],
            state.as_ref(),
            &42u64.to_le_bytes(),
            // The vault's version at the last write of the values.
            &1u32.to_le_bytes(),
            &(values.len() as u16).to_le_bytes(),
            &values,
            &(kept.len() as u16).to_le_bytes(),
            &kept,
        ]
        .concat();
        accounts.insert(
            vault.check_state().to_string(),
            account(program.to_string(), &data),
        );
    }
    accounts
}

/// The Borsh encoding of the values that a Standard vault stores, as its state holds them.
fn stored_params(params: &[crate::vault::Param]) -> Vec<u8> {
    use crate::vault::Param;
    let mut out = (params.len() as u32).to_le_bytes().to_vec();
    for param in params {
        match param {
            Param::Amount(value) => {
                out.push(0);
                out.extend_from_slice(&value.to_le_bytes());
            }
            Param::Count(value) => {
                out.push(1);
                out.extend_from_slice(&value.to_le_bytes());
            }
            Param::Expiry(value) => {
                out.push(2);
                out.extend_from_slice(&value.to_le_bytes());
            }
            Param::Addresses(addresses) => {
                out.push(3);
                out.extend_from_slice(&(addresses.len() as u32).to_le_bytes());
                for address in addresses {
                    out.extend_from_slice(address);
                }
            }
            Param::Operations(_) => unimplemented!("no fixture stores operations"),
        }
    }
    out
}

/// A payee that no fixture's payment names.
fn other_payee() -> String {
    KeySigner(KEYS.derive(&[9; 32]).unwrap())
        .identity()
        .to_owned()
}

fn funded_native_accounts(config: &WalletConfig) -> BTreeMap<String, Value> {
    use crate::native::TOKEN_PROGRAM;

    let wallet = config.roles().unwrap();
    let delegate = wallet.delegate();
    let mut token = [0; 165];
    token[..32].copy_from_slice(wallet.mint.as_ref());
    token[32..64].copy_from_slice(wallet.owner.as_ref());
    token[64..72].copy_from_slice(&1_000u64.to_le_bytes());
    token[72] = 1;
    token[76..108].copy_from_slice(delegate.as_ref());
    token[108] = 1;
    token[121..129].copy_from_slice(&1_000u64.to_le_bytes());
    let mut multisig = [0; 355];
    multisig[..3].copy_from_slice(&[2, 2, 1]);
    multisig[3..35].copy_from_slice(wallet.agent.as_ref());
    multisig[35..67].copy_from_slice(wallet.server.as_ref());
    let account = |data: &[u8]| json!({"owner": TOKEN_PROGRAM.to_string(), "lamports": 3_000_000, "data": [STANDARD.encode(data), "base64"]});
    BTreeMap::from([
        (config.wallet.clone(), account(&token)),
        (delegate.to_string(), account(&multisig)),
    ])
}

/// A token account of the fixture's mint, held by `owner`, with `balance` base units and a
/// `delegate` that may spend `allowance` of them.
fn token_account(
    owner: &Address,
    balance: u64,
    delegate: Option<&Address>,
    allowance: u64,
) -> Value {
    use crate::native::TOKEN_PROGRAM;

    let mint: Address = USDC_DEVNET.parse().unwrap();
    let mut token = [0; 165];
    token[..32].copy_from_slice(mint.as_ref());
    token[32..64].copy_from_slice(owner.as_ref());
    token[64..72].copy_from_slice(&balance.to_le_bytes());
    if let Some(delegate) = delegate {
        token[72] = 1;
        token[76..108].copy_from_slice(delegate.as_ref());
        token[121..129].copy_from_slice(&allowance.to_le_bytes());
    }
    token[108] = 1;
    json!({"owner": TOKEN_PROGRAM.to_string(), "lamports": 2_039_280,
        "data": [STANDARD.encode(token), "base64"]})
}

type Address = crate::native::Address;

impl Ledger {
    pub(super) fn expired_reservation() -> Self {
        let mut ledger = Self::new(&json!({
            "policyWallet": true, "maxFee": payment_facts()["maxFee"], "createdAt": 1_700_000_000,
            "source": "use allowit::prelude::*; pub fn execute(_: &AllowitContext) -> allowit::Result { Ok(()) }",
            "params": {}
        }));
        ledger.reservation = true;
        ledger
    }

    pub(super) fn new(input: &Value) -> Self {
        let route = if input["policyWallet"] == true {
            Route::Vault
        } else {
            Route::Native
        };
        let max_fee = input["maxFee"].as_u64().unwrap();
        let created_at = input["createdAt"].as_u64().unwrap();
        let agent = KeySigner(KEYS.derive(&[2; 32]).unwrap());
        let server = KeySigner(KEYS.derive(&[3; 32]).unwrap());
        let owner = KeySigner(KEYS.derive(&[1; 32]).unwrap());
        let vault = route == Route::Vault;
        let source = input["source"].as_str().unwrap();
        let mut config = WalletConfig {
            network: DEVNET.into(),
            policy_instance: [5; 32],
            wallet: String::new(),
            owner: owner.identity().into(),
            agent: agent.identity().into(),
            server: server.identity().into(),
            route,
            tier: vault.then_some(if input["custom"] == true {
                Tier::Custom
            } else if input["standard"] == true {
                Tier::Standard
            } else {
                Tier::Simple
            }),
            rules: if input["standard"] == true {
                crate::vault::standard_rules(source).unwrap()
            } else {
                Vec::new()
            },
            mint: USDC_DEVNET.into(),
            asset_symbol: "USDC".into(),
            decimals: 6,
            policy_source: source.into(),
            source_hash: source_hash(source),
            module_digest: if input["custom"] == true {
                source_hash("fixture check program")
            } else if vault {
                crate::vault::DEVNET_PROGRAM_SHA256
            } else {
                input["moduleDigest"]
                    .as_str()
                    .map(|digest| hex32::decode(digest).unwrap())
                    .unwrap_or([0; 32])
            },
            params: serde_json::from_value(input["params"].clone()).unwrap(),
            max_fee_lamports: max_fee,
        };
        let roles = config.roles().unwrap();
        config.wallet = config.vault().unwrap().map_or_else(
            || roles.token_account().to_string(),
            |vault| vault.state().to_string(),
        );
        let recipient = KeySigner(KEYS.derive(&[8; 32]).unwrap())
            .identity()
            .to_owned();
        let request = serde_json::from_value(json!({
            "policyInstance": hex32::encode(&config.policy_instance),
            "nonce": hex32::encode(&[4; 32]), "recipient": &recipient, "units": PAYMENT_UNITS.to_string()
        }))
        .unwrap();
        let expires_at = created_at + 60;
        let binding = vault.then(|| {
            serde_json::from_value(json!({
                "nonce": 7, "version": 1, "createdSlot": 42,
                "expiresAt": expires_at, "recipientOwner": recipient,
            }))
            .unwrap()
        });
        let message = packets::payment_message(
            &roles,
            &config,
            &request,
            Default::default(),
            binding.as_ref(),
        )
        .unwrap();
        // A vault payment and a Native transfer both credit the associated token account of the
        // payee's wallet address, as the rail builds them; the payee's address itself is not
        // among the accounts of a Native transfer.
        let payee = recipient.parse().unwrap();
        let destination = crate::vault::associated_token_account(&payee, &roles.mint);
        let row = |address, amount: &str| {
            let index = message
                .message()
                .account_keys
                .iter()
                .position(|key| *key == address)
                .unwrap();
            json!({
                "accountIndex": index,
                "mint": USDC_DEVNET,
                "uiTokenAmount": {"amount": amount, "decimals": 6},
            })
        };
        let wallet_token = config.token_account().unwrap();
        let pre_balances = json!([row(wallet_token, "100"), row(destination, "0")]);
        let post_balances = json!([
            row(wallet_token, &(100 - PAYMENT_UNITS).to_string()),
            row(destination, &PAYMENT_UNITS.to_string())
        ]);
        let prepared = PreparedDoc {
            version: 1,
            config: config.clone(),
            request_hash: packets::request_hash(&request).unwrap(),
            request,
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: packets::message_hash(message.message_bytes()),
            last_valid_block_height: VALID_HEIGHT as u64,
            observed_height: 100,
            created_at,
            expires_at,
            vault: binding,
        };
        let agent_signature = json!({
            "signer": agent.identity(), "signature": agent.sign_bytes(message.message_bytes()).unwrap(),
        });
        let wire = STANDARD.encode(
            message
                .wire(&[
                    message.sign(&agent).unwrap(),
                    message.sign(&server).unwrap(),
                ])
                .unwrap(),
        );
        let signed_doc = SignedDoc {
            prepared: prepared.clone(),
            wire: wire.clone(),
        };
        let transaction = signed_doc
            .validate()
            .unwrap()
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let fixture = json!({
            "configuration": config,
            "prepared": {"rail": crate::ID, "packet": prepared},
            "signed": {"rail": crate::ID, "packet": signed_doc},
            "agentSignature": agent_signature,
            "transaction": transaction,
            "recipient": recipient,
        });
        Self {
            config: config.clone(),
            fixture,
            archival: AtomicBool::new(false),
            signature_error: AtomicBool::new(false),
            signature_failed: AtomicBool::new(false),
            signature_confirmed: AtomicBool::new(false),
            // The bank that gave the blockhash: its whole life is ahead.
            block_height: AtomicUsize::new(VALID_HEIGHT - 150),
            complete_history: AtomicBool::new(false),
            succeeded: AtomicBool::new(false),
            broadcasts: AtomicUsize::new(0),
            accounts: if vault {
                funded_vault_accounts(&config, &recipient)
            } else {
                funded_native_accounts(&config)
            },
            absent: Mutex::new(Vec::new()),
            replaced: Mutex::new(BTreeMap::new()),
            dated: AtomicBool::new(false),
            reservation: false,
            wire,
            settled_at: created_at + 10,
            pre_balances,
            post_balances,
        }
    }
}
