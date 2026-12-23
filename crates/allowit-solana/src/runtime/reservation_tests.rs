use super::*;
use crate::{
    DEVNET,
    packets::{
        VaultBinding,
        tests::{key, prepared_doc, signed_doc},
    },
    rpc::Rpc,
    vault::{self, VaultState},
};
use allowit_core::vendor::runtime::{Tier, Transport};
use std::{collections::BTreeMap, sync::Mutex};

#[test]
fn the_server_closes_each_policy_wallet_kind_in_one_owner_step() {
    use allowit_core::vendor::{kinds::WalletKind, plugin::ServerHooks, runtime::owner::Custody};

    let hooks = &crate::server::HOOKS;
    for kind in [WalletKind::Simple, WalletKind::Standard, WalletKind::Custom] {
        assert!(hooks.closes_policy_wallet_in_one_step(DEVNET, kind));
        assert!(!hooks.closes_policy_wallet_in_one_step("test:unknown", kind));
    }
    assert!(!hooks.closes_policy_wallet_in_one_step(DEVNET, WalletKind::Native));
    let policy = hooks.payment_rules(DEVNET, Custody::Policy).unwrap();
    let owner = hooks.payment_rules(DEVNET, Custody::Owner).unwrap();
    assert!(policy.host_admission_snapshot && policy.use_installed_descriptor);
    assert!(!owner.host_admission_snapshot && !owner.use_installed_descriptor);
    assert!(owner.reserve_direct_owner_payments && !policy.reserve_direct_owner_payments);
    assert!(policy.recover_expired_receipts && !owner.recover_expired_receipts);
    assert!(hooks.payment_rules(DEVNET, Custody::Retired).is_err());
}

struct Ledger {
    genesis: Value,
    height: u64,
    time: u64,
    account_height: u64,
    history: Value,
    accounts: BTreeMap<String, Value>,
    calls: Mutex<Vec<(String, Value)>>,
}

impl Ledger {
    fn new(payment: &PreparedDoc) -> Self {
        Self {
            genesis: json!(DEVNET.split_once(':').unwrap().1),
            height: payment.last_valid_block_height + 1,
            time: payment.expires_at,
            account_height: payment.last_valid_block_height + 1,
            history: json!([]),
            accounts: BTreeMap::new(),
            calls: Mutex::default(),
        }
    }

    fn runtime(self: &Arc<Self>) -> Runtime {
        Runtime::new(DEVNET, Arc::new(Rpc(self.clone()))).unwrap()
    }

    fn put(&mut self, address: Address, owner: Address, data: &[u8]) {
        self.accounts.insert(
            address.to_string(),
            json!({
                "owner": owner.to_string(), "lamports": 3_000_000,
                "data": [STANDARD.encode(data), "base64"]
            }),
        );
    }

    fn put_vault(&mut self, payment: &PreparedDoc, update: impl FnOnce(&mut VaultState)) {
        let config = &payment.config;
        let vault = config.vault().unwrap().unwrap();
        let roles = config.roles().unwrap();
        let (state, bump) = vault.state_and_bump();
        let bound = payment.vault.as_ref().unwrap();
        let policy = config.stored_policy().unwrap();
        let mut held = VaultState {
            abi: vault::ABI,
            bump,
            kind: vault::STANDARD,
            paused: false,
            version: bound.version,
            owner: roles.owner.to_bytes(),
            agent: roles.agent.to_bytes(),
            server: roles.server.to_bytes(),
            mint: roles.mint.to_bytes(),
            instance_id: config.policy_instance,
            created_slot: bound.created_slot,
            source_hash: config.source_hash,
            check_program: policy.check_program,
            nonce: bound.nonce,
            figures: Default::default(),
            rules: policy.rules,
            params: policy.params,
        };
        update(&mut held);
        self.put(state, vault.program, &borsh::to_vec(&held).unwrap());
        let mut token = [0; TOKEN_ACCOUNT_LEN as usize];
        token[..32].copy_from_slice(roles.mint.as_ref());
        token[32..64].copy_from_slice(state.as_ref());
        token[64..72].copy_from_slice(&1000u64.to_le_bytes());
        token[108] = 1;
        self.put(vault.token_account(), TOKEN_PROGRAM, &token);
    }
}

impl Transport for Ledger {
    fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.calls
            .lock()
            .unwrap()
            .push((method.into(), params.clone()));
        match method {
            "getGenesisHash" => Ok(self.genesis.clone()),
            "getEpochInfo" => Ok(json!({"blockHeight": self.height, "absoluteSlot": self.height})),
            "getBlockTime" => Ok(json!(self.time)),
            "getAccountInfo" => Ok(json!({
                "context": {"slot": self.account_height},
                "value": self.accounts.get(params[0].as_str().unwrap())
            })),
            "getSignaturesForAddress" => Ok(self.history.clone()),
            "getBlock" => Ok(json!({"blockHeight": params[0]})),
            _ => panic!("unexpected RPC: {method} {params}"),
        }
    }
}

fn signed_vault() -> SignedDoc {
    let (mut prepared, sample) = prepared_doc(100);
    prepared.config = crate::config::tests::vault_sample(Tier::Standard);
    prepared.vault = Some(VaultBinding {
        nonce: 7,
        version: 1,
        created_slot: 42,
        expires_at: prepared.expires_at,
        recipient_owner: prepared.request.recipient.clone(),
        conversion: 0,
    });
    let message = payment_message(
        &prepared.config.roles().unwrap(),
        &prepared.config,
        &prepared.request,
        payment::blockhash(sample.message_bytes()).unwrap(),
        prepared.vault.as_ref(),
    )
    .unwrap();
    prepared.message = STANDARD.encode(message.message_bytes());
    prepared.transaction_hash = message_hash(message.message_bytes());
    let wire = message
        .wire(&[
            message.sign(&key(3)).unwrap(),
            message.sign(&key(2)).unwrap(),
        ])
        .unwrap();
    SignedDoc {
        prepared,
        wire: STANDARD.encode(wire),
    }
}

#[test]
fn a_missing_signature_does_not_expire_a_transfer_whose_vault_nonce_advanced() {
    let bank = Bank {
        height: 45,
        time: Some(100),
    };
    assert!(!vault_lapse_proved(bank, 44, 100, (11, 8), || Ok(Some((45, 11, 9)))).unwrap());
    assert!(!vault_lapse_proved(bank, 44, 100, (11, 8), || Ok(Some((44, 11, 8)))).unwrap());
    assert!(!vault_lapse_proved(bank, 44, 100, (11, 8), || Ok(Some((45, 12, 8)))).unwrap());
    assert!(!vault_lapse_proved(bank, 44, 100, (11, 8), || Ok(None)).unwrap());
    assert!(vault_lapse_proved(bank, 44, 100, (11, 8), || Ok(Some((45, 11, 8)))).unwrap());
}

#[test]
fn a_finalized_failure_requires_a_closed_bank_past_both_expiries() {
    for bank in [
        Bank {
            height: 44,
            time: Some(100),
        },
        Bank {
            height: 45,
            time: Some(99),
        },
        Bank {
            height: 45,
            time: None,
        },
    ] {
        assert!(
            !vault_lapse_proved(bank, 44, 100, (11, 8), || panic!(
                "bank has not passed expiry"
            ))
            .unwrap()
        );
    }
    let bank = Bank {
        height: 45,
        time: Some(100),
    };
    assert!(vault_lapse_proved(bank, 44, 100, (11, 8), || Ok(Some((46, 11, 8)))).unwrap());
}

#[test]
fn reserved_native_payment_releases_only_with_complete_history_of_the_exact_signature() {
    let doc = signed_doc(100);
    let prepared = packets::prepared(&doc.prepared).unwrap();
    let signed = packets::signed(&doc).unwrap();
    let signature = doc.validate().unwrap().unwrap();
    let address = doc.prepared.config.token_account().unwrap().to_string();
    let floor = doc.prepared.last_valid_block_height - crate::owner::BLOCKHASH_LIFE_BLOCKS;
    let other_signature = bs58::encode([8; 64]).into_string();
    for (height, history, expected) in [
        (doc.prepared.last_valid_block_height, json!([]), false),
        (doc.prepared.last_valid_block_height + 1, json!([]), false),
        (
            doc.prepared.last_valid_block_height + 1,
            json!([{"signature": other_signature, "slot": floor + 1}]),
            false,
        ),
        (
            doc.prepared.last_valid_block_height + 1,
            json!([{"signature": bs58::encode(signature).into_string(), "slot": floor}]),
            false,
        ),
        (
            doc.prepared.last_valid_block_height + 1,
            json!([{"signature": other_signature, "slot": floor}]),
            true,
        ),
    ] {
        let mut ledger = Ledger::new(&doc.prepared);
        ledger.height = height;
        ledger.history = history;
        let ledger = Arc::new(ledger);
        let runtime = ledger.runtime();
        for observed in [
            None,
            Some(Status::Failed),
            Some(Status::SubmissionUnknown),
            Some(Status::Submitted),
            Some(Status::Confirmed),
        ] {
            assert!(
                !runtime
                    .reservation_lapsed(&prepared, Some(&signed), observed)
                    .unwrap()
            );
        }
        assert!(ledger.calls.lock().unwrap().is_empty());
        assert_eq!(
            runtime
                .reservation_lapsed(&prepared, Some(&signed), Some(Status::Prepared))
                .unwrap(),
            expected
        );
        let calls = ledger.calls.lock().unwrap();
        if height > doc.prepared.last_valid_block_height {
            assert_eq!(calls[2].0, "getSignaturesForAddress");
            assert_eq!(calls[2].1[0], address);
            assert_eq!(calls[2].1[1]["commitment"], "finalized");
            assert_eq!(calls[2].1[1]["minContextSlot"], height);
        } else {
            assert_eq!(calls.len(), 2);
        }
    }
}

#[test]
fn a_wrong_endpoint_cannot_release_a_signed_transaction() {
    for doc in [signed_doc(100), signed_vault()] {
        let prepared = packets::prepared(&doc.prepared).unwrap();
        let signed = packets::signed(&doc).unwrap();
        let mut ledger = Ledger::new(&doc.prepared);
        ledger.genesis = json!("another-network");
        let ledger = Arc::new(ledger);
        let runtime = ledger.runtime();
        assert!(runtime.verify_endpoint().is_err());
        assert!(
            runtime
                .reservation_lapsed(&prepared, Some(&signed), Some(Status::Prepared))
                .is_err()
        );
        assert!(
            ledger
                .calls
                .lock()
                .unwrap()
                .iter()
                .all(|(name, _)| name == "getGenesisHash")
        );
    }
}

#[test]
fn native_history_uses_the_validity_bound_retained_with_the_signature() {
    let doc = signed_doc(100);
    let mut earlier_bound = doc.prepared.clone();
    earlier_bound.last_valid_block_height -= 1;
    let mut ledger = Ledger::new(&earlier_bound);
    let floor = earlier_bound.last_valid_block_height - crate::owner::BLOCKHASH_LIFE_BLOCKS;
    ledger.history = json!([{"signature": bs58::encode([8; 64]).into_string(), "slot": floor}]);
    let ledger = Arc::new(ledger);
    let prepared = packets::prepared(&earlier_bound).unwrap();
    let signed = packets::signed(&doc).unwrap();
    assert!(
        !ledger
            .runtime()
            .reservation_lapsed(&prepared, Some(&signed), Some(Status::Prepared))
            .unwrap()
    );
    assert!(
        ledger
            .calls
            .lock()
            .unwrap()
            .iter()
            .all(|(method, _)| method != "getSignaturesForAddress")
    );
}

#[test]
fn a_signed_vault_requires_a_finalized_read_of_the_program_owned_replay_state() {
    let doc = signed_vault();
    let prepared = packets::prepared(&doc.prepared).unwrap();
    let signed = packets::signed(&doc).unwrap();
    let vault = doc.prepared.config.vault().unwrap().unwrap();
    for case in [
        "stale",
        "missing",
        "wrong owner",
        "new creation",
        "advanced nonce",
        "unchanged",
    ] {
        let mut ledger = Ledger::new(&doc.prepared);
        ledger.put_vault(&doc.prepared, |state| {
            if case == "new creation" {
                state.created_slot += 1;
            }
            if case == "advanced nonce" {
                state.nonce += 1;
            }
        });
        match case {
            "stale" => ledger.account_height -= 1,
            "missing" => {
                ledger.accounts.remove(&vault.state().to_string());
            }
            "wrong owner" => {
                ledger.accounts.get_mut(&vault.state().to_string()).unwrap()["owner"] =
                    json!(TOKEN_PROGRAM.to_string());
            }
            _ => {}
        }
        let ledger = Arc::new(ledger);
        let runtime = ledger.runtime();
        assert!(runtime.verify_endpoint().is_ok());
        assert!(
            !runtime
                .reservation_lapsed(&prepared, Some(&signed), None)
                .unwrap()
        );
        for observed in [Status::Prepared, Status::Failed] {
            assert_eq!(
                runtime
                    .reservation_lapsed(&prepared, Some(&signed), Some(observed))
                    .unwrap(),
                case == "unchanged",
                "{case}"
            );
        }
    }
}

#[test]
fn admission_requires_the_prepared_configuration_height_and_vault_version() {
    let doc = signed_vault().prepared;
    let prepared = packets::prepared(&doc).unwrap();
    let installed = |config: &WalletConfig| Installation {
        description: description(config, ""),
        config: config::encode(config).unwrap().document().to_owned(),
        export: None,
        authority: None,
    };
    let installation = installed(&doc.config);
    let accounting = Accounting {
        calls: 55,
        ..Default::default()
    };
    for case in [
        "configuration",
        "stale",
        "paused",
        "new version",
        "new creation",
        "advanced nonce",
        "unchanged",
    ] {
        let mut ledger = Ledger::new(&doc);
        if case == "stale" {
            ledger.height = doc.observed_height - 1;
        }
        ledger.put_vault(&doc, |state| {
            if case == "paused" {
                state.paused = true;
            }
            if case == "new version" {
                state.version += 1;
            }
            if case == "new creation" {
                state.created_slot += 100;
            }
            if case == "advanced nonce" {
                state.nonce += 1;
            }
        });
        let ledger = Arc::new(ledger);
        let runtime = ledger.runtime();
        let snapshot = if case == "configuration" {
            let mut changed = doc.config.clone();
            changed.max_fee_lamports += 1;
            let changed = installed(&changed);
            runtime.admission_snapshot(&changed, &prepared, Some(&accounting))
        } else {
            runtime.admission_snapshot(&installation, &prepared, Some(&accounting))
        };
        if case == "unchanged" {
            assert_eq!(snapshot.unwrap().accounting.calls, 55);
        } else {
            assert!(snapshot.is_err(), "{case}");
        }
    }
}

#[test]
fn legacy_retained_vault_and_native_payments_are_refused_over_the_ceiling() {
    for mut doc in [signed_doc(100).prepared, signed_vault().prepared] {
        let required = fee(2, packets::payment_budget(&doc.config));
        let ledger = Arc::new(Ledger::new(&doc));
        let runtime = ledger.runtime();
        let prepared = packets::prepared(&doc).unwrap();
        assert!(
            runtime
                .check_retained_fee(&prepared, u128::from(required))
                .is_ok()
        );
        for ceiling in [required - 1, doc.config.max_fee_lamports + 1] {
            let refused = runtime
                .check_retained_fee(&prepared, u128::from(ceiling))
                .unwrap_err();
            assert!(refused.message.contains("fee ceiling"));
        }
        doc.config.max_fee_lamports = 5_000;
        let prepared = packets::prepared(&doc).unwrap();
        let refused = runtime.check_retained_fee(&prepared, 5_000).unwrap_err();
        assert!(refused.message.contains("fee ceiling"));
        assert!(ledger.calls.lock().unwrap().is_empty());
    }
}
