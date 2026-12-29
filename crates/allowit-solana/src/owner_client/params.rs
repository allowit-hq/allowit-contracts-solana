//! Draft revisions and installed policy values.
use super::{installation_of, network, sign_in, steps::checked_installation, transport};
use crate::config::{NATIVE_ROUTE, Route, VAULT_ROUTE, WalletConfig, hex32};
use crate::generation::selected;
use crate::rpc::Rpc;
use crate::runtime::Runtime;
use crate::vault;
use crate::{loader, owner};
use allowit_core::{
    AllowitValue,
    policy::PolicyValue,
    transport::http::Method,
    vendor::{
        error::{Error, Result},
        kinds::{STANDARD_PARAMS, WalletKind},
        owner::{
            Comparison, Context, Counters, EditParams, PairedExport, Revise, StateReadback,
            UpdateParams, Verification,
        },
        runtime::{OWNER_TRANSACTION_EXPIRED, ParamsUpdate, STAGE_PARAMS, UPDATE_PARAMS},
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solana_address::Address;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

type Values = BTreeMap<String, PolicyValue>;

fn json_document(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|_| Error::usage("The policy document is not JSON"))
}

fn portable(policy: &Value) -> &Value {
    &policy["runtime"]["instanceBinding"]["portable"]
}

fn kind(policy: &Value) -> Result<WalletKind> {
    let binding = &policy["runtime"]["instanceBinding"];
    match (binding["route"].as_str(), binding["tier"].as_str()) {
        (Some(NATIVE_ROUTE), None) => Ok(WalletKind::Native),
        (Some(VAULT_ROUTE), Some("simple")) => Ok(WalletKind::Simple),
        (Some(VAULT_ROUTE), Some("common")) => Ok(WalletKind::Standard),
        (Some(VAULT_ROUTE), Some("custom")) => Ok(WalletKind::Custom),
        _ => Err(Error::usage("The policy names no Solana wallet kind")),
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| Error::usage(format!("The policy document has no {key}")))
}

fn values(value: &Value) -> Result<Values> {
    serde_json::from_value(value.clone())
        .map_err(|_| Error::usage("The policy params are not typed values"))
}

fn source<'a>(policy: &'a Value, network: &str) -> Result<(&'a str, String)> {
    if policy["network"] != network {
        return Err(Error::config("The policy belongs to another network"));
    }
    let code = text(policy, "code")?;
    let hash = hex32::encode(&crate::config::source_hash(code));
    if policy["sourceHash"] != hash || portable(policy)["sourceHash"] != hash {
        return Err(Error::usage(
            "The draft's source hash differs from its source",
        ));
    }
    Ok((code, hash))
}

fn revise_with(
    cx: &Context<'_>,
    draft: &Value,
    path: &str,
    body: &Value,
    edited: Option<&Values>,
) -> Result<Value> {
    let network = network(cx)?;
    source(draft, network)?;
    kind(draft)?;
    if draft["status"] != "draft" || !draft["revision"].as_u64().is_some_and(|r| r > 0) {
        return Err(Error::usage(
            "Only an unsigned draft can be edited or revised",
        ));
    }
    let session = sign_in(cx)?;
    let reply: Value =
        session.owner_request(Method::Post, path, Some(body), (cx.clock)()?, true)?;
    let next = selected(&reply)?;
    let changed = || {
        Error::uncertain(
            "The returned revision differs from the selected draft or typed edit. Inspect the owner workspace.",
        )
    };
    source(&next, network).map_err(|_| changed())?;
    let binding = |p: &Value| {
        let b = &p["runtime"]["instanceBinding"];
        json!([
            b["deploymentId"],
            b["policyInstance"],
            b["wallet"],
            b["route"],
            b["tier"],
            b["template"],
            b["asset"],
            b["assetIssuer"],
            b["assetSymbol"],
            b["maxFeeUnits"],
            p["runtime"]["wallet"],
            p["walletKind"]
        ])
    };
    if next["id"] != draft["id"]
        || next["status"] != "draft"
        || draft["revision"].as_u64().and_then(|n| n.checked_add(1)) != next["revision"].as_u64()
        || binding(draft) != binding(&next)
    {
        return Err(changed());
    }
    if let Some(edited) = edited
        && (next["code"] != draft["code"]
            || &values(&portable(&next)["params"]).map_err(|_| changed())? != edited)
    {
        return Err(changed());
    }
    Ok(next)
}

pub(crate) fn edit(cx: &Context<'_>, r: EditParams<'_>) -> Result<Value> {
    let draft = json_document(r.draft)?;
    let mut expected = values(&portable(&draft)["params"])?;
    if r.changes.is_empty() || r.changes.len() > 64 {
        return Err(Error::usage("Change one to 64 params"));
    }
    // Unresolved params may be supplied for the first time by the edit.
    let unresolved: Vec<String> = serde_json::from_value(portable(&draft)["unresolved"].clone())
        .map_err(|_| Error::usage("The draft's unresolved values are unreadable"))?;
    for (key, value) in r.changes {
        if !expected.contains_key(key) && !unresolved.contains(key) {
            return Err(Error::usage(format!(
                "This policy reads no param named {key}"
            )));
        }
        expected.insert(key.clone(), value.clone());
    }
    let body =
        json!({"id": text(&draft, "id")?, "revision": draft["revision"], "params": r.changes});
    revise_with(cx, &draft, "/api/micro/params", &body, Some(&expected))
}

pub(crate) fn revise(cx: &Context<'_>, r: Revise<'_>) -> Result<Value> {
    let draft = json_document(r.draft)?;
    let body = revise_payload(&draft, r.instruction)?;
    revise_with(cx, &draft, "/api/micro/revise", &body, None)
}

fn revise_payload(draft: &Value, instruction: &str) -> Result<Value> {
    if !(5..=3000).contains(&instruction.chars().count()) {
        return Err(Error::usage("Describe the change in 5 to 3000 characters"));
    }
    Ok(json!({"id": text(draft, "id")?, "revision": draft["revision"], "prompt": instruction}))
}

fn policy_id(document: &Value, config: &WalletConfig) -> String {
    document["policyId"]
        .as_str()
        .or_else(|| document["policy"]["id"].as_str())
        .map_or_else(|| hex32::encode(&config.policy_instance), str::to_owned)
}

pub(crate) fn paired_export(network: &str, bytes: &[u8]) -> Result<PairedExport> {
    let network = crate::networks::network(network)?.id;
    let document = json_document(bytes)?;
    let (id, kind, code, hash, params, pinned_rules) = if let Ok(config) = installation_of(bytes) {
        if config.network != network {
            return Err(Error::config("The installation belongs to another network"));
        }
        let pinned_rules = config.vault()?.map(|vault| vault.rules.is_some());
        (
            policy_id(&document, &config),
            config.kind(),
            config.policy_source,
            hex32::encode(&config.source_hash),
            config.params,
            pinned_rules,
        )
    } else {
        let policy = document.get("policy").unwrap_or(&document);
        let (code, hash) = source(policy, network)?;
        (
            text(policy, "id")?.into(),
            kind(policy)?,
            code.into(),
            hash,
            values(&portable(policy)["params"])?,
            None,
        )
    };
    let calls = allowit_core::policy_source::source_calls(&code)
        .map_err(|error| Error::usage(format!("Cannot read the policy source: {error}")))?;
    let prefix = if kind == WalletKind::Standard {
        vault::standard_rules(&code)?
    } else {
        vec![]
    };
    let part = (kind == WalletKind::Custom)
        .then(|| crate::custom_build::onchain_part(&code))
        .transpose()?;
    let mut export = PairedExport::of(
        id,
        network.into(),
        kind,
        code,
        hash,
        calls.rules,
        prefix,
        calls.host_calls,
        params,
    );
    if let Some(part) = part {
        let plan = match pinned_rules {
            Some(false) => None,
            Some(true) => Some(crate::custom_plan::plan(&export.host.source)?.map_err(
                |refusal| {
                    Error::config(format!(
                        "The installation names the shared rules program but has no plan: {}",
                        refusal.0
                    ))
                },
            )?),
            None => crate::custom_plan::plan(&export.host.source)?.ok(),
        };
        export.native.source = Some(if let Some(plan) = plan {
            export.native.rules = plan
                .into_iter()
                .filter_map(|step| match step {
                    crate::custom_plan::Step::Rule { rule, .. } => Some(rule.to_owned()),
                    _ => None,
                })
                .collect();
            crate::custom_plan::transfer_source(&part)?
        } else {
            let calls = allowit_core::policy_source::source_calls(&part).map_err(|error| {
                Error::usage(format!("Cannot read the on-chain policy source: {error}"))
            })?;
            export.native.rules = calls.rules;
            part
        });
    }
    if kind == WalletKind::Standard {
        export
            .native
            .params
            .retain(|key, _| export.native.rules.contains(key));
    }
    Ok(export)
}

pub(crate) fn verify(cx: &Context<'_>, bytes: &[u8]) -> Result<Verification> {
    let config = checked_installation(cx, bytes)?;
    let document = json_document(bytes)?;
    let runtime = Runtime::new(
        &config.network,
        Arc::new(Rpc(transport(&config.network, cx.rpc_url)?)),
    )?;
    verify_on(&runtime, &config, &document)
}

pub fn verify_on(
    runtime: &Runtime,
    config: &WalletConfig,
    document: &Value,
) -> Result<Verification> {
    let wallet = config.validate()?;
    if runtime.network != config.network {
        return Err(Error::config("The installation belongs to another network"));
    }
    let chain = runtime.chain.as_ref();
    owner::endpoint_network(chain, runtime.network)?;
    let mut facts = Vec::new();
    let mut compare =
        |name, expected, observed| facts.push(Comparison::new(name, expected, observed));
    let mut readback = StateReadback {
        wallet: config.wallet.clone(),
        wallet_kind: None,
        revision: 0,
        paused: true,
        counters_from: "server".into(),
        counters: None,
        params: Values::new(),
        observed_height: 0,
    };
    if let Some(vault) = config.vault()? {
        let wallet_state = vault.state();
        let token_account = vault.token_account();
        let addresses_for = |check: Option<Address>| {
            let mut addresses = vec![wallet_state, token_account];
            if let Some(check) = check {
                addresses.extend([
                    vault::check_state_address(&wallet_state, &check),
                    check,
                    loader::program_data(&check),
                ]);
            }
            addresses
        };
        let addresses =
            addresses_for((config.kind() == WalletKind::Custom).then(|| vault.check_program()));
        let (height, accounts) = chain.accounts_at(&addresses)?;
        if accounts.len() != addresses.len() {
            return Err(Error::uncertain(
                "The ledger returned an incomplete wallet read",
            ));
        }
        let mut accounts = accounts.into_iter();
        let account = accounts.next().flatten();
        let mut token = accounts.next().flatten();
        let mut check_state = accounts.next().flatten();
        let mut executable = accounts.next().flatten();
        let mut program_data = accounts.next().flatten();
        readback.observed_height = height;
        compare(
            "program",
            json!(vault.program.to_string()),
            json!(account.as_ref().map(|a| a.owner.to_string())),
        );
        if let Some(account) = account.filter(|a| a.owner == vault.program) {
            let state = vault::VaultState::decode(&account.data)?;
            let policy = config.stored_policy()?;
            let observed_kind = vault::kind_of(state.kind)?;
            let check_program = Address::new_from_array(state.check_program);
            if observed_kind == WalletKind::Custom
                && (config.kind() != observed_kind || check_program != vault.check_program())
            {
                // Reread the vault with the observed program's accounts in one finalized bank.
                let (height, observed) = chain.accounts_at(&addresses_for(Some(check_program)))?;
                let [
                    vault_again,
                    observed_token,
                    observed_check,
                    observed_executable,
                    observed_data,
                ] = <[_; 5]>::try_from(observed).map_err(|_| {
                    Error::uncertain("The ledger returned an incomplete wallet read")
                })?;
                if height < readback.observed_height
                    || !vault_again
                        .is_some_and(|a| a.owner == account.owner && a.data == account.data)
                {
                    return Err(Error::uncertain(
                        "The vault changed during verification. Read it again.",
                    ));
                }
                readback.observed_height = height;
                token = observed_token;
                check_state = observed_check;
                executable = observed_executable;
                program_data = observed_data;
            }
            readback.wallet_kind = Some(observed_kind);
            compare("walletKind", json!(config.kind()), json!(observed_kind));
            for (field, expected, observed) in [
                ("owner", wallet.owner.to_bytes(), state.owner),
                ("agent", wallet.agent.to_bytes(), state.agent),
                ("server", wallet.server.to_bytes(), state.server),
                ("mint", wallet.mint.to_bytes(), state.mint),
                ("instance", config.policy_instance, state.instance_id),
                ("source", config.source_hash, state.source_hash),
                ("checkProgram", policy.check_program, state.check_program),
            ] {
                compare(
                    field,
                    json!(hex32::encode(&expected)),
                    json!(hex32::encode(&observed)),
                );
            }
            readback.paused = state.paused;
            readback.revision = u64::from(state.version);
            if let Some(revision) = document["ledgerRevision"].as_u64() {
                compare("revision", json!(revision), json!(readback.revision));
            }
            compare(
                "tokenAccount",
                json!(true),
                json!(token.is_some_and(|a| {
                    a.owner == crate::native::TOKEN_PROGRAM
                        && a.data.len() == 165
                        && a.data[..32] == state.mint
                        && a.data[32..64] == vault.state().to_bytes()
                        && a.data[108] == 1
                })),
            );
            if observed_kind == WalletKind::Custom {
                let check_values = Runtime::decode_check_state(
                    &wallet_state,
                    &check_program,
                    state.created_slot,
                    check_state,
                    false,
                )?
                .map(|(values, _)| values);
                if let Some(bytes) = check_values.as_deref() {
                    let shared = vault::is_rules_program(&config.network, &check_program);
                    readback.params = custom_values(bytes, shared)?;
                }
                if config.kind() == observed_kind {
                    let check = executable
                        .filter(|account| account.owner == vault::UPGRADEABLE_LOADER)
                        .and_then(|account| loader::program_data_of(&account.data))
                        .filter(|address| *address == loader::program_data(&check_program))
                        .and(program_data)
                        .filter(|account| account.owner == vault::UPGRADEABLE_LOADER)
                        .and_then(|account| loader::program_code(&account.data));
                    compare(
                        "executable",
                        json!(hex32::encode(&config.module_digest)),
                        json!(
                            check
                                .filter(|(immutable, _)| *immutable)
                                .map(|(_, digest)| hex32::encode(&digest))
                        ),
                    );
                    let expected = config.check_values()?;
                    compare(
                        "checkValues",
                        json!(hex32::encode(&Sha256::digest(&expected).into())),
                        json!(
                            check_values
                                .as_ref()
                                .map(|values| hex32::encode(&Sha256::digest(values).into()))
                        ),
                    );
                }
            } else {
                readback.params = standard_values(&state)?;
                if config.kind() == observed_kind {
                    compare("rules", json!(policy.rules), json!(state.rules));
                    let expected: Values = config
                        .rules
                        .iter()
                        .map(|key| (key.clone(), config.params[key].clone()))
                        .collect();
                    compare("params", json!(expected), json!(readback.params));
                }
            }
            if matches!(observed_kind, WalletKind::Standard | WalletKind::Custom) {
                readback.counters_from = "ledger".into();
                readback.counters = Some(Counters {
                    spent_total: state.figures.spent,
                    spent_daily: state.figures.day_spent,
                    spent_day: state.figures.day,
                    calls: state.figures.calls,
                    nonce: state.nonce,
                });
            }
        }
    } else {
        let (height, account) = chain.account_at(&wallet.token_account())?;
        readback.observed_height = height;
        let held = account
            .as_ref()
            .and_then(|account| Runtime::held_in(&wallet, account).ok());
        let expected = wallet.delegate();
        let delegate = held.as_ref().and_then(|held| held.delegate);
        let parked = wallet.paused_delegate();
        let selected_delegate = if delegate == Some(parked) {
            parked
        } else {
            expected
        };
        readback.paused = delegate != Some(expected);
        readback.wallet_kind = held.as_ref().map(|_| WalletKind::Native);
        compare("tokenAccount", json!(true), json!(held.is_some()));
        compare(
            "delegate",
            json!(selected_delegate.to_string()),
            json!(delegate.map(|address| address.to_string())),
        );
        compare(
            "delegateRoles",
            json!(true),
            json!(chain.account(&expected)?.is_some_and(|a| {
                a.owner == crate::native::TOKEN_PROGRAM && wallet.is_delegate(&a.data)
            })),
        );
        if let Some(held) = held {
            let limit = document["allowance"]
                .as_str()
                .and_then(|n| n.parse::<u64>().ok());
            facts.push(Comparison {
                field: "allowance".into(),
                expected: json!({"maximum": limit.map(|units| units.to_string())}),
                observed: json!(held.allowance.to_string()),
                matches: delegate == Some(selected_delegate)
                    && limit.is_none_or(|limit| held.allowance <= limit),
            });
        }
    }
    Ok(Verification::new(
        policy_id(document, config),
        config.network.clone(),
        facts,
        readback,
    ))
}

fn custom_values(bytes: &[u8], shared: bool) -> Result<Values> {
    let values = if shared {
        crate::custom_plan::stored_values(bytes)
            .ok_or_else(|| Error::config("The wallet's stored rules plan is unreadable"))?
    } else {
        bytes
    };
    vault::read_check_values(values)
}

fn standard_values(state: &vault::VaultState) -> Result<Values> {
    if state.rules.len() != state.params.len() {
        return Err(Error::config(
            "The vault's rules differ in number from its values",
        ));
    }
    state
        .rules
        .iter()
        .zip(&state.params)
        .map(|(rule, param)| {
            let key = STANDARD_PARAMS
                .get(usize::from(*rule))
                .ok_or_else(|| Error::config("The vault stores an unknown standard rule"))?;
            let value = match param {
                vault::Param::Amount(n) => AllowitValue::Int(*n),
                vault::Param::Count(n) => AllowitValue::Int(i128::from(*n)),
                vault::Param::Expiry(n) => AllowitValue::Int(i128::from(*n)),
                vault::Param::Addresses(keys) => AllowitValue::List(
                    keys.iter()
                        .map(|key| {
                            let address = crate::native::Address::new_from_array(*key).to_string();
                            AllowitValue::Addr(allowit_core::Address::new(address))
                        })
                        .collect(),
                ),
                vault::Param::Operations(vault::Operations::Any) => AllowitValue::Str("*".into()),
                vault::Param::Operations(vault::Operations::Names(list)) => AllowitValue::List(
                    list.iter()
                        .map(|name| AllowitValue::Str(name.as_str().into()))
                        .collect(),
                ),
            };
            Ok(((*key).to_owned(), PolicyValue(value)))
        })
        .collect()
}

#[derive(Default, Deserialize, Serialize)]
struct UpdateRecord {
    identity: String,
    pending: Option<Pending>,
    transactions: Vec<Value>,
    done: Option<Value>,
    revision: Option<u64>,
    confirmed_approval: Option<String>,
    confirmed_revision: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct Pending {
    body: Value,
    action: String,
    hash: Option<String>,
    signature: Option<String>,
}

impl UpdateRecord {
    fn prepare_body(&self, id: &str, changes: &Values) -> Option<Value> {
        if self.pending.is_some() {
            return None;
        }
        let mut body = json!({"policyId": id, "action": UPDATE_PARAMS, "params": changes});
        if let Some(revision) = self.revision {
            body["expectedRevision"] = json!(revision);
        }
        Some(body)
    }

    fn clear_expired(&mut self, error: &Error) -> bool {
        if error.api_code.as_deref() != Some(OWNER_TRANSACTION_EXPIRED) {
            return false;
        }
        self.pending = None;
        true
    }

    fn ledger_revision(&self) -> Result<u64> {
        self.revision
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| Error::config("The retained vault update has no valid base revision"))
    }

    fn with_ledger_revision(&self, mut done: Value) -> Result<Value> {
        let revision = json!(self.ledger_revision()?);
        done["revision"] = revision.clone();
        done["ledgerRevision"] = revision;
        Ok(done)
    }
}

impl Pending {
    fn approval_hash(&self) -> Option<String> {
        self.body.get("sourceApproval")?;
        let message = self.body["payload"].as_str()?;
        Some(hex32::encode(&Sha256::digest(message.as_bytes()).into()))
    }

    fn check_confirmation(
        &self,
        id: &str,
        result: &Value,
        native_revision: Option<u64>,
    ) -> Result<Option<String>> {
        if result["status"] != "confirmed" {
            return Err(Error::uncertain(
                "The update has not confirmed. Run it again with the same request ID.",
            )
            .with_details(result.clone()));
        }
        if result["policyId"] != id || result["action"] != self.action {
            return Err(Error::uncertain(
                "The server returned another update. The signed step remains retained.",
            ));
        }
        let Some(revision) = native_revision else {
            return Ok(None);
        };
        let hash = self
            .approval_hash()
            .filter(|hash| result["update"]["approval"] == *hash)
            .ok_or_else(|| {
                Error::uncertain(
                    "The server did not confirm the signed approval. Run the update again with the same request ID.",
                )
                .with_details(result.clone())
            })?;
        if result["update"]["revision"].as_u64() != Some(revision)
            || result["revision"].as_u64() != Some(revision)
        {
            return Err(Error::uncertain(
                "The server returned inconsistent revisions for the signed approval. Run the update again with the same request ID.",
            )
            .with_details(result.clone()));
        }
        Ok(Some(hash))
    }
}

fn digest(value: &Value) -> Result<String> {
    let bytes = serde_json_canonicalizer::to_vec(value)
        .map_err(|_| Error::config("Cannot encode the policy identity"))?;
    Ok(hex32::encode(&Sha256::digest(bytes).into()))
}

pub(crate) fn update(cx: &Context<'_>, r: UpdateParams<'_>) -> Result<Value> {
    owner::check_fee_limit(r.fee_limit)?;
    owner::check_request_id(r.request_id)?;
    let config = checked_installation(cx, r.document)?;
    let document = json_document(r.document)?;
    let id = policy_id(&document, &config);
    let operation = ParamsUpdate {
        policy_id: id.clone(),
        changes: r.changes.clone(),
        expected_revision: r.expected_revision,
    };
    let mut updated = config.clone();
    updated.params = operation.apply(&config.params)?;
    updated.validate()?;
    if config.kind() == WalletKind::Custom {
        let bytes = updated.check_values()?;
        vault::check_state_len(&config.policy_source, bytes.len())?;
    }
    let native = config.route == Route::Native;
    let mut policy = if native {
        native_policy(&document)?
    } else {
        Value::Null
    };
    let expected_revision = r.expected_revision.or_else(|| {
        native
            .then(|| document["paramsRevision"].as_u64())
            .flatten()
    });
    let approval = native
        .then(|| native_update(cx, &config, &id, &mut policy, &updated.params))
        .transpose()?;
    if let Some(approval) = &approval {
        updated = approval.config.clone();
    }
    let store = (cx.store)()?;
    let name = format!(
        "solana-owner-update-{}",
        hex32::encode(&Sha256::digest(r.request_id).into())
    );
    let identity = digest(&json!([
        cx.origin,
        config,
        id,
        expected_revision,
        r.changes
    ]))?;
    let mut record = store
        .load::<UpdateRecord>(&name)?
        .unwrap_or_else(|| UpdateRecord {
            identity: identity.clone(),
            revision: expected_revision,
            ..Default::default()
        });
    if record.identity != identity {
        return Err(Error::usage("This request ID names another params update"));
    }
    if let Some(done) = record.done.clone() {
        if !native {
            return record.with_ledger_revision(done);
        }
        if let Some(hash) = &record.confirmed_approval
            && let Some(revision) = record.confirmed_revision
            && record.revision.and_then(|base| base.checked_add(1)) == Some(revision)
            && done["paramsRevision"].as_u64() == Some(revision)
            && done["revision"].as_u64() == Some(revision)
            && Some(hash)
                == record
                    .pending
                    .as_ref()
                    .and_then(Pending::approval_hash)
                    .as_ref()
        {
            return Ok(done);
        }
        // Older clients could mark a Native update done without checking its receipt revision.
    }
    let runtime = Runtime::new(
        &config.network,
        Arc::new(Rpc(transport(&config.network, cx.rpc_url)?)),
    )?;
    let chain = runtime.chain.as_ref();
    owner::endpoint_network(chain, runtime.network)?;
    let session = sign_in(cx)?;
    let server_values = matches!(config.kind(), WalletKind::Simple | WalletKind::Standard);
    let check_saved = |expected: &WalletConfig| {
        let policies: Value = session.owner_request(
            Method::Get,
            "/api/micro/policies",
            None,
            (cx.clock)()?,
            false,
        )?;
        check_saved_params(&policies, &id, expected)
    };
    for _ in 0..32 {
        if let Some(body) = record.prepare_body(&id, r.changes) {
            let offer: Value = session.owner_request(
                Method::Post,
                "/api/native/owner/prepare",
                Some(&body),
                (cx.clock)()?,
                true,
            )?;
            let revision = offer["revision"]
                .as_u64()
                .filter(|n| record.revision.is_none_or(|known| known == *n))
                .ok_or_else(|| {
                    Error::usage("The server prepared an update at a different revision")
                })?;
            if offer["policyId"] != id || offer["wallet"] != config.wallet {
                return Err(Error::usage(
                    "The server prepared another wallet's params update",
                ));
            }
            if server_values {
                // The signed vault update carries only on-chain values. Check the server's
                // base values before signing a partial edit.
                check_saved(&config)?;
            }
            let pending = if let Some(approval) = &approval {
                let now = (cx.clock)()?;
                if offer["approval"]["message"] != approval.message
                    || offer["approval"]["payload"] != approval.payload
                    || offer["expiresAt"].as_u64().is_none_or(|end| now >= end)
                {
                    return Err(Error::usage(
                        "The prepared approval is expired or differs from the installed policy update",
                    ));
                }
                let wallet = config.roles()?;
                runtime.check_native_update_installation(&wallet)?;
                let signature = cx.signer.sign_hash(approval.message.as_bytes())?;
                crate::payment::verify(&wallet.owner, approval.message.as_bytes(), &signature)?;
                Pending {
                    body: json!({"policyId": id, "payload": approval.message,
                    "sourceApproval": [{"signer": config.owner, "signature": signature}]}),
                    action: UPDATE_PARAMS.into(),
                    hash: None,
                    signature: None,
                }
            } else {
                checked_update_transaction(
                    cx,
                    &runtime,
                    &config,
                    &updated,
                    &offer["step"],
                    revision,
                    &id,
                )?
            };
            record.revision = Some(revision);
            record.pending = Some(pending);
            store.save(&name, &record)?;
        }
        let pending = record.pending.as_ref().expect("a retained step");
        let mut attempts = 0;
        let submitted: Result<Value> = loop {
            let reply = session.owner_request(
                Method::Post,
                "/api/native/owner/submit",
                Some(&pending.body),
                (cx.clock)()?,
                true,
            );
            if attempts == 29
                || !matches!(&reply, Err(error) if error.api_code.as_deref() == Some("owner_transaction_pending"))
            {
                break reply;
            }
            attempts += 1;
            std::thread::sleep(Duration::from_secs(1));
        };
        let result = match submitted {
            Err(error) if record.clear_expired(&error) => {
                // The server has proved that this step never applied. Keep the reviewed
                // revision and confirmed stages when preparing its replacement.
                store.save(&name, &record)?;
                continue;
            }
            other => other?,
        };
        let pending = record.pending.as_ref().expect("a submitted step");
        let native_revision = native
            .then(|| {
                record
                    .revision
                    .and_then(|base| base.checked_add(1))
                    .ok_or_else(|| {
                        Error::config("The retained Native update has no valid base revision")
                    })
            })
            .transpose()?;
        let confirmed_approval = pending.check_confirmation(&id, &result, native_revision)?;
        if let (Some(hash), Some(signature)) = (&pending.hash, &pending.signature) {
            let signature: [u8; 64] = bs58::decode(signature)
                .into_vec()
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| Error::config("The retained update signature is unreadable"))?;
            if result["transactionHash"] != *hash
                || !matches!(
                    chain.observe(&signature)?.status,
                    owner::Status::Finalized { failed: false }
                )
            {
                return Err(Error::uncertain(
                    "The owner's RPC has not verified this update. Run it again with the same request ID.",
                ));
            }
            record.transactions.push(super::transaction(
                &config.network,
                &pending.action,
                &signature,
                allowit_core::vendor::runtime::Status::Confirmed,
            ));
        }
        if pending.action == UPDATE_PARAMS {
            if server_values {
                check_saved(&updated).map_err(|error| {
                    Error::uncertain(format!(
                        "The transaction confirmed but the server's installed values could not be verified: {}",
                        error.message
                    ))
                    .with_details(result.clone())
                })?;
            }
            let mut done = json!({
                "policyId": id, "requestId": r.request_id, "network": config.network, "wallet": config.wallet,
                "action": UPDATE_PARAMS, "status": "confirmed", "configuration": updated,
                "transactions": record.transactions,
            });
            if let Some(selection) =
                outcome_selection(&document, native_revision.is_some().then_some(&policy))
            {
                done["selection"] = selection;
            }
            if let Some(revision) = native_revision {
                done["policy"] = policy;
                done["revision"] = revision.into();
                done["paramsRevision"] = revision.into();
                record.confirmed_approval = confirmed_approval;
                record.confirmed_revision = Some(revision);
            } else {
                done = record.with_ledger_revision(done)?;
            }
            record.done = Some(done.clone());
            store.save(&name, &record)?;
            return Ok(done);
        }
        record.pending = None;
        store.save(&name, &record)?;
    }
    Err(Error::uncertain(
        "The update needs another staged transaction. Run it again with the same request ID.",
    ))
}

/// The `selection` of an update's outcome, as the SDK reads an owner step's outcome: the new
/// policy `native` of a Native update, or the selection of the vault's document `document`. A
/// vault's params change; its source does not.
fn outcome_selection(document: &Value, native: Option<&Value>) -> Option<Value> {
    match native {
        Some(policy) => Some(json!({"policy": policy})),
        None => document.get("selection").cloned(),
    }
}

fn check_saved_params(policies: &Value, id: &str, config: &WalletConfig) -> Result<()> {
    let stale = || {
        Error::usage(
            "The wallet's saved policy differs from this installation. Read the current installation before updating its params.",
        )
    };
    let policy = policies["policies"]
        .as_array()
        .and_then(|policies| policies.iter().find(|policy| policy["id"] == id))
        .ok_or_else(stale)?;
    let (code, _) = source(policy, &config.network).map_err(|_| stale())?;
    if policy["status"] != "active"
        || kind(policy).map_err(|_| stale())? != config.kind()
        || policy["runtime"]["instanceBinding"]["wallet"] != config.wallet
        || code != config.policy_source
        || values(&portable(policy)["params"]).map_err(|_| stale())? != config.params
    {
        return Err(stale());
    }
    Ok(())
}

fn native_policy(document: &Value) -> Result<Value> {
    if let Some(policy) = document.get("policy") {
        return Ok(policy.clone());
    }
    let profile: crate::runtime::Bundle =
        serde_json::from_value(document.clone()).map_err(|_| {
            Error::usage("A Native update needs its activation document or signed policy profile")
        })?;
    profile.validate()?;
    let config = &profile.config;
    let consent = &profile.consent.payload;
    let tier = portable_tier(consent)?;
    Ok(json!({
        "id": profile.policy_id, "network": config.network, "code": config.policy_source,
        "revision": consent["revision"], "sourceHash": consent["sourceHash"], "irHash": consent["irHash"],
        "runtime": {"instanceBinding": {
            "route": "native", "wallet": config.wallet, "policyInstance": consent["policyInstance"],
            "moduleDigest": consent["moduleDigest"], "asset": config.mint, "assetIssuer": config.mint,
            "assetSymbol": config.asset_symbol, "maxFeeUnits": config.max_fee_lamports,
            "portable": {
                "sourceHash": consent["sourceHash"], "params": config.params,
                "paramsHash": consent["paramsHash"], "language": consent["language"],
                "rules": consent["rules"], "tier": tier, "unresolved": [],
            },
        }},
    }))
}

/// The portable tier of the draft that a signed Native consent approved. The consent names no
/// tier, since a Native wallet has none; the module digest that it names binds the draft's
/// language, portable tier, rules, source and params, as the server derives it.
fn portable_tier(consent: &Value) -> Result<&'static str> {
    crate::owner_runtime::PORTABLE_TIERS
        .into_iter()
        .find(|tier| {
            module_digest(consent, &json!(tier))
                .is_ok_and(|digest| consent["moduleDigest"] == digest)
        })
        .ok_or_else(|| {
            Error::usage("The signed policy profile names a module of no draft of this rail")
        })
}

/// The module digest of a Native draft: its language, portable tier, rules, source hash and
/// params hash, as the server writes it into the draft's binding.
fn module_digest(portable: &Value, tier: &Value) -> Result<String> {
    digest(&json!({"language": portable["language"], "tier": tier,
        "rules": portable.get("rules").cloned().unwrap_or_else(|| json!([])),
        "sourceHash": portable["sourceHash"], "paramsHash": portable["paramsHash"]}))
}

fn native_update(
    cx: &Context<'_>,
    config: &WalletConfig,
    id: &str,
    policy: &mut Value,
    params: &Values,
) -> Result<crate::activation::Approval> {
    let original = crate::activation::approval(
        &config.network,
        policy,
        cx.signer.address(),
        &config.agent,
        &config.server,
    )?;
    if original.config != *config || original.policy_id != id {
        return Err(Error::usage(
            "The reviewed policy differs from the Native installation",
        ));
    }
    let binding = &mut policy["runtime"]["instanceBinding"];
    let portable = &mut binding["portable"];
    portable["params"] = json!(params);
    portable["paramsHash"] = json!(digest(&portable["params"])?);
    let tier = portable["tier"].clone();
    let module = module_digest(portable, &tier)?;
    binding["moduleDigest"] = json!(module);
    crate::activation::approval(
        &config.network,
        policy,
        cx.signer.address(),
        &config.agent,
        &config.server,
    )
}

fn checked_update_transaction(
    cx: &Context<'_>,
    runtime: &Runtime,
    config: &WalletConfig,
    updated: &WalletConfig,
    step: &Value,
    revision: u64,
    id: &str,
) -> Result<Pending> {
    let refused = || {
        Error::usage(
            "The server's update differs from the reviewed wallet or ledger. Nothing was signed.",
        )
    };
    let action = text(step, "action")?;
    let now = (cx.clock)()?;
    let expires = step["expiresAt"].as_u64().ok_or_else(refused)?;
    if step["network"] != config.network
        || expires <= now
        || expires > now.saturating_add(crate::runtime::MAX_VALIDITY_SECS)
    {
        return Err(refused());
    }
    let encoded = text(step, "payload")?;
    if encoded.len() > 1644 {
        return Err(refused());
    }
    let bytes = STANDARD.decode(encoded).map_err(|_| refused())?;
    let hash = hex32::encode(&crate::packets::message_hash(&bytes));
    if step["transactionHash"] != hash {
        return Err(refused());
    }
    check_update_message(runtime, config, updated, &bytes, action, revision)?;
    let vault = config.vault()?.ok_or_else(refused)?;
    let signature = cx.signer.sign_hash(&bytes)?;
    crate::payment::verify(&vault.owner, &bytes, &signature)?;
    let signature: [u8; 64] = signature.try_into().map_err(|_| refused())?;
    let mut wire = vec![1];
    wire.extend_from_slice(&signature);
    wire.extend_from_slice(&bytes);
    Ok(Pending {
        body: json!({"policyId": id, "payload": STANDARD.encode(wire)}),
        action: action.into(),
        hash: Some(hash),
        signature: Some(bs58::encode(signature).into_string()),
    })
}

fn check_update_message(
    runtime: &Runtime,
    config: &WalletConfig,
    updated: &WalletConfig,
    bytes: &[u8],
    action: &str,
    revision: u64,
) -> Result<()> {
    let refused = || {
        Error::usage(
            "The server's update differs from the reviewed wallet or ledger. Nothing was signed.",
        )
    };
    let held = runtime.vault_held(config)?.ok_or_else(refused)?;
    if u64::from(held.state.version) != revision {
        return Err(refused());
    }
    let vault = config.vault()?.ok_or_else(refused)?;
    // Compare the message to the same instructions that were derived from the reviewed
    // revision. A second read can produce a different next revision.
    let instructions =
        crate::vault_client::values_message_is(config, updated, bytes, "params update", |sizes| {
            runtime.params_update_instructions(config, updated, &held.state, sizes)
        })?;
    let stages = Runtime::stages_a_part(&instructions, &vault.check_program());
    if action != if stages { STAGE_PARAMS } else { UPDATE_PARAMS } {
        return Err(refused());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_core::vendor::runtime::{Tier, Transport};
    use solana_address::Address;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const CAP_POLICY: &str = r#"use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let cap: i128 = ctx.params["cap"].ok();
    assert!(ctx.request.amount <= cap);
    Ok(())
}"#;

    fn cap(units: i128) -> Values {
        Values::from([("cap".into(), PolicyValue(AllowitValue::Int(units)))])
    }

    fn token_data(mint: &Address, owner: &Address) -> Vec<u8> {
        let mut data = vec![0; 165];
        data[..32].copy_from_slice(mint.as_ref());
        data[32..64].copy_from_slice(owner.as_ref());
        data[108] = 1;
        data
    }

    fn account(owner: Address, data: &[u8]) -> Value {
        json!({"lamports": 10_000_000, "owner": owner.to_string(), "data": [STANDARD.encode(data), "base64"]})
    }

    #[derive(Default)]
    struct Node {
        accounts: BTreeMap<String, Value>,
        later: BTreeMap<String, Value>,
        vault: String,
        vault_reads: AtomicUsize,
    }

    impl Transport for Node {
        fn call(&self, method: &str, params: Value) -> Result<Value> {
            let at = |address: &Value| {
                self.accounts
                    .get(address.as_str().unwrap())
                    .cloned()
                    .unwrap_or(Value::Null)
            };
            match method {
                "getGenesisHash" => Ok(json!("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG")),
                "getBlock" => Ok(json!({"blockHeight": params[0]})),
                "getMinimumBalanceForRentExemption" => Ok(json!(1_000_000)),
                "getAccountInfo" => {
                    let address = &params[0];
                    let after_first_vault_read = if *address == self.vault {
                        self.vault_reads.fetch_add(1, Ordering::Relaxed) > 0
                    } else {
                        self.vault_reads.load(Ordering::Relaxed) > 0
                    };
                    let later = address.as_str().and_then(|address| self.later.get(address));
                    if let Some(value) = later.filter(|_| after_first_vault_read) {
                        Ok(json!({"context": {"slot": 80}, "value": value}))
                    } else {
                        Ok(json!({"context": {"slot": 70}, "value": at(address)}))
                    }
                }
                "getMultipleAccounts" => {
                    assert_eq!(params[1]["commitment"], "finalized");
                    self.vault_reads.fetch_add(1, Ordering::Relaxed);
                    let accounts: Vec<_> = params[0].as_array().unwrap().iter().map(at).collect();
                    Ok(json!({"context": {"slot": 70}, "value": accounts}))
                }
                _ => panic!("Unexpected RPC method {method}"),
            }
        }
    }

    fn config() -> WalletConfig {
        let mut config = WalletConfig {
            network: crate::DEVNET.into(),
            wallet: String::new(),
            owner: "AKnL4NNf3DGWZJS6cPknBuEGnVsV4A4m5tgebLHaRSZ9".into(),
            agent: "9hSR6S7WPtxmTojgo6GG3k4yDPecgJY292j7xrsUGWBu".into(),
            server: "GyGKxMyg1p9SsHfm15MkNUu1u9TN2JtTspcdmrtGUdse".into(),
            mint: crate::USDC_DEVNET.into(),
            asset_symbol: "USDC".into(),
            decimals: 6,
            route: Route::Vault,
            tier: Some(Tier::Custom),
            rules: vec![],
            policy_instance: [1; 32],
            policy_source: CAP_POLICY.into(),
            source_hash: crate::config::source_hash(CAP_POLICY),
            module_digest: Sha256::digest(b"check program fixture").into(),
            params: cap(5_000_000),
            max_fee_lamports: 5_000,
        };
        config.wallet = config.vault().unwrap().unwrap().state().to_string();
        config
    }

    fn custom_node(config: &WalletConfig) -> (Node, vault::VaultState) {
        use crate::{loader::PROGRAM_DATA_HEAD, native::TOKEN_PROGRAM};
        let vault = config.vault().unwrap().unwrap();
        let roles = config.roles().unwrap();
        let state = vault::VaultState {
            abi: vault::ABI,
            bump: 0,
            kind: vault::CUSTOM,
            paused: true,
            version: 7,
            owner: roles.owner.to_bytes(),
            agent: roles.agent.to_bytes(),
            server: roles.server.to_bytes(),
            mint: roles.mint.to_bytes(),
            instance_id: config.policy_instance,
            created_slot: 60,
            source_hash: config.source_hash,
            check_program: vault.check_program().to_bytes(),
            nonce: 0,
            figures: vault::Figures::default(),
            rules: vec![],
            params: vec![],
        };
        let mut data = vec![0; PROGRAM_DATA_HEAD];
        data[0] = 3;
        data.extend_from_slice(b"check program fixture");
        let data_address = loader::program_data(&vault.check_program());
        let mut program = vec![2, 0, 0, 0];
        program.extend_from_slice(data_address.as_ref());
        let accounts = BTreeMap::from([
            (
                config.wallet.clone(),
                account(vault.program, &borsh::to_vec(&state).unwrap()),
            ),
            (
                vault.token_account().to_string(),
                account(TOKEN_PROGRAM, &token_data(&roles.mint, &vault.state())),
            ),
            (
                vault.check_state().to_string(),
                check_account(&vault, &state, config),
            ),
            (
                vault.check_program().to_string(),
                account(vault::UPGRADEABLE_LOADER, &program),
            ),
            (
                data_address.to_string(),
                account(vault::UPGRADEABLE_LOADER, &data),
            ),
        ]);
        (
            Node {
                accounts,
                vault: config.wallet.clone(),
                ..Node::default()
            },
            state,
        )
    }

    fn check_account(
        vault: &vault::Vault,
        state: &vault::VaultState,
        config: &WalletConfig,
    ) -> Value {
        let values = config.check_values().unwrap();
        let mut data = vec![vault::CHECK_STATE_LAYOUT];
        data.extend_from_slice(vault.state().as_ref());
        data.extend_from_slice(&state.created_slot.to_le_bytes());
        // The version of the vault at the last write of the values.
        data.extend_from_slice(&1_u32.to_le_bytes());
        data.extend_from_slice(&u16::try_from(values.len()).unwrap().to_le_bytes());
        data.extend_from_slice(&values);
        data.extend_from_slice(&[0, 0]);
        account(vault.check_program(), &data)
    }

    #[test]
    fn native_update_refuses_another_server_installation() {
        use crate::native::TOKEN_PROGRAM;
        let wallet = config().roles().unwrap();
        let other = crate::native::Wallet {
            server: "EdmxWPmx2WH6WgFfTdu9xfkYf3k1g5wD1zccTVySEEh1"
                .parse()
                .unwrap(),
            ..wallet
        };
        assert_eq!(wallet.token_account(), other.token_account());
        let decision = |delegate: Address| {
            let mut token = token_data(&wallet.mint, &wallet.owner);
            token[72] = 1;
            token[76..108].copy_from_slice(delegate.as_ref());
            let mut multisig = vec![0; 355];
            multisig[..3].copy_from_slice(&[2, 2, 1]);
            multisig[3..35].copy_from_slice(wallet.agent.as_ref());
            multisig[35..67].copy_from_slice(wallet.server.as_ref());
            let node = Node {
                accounts: BTreeMap::from([
                    (
                        wallet.token_account().to_string(),
                        account(TOKEN_PROGRAM, &token),
                    ),
                    (
                        wallet.delegate().to_string(),
                        account(TOKEN_PROGRAM, &multisig),
                    ),
                ]),
                ..Node::default()
            };
            let runtime = Runtime::new(crate::DEVNET, Arc::new(Rpc(Arc::new(node)))).unwrap();
            runtime.check_native_update_installation(&wallet)
        };
        assert!(
            decision(other.delegate())
                .unwrap_err()
                .message
                .contains("reviewed installation")
        );
        assert!(decision(other.paused_delegate()).is_err());
        assert!(decision(wallet.delegate()).is_ok());
        assert!(decision(wallet.paused_delegate()).is_ok());
    }

    #[test]
    fn custom_update_binds_the_signed_step_to_the_reviewed_revision() {
        let config = config();
        let (mut node, mut next) = custom_node(&config);
        let vault = config.vault().unwrap().unwrap();
        next.version = 8;
        node.later.insert(
            config.wallet.clone(),
            account(vault.program, &borsh::to_vec(&next).unwrap()),
        );
        let mut updated = config.clone();
        updated.params = cap(1_000_000);
        let runtime = Runtime::new(crate::DEVNET, Arc::new(Rpc(Arc::new(node)))).unwrap();
        let message = |version| {
            let roles = config.roles().unwrap();
            crate::native::Prepared::owner_step(
                &[
                    vault.update_policy(
                        version,
                        &roles.agent,
                        &roles.server,
                        &updated.stored_policy().unwrap(),
                    ),
                    vault::bind_check_values_update(vault.set_check_values(
                        next.created_slot,
                        version,
                        &updated.check_values().unwrap(),
                    )),
                    solana_instruction::Instruction::new_with_bytes(
                        crate::native::MEMO_PROGRAM,
                        format!("allowit:owner:{}", "01".repeat(32)).as_bytes(),
                        vec![],
                    ),
                ],
                &roles.owner,
                solana_hash::Hash::default(),
            )
            .unwrap()
            .message_bytes()
            .to_vec()
        };
        assert!(
            check_update_message(&runtime, &config, &updated, &message(9), UPDATE_PARAMS, 7)
                .is_err()
        );
        let (node, _) = custom_node(&config);
        let runtime = Runtime::new(crate::DEVNET, Arc::new(Rpc(Arc::new(node)))).unwrap();
        check_update_message(&runtime, &config, &updated, &message(8), UPDATE_PARAMS, 7).unwrap();
    }

    #[test]
    fn check_custom_update_refuses_removal_of_required_param() {
        check_custom_update_refuses_invalid_params(BTreeMap::new(), "installed param keys");
    }

    #[test]
    fn check_custom_update_refuses_param_type_change() {
        check_custom_update_refuses_invalid_params(
            BTreeMap::from([("cap".into(), PolicyValue(AllowitValue::Bool(true)))]),
            "another type",
        );
    }

    fn check_custom_update_refuses_invalid_params(params: Values, reason: &str) {
        let config = config();
        let (node, state) = custom_node(&config);
        let runtime = Runtime::new(crate::DEVNET, Arc::new(Rpc(Arc::new(node)))).unwrap();
        let mut updated = config.clone();
        updated.params = params;
        let vault = config.vault().unwrap().unwrap();
        let roles = config.roles().unwrap();
        let instructions = [
            vault.update_policy(
                8,
                &roles.agent,
                &roles.server,
                &updated.stored_policy().unwrap(),
            ),
            vault.set_check_values(state.created_slot, 8, &updated.check_values().unwrap()),
            solana_instruction::Instruction::new_with_bytes(
                crate::native::MEMO_PROGRAM,
                format!("allowit:owner:{}", "01".repeat(32)).as_bytes(),
                vec![],
            ),
        ];
        let transaction = crate::native::Prepared::owner_step(
            &instructions,
            &roles.owner,
            solana_hash::Hash::default(),
        )
        .unwrap();
        let refused = crate::vault_client::check_custom_update(
            &runtime,
            &config,
            &updated,
            transaction.message_bytes(),
        )
        .unwrap_err();
        assert!(refused.message.contains(reason), "{}", refused.message);
    }

    #[test]
    fn verify_rejects_mixed_revision_and_check_values() {
        let ledger = config();
        let (mut node, mut state) = custom_node(&ledger);
        let vault = ledger.vault().unwrap().unwrap();
        let mut reviewed = ledger.clone();
        reviewed.params = cap(1_000_000);
        state.version = 8;
        node.later.insert(
            ledger.wallet.clone(),
            account(vault.program, &borsh::to_vec(&state).unwrap()),
        );
        node.later.insert(
            vault.check_state().to_string(),
            check_account(&vault, &state, &reviewed),
        );
        let runtime = Runtime::new(crate::DEVNET, Arc::new(Rpc(Arc::new(node)))).unwrap();
        let result = verify_on(&runtime, &reviewed, &json!({"ledgerRevision": 7})).unwrap();
        assert!(!result.matches);
        assert_eq!(result.state.revision, 7);
        assert_eq!(result.state.observed_height, 70);
        assert_eq!(result.state.params, ledger.params);
    }

    #[test]
    fn verify_rejects_mixed_check_program_and_vault_state() {
        let reviewed = config();
        let (stable, _) = custom_node(&reviewed);
        let runtime = Runtime::new(crate::DEVNET, Arc::new(Rpc(Arc::new(stable)))).unwrap();
        let verified = verify_on(&runtime, &reviewed, &json!({"ledgerRevision": 7})).unwrap();
        assert!(verified.matches);
        assert_eq!(verified.state.observed_height, 70);

        let (mut node, mut state) = custom_node(&reviewed);
        let vault = reviewed.vault().unwrap().unwrap();
        let code_address = loader::program_data(&vault.check_program()).to_string();
        let immutable = node.accounts[&code_address].clone();
        let mut mutable = STANDARD
            .decode(immutable["data"][0].as_str().unwrap())
            .unwrap();
        mutable[12] = 1;
        node.accounts.insert(
            code_address.clone(),
            account(vault::UPGRADEABLE_LOADER, &mutable),
        );
        node.later.insert(code_address, immutable);
        state.version = 8;
        node.later.insert(
            reviewed.wallet.clone(),
            account(vault.program, &borsh::to_vec(&state).unwrap()),
        );
        let mut updated = reviewed.clone();
        updated.params = cap(1_000_000);
        node.later.insert(
            vault.check_state().to_string(),
            check_account(&vault, &state, &updated),
        );
        let runtime = Runtime::new(crate::DEVNET, Arc::new(Rpc(Arc::new(node)))).unwrap();
        assert!(
            !verify_on(&runtime, &reviewed, &json!({"ledgerRevision": 7}))
                .unwrap()
                .matches
        );
    }

    #[test]
    fn revise_counts_the_submitted_prompt() {
        let draft = json!({"id": "draft", "revision": 1});
        assert_eq!(revise_payload(&draft, " cap?").unwrap()["prompt"], " cap?");
        assert!(revise_payload(&draft, &format!(" {}", "界".repeat(3000))).is_err());
    }

    fn policy(tier: &str, code: &str, params: &Values) -> Value {
        let hash = hex32::encode(&crate::config::source_hash(code));
        json!({
            "id": "policy-1", "status": "active", "network": crate::DEVNET, "code": code,
            "sourceHash": hash, "runtime": {"instanceBinding": {
                "route": "vault", "tier": tier, "wallet": "wallet-1",
                "portable": {"sourceHash": hash, "params": params}
            }}
        })
    }

    /// A signed Native profile whose consent approved a draft of the portable tier `tier`: its
    /// module digest is the server's digest of that draft.
    fn native_profile(tier: &str) -> Value {
        use crate::runtime::{Bundle, Consent, consent_message, consent_payload};
        use allowit_core::vendor::runtime::Signer as _;
        let mut config = crate::config::tests::sample();
        config.params = cap(5_000_000);
        let (language, rules) = ("allowit-portable-v1", vec!["payment_limit".to_string()]);
        let params = json!(config.params);
        let params_hash = digest(&params).unwrap();
        // The server's module digest of a portable draft: the canonical JSON of its language,
        // tier, rules, source hash and params hash.
        let module = serde_json_canonicalizer::to_vec(&json!({"language": language, "tier": tier,
            "rules": rules, "sourceHash": hex32::encode(&config.source_hash),
            "paramsHash": params_hash}))
        .unwrap();
        config.module_digest = Sha256::digest(module).into();
        let payload = consent_payload(
            &config,
            "policy-1",
            1,
            "",
            language,
            &rules,
            &params,
            &params_hash,
        );
        let message = consent_message(&payload).unwrap();
        let signature = crate::packets::tests::key(1)
            .sign_bytes(message.as_bytes())
            .unwrap();
        serde_json::to_value(Bundle {
            version: 1,
            policy_id: "policy-1".into(),
            config,
            consent: Consent {
                payload,
                signature: bs58::encode(signature).into_string(),
            },
        })
        .unwrap()
    }

    #[test]
    fn a_native_profile_is_the_policy_of_the_portable_tier_that_its_module_names() {
        use allowit_core::vendor::runtime::Signer as _;
        let roles = |seed: u8| crate::packets::tests::key(seed).identity().to_owned();
        for tier in ["standard", "custom"] {
            let policy = native_policy(&native_profile(tier)).unwrap();
            assert_eq!(
                policy["runtime"]["instanceBinding"]["portable"]["tier"],
                tier
            );
            // The rebuilt policy is the approval that the owner signed.
            let approval = crate::activation::approval(
                crate::DEVNET,
                &policy,
                &roles(1),
                &roles(2),
                &roles(3),
            )
            .unwrap();
            assert_eq!(
                hex32::encode(&approval.config.module_digest),
                policy["runtime"]["instanceBinding"]["moduleDigest"]
            );
        }
        // A module of a draft without a portable tier of this rail is no draft of it.
        for tier in ["native", "common"] {
            assert!(native_policy(&native_profile(tier)).is_err(), "{tier}");
        }
    }

    #[test]
    fn simple_update_preserves_current_unedited_values() {
        let code = "pub fn execute(ctx: &AllowitContext) -> allowit::Result { Ok(()) }";
        let params = |daily| {
            BTreeMap::from([
                (
                    "daily_spending_limit".into(),
                    PolicyValue(AllowitValue::Int(daily)),
                ),
                ("payment_limit".into(), PolicyValue(AllowitValue::Int(3))),
            ])
        };
        let document = WalletConfig {
            network: crate::DEVNET.into(),
            wallet: "wallet-1".into(),
            owner: String::new(),
            agent: String::new(),
            server: String::new(),
            mint: crate::USDC_DEVNET.into(),
            asset_symbol: "USDC".into(),
            decimals: 6,
            route: Route::Vault,
            tier: Some(Tier::Simple),
            rules: vec![],
            policy_instance: [0; 32],
            policy_source: code.into(),
            source_hash: crate::config::source_hash(code),
            module_digest: vault::DEVNET_PROGRAM_SHA256,
            params: params(10),
            max_fee_lamports: 5_000,
        };
        let listed = |daily| json!({"policies": [policy("simple", code, &params(daily))]});
        check_saved_params(&listed(10), "policy-1", &document).unwrap();
        assert!(check_saved_params(&listed(4), "policy-1", &document).is_err());
    }

    #[test]
    fn standard_update_preserves_current_server_only_values() {
        let mut document = config();
        document.tier = Some(Tier::Standard);
        document.wallet = "wallet-1".into();
        document.rules = vec!["payment_limit".into()];
        let params = |threshold, limit| {
            Values::from([
                (
                    "server_threshold".into(),
                    PolicyValue(AllowitValue::Int(threshold)),
                ),
                (
                    "payment_limit".into(),
                    PolicyValue(AllowitValue::Int(limit)),
                ),
            ])
        };
        document.params = params(10, 3);
        let listed = |threshold, limit| json!({"policies": [policy("common", &document.policy_source, &params(threshold, limit))]});
        check_saved_params(&listed(10, 3), "policy-1", &document).unwrap();
        assert!(check_saved_params(&listed(4, 3), "policy-1", &document).is_err());
        let mut updated = document.clone();
        updated.params = params(10, 5);
        check_saved_params(&listed(10, 5), "policy-1", &updated).unwrap();
        assert!(check_saved_params(&listed(4, 5), "policy-1", &updated).is_err());
    }

    #[test]
    fn an_update_outcome_keeps_the_policy_that_its_document_selected() {
        let deployed = json!({"installed": true, "configuration": {"policySource": "code"},
            "selection": {"policy": {"id": "policy-1", "code": "code"}}});
        let selection = outcome_selection(&deployed, None).unwrap();
        assert_eq!(
            selection["policy"]["code"],
            deployed["configuration"]["policySource"]
        );
        assert_eq!(outcome_selection(&json!({"configuration": {}}), None), None);
        let native = json!({"id": "policy-1", "code": "new code"});
        assert_eq!(
            outcome_selection(&deployed, Some(&native)).unwrap(),
            json!({"policy": native})
        );
    }

    #[test]
    fn vault_update_revision_fields_agree_with_confirmed_transaction() {
        let record = UpdateRecord {
            revision: Some(7),
            ..Default::default()
        };
        let done = record
            .with_ledger_revision(json!({"revision": 9, "status": "confirmed"}))
            .unwrap();
        assert_eq!(done["revision"], 8);
        assert_eq!(done["ledgerRevision"], 8);
    }

    #[test]
    fn native_update_refuses_confirmation_for_another_approval() {
        let message = "Approve the cap of 1 USDC";
        let hash = |text: &str| hex32::encode(&Sha256::digest(text.as_bytes()).into());
        let pending = Pending {
            body: json!({"policyId": "policy-1", "payload": message, "sourceApproval": []}),
            action: UPDATE_PARAMS.into(),
            hash: None,
            signature: None,
        };
        let mut reply = json!({"policyId": "policy-1", "action": UPDATE_PARAMS, "status": "confirmed",
            "revision": 8, "update": {"revision": 8, "approval": hash("Approve the cap of 5 USDC")}});
        assert!(
            pending
                .check_confirmation("policy-1", &reply, Some(8))
                .is_err()
        );
        reply["update"]["approval"] = json!(hash(message));
        assert_eq!(
            pending
                .check_confirmation("policy-1", &reply, Some(8))
                .unwrap(),
            Some(hash(message))
        );
    }

    #[test]
    fn native_update_refuses_conflicting_receipt_revision() {
        let pending = Pending {
            body: json!({"policyId": "policy-1", "payload": "Approve the cap of 1 USDC", "sourceApproval": []}),
            action: UPDATE_PARAMS.into(),
            hash: None,
            signature: None,
        };
        let mut reply = json!({"policyId": "policy-1", "action": UPDATE_PARAMS, "status": "confirmed",
            "revision": 9, "update": {"approval": pending.approval_hash(), "revision": 8}});
        assert!(
            pending
                .check_confirmation("policy-1", &reply, Some(8))
                .is_err()
        );
        reply["update"]["revision"] = 9.into();
        assert!(
            pending
                .check_confirmation("policy-1", &reply, Some(8))
                .is_err()
        );
        reply["revision"] = 8.into();
        reply["update"]["revision"] = 8.into();
        assert_eq!(
            pending
                .check_confirmation("policy-1", &reply, Some(8))
                .unwrap(),
            pending.approval_hash()
        );
    }

    #[test]
    fn vault_update_reprepares_a_proved_expired_stage() {
        let mut record = UpdateRecord {
            identity: "same request".into(),
            revision: Some(7),
            pending: Some(Pending {
                body: json!({"policyId": "policy-1", "payload": "signed stage"}),
                action: STAGE_PARAMS.into(),
                hash: Some("stage hash".into()),
                signature: Some("stage signature".into()),
            }),
            transactions: vec![json!({"transactionHash": "earlier confirmed stage"})],
            ..Default::default()
        };
        let changes = Values::from([("payment_limit".into(), PolicyValue(AllowitValue::Int(4)))]);
        assert!(!record.clear_expired(&Error::coded("owner_transaction_pending", "still pending")));
        assert!(record.prepare_body("policy-1", &changes).is_none());
        assert!(record.clear_expired(&Error::coded(
            OWNER_TRANSACTION_EXPIRED,
            "expired and never applied",
        )));
        let record: UpdateRecord =
            serde_json::from_value(serde_json::to_value(&record).unwrap()).unwrap();
        assert!(record.pending.is_none());
        assert_eq!(record.identity, "same request");
        assert_eq!(record.transactions.len(), 1);
        let next = record.prepare_body("policy-1", &changes).unwrap();
        assert_eq!(next["expectedRevision"], 7);
        assert_eq!(next["params"], json!(changes));
    }

    #[test]
    fn paired_export_reports_only_rules_in_shared_plan() {
        let code = r#"use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    let op = allowit::operations(ctx, &ctx.params[allowit::OPERATIONS].ok())?;
    match op {
        "transfer" => { allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT].ok())?; }
        "swap" => { allowit::call_limit(ctx, &ctx.params[allowit::CALL_LIMIT].ok())?; }
        _ => return Err(AllowitError::OperationNotAllowed),
    }
    Ok(())
}"#;
        let draft = serde_json::to_vec(&policy("custom", code, &Values::new())).unwrap();
        let export = paired_export(crate::DEVNET, &draft).unwrap();
        assert!(export.host.rules.iter().any(|name| name == "call_limit"));
        assert_eq!(export.native.rules, ["operations", "payment_limit"]);
        let native_source = export.native.source.unwrap();
        assert!(!native_source.contains("swap"));
        assert!(!native_source.to_ascii_lowercase().contains("call_limit"));
        assert_eq!(
            crate::custom_plan::plan(&native_source).unwrap().unwrap(),
            crate::custom_plan::plan(code).unwrap().unwrap()
        );
    }

    #[test]
    fn paired_export_preserves_shared_plan_assertions() {
        let params = cap(1_000_000);
        let draft = serde_json::to_vec(&policy("custom", CAP_POLICY, &params)).unwrap();
        let export = paired_export(crate::DEVNET, &draft).unwrap();
        let source = export.native.source.unwrap();
        let plan = crate::custom_plan::plan(&source).unwrap().unwrap();
        assert_eq!(plan, crate::custom_plan::plan(CAP_POLICY).unwrap().unwrap());
        assert_eq!(export.native.params, params);
    }

    #[test]
    fn revise_counts_characters_in_multibyte_prompts() {
        let draft = json!({"id": "policy-1", "revision": 1});
        let prompt = "界".repeat(1001);
        assert_eq!(revise_payload(&draft, &prompt).unwrap()["prompt"], prompt);
        assert!(revise_payload(&draft, &"界".repeat(3000)).is_ok());
        assert!(revise_payload(&draft, &"界".repeat(3001)).is_err());
        assert!(revise_payload(&draft, "界界界界").is_err());
    }
}
