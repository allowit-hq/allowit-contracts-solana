//! The owner's client of a vault (Simple, Standard, Custom): the draft of a new vault and its
//! deployment. The deployment of a Custom vault is two or more transactions of the owner. The
//! first deploys the check program and creates the vault ([`check_custom_creation`]). The
//! next writes the owner's values to the wallet's check state; values that do not fit one
//! transaction are staged in parts and committed ([`check_custom_values`] checks each). The
//! client reads the ledger of the owner's own endpoint for all of them.
//! The installed params workflow holds each prepared update to the reviewed ledger revision.
//!
//! A vault does not exist before its policy: the server drafts it from the network's template
//! of the vault program, and the deployment creates it. The owner's client trusts the draft it
//! accepted and its own configured server key, not the server's reply. It builds the vault
//! installation from the draft itself, builds the creation that the server must prepare, and
//! signs only a message that is that creation byte for byte, with the server's own tag memo and
//! blockhash. A reply that fails a check is never signed.
use crate::client::Records;
use crate::config::{self, WalletConfig, hex32};
use crate::native::{MEMO_PROGRAM, Prepared};
use crate::networks;
use crate::packets::message_hash;
use crate::vault::ValueSizes;
use allowit_core::{
    policy::PolicyValue,
    transport::http::Method,
    vendor::{
        error::{Error, Result},
        input::asset::{Asset, decimal_units},
        kinds::WalletKind,
        owner::{Context, Deploy},
        owner_session,
        profiles::Description,
        runtime::{ParamsUpdate, PolicyInstallation, Tier},
        wallet::Signer,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use solana_instruction::Instruction;
use std::collections::BTreeMap;

/// The kind of a wallet that a program holds, as the server's discovery names it.
pub const CONTRACT_WALLET: &str = "contract-wallet";
/// The engine's label of a vault creation.
pub const CREATE_WALLET: &str = "create_wallet";

/// The tier of a vault kind.
pub fn tier_of(kind: WalletKind) -> Result<Tier> {
    match kind {
        WalletKind::Simple => Ok(Tier::Simple),
        WalletKind::Standard => Ok(Tier::Standard),
        WalletKind::Custom => Ok(Tier::Custom),
        WalletKind::Native => Err(Error::usage("A Native wallet has no vault")),
    }
}

/// The server's template of the vault program on a network: what every new vault there holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    pub mint: String,
    pub symbol: String,
    pub max_fee_lamports: u64,
}

/// The one template of `network` that offers `profile`, checked against what the rail lists:
/// a listed token of 6 decimals and a fee bound within the rail's range.
pub fn template(reply: &Value, network: &str, profile: &str) -> Result<Template> {
    let matching: Vec<&Value> = reply["templates"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|t| {
            t["network"] == network
                && t["profiles"]
                    .as_array()
                    .is_some_and(|profiles| profiles.iter().any(|p| p == profile))
        })
        .collect();
    let [found] = matching[..] else {
        return Err(Error::config(
            "The server configures no single new-vault template for this network",
        ));
    };
    let mint = found["assetIssuer"]
        .as_str()
        .or_else(|| found["asset"].as_str())
        .unwrap_or_default();
    let listed = networks::tokens(networks::network(network)?.id)
        .iter()
        .find(|token| token.issuer == Some(mint));
    let max_fee = found["maxFeeUnits"].as_u64().unwrap_or(0);
    match listed {
        Some(token)
            if token.decimals == crate::vault::DECIMALS
                && found["assetSymbol"] == token.code
                && found["asset"] == mint
                && (config::MIN_FEE_LAMPORTS..=config::MAX_EXECUTION_FEE_LAMPORTS)
                    .contains(&max_fee) =>
        {
            Ok(Template {
                mint: mint.into(),
                symbol: token.code.into(),
                max_fee_lamports: max_fee,
            })
        }
        _ => Err(Error::config(
            "The server's new-vault template names an asset or a fee bound that the rail does not serve",
        )),
    }
}

/// A generated vault draft is the one asked for: the first revision, on its network, with a
/// source whose hash is its own, bound to a new policy wallet of the kind's tier with the
/// template's token and fee bound and a policy instance of its own. Returns the values that the
/// owner must still supply.
pub fn check_draft(
    policy: &Value,
    network: &str,
    template: &Template,
    kind: WalletKind,
) -> Result<Vec<String>> {
    let changed = |what: &str| {
        Error::uncertain(format!(
            "The generated policy {what}; inspect the owner workspace before retrying"
        ))
    };
    let binding = &policy["runtime"]["instanceBinding"];
    if policy["revision"] != 1 {
        return Err(changed("is another revision than the first"));
    }
    if policy["network"] != network {
        return Err(changed("belongs to another network"));
    }
    let source = policy["code"].as_str().unwrap_or("");
    let hash = hex32::encode(&config::source_hash(source));
    if source.is_empty()
        || policy["sourceHash"] != hash.as_str()
        || binding["portable"]["sourceHash"] != hash.as_str()
    {
        return Err(changed("names another source hash than its source has"));
    }
    let tier = config::tier_encoding(Some(tier_of(kind)?))?;
    let mint = binding["assetIssuer"]
        .as_str()
        .or_else(|| binding["asset"].as_str());
    if binding["route"] != config::VAULT_ROUTE
        || binding["template"] != true
        || binding["tier"] != tier
        || mint != Some(template.mint.as_str())
        || binding["assetSymbol"] != template.symbol.as_str()
        || binding["maxFeeUnits"] != template.max_fee_lamports
    {
        return Err(changed(
            "changed the new vault's tier, token or fee bound from the template",
        ));
    }
    if binding["policyInstance"]
        .as_str()
        .and_then(hex32::decode)
        .is_none_or(|instance| instance == [0; 32])
    {
        return Err(changed("names no policy instance of its own"));
    }
    if policy[allowit_core::vendor::generation::GeneratedDraft::WALLET_KIND_KEY]
        .as_str()
        .and_then(WalletKind::parse)
        .is_some_and(|bound| bound != kind)
    {
        return Err(changed("binds another wallet kind than the selected one"));
    }
    serde_json::from_value(binding["portable"]["unresolved"].clone())
        .map_err(|_| changed("does not list its open values"))
}

/// The vault installation that `draft` deploys for `owner`, `agent` and `server`: the same
/// derivation as the server's ([`config::vault_installation`]), from the draft alone. The code
/// of a Custom vault is the check program that the owner built from the draft's source: `code`
/// is that program, and the installation names its hash. Another kind names the network's
/// vault program and takes no code here.
pub fn installation(
    draft: &Value,
    owner: &str,
    agent: &str,
    server: &str,
    code: &[u8],
) -> Result<WalletConfig> {
    let invalid = |what: &str| Error::usage(format!("The draft is not a vault draft: {what}"));
    let binding = &draft["runtime"]["instanceBinding"];
    if binding["route"] != config::VAULT_ROUTE || binding["template"] != true {
        return Err(invalid("it binds no new policy wallet"));
    }
    let unresolved: Vec<String> = serde_json::from_value(binding["portable"]["unresolved"].clone())
        .map_err(|_| invalid("its open values"))?;
    if !unresolved.is_empty() {
        return Err(Error::usage(format!(
            "Supply {} before deploying this vault",
            unresolved.join(", ")
        )));
    }
    let tier: Tier =
        serde_json::from_value(binding["tier"].clone()).map_err(|_| invalid("its tier"))?;
    let policy_instance = binding["policyInstance"]
        .as_str()
        .and_then(hex32::decode)
        .ok_or_else(|| invalid("its policy instance"))?;
    let params: BTreeMap<String, PolicyValue> =
        serde_json::from_value(binding["portable"]["params"].clone())
            .map_err(|_| invalid("its params"))?;
    let mint = binding["assetIssuer"]
        .as_str()
        .or_else(|| binding["asset"].as_str())
        .ok_or_else(|| invalid("its token"))?;
    let symbol = binding["assetSymbol"]
        .as_str()
        .ok_or_else(|| invalid("its token"))?;
    let module_digest = match tier {
        Tier::Custom if code.is_empty() => {
            return Err(Error::usage(
                "A Custom wallet is deployed with the check program that was built from its policy source: build the policy first",
            ));
        }
        Tier::Custom => hex32::encode(&crate::custom_build::wallet_code_hash(
            draft["network"].as_str().unwrap_or_default(),
            code,
        )?),
        _ => String::new(),
    };
    let config = config::vault_installation(&PolicyInstallation {
        description: Description {
            network: draft["network"].as_str().unwrap_or_default().into(),
            wallet: String::new(),
            agent: agent.into(),
            policy_id: draft["id"].as_str().unwrap_or_default().into(),
            owner: owner.into(),
            server: server.into(),
            asset: mint.into(),
            asset_symbol: symbol.into(),
            source: draft["code"].as_str().unwrap_or_default().into(),
            source_hash: String::new(),
            module_digest,
            params,
        },
        policy_instance,
        tier,
        asset: Asset::Token {
            code: symbol.into(),
            issuer: Some(mint.into()),
        },
        max_fee_units: binding["maxFeeUnits"]
            .as_u64()
            .ok_or_else(|| invalid("its fee bound"))?,
    })?;
    if config.network != draft["network"] {
        return Err(invalid("its network"));
    }
    Ok(config)
}

/// `message` is the creation of `config`'s vault with a first deposit of `units`, exactly as
/// this rail builds it: the owner pays and signs alone, and only the server's tag memo and the
/// blockhash are the server's.
pub fn check_creation(config: &WalletConfig, units: u64, message: &[u8]) -> Result<()> {
    creation_is(config, units, message, Vec::new())
}

/// `message` is the creation of `config`'s Custom vault with a first deposit of `units`, with
/// the deployment of its check program before it, exactly as this rail builds it from the
/// ledger of the owner's own endpoint (`runtime`): the program account at the address of the
/// owner and the policy instance, the deployment from the buffer that the owner holds with the
/// code of the installation, no upgrade authority, and the buffer's deposit back to the
/// server. The owner's client reads the buffer itself, so the server chooses neither the code
/// nor an amount. Where the ledger already holds the program as the installation names it, the
/// creation deploys nothing.
///
/// The runtime must be of the installation's network, and its endpoint is asked for its network
/// before the read. The buffer's address is the same on every network: a buffer with the same
/// code and more lamports on another network would make the owner return those lamports here.
pub fn check_custom_creation(
    runtime: &crate::runtime::Runtime,
    config: &WalletConfig,
    units: u64,
    message: &[u8],
) -> Result<()> {
    custom_on(runtime, config)?;
    runtime.check_state_served(config)?;
    creation_is(
        config,
        units,
        message,
        runtime.check_program_deployment(config)?,
    )
}

/// The guards of a check that reads the ledger of the owner's own endpoint (`runtime`) for the
/// Custom installation `config`: the runtime is of the installation's network, and its endpoint
/// is asked for its network before any read.
fn custom_on(runtime: &crate::runtime::Runtime, config: &WalletConfig) -> Result<()> {
    if config.kind() != WalletKind::Custom {
        return Err(Error::usage("Only a Custom wallet has a check program"));
    }
    if config.network != runtime.network {
        return Err(Error::config(
            "The installation belongs to another network than this runtime",
        ));
    }
    runtime.endpoint_network()
}

/// `message` is the transaction of the creation of `config`'s Custom vault that writes its
/// values and is due now, exactly as this rail builds it from the ledger of the owner's own
/// endpoint (`runtime`). For values of one transaction: the deposit of the wallet's check
/// state for the size of the installation's values, where the account holds less, and the
/// write of exactly those values through the check program that the installation names. For
/// larger values: the part of exactly those values after what the wallet's staging account
/// holds of them, with the staging account's deposit before the first part; or, once the
/// staging account holds them whole, the deposit of the check state and the commit. The
/// owner's client takes the values from its own installation and reads the check state, the
/// staging account and the program itself, so the server chooses neither the values nor an
/// amount: a deposit stays in its account. A wallet whose values the ledger already holds takes no
/// such transaction.
pub fn check_custom_values(
    runtime: &crate::runtime::Runtime,
    config: &WalletConfig,
    message: &[u8],
) -> Result<()> {
    custom_on(runtime, config)?;
    runtime.check_program_ready(config)?;
    let vault = config.vault()?.expect("a vault document");
    values_message_is(config, config, message, "wallet creation", |sizes| {
        runtime
            .creation_values_due(config, &vault, sizes)?
            .ok_or_else(|| {
                Error::usage(
                    "The ledger holds the values of this wallet already: its creation is complete. Nothing was signed.",
                )
            })
    })
    .map(drop)
}

/// `message` is the step `what` that writes the values of `updated`, exactly as `build` makes
/// it: at the sizes of this rail, or, where the values are long enough to be split otherwise by
/// a server of an earlier release, at the sizes of that release and without a price, as that
/// server prepares it. The instructions that `message` was found to be.
pub(crate) fn values_message_is(
    config: &WalletConfig,
    updated: &WalletConfig,
    message: &[u8],
    what: &str,
    build: impl Fn(ValueSizes) -> Result<Vec<Instruction>>,
) -> Result<Vec<Instruction>> {
    let current = build(ValueSizes::CURRENT)?;
    let refused = match message_is(config, message, current.clone(), what) {
        Ok(()) => return Ok(current),
        Err(refused) => refused,
    };
    if config.kind() == WalletKind::Custom
        && updated.check_values()?.len() > ValueSizes::CURRENT.direct
    {
        let earlier = build(ValueSizes::EARLIER)?;
        if owner_message(config, message, &earlier, what)?.1 == message {
            return Ok(earlier);
        }
    }
    Err(refused)
}

/// `message` is the step that is due of the update of `config`'s Custom vault to the values of
/// `updated`, the same installation with other params, exactly as this rail builds it from the
/// ledger of the owner's own endpoint (`runtime`): the deposit of the check state for the new
/// size where it holds less, the vault's move to the version after the one that the ledger
/// holds, and the write of exactly the values of `updated`. For values that do not fit one
/// transaction the step is first the staged part that is due, which moves no version, and at
/// last the move of the version with the commit of the staged values.
pub fn check_custom_update(
    runtime: &crate::runtime::Runtime,
    config: &WalletConfig,
    updated: &WalletConfig,
    message: &[u8],
) -> Result<()> {
    custom_on(runtime, config)?;
    let mut same = updated.clone();
    same.params = config.params.clone();
    if same != *config {
        return Err(Error::usage(
            "The update changes more of the installation than its params. Nothing was signed.",
        ));
    }
    if !config.params.keys().eq(updated.params.keys()) {
        return Err(Error::usage(
            "The update must preserve the installed param keys. Nothing was signed.",
        ));
    }
    ParamsUpdate {
        policy_id: String::new(),
        expected_revision: None,
        changes: updated
            .params
            .iter()
            .filter(|(key, value)| config.params.get(*key) != Some(*value))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    }
    .apply(&config.params)?;
    let held = runtime
        .vault_held(config)?
        .ok_or_else(|| Error::usage("The wallet's vault is closed"))?;
    values_message_is(config, updated, message, "params update", |sizes| {
        runtime.params_update_instructions(config, updated, &held.state, sizes)
    })
    .map(drop)
}

/// `message` is `deployment`, then the creation of `config`'s vault with a first deposit of
/// `units`, then the server's tag memo.
fn creation_is(
    config: &WalletConfig,
    units: u64,
    message: &[u8],
    deployment: Vec<Instruction>,
) -> Result<()> {
    let vault = config
        .vault()?
        .ok_or_else(|| Error::usage("The installation is not a vault. Nothing was signed."))?;
    vault.check_creation_program(&config.network)?;
    let roles = config.roles()?;
    let mut ixs = deployment;
    ixs.push(vault.initialize(
        config.kind(),
        &roles.agent,
        &roles.server,
        &config.stored_policy()?,
    )?);
    if units != 0 {
        ixs.push(vault.deposit(units));
    }
    message_is(config, message, ixs, "wallet creation")
}

/// `message` is the owner's step `what` of exactly the instructions `ixs`, then the server's
/// tag memo, on the message's own blockhash: the owner of `config` pays and signs alone.
pub(crate) fn message_is(
    config: &WalletConfig,
    message: &[u8],
    ixs: Vec<Instruction>,
    what: &str,
) -> Result<()> {
    // A server of an earlier release names no compute-unit price: the same step without it.
    let (priced, unpriced) = owner_message(config, message, &ixs, what)?;
    if priced == message || unpriced == message {
        return Ok(());
    }
    Err(Error::usage(format!(
        "The server's {what} is not the vault of this draft: its instructions differ. Nothing was signed."
    )))
}

/// The owner's step `what` of the instructions `ixs` with the tag memo and the blockhash of
/// `message`: as this rail prepares it, with a compute-unit price of zero, and as an earlier
/// release did, without a price.
fn owner_message(
    config: &WalletConfig,
    message: &[u8],
    ixs: &[Instruction],
    what: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let refused = |why: &str| {
        Error::usage(format!(
            "The server's {what} is not the vault of this draft: {why}. Nothing was signed."
        ))
    };
    let (program, memo) = crate::x402::last_instruction(message)
        .map_err(|_| refused("it is not a legacy message"))?;
    let tag = std::str::from_utf8(&memo)
        .ok()
        .and_then(|text| text.strip_prefix("allowit:owner:"))
        .filter(|hex| hex32::decode(hex).is_some());
    if program != MEMO_PROGRAM || tag.is_none() {
        return Err(refused("it ends with no owner tag"));
    }
    let roles = config.roles()?;
    let mut ixs = ixs.to_vec();
    ixs.push(Instruction::new_with_bytes(MEMO_PROGRAM, &memo, vec![]));
    let blockhash = crate::payment::blockhash(message).map_err(|_| refused("its blockhash"))?;
    Ok((
        Prepared::owner_step(&ixs, &roles.owner, blockhash)?
            .message_bytes()
            .to_vec(),
        Prepared::new(&ixs, &roles.owner, blockhash)?
            .message_bytes()
            .to_vec(),
    ))
}

/// What a deployment retains under its request ID for one transaction of the owner: the signed
/// transaction, so that the same request sends the same bytes again and never signs a second
/// one.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Retained {
    version: u8,
    network: String,
    policy_id: String,
    wallet: String,
    /// The SHA-256 of the installation document that the transaction was checked against.
    configuration: String,
    units: u64,
    signed: String,
    transaction_hash: String,
}

fn configuration_hash(config: &WalletConfig) -> Result<String> {
    let bytes =
        serde_json::to_vec(config).map_err(|_| Error::config("Cannot encode the installation"))?;
    Ok(hex32::encode(&message_hash(&bytes)))
}

/// The record of the creation that the request `request_id` signed.
const CREATION_RECORD: &str = "vault-deploy";
/// The records of the transactions of a Custom vault's creation that write the values.
const VALUES_RECORD: &str = "vault-values";
/// The most transactions of the values that one run of a deployment sends: the staged parts of
/// the largest values that a check state holds, and the commit.
const MAX_VALUE_STEPS: usize = 5;

fn record_name(record: &str, request_id: &str) -> Result<String> {
    if request_id.is_empty() || request_id.len() > 128 {
        return Err(Error::usage("A request id has 1 to 128 characters"));
    }
    Ok(format!(
        "{record}-{}",
        hex32::encode(&message_hash(request_id.as_bytes()))
    ))
}

/// What a deployment takes from its host: the server as the signed-in owner reaches it, the
/// owner's records, the owner's key and, for a Custom vault, the ledger of the owner's own
/// endpoint.
pub struct Host<'a> {
    /// A `POST` of the signed-in owner to the path `path` of the server with the body `body`:
    /// the server's reply.
    pub server: &'a dyn Fn(&str, &Value) -> Result<Value>,
    /// The owner's records: each transaction that a request signed, under the request ID.
    pub records: &'a dyn Records,
    /// The owner's key. It signs only a transaction that this client checked.
    pub signer: &'a dyn Signer,
    /// The runtime of the owner's own RPC endpoint. A Custom vault's deployment reads the
    /// buffer, the check program and the check state there; another kind reads nothing.
    pub runtime: Option<&'a crate::runtime::Runtime>,
}

/// The owner's records of a deployment in the caller's store, opened for each read and write.
struct Stored<'a>(&'a dyn Fn() -> Result<allowit_core::client::store::Store>);
impl Records for Stored<'_> {
    fn load(&self, name: &str) -> Result<Option<Value>> {
        (self.0)()?.load(name)
    }
    fn save(&self, name: &str, record: &Value) -> Result<()> {
        (self.0)()?.save(name, record)
    }
}

/// Deploy the vault of the draft `r.draft` for `r.agent`: the owner's creation creates and
/// funds it, and the server installs it once the ledger holds it. The creation of a Simple or
/// Standard vault is one transaction of the owner. The creation of a Custom vault is two: see
/// [`deploy_with`].
pub fn deploy(cx: &Context<'_>, r: Deploy<'_>) -> Result<Value> {
    let network = crate::owner_client::network(cx)?;
    // The owner signs in with the first request of the deployment: every refusal that needs no
    // server comes before it.
    let session = std::cell::OnceCell::new();
    let server = |path: &str, body: &Value| -> Result<Value> {
        let session = match session.get() {
            Some(session) => session,
            None => {
                let _ = session.set(crate::owner_client::sign_in(cx)?);
                session.get().expect("the session was set")
            }
        };
        session.owner_request(Method::Post, path, Some(body), (cx.clock)()?, true)
    };
    // Only a Custom vault's deployment reads the ledger: another kind needs no RPC endpoint.
    let custom = serde_json::from_slice::<Value>(r.draft)
        .is_ok_and(|draft| draft["runtime"]["instanceBinding"]["tier"] == "custom");
    let runtime = if custom {
        Some(crate::runtime::Runtime::new(
            network,
            std::sync::Arc::new(crate::rpc::Rpc(crate::owner_client::transport(
                network, cx.rpc_url,
            )?)),
        )?)
    } else {
        None
    };
    deploy_with(
        &Host {
            server: &server,
            records: &Stored(cx.store),
            signer: cx.signer,
            runtime: runtime.as_ref(),
        },
        network,
        cx.authority.public_key(),
        r,
    )
}

/// [`deploy`] through `host`, on `network`, for the independently configured server key
/// `authority`.
///
/// The creation of a Custom vault is two or more transactions of the owner, because a program
/// is not called in the slot of its deployment. The first deploys the check program from the buffer
/// that the server wrote and handed over, removes its upgrade authority and creates the vault
/// with its first deposit. The second writes the owner's values to the wallet's check state;
/// the wallet pays nothing before it. Values that do not fit one transaction take more: the
/// owner stages them in parts, and the last transaction commits them. The client asks the
/// server to prepare the deployment once for each transaction, and tells them apart by the
/// ledger of the owner's own endpoint, not by the server's word: while that ledger holds no
/// vault the step must be the first transaction, and while it holds the vault without its
/// values the step must be the write of the values that is due there. Each is checked byte
/// for byte against what this rail builds from that ledger and the installation, and is
/// retained under the request ID before it is sent. A deployment that stopped goes on with
/// the same request ID, or with a new one. A new request ID signs a transaction that an earlier
/// request signed and that is not final yet a second time: where both land, the owner pays that
/// transaction's deposit twice, and the account keeps it. A retained transaction whose
/// blockhash lapsed can no longer land: the deployment then goes on with a new request ID. A
/// record names the instructions that were due, a deposit's amount among them: where the
/// ledger asks for another deposit on a later run, the same request ID signs that transaction
/// anew.
pub fn deploy_with(
    host: &Host<'_>,
    network: &str,
    authority: &str,
    r: Deploy<'_>,
) -> Result<Value> {
    if r.server != authority {
        return Err(Error::usage(
            "The deployment's server differs from the independently configured authority",
        ));
    }
    if r.fee_asset_amount
        .is_some_and(|amount| !amount.trim().is_empty())
    {
        return Err(Error::usage(
            "A vault repays no network fee: the server pays its payments' fees. Fund it with the amount alone",
        ));
    }
    crate::owner::check_fee_limit(r.fee_limit)?;
    let draft: Value = serde_json::from_slice(r.draft)
        .map_err(|_| Error::usage("The draft is not a policy document"))?;
    let config = installation(
        &draft,
        host.signer.address(),
        r.agent,
        r.server,
        r.executable,
    )?;
    if config.network != network {
        return Err(Error::usage(
            "The draft belongs to another network than this request",
        ));
    }
    // The code of a Custom vault is the reviewed code itself: the installation names its hash.
    if config.kind() != WalletKind::Custom
        && !r.executable.is_empty()
        && <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(r.executable))
            != config.module_digest
    {
        return Err(Error::usage(
            "The reviewed code is not the vault program of this network",
        ));
    }
    let units = match r.amount {
        None => 0,
        Some(text) => u64::try_from(decimal_units(text, config.decimals)?)
            .map_err(|_| Error::usage("The funding is out of range"))?,
    };
    let deployment = Deployment {
        host,
        network,
        config: &config,
        policy_id: draft["id"].as_str().unwrap_or_default(),
        draft: &draft,
        agent: r.agent,
        amount: r.amount,
        units,
    };
    let creation = record_name(CREATION_RECORD, r.request_id)?;
    if config.kind() == WalletKind::Custom {
        return deployment.custom(&creation, r.request_id);
    }
    // A creation that this request signed is sent again as it is: never a second one.
    let signed = match deployment.retained(&creation)? {
        Some((signed, message)) => {
            check_creation(&config, units, &message)?;
            signed
        }
        None => match deployment.prepare()? {
            // The ledger holds the vault already: the server says that it installed it.
            Step::Installed(reply) => return installed(reply, &config, &draft),
            Step::Sign(message) => {
                check_creation(&config, units, &message)?;
                deployment.sign(&creation, &message)?
            }
        },
    };
    installed(deployment.submit(&signed)?, &config, &draft)
}

/// What the server answers to the preparation of a deployment.
enum Step {
    /// No step is left: the server says that it installed the wallet.
    Installed(Value),
    /// The message of the transaction that the owner signs next.
    Sign(Vec<u8>),
}

/// One deployment: the installation that the client derived from the draft, and its request.
struct Deployment<'a> {
    host: &'a Host<'a>,
    network: &'a str,
    config: &'a WalletConfig,
    policy_id: &'a str,
    /// The reviewed policy document: the outcome names it under `selection`.
    draft: &'a Value,
    agent: &'a str,
    amount: Option<&'a str>,
    units: u64,
}

impl Deployment<'_> {
    /// The transaction that this request signed and retained under `name`: its signed form and
    /// its message. The same request sends the same transaction again: the same draft, roles,
    /// params, code and funding.
    fn retained(&self, name: &str) -> Result<Option<(String, Vec<u8>)>> {
        let Some(record) = self.host.records.load(name)? else {
            return Ok(None);
        };
        let retained: Retained = serde_json::from_value(record)
            .map_err(|_| Error::config("The retained deployment is not a record of this rail"))?;
        if retained.network != self.network
            || retained.policy_id != self.policy_id
            || retained.wallet != self.config.wallet
            || retained.configuration != configuration_hash(self.config)?
            || retained.units != self.units
        {
            return Err(Error::usage(
                "This request ID deployed another draft, roles or funding; use a new request ID",
            ));
        }
        let wire = STANDARD
            .decode(&retained.signed)
            .map_err(|_| Error::config("The retained creation is not base64"))?;
        let message = wire
            .get(65..)
            .filter(|_| wire.first() == Some(&1))
            .ok_or_else(|| Error::config("The retained creation is not a signed transaction"))?
            .to_vec();
        Ok(Some((retained.signed, message)))
    }

    /// Ask the server to prepare the deployment: the next step of this vault's creation, on
    /// this network, as the step's own hash names it, or the server's word that it installed
    /// the wallet.
    fn prepare(&self) -> Result<Step> {
        let mut body = json!({"policyId": self.policy_id, "agent": self.agent});
        if let Some(amount) = self.amount {
            body["amount"] = json!(amount);
        }
        let reply = (self.host.server)("/api/native/deploy/prepare", &body)?;
        if reply.get("step").is_none() {
            return Ok(Step::Installed(reply));
        }
        let step = &reply["step"];
        if reply["wallet"] != self.config.wallet.as_str()
            || step["action"] != CREATE_WALLET
            || step["network"] != self.network
        {
            return Err(Error::usage(
                "The server prepared another step than this vault's creation. Nothing was signed.",
            ));
        }
        let message = STANDARD
            .decode(step["payload"].as_str().unwrap_or_default())
            .map_err(|_| Error::usage("The server's creation is not base64"))?;
        if step["transactionHash"] != hex32::encode(&message_hash(&message)).as_str() {
            return Err(Error::usage(
                "The server's creation is not the step that its hash names",
            ));
        }
        Ok(Step::Sign(message))
    }

    /// Sign the checked `message` as the owner and retain the signed transaction under `name`
    /// before anything is sent.
    fn sign(&self, name: &str, message: &[u8]) -> Result<String> {
        let signature = self.host.signer.sign_hash(message)?;
        crate::payment::verify(&self.config.roles()?.owner, message, &signature)?;
        let mut wire = vec![1u8];
        wire.extend_from_slice(&signature);
        wire.extend_from_slice(message);
        let signed = STANDARD.encode(wire);
        let record = serde_json::to_value(Retained {
            version: 1,
            network: self.network.into(),
            policy_id: self.policy_id.into(),
            wallet: self.config.wallet.clone(),
            configuration: configuration_hash(self.config)?,
            units: self.units,
            signed: signed.clone(),
            transaction_hash: hex32::encode(&message_hash(message)),
        })
        .map_err(|_| Error::config("Cannot encode the deployment's record"))?;
        self.host.records.save(name, &record)?;
        Ok(signed)
    }

    fn submit(&self, signed: &str) -> Result<Value> {
        (self.host.server)(
            "/api/native/owner/submit",
            &json!({"policyId": self.policy_id, "payload": signed}),
        )
    }

    /// The record of the transaction of the wallet's values that is due now, as the ledger of
    /// the owner's endpoint says: the one write, a staged part at its offset, or the commit. An
    /// earlier release of this client split long values at other sizes and named its records so.
    fn values_record(
        &self,
        runtime: &crate::runtime::Runtime,
        request_id: &str,
        sizes: ValueSizes,
    ) -> Result<String> {
        use sha2::Digest as _;
        let vault = self.config.vault()?.expect("a vault document");
        let mut due = sha2::Sha256::new();
        for ix in runtime.check_values_write(self.config, &vault, sizes)? {
            due.update(ix.program_id);
            due.update((ix.data.len() as u64).to_le_bytes());
            due.update(&ix.data);
        }
        let due: [u8; 32] = due.finalize().into();
        record_name(
            &format!("{VALUES_RECORD}-{}", &hex32::encode(&due)[..16]),
            request_id,
        )
    }

    /// The transactions of a Custom vault's creation ([`deploy_with`]): the creation, retained
    /// under `creation`, and the transactions of the values, each retained under a record of
    /// the request `request_id`.
    fn custom(&self, creation: &str, request_id: &str) -> Result<Value> {
        let config = self.config;
        let runtime = self.host.runtime.ok_or_else(|| {
            Error::config(
                "The deployment of a Custom wallet reads the ledger: it needs an RPC endpoint of the network",
            )
        })?;
        custom_on(runtime, config)?;
        // A request ID that signed another deployment is refused before anything else.
        let kept = self.retained(creation)?;
        if runtime.vault_held(config)?.is_none() {
            let signed = match kept {
                Some((signed, message)) => {
                    check_custom_creation(runtime, config, self.units, &message)?;
                    signed
                }
                None => match self.prepare()? {
                    Step::Installed(_) => return Err(self.not_on_this_ledger()),
                    Step::Sign(message) => {
                        check_custom_creation(runtime, config, self.units, &message)?;
                        self.sign(creation, &message)?
                    }
                },
            };
            // The server's answer to the first transaction installs nothing: the wallet is not
            // present before its values. Only the ledger says whether the creation goes on.
            let sent = self.submit(&signed);
            if runtime.vault_held(config)?.is_none() {
                return Err(sent.err().unwrap_or_else(|| {
                    Error::uncertain(
                        "The owner's endpoint does not show the wallet's vault yet. Run the deployment again with the same request ID.",
                    )
                }));
            }
        }
        // The values take one transaction, or several when they are staged in parts. The
        // ledger says which one is due, so each has a record of its own under the request ID.
        let mut last: Option<(String, Option<Error>)> = None;
        for _ in 0..MAX_VALUE_STEPS {
            if runtime.check_values_held(config)?.is_some() {
                break;
            }
            let name = self.values_record(runtime, request_id, ValueSizes::CURRENT)?;
            // The transaction that was sent last is due again: the owner's endpoint does not
            // show it. It is not signed or sent a second time in this run.
            if let Some((sent, refusal)) = last.take()
                && sent == name
            {
                return Err(refusal.unwrap_or_else(|| {
                    Error::uncertain(
                        "The owner's endpoint does not show the last transaction of the wallet's values yet. Run the deployment again with the same request ID.",
                    )
                }));
            }
            // A step that an earlier release of this client signed for the request is sent
            // again, never signed as another one.
            let kept = match self.retained(&name)? {
                None => {
                    self.retained(&self.values_record(runtime, request_id, ValueSizes::EARLIER)?)?
                }
                kept => kept,
            };
            let signed = match kept {
                Some((signed, message)) => {
                    check_custom_values(runtime, config, &message)?;
                    signed
                }
                None => match self.prepare()? {
                    Step::Installed(_) => return Err(self.not_on_this_ledger()),
                    Step::Sign(message) => {
                        check_custom_values(runtime, config, &message)?;
                        self.sign(&name, &message)?
                    }
                },
            };
            let sent = self.submit(&signed);
            // The transaction that completes the values is the last one: the server installs
            // the wallet with it. Before it the server installs nothing.
            if runtime.check_values_held(config)?.is_some() {
                return installed(sent?, config, self.draft);
            }
            last = Some((name, sent.err()));
        }
        if runtime.check_values_held(config)?.is_none() {
            return Err(Error::uncertain(
                "The wallet's values are not whole on the ledger yet. Run the deployment again with the same request ID.",
            ));
        }
        // The ledger holds the vault and its values: the server installs it on a preparation.
        match self.prepare()? {
            Step::Installed(reply) => installed(reply, config, self.draft),
            Step::Sign(_) => Err(Error::usage(
                "The server prepared another step, and the ledger holds the wallet and its values already. Nothing was signed.",
            )),
        }
    }

    /// The server says that the wallet is installed, and the owner's own endpoint does not
    /// hold it whole.
    fn not_on_this_ledger(&self) -> Error {
        Error::uncertain(
            "The server says that the wallet is installed, and the owner's endpoint does not show it whole. Check the RPC endpoint, then run the deployment again with the same request ID.",
        )
    }
}

/// The server's reply that it installed the vault that this client derived. Any other reply
/// leaves the deployment uncertain: the creation may be on the ledger. The answer to a
/// preparation states the installation itself. The answer to a signed step that the server
/// sent states the step's receipt, and the same statement of the installation under
/// `installation`. The outcome holds the installation under `configuration` and the reviewed
/// policy document `draft` under `selection.policy`, as the SDK reads an owner step's outcome:
/// a later params update reads the policy's source and param kinds there.
fn installed(mut reply: Value, config: &WalletConfig, draft: &Value) -> Result<Value> {
    let said = if reply.get("installed").is_some() {
        &reply
    } else {
        &reply["installation"]
    };
    if said["installed"] != true
        || said["installation"]["wallet"] != config.wallet.as_str()
        || said["installation"]["policyInstance"] != hex32::encode(&config.policy_instance).as_str()
    {
        return Err(Error::uncertain(
            "The server did not say that it installed the vault of this draft; run the deployment again with the same request ID, or inspect the owner workspace",
        ));
    }
    reply["wallet"] = json!(config.wallet);
    reply["configuration"] = serde_json::to_value(config)
        .map_err(|_| Error::config("Cannot encode the installation"))?;
    reply["selection"] = json!({"policy": draft});
    Ok(reply)
}

/// Generate the draft of a new vault of `kind` through the signed-in `session`.
pub fn generate(
    session: &owner_session::Client,
    r: &allowit_core::vendor::generation::GenerateRequest,
    network: &str,
    kind: WalletKind,
    now: u64,
) -> Result<allowit_core::vendor::generation::GeneratedDraft> {
    use allowit_core::vendor::generation::{GeneratedDraft, Target};
    tier_of(kind)?;
    if !matches!(r.target, Target::NewWallet) {
        return Err(Error::usage(
            "A vault is created by its deployment: generate the policy of a new wallet; an installed vault changes its params by an owner step",
        ));
    }
    let discovery: Value =
        session.owner_request(Method::Get, "/api/micro/runtime", None, now, false)?;
    let advertised =
        crate::generation::advertised_kind(&discovery, network, &r.profile, CONTRACT_WALLET)?;
    let templates: Value = session.owner_request(
        Method::Post,
        &format!("/api/native/templates?network={network}"),
        Some(&json!({})),
        now,
        false,
    )?;
    let template = template(&templates, network, &r.profile)?;
    let body = json!({
        "prompt": r.prompt,
        "network": advertised,
        "runtime": {"sourceProfile": crate::generation::SOURCE_PROFILE,
            "wallet": {"kind": CONTRACT_WALLET, "profile": r.profile}},
        "operation": {"function": crate::generation::OPERATION},
        "installationId": "",
        GeneratedDraft::WALLET_KIND_KEY: kind,
    });
    let reply: Value =
        session.owner_request(Method::Post, "/api/micro/generate", Some(&body), now, true)?;
    let policy = crate::generation::selected(&reply)?;
    let unresolved = check_draft(&policy, network, &template, kind)?;
    if kind == WalletKind::Custom {
        // The rail's build refuses the same sources: a draft that cannot become a check
        // program is no draft of a Custom wallet.
        crate::custom_build::onchain_part(policy["code"].as_str().unwrap_or_default())?;
    }
    Ok(GeneratedDraft {
        document: policy,
        unresolved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::address;
    use crate::networks::{DEVNET, USDC_DEVNET};

    const SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    Ok(())
}
";

    fn templates() -> Value {
        json!({"templates": [{"network": DEVNET, "asset": USDC_DEVNET, "assetSymbol": "USDC",
            "assetIssuer": USDC_DEVNET, "maxFeeUnits": 20_000,
            "profiles": [crate::server::VAULT_PROFILE]}]})
    }

    fn draft(tier: &str) -> Value {
        let hash = hex32::encode(&config::source_hash(SOURCE));
        json!({"id": "policy-1", "revision": 1, "network": DEVNET, "code": SOURCE,
            "sourceHash": hash, "walletKind": "standard",
            "runtime": {"instanceBinding": {"route": "vault", "template": true,
                "tier": tier, "policyInstance": "07".repeat(32), "asset": USDC_DEVNET,
                "assetIssuer": USDC_DEVNET, "assetSymbol": "USDC", "maxFeeUnits": 20_000,
                "portable": {"sourceHash": hash, "unresolved": [],
                    "params": {"payment_limit": {"Int": "5000000"}}}}}})
    }

    #[test]
    fn a_template_is_the_one_of_the_network_and_profile_with_a_listed_token() {
        let t = template(&templates(), DEVNET, crate::server::VAULT_PROFILE).unwrap();
        assert_eq!((t.symbol.as_str(), t.max_fee_lamports), ("USDC", 20_000));
        assert!(template(&templates(), DEVNET, "allowit-native-v1").is_err());
        let mut other = templates();
        other["templates"][0]["asset"] = json!(address(8));
        other["templates"][0]["assetIssuer"] = json!(address(8));
        assert!(template(&other, DEVNET, crate::server::VAULT_PROFILE).is_err());
        let mut costly = templates();
        costly["templates"][0]["maxFeeUnits"] = json!(2_000_000);
        assert!(template(&costly, DEVNET, crate::server::VAULT_PROFILE).is_err());
    }

    #[test]
    fn a_vault_draft_is_checked_against_its_template_and_kind() {
        let t = template(&templates(), DEVNET, crate::server::VAULT_PROFILE).unwrap();
        let unresolved = check_draft(&draft("common"), DEVNET, &t, WalletKind::Standard).unwrap();
        assert!(unresolved.is_empty());
        assert!(check_draft(&draft("simple"), DEVNET, &t, WalletKind::Standard).is_err());
        let mut native = draft("common");
        native["runtime"]["instanceBinding"]["route"] = json!("native");
        assert!(check_draft(&native, DEVNET, &t, WalletKind::Standard).is_err());
        let mut zero = draft("common");
        zero["runtime"]["instanceBinding"]["policyInstance"] = json!("00".repeat(32));
        assert!(check_draft(&zero, DEVNET, &t, WalletKind::Standard).is_err());
        let mut kind = draft("simple");
        kind["walletKind"] = json!("standard");
        assert!(check_draft(&kind, DEVNET, &t, WalletKind::Simple).is_err());
        // A Custom draft is the draft of its own tier only.
        let mut custom = draft("custom");
        custom["walletKind"] = json!("custom");
        check_draft(&custom, DEVNET, &t, WalletKind::Custom).unwrap();
        assert!(check_draft(&custom, DEVNET, &t, WalletKind::Standard).is_err());
        assert!(check_draft(&draft("common"), DEVNET, &t, WalletKind::Custom).is_err());
    }

    /// A new vault's draft as the server writes it: every key of its binding, with the route
    /// and the tier in this rail's own encodings of the custody and the tier.
    fn server_draft(tier: Tier) -> Value {
        use allowit_core::vendor::runtime::owner::Custody;
        let hash = hex32::encode(&config::source_hash(SOURCE));
        let instance = "07".repeat(32);
        json!({"id": "policy-1", "revision": 1, "network": DEVNET, "code": SOURCE,
            "sourceHash": hash, "walletKind": WalletKind::from_binding(Custody::Policy, Some(tier)),
            "runtime": {"fundingMode": "installed", "instanceBinding": {
                "profile": crate::server::VAULT_PROFILE, "language": "allowit-portable-v1",
                "deploymentId": instance, "policyInstance": instance, "moduleDigest": "",
                "wallet": "", "route": config::custody_encoding(Custody::Policy).unwrap(),
                "tier": config::tier_encoding(Some(tier)).unwrap(), "template": true,
                "asset": USDC_DEVNET, "assetSymbol": "USDC", "assetIssuer": USDC_DEVNET,
                "maxFeeUnits": 20_000,
                "portable": {"language": "allowit-portable-v1", "sourceHash": hash,
                    "tier": "standard", "unresolved": [], "rules": ["payment_limit"],
                    "params": {"payment_limit": {"Int": "5000000"}}}}}})
    }

    #[test]
    fn a_new_vault_draft_of_the_server_is_checked_and_deployed_in_the_route_it_is_written_with() {
        let t = template(&templates(), DEVNET, crate::server::VAULT_PROFILE).unwrap();
        for (tier, kind) in [
            (Tier::Simple, WalletKind::Simple),
            (Tier::Standard, WalletKind::Standard),
            (Tier::Custom, WalletKind::Custom),
        ] {
            let draft = server_draft(tier);
            assert_eq!(draft["runtime"]["instanceBinding"]["route"], "vault");
            assert!(check_draft(&draft, DEVNET, &t, kind).unwrap().is_empty());
            let code: &[u8] = if tier == Tier::Custom { b"code" } else { &[] };
            if tier != Tier::Custom {
                let config =
                    installation(&draft, &address(1), &address(2), &address(3), code).unwrap();
                assert_eq!(config.tier, Some(tier));
            }
            // Another route is no new vault of this rail.
            for route in ["policyWallet", "native"] {
                let mut other = draft.clone();
                other["runtime"]["instanceBinding"]["route"] = json!(route);
                let error = check_draft(&other, DEVNET, &t, kind).unwrap_err();
                assert_eq!(error.code, Error::uncertain("").code);
                assert!(installation(&other, &address(1), &address(2), &address(3), code).is_err());
            }
        }
    }

    #[test]
    fn only_the_servers_installation_of_this_vault_is_a_deployment() {
        let config =
            installation(&draft("common"), &address(1), &address(2), &address(3), &[]).unwrap();
        let reply = json!({"installed": true, "policyId": "policy-1",
            "installation": {"wallet": config.wallet, "policyInstance": "07".repeat(32)}});
        let done = installed(reply.clone(), &config, &draft("common")).unwrap();
        assert_eq!(done["configuration"]["wallet"], json!(config.wallet));
        // The outcome names the reviewed policy, whose source the installation holds.
        assert_eq!(done["selection"]["policy"], draft("common"));
        assert_eq!(
            done["selection"]["policy"]["code"],
            done["configuration"]["policySource"]
        );
        // The answer to a signed step that the server sent: the receipt, and the installation
        // under `installation`.
        let sent = json!({"policyId": "policy-1", "transactionHash": "ab", "installation": reply});
        let done = installed(sent.clone(), &config, &draft("common")).unwrap();
        assert_eq!(done["wallet"], json!(config.wallet));
        for other in [
            json!({}),
            json!({"installed": false, "installation": reply["installation"]}),
            // A step that settled while the creation goes on installs nothing, whatever else
            // the reply holds.
            json!({"installed": false, "installation": reply}),
            json!({"policyId": "policy-1", "installation": {"installed": false,
                "installation": reply["installation"]}}),
            json!({"installed": true, "installation": {"wallet": address(9), "policyInstance": "07".repeat(32)}}),
            json!({"installed": true, "wallet": config.wallet}),
        ] {
            let refused = installed(other, &config, &draft("common")).unwrap_err();
            assert_eq!(refused.code, Error::uncertain("").code);
        }
    }

    #[test]
    fn the_client_derives_the_servers_vault_from_the_draft() {
        let (owner, agent, server) = (address(1), address(2), address(3));
        let config = installation(&draft("common"), &owner, &agent, &server, &[]).unwrap();
        assert_eq!(config.rules, ["payment_limit"]);
        assert_eq!(config.policy_instance, [7; 32]);
        assert_eq!(
            config.wallet,
            config.vault().unwrap().unwrap().state().to_string()
        );
        assert_eq!(config.module_digest, crate::vault::DEVNET_PROGRAM_SHA256);
        let simple = installation(&draft("simple"), &owner, &agent, &server, &[]).unwrap();
        assert!(simple.rules.is_empty());
        // An open value or another route deploys nothing.
        let mut open = draft("common");
        open["runtime"]["instanceBinding"]["portable"]["unresolved"] = json!(["destinations"]);
        assert!(installation(&open, &owner, &agent, &server, &[]).is_err());
        // A Custom vault names the hash of the check program that the owner built: without
        // that code, or with bytes that are no program, the draft deploys nothing.
        let code = b"ELF the built check program".as_slice();
        let custom = installation(&draft("custom"), &owner, &agent, &server, code).unwrap();
        assert_eq!(custom.kind(), WalletKind::Custom);
        assert!(custom.rules.is_empty());
        assert_eq!(
            custom.module_digest,
            <[u8; 32]>::from(<sha2::Sha256 as sha2::Digest>::digest(code))
        );
        let other = installation(&draft("custom"), &owner, &agent, &server, b"ELF other").unwrap();
        assert_eq!(other.wallet, custom.wallet);
        assert_ne!(other.module_digest, custom.module_digest);
        let refused = installation(&draft("custom"), &owner, &agent, &server, &[]).unwrap_err();
        assert!(
            refused.message.contains("build the policy first"),
            "{}",
            refused.message
        );
        assert!(installation(&draft("custom"), &owner, &agent, &server, b"no program").is_err());
        // A Standard draft whose source keeps no standard rule on chain is no Standard vault.
        let mut none = draft("common");
        none["code"] = json!("pub fn execute(ctx: &AllowitContext) -> allowit::Result { Ok(()) }");
        assert!(installation(&none, &owner, &agent, &server, &[]).is_err());
    }
}
