//! The owner's client of a vault (Simple, Standard): the draft of a new vault and its
//! deployment. Of a Custom vault it has the checks only: of the creation's first transaction
//! ([`check_custom_creation`]), of its second one, which writes the owner's values
//! ([`check_custom_values`]), and of an update of the values ([`check_custom_update`]). The
//! draft and the deployment of one are not built, so nothing calls these checks yet.
//!
//! A vault does not exist before its policy: the server drafts it from the network's template
//! of the vault program, and the deployment creates it. The owner's client trusts the draft it
//! accepted and its own configured server key, not the server's reply. It builds the vault
//! installation from the draft itself, builds the creation that the server must prepare, and
//! signs only a message that is that creation byte for byte, with the server's own tag memo and
//! blockhash. A reply that fails a check is never signed.
use crate::config::{self, WalletConfig, hex32};
use crate::native::{MEMO_PROGRAM, Prepared};
use crate::networks;
use crate::packets::message_hash;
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
        runtime::{PolicyInstallation, Tier},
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
        WalletKind::Custom => Err(Error::unsupported(
            "The Solana rail does not serve Custom wallets yet",
        )),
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
    if binding["route"] != "policyWallet"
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
/// derivation as the server's ([`config::vault_installation`]), from the draft alone.
pub fn installation(draft: &Value, owner: &str, agent: &str, server: &str) -> Result<WalletConfig> {
    let invalid = |what: &str| Error::usage(format!("The draft is not a vault draft: {what}"));
    let binding = &draft["runtime"]["instanceBinding"];
    if binding["route"] != "policyWallet" || binding["template"] != true {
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
            module_digest: String::new(),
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

/// `message` is the second transaction of the creation of `config`'s Custom vault, exactly as
/// this rail builds it from the ledger of the owner's own endpoint (`runtime`): the deposit of
/// the wallet's check state for the size of the installation's values, where the account holds
/// less, and the write of exactly those values through the check program that the installation
/// names. The owner's client takes the values from its own installation and reads the check
/// state and the program itself, so the server chooses neither the values nor an amount: the
/// deposit stays in the check state. A wallet whose values the ledger already holds takes no
/// such transaction.
pub fn check_custom_values(
    runtime: &crate::runtime::Runtime,
    config: &WalletConfig,
    message: &[u8],
) -> Result<()> {
    custom_on(runtime, config)?;
    runtime.check_program_ready(config)?;
    if runtime.check_values_held(config)?.is_some() {
        return Err(Error::usage(
            "The ledger holds the values of this wallet already: its creation is complete. Nothing was signed.",
        ));
    }
    let vault = config.vault()?.expect("a vault document");
    message_is(
        config,
        message,
        runtime.check_values_write(config, &vault)?,
        "wallet creation",
    )
}

/// `message` is the update of `config`'s Custom vault to the values of `updated`, the same
/// installation with other params, exactly as this rail builds it from the ledger of the
/// owner's own endpoint (`runtime`): the deposit of the check state for the new size where it
/// holds less, the vault's move to the version after the one that the ledger holds, and the
/// write of exactly the values of `updated`.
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
    let next = runtime
        .vault_held(config)?
        .ok_or_else(|| Error::usage("The wallet's vault is closed"))?
        .state
        .version
        .checked_add(1)
        .ok_or_else(|| Error::usage("The vault's version is out of range"))?;
    message_is(
        config,
        message,
        runtime.params_update_instructions(config, updated, next)?,
        "params update",
    )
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
fn message_is(
    config: &WalletConfig,
    message: &[u8],
    mut ixs: Vec<Instruction>,
    what: &str,
) -> Result<()> {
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
    ixs.push(Instruction::new_with_bytes(MEMO_PROGRAM, &memo, vec![]));
    let expected = Prepared::new(
        &ixs,
        &roles.owner,
        crate::payment::blockhash(message).map_err(|_| refused("its blockhash"))?,
    )?;
    if expected.message_bytes() != message {
        return Err(refused("its instructions differ"));
    }
    Ok(())
}

/// What a deployment retains under its request ID: the owner's signed creation, so that the
/// same request sends the same bytes again and never signs a second creation.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Retained {
    version: u8,
    network: String,
    policy_id: String,
    wallet: String,
    /// The SHA-256 of the installation document that the creation was checked against.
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

fn record_name(request_id: &str) -> Result<String> {
    if request_id.is_empty() || request_id.len() > 128 {
        return Err(Error::usage("A request id has 1 to 128 characters"));
    }
    Ok(format!(
        "vault-deploy-{}",
        hex32::encode(&message_hash(request_id.as_bytes()))
    ))
}

/// Deploy the vault of the draft `r.draft` for `r.agent`: one owner transaction creates and
/// funds it, and the server installs it once the ledger holds it.
pub fn deploy(cx: &Context<'_>, r: Deploy<'_>) -> Result<Value> {
    let network = crate::owner_client::network(cx)?;
    if r.server != cx.authority.public_key() {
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
    let owner = cx.signer.address();
    let config = installation(&draft, owner, r.agent, r.server)?;
    if config.network != network {
        return Err(Error::usage(
            "The draft belongs to another network than this request",
        ));
    }
    if !r.executable.is_empty()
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
    let policy_id = draft["id"].as_str().unwrap_or_default().to_owned();
    let name = record_name(r.request_id)?;
    let session = crate::owner_client::sign_in(cx)?;
    let now = (cx.clock)()?;
    // A creation that this request signed is sent again as it is: never a second one.
    let retained: Option<Retained> = (cx.store)()?.load(&name)?;
    let signed = match retained {
        Some(retained) => {
            // The same request sends the same creation again: the same draft, roles, params and
            // funding, and bytes that are still that creation.
            if retained.network != network
                || retained.policy_id != policy_id
                || retained.wallet != config.wallet
                || retained.configuration != configuration_hash(&config)?
                || retained.units != units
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
                .ok_or_else(|| {
                    Error::config("The retained creation is not a signed transaction")
                })?;
            check_creation(&config, units, message)?;
            retained.signed
        }
        None => {
            let mut body = json!({"policyId": policy_id, "agent": r.agent});
            if let Some(amount) = r.amount {
                body["amount"] = json!(amount);
            }
            let reply: Value = session.owner_request(
                Method::Post,
                "/api/native/deploy/prepare",
                Some(&body),
                now,
                true,
            )?;
            if reply.get("step").is_none() {
                // The ledger holds the vault already: the server says that it installed it.
                return installed(reply, &config);
            }
            let step = &reply["step"];
            if reply["wallet"] != config.wallet.as_str()
                || step["action"] != CREATE_WALLET
                || step["network"] != network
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
            check_creation(&config, units, &message)?;
            let signature = cx.signer.sign_hash(&message)?;
            crate::payment::verify(&config.roles()?.owner, &message, &signature)?;
            let mut wire = vec![1u8];
            wire.extend_from_slice(&signature);
            wire.extend_from_slice(&message);
            let signed = STANDARD.encode(wire);
            (cx.store)()?.save(
                &name,
                &Retained {
                    version: 1,
                    network: network.into(),
                    policy_id: policy_id.clone(),
                    wallet: config.wallet.clone(),
                    configuration: configuration_hash(&config)?,
                    units,
                    signed: signed.clone(),
                    transaction_hash: hex32::encode(&message_hash(&message)),
                },
            )?;
            signed
        }
    };
    let reply: Value = session.owner_request(
        Method::Post,
        "/api/native/owner/submit",
        Some(&json!({"policyId": policy_id, "payload": signed})),
        (cx.clock)()?,
        true,
    )?;
    installed(reply, &config)
}

/// The server's reply that it installed the vault that this client derived. Any other reply
/// leaves the deployment uncertain: the creation may be on the ledger.
fn installed(mut reply: Value, config: &WalletConfig) -> Result<Value> {
    if reply["installed"] != true
        || reply["installation"]["wallet"] != config.wallet.as_str()
        || reply["installation"]["policyInstance"]
            != hex32::encode(&config.policy_instance).as_str()
    {
        return Err(Error::uncertain(
            "The server did not say that it installed the vault of this draft; run the deployment again with the same request ID, or inspect the owner workspace",
        ));
    }
    reply["wallet"] = json!(config.wallet);
    reply["configuration"] = serde_json::to_value(config)
        .map_err(|_| Error::config("Cannot encode the installation"))?;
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
            "runtime": {"instanceBinding": {"route": "policyWallet", "template": true,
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
    }

    #[test]
    fn only_the_servers_installation_of_this_vault_is_a_deployment() {
        let config = installation(&draft("common"), &address(1), &address(2), &address(3)).unwrap();
        let reply = json!({"installed": true, "policyId": "policy-1",
            "installation": {"wallet": config.wallet, "policyInstance": "07".repeat(32)}});
        let done = installed(reply.clone(), &config).unwrap();
        assert_eq!(done["configuration"]["wallet"], json!(config.wallet));
        for other in [
            json!({}),
            json!({"installed": false, "installation": reply["installation"]}),
            json!({"installed": true, "installation": {"wallet": address(9), "policyInstance": "07".repeat(32)}}),
            json!({"installed": true, "wallet": config.wallet}),
        ] {
            let refused = installed(other, &config).unwrap_err();
            assert_eq!(refused.code, Error::uncertain("").code);
        }
    }

    #[test]
    fn the_client_derives_the_servers_vault_from_the_draft() {
        let (owner, agent, server) = (address(1), address(2), address(3));
        let config = installation(&draft("common"), &owner, &agent, &server).unwrap();
        assert_eq!(config.rules, ["payment_limit"]);
        assert_eq!(config.policy_instance, [7; 32]);
        assert_eq!(
            config.wallet,
            config.vault().unwrap().unwrap().state().to_string()
        );
        assert_eq!(config.module_digest, crate::vault::DEVNET_PROGRAM_SHA256);
        let simple = installation(&draft("simple"), &owner, &agent, &server).unwrap();
        assert!(simple.rules.is_empty());
        // An open value, another route or a Custom tier deploys nothing.
        let mut open = draft("common");
        open["runtime"]["instanceBinding"]["portable"]["unresolved"] = json!(["destinations"]);
        assert!(installation(&open, &owner, &agent, &server).is_err());
        assert!(installation(&draft("custom"), &owner, &agent, &server).is_err());
        // A Standard draft whose source keeps no standard rule on chain is no Standard vault.
        let mut none = draft("common");
        none["code"] = json!("pub fn execute(ctx: &AllowitContext) -> allowit::Result { Ok(()) }");
        assert!(installation(&none, &owner, &agent, &server).is_err());
    }
}
