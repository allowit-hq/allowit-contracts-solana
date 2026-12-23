//! The installation of a wallet: the document that binds one wallet to its owner, agent,
//! server, asset and policy, and the rail-neutral configuration that hosts read from it.
//!
//! The wallet's address is not free. A Native wallet is the token account that the owner, the
//! mint and the agent derive ([`Wallet::token_account`]); a vault wallet (Simple, Standard) is
//! the state PDA that the vault program, the owner and the policy instance derive
//! ([`Vault::state`]). So a document cannot name another wallet's account with these roles.
use crate::native::{Address, Wallet, fee};
use crate::networks;
use crate::vault::{self, StoredPolicy, Vault};
use allowit_core::{
    policy::PolicyValue,
    vendor::{
        error::{Error, Result},
        kinds::WalletKind,
        runtime::{
            Tier,
            owner::{Configuration, ConfigurationInfo, Custody, FeeBounds, PolicyIdentity},
        },
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The lowest fee bound of an operation: one signature.
pub const MIN_FEE_LAMPORTS: u64 = 5_000;
/// The highest fee that an installation may allow one payment: 0.001 SOL.
pub const MAX_EXECUTION_FEE_LAMPORTS: u64 = 1_000_000;
/// What the owner's setup may cost with its two deposits: 0.01 SOL.
pub const DEFAULT_SETUP_LAMPORTS: u64 = 10_000_000;

/// 32 bytes as 64 lowercase hexadecimal characters.
pub mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn encode(bytes: &[u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    pub fn decode(text: &str) -> Option<[u8; 32]> {
        if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(out)
    }
    pub fn serialize<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode(bytes))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        decode(&String::deserialize(d)?)
            .ok_or_else(|| D::Error::custom("Expected 64 lowercase hexadecimal characters"))
    }
}

/// What holds the funds of a wallet. `Native`: the owner's token account, which a 2-of-2
/// delegate of agent and server spends; the server evaluates the policy and SPL Token checks the
/// signatures and the allowance. `Vault`: the token account of a vault program state, which runs
/// the agent's and the server's transfer and, for Standard, the standard rules on chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Route {
    Native,
    Vault,
}

/// The installation document of a Native wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WalletConfig {
    pub network: String,
    #[serde(with = "hex32")]
    pub policy_instance: [u8; 32],
    /// The wallet: the owner's token account of `mint` for `agent`.
    pub wallet: String,
    pub owner: String,
    pub agent: String,
    pub server: String,
    pub route: Route,
    /// The tier of a vault: Simple or Standard (`common`). A Native wallet has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<Tier>,
    /// The standard params that a Standard vault enforces on chain, in the owner's order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    pub mint: String,
    pub asset_symbol: String,
    pub decimals: u8,
    pub policy_source: String,
    #[serde(with = "hex32")]
    pub source_hash: [u8; 32],
    #[serde(with = "hex32")]
    pub module_digest: [u8; 32],
    pub params: BTreeMap<String, PolicyValue>,
    /// The highest network fee of one payment, in lamports.
    pub max_fee_lamports: u64,
}

fn invalid(what: &str) -> Error {
    Error::config(format!("Invalid Solana installation: {what}"))
}

/// The SHA-256 of a policy source's exact bytes: the identity that the owner reviewed.
pub fn source_hash(source: &str) -> [u8; 32] {
    Sha256::digest(source.as_bytes()).into()
}

impl WalletConfig {
    /// The wallet of the document's roles.
    pub fn roles(&self) -> Result<Wallet> {
        let address = |text: &str, what: &str| {
            text.parse()
                .map_err(|_| invalid(&format!("{what} is not an address")))
        };
        Ok(Wallet {
            owner: address(&self.owner, "the owner")?,
            mint: address(&self.mint, "the mint")?,
            agent: address(&self.agent, "the agent")?,
            server: address(&self.server, "the server")?,
        })
    }

    /// The vault of a vault document; `None` for a Native wallet.
    pub fn vault(&self) -> Result<Option<Vault>> {
        if self.route != Route::Vault {
            return Ok(None);
        }
        let roles = self.roles()?;
        // A Custom wallet whose installation names the code of a shared rules program of the
        // network calls that program: the program of new wallets, or an earlier one whose
        // wallets keep working. The installation decides, not the source: a wallet created with
        // a program of its own keeps it, also when its source has a rules plan.
        let shared = match self.kind() {
            WalletKind::Custom => self.rules_program(),
            _ => None,
        };
        let of = |program: Address| Vault {
            program,
            owner: roles.owner,
            instance: self.policy_instance,
            mint: roles.mint,
            rules: shared.map(|rules| rules.program),
        };
        // The program whose state of the owner and the instance is the document's wallet: the
        // program of new wallets first, then an earlier one, whose wallets keep working. A
        // document that names neither, as one before its wallet is set, is of the first.
        let programs = vault::programs(&self.network)?;
        let vault = programs
            .iter()
            .map(|(program, _)| of(*program))
            .find(|vault| vault.state().to_string() == self.wallet)
            .unwrap_or_else(|| of(programs[0].0));
        // The shared rules program takes the states of the vault programs that its code names,
        // and of no other: a rules wallet of another vault program would never get its values.
        if let Some(rules) = shared {
            vault::rules_serve_of(rules, &vault.program)?;
        }
        Ok(Some(vault))
    }

    /// The shared rules program whose code the installation names as its module digest, for a
    /// Custom wallet; `None` for a wallet of a check program of its own.
    pub fn rules_program(&self) -> Option<&'static vault::RulesProgram> {
        if self.kind() != WalletKind::Custom {
            return None;
        }
        vault::rules_of_code(&self.network, &self.module_digest)
    }

    /// The bytes that the owner writes to a Custom wallet's check state: the stored form of the
    /// owner's values ([`vault::check_values`]), and for a wallet of the shared rules program,
    /// the rules plan of its source before them ([`crate::custom_plan::values_blob`]). Values
    /// that lack a param that the plan reads are refused: every payment would stop.
    pub fn check_values(&self) -> Result<Vec<u8>> {
        self.check_values_with(crate::custom_plan::plan)
    }

    /// Whether `held`, what the wallet's check state holds, is the values and plan that a
    /// payment needs: those that the translator of the installation's rules deployment makes.
    /// A wallet of the earlier Devnet deployment has its plan from that release's translator.
    /// The interim Devnet deployment had no release of its own: a wallet of it has its plan
    /// from the earlier translator or the current one, so either plan is its plan, also where
    /// the current translator has since refused its source.
    pub(crate) fn payment_check_values_hold(&self, held: &[u8]) -> Result<bool> {
        if self.network == networks::DEVNET {
            if self.module_digest == vault::RULES_DEVNET_EARLIER_SHA256 {
                return Ok(self.check_values_with(crate::custom_plan::earlier_plan)? == held);
            }
            if self.module_digest == vault::RULES_DEVNET_INTERIM_SHA256 {
                let current = self.check_values();
                if current.as_deref().is_ok_and(|values| values == held) {
                    return Ok(true);
                }
                return match (
                    current,
                    self.check_values_with(crate::custom_plan::earlier_plan),
                ) {
                    (_, Ok(earlier)) => Ok(earlier == held),
                    (Ok(_), Err(_)) => Ok(false),
                    (Err(error), Err(_)) => Err(error),
                };
            }
        }
        Ok(self.check_values()? == held)
    }

    fn check_values_with(
        &self,
        plan: impl FnOnce(
            &str,
        ) -> Result<
            std::result::Result<Vec<crate::custom_plan::Step>, crate::custom_plan::PlanRefusal>,
        >,
    ) -> Result<Vec<u8>> {
        let values = vault::check_values(&self.params)?;
        if self.vault()?.and_then(|vault| vault.rules).is_none() {
            return Ok(values);
        }
        let steps = plan(&self.policy_source)?.map_err(|refusal| {
            Error::usage(format!(
                "The wallet names the shared rules program, and its policy has no rules plan: {}",
                refusal.0
            ))
        })?;
        let keys: Vec<&str> = self.params.keys().map(String::as_str).collect();
        let missing = crate::custom_plan::missing_keys(&steps, &keys);
        if !missing.is_empty() {
            return Err(Error::usage(format!(
                "The values lack params that the policy's rules read: {}",
                missing.join(", ")
            )));
        }
        crate::custom_plan::values_blob(&steps, &values)
    }

    fn rules_plan(&self) -> Result<Vec<crate::custom_plan::Step>> {
        crate::custom_plan::plan(&self.policy_source)?.map_err(|refusal| {
            Error::usage(format!(
                "The wallet names the shared rules program, and its policy has no rules plan: {}",
                refusal.0
            ))
        })
    }

    /// Validate values against the typed reads before creating a vault or writing its values:
    /// the reads of the rules plan for a wallet of the shared rules program, and the reads that
    /// the policy compiles for a program of the wallet's own
    /// ([`crate::custom_plan::typed_reads`], [`crate::custom_plan::shaped_reads`], whose values
    /// are of the type that the read takes, a `Vec<Address>` a list of addresses only, and
    /// [`crate::custom_plan::unnamed_reads`], whose integer values fit every integer type that a
    /// read takes). A value that its read's type cannot hold would stop every payment that runs
    /// the read. Each canonical rule takes a value that Core's rule decodes
    /// ([`crate::custom_plan::rule_reads`], [`crate::custom_plan::rule_takes`]): a call limit
    /// below zero, say, stops every payment at the rule. The `first` values of a wallet are
    /// refused for a read whose type the source does not name: Rust infers that type from a
    /// later use, a `String` or a `u32` alike, which nothing here tells, so no value is one that
    /// the compiled read is known to decode. An update keeps the kind of the installed value
    /// instead ([`Self::validate_inferred_update`]).
    pub(crate) fn validate_custom_param_reads(&self, first: bool) -> Result<()> {
        use crate::custom_plan::{Step, Type};
        use allowit_core::AllowitValue;

        if self.kind() != WalletKind::Custom {
            return Ok(());
        }
        let shared = self.vault()?.and_then(|vault| vault.rules).is_some();
        let mut reads: Vec<(Type, String)> = Vec::new();
        let mut rules: Vec<(&'static str, String)> = Vec::new();
        if shared {
            for step in self.rules_plan()? {
                match step {
                    Step::Read { ty, key } => reads.push((ty, key)),
                    Step::Rule { rule, key } => rules.push((rule, key)),
                    Step::Assert(_) => {}
                }
            }
        } else {
            reads = crate::custom_plan::typed_reads(&self.policy_source)?;
            rules = crate::custom_plan::rule_reads(&self.policy_source)?;
        }
        // Core's rule decodes its value first: one of another type or range refuses every
        // payment that runs the rule. A plan's step on a param that the values lack is refused
        // with the others that they lack ([`Self::check_values`]).
        for (rule, key) in rules {
            match self.params.get(&key) {
                None if shared => {}
                Some(PolicyValue(value)) if crate::custom_plan::rule_takes(rule, value) => {}
                _ => {
                    return Err(Error::usage(format!(
                        "The policy param {key:?} must be a value that its rule {rule} takes: a limit a whole number from 0, a call limit or an expiry one from 0 to 18446744073709551615, destinations or tokens a list of addresses, and operations \"*\" or a list of operation names"
                    )));
                }
            }
        }
        for (ty, key) in reads {
            let fits = match self.params.get(&key) {
                Some(PolicyValue(AllowitValue::Int(value))) => int_fits(ty, *value),
                _ => false,
            };
            if !fits {
                return Err(Error::usage(format!(
                    "The policy param {key:?} must fit its {ty:?} read"
                )));
            }
        }
        if self.vault()?.and_then(|vault| vault.rules).is_none() {
            // A read of another type than an integer takes a value of that type only, and a
            // read of a `Vec<Address>` a list of addresses only.
            for (shape, key) in crate::custom_plan::shaped_reads(&self.policy_source)? {
                if !self
                    .params
                    .get(&key)
                    .is_some_and(|PolicyValue(value)| shape.takes(value))
                {
                    return Err(Error::usage(format!(
                        "The policy param {key:?} must fit its {shape:?} read"
                    )));
                }
            }
            // A read whose type the source does not name may be compiled as any type that a
            // later use gives it. On an update its integer value fits each integer type, and
            // [`Self::validate_inferred_update`] keeps the installed kind. The first values
            // have no installed kind to keep: the read must name its type. The read needs its
            // value as any other read does: the program stops a payment at a read of a param
            // that the values lack.
            for key in crate::custom_plan::unnamed_reads(&self.policy_source)? {
                match self.params.get(&key) {
                    None => {
                        return Err(Error::usage(format!(
                            "The policy reads the param {key:?}: the values must hold it"
                        )));
                    }
                    Some(_) if first => {
                        return Err(Error::usage(format!(
                            "The policy param {key:?} is read with a type that the policy does not name, which Rust infers from a later use that the check cannot tell: name the read's type, as `let NAME: T = allowit::param(ctx, KEY);`, before the wallet's first values"
                        )));
                    }
                    Some(PolicyValue(AllowitValue::Int(value))) if !int_fits(Type::U32, *value) => {
                        return Err(Error::usage(format!(
                            "The policy param {key:?} is read with a type that the policy does not name, which may be a u32: it must be a whole number from 0 to 4294967295, or the read must name its type"
                        )));
                    }
                    Some(_) => {}
                }
            }
        }
        Ok(())
    }

    /// Validate an update of a Custom wallet with a check program of its own from the installed
    /// values `installed` to the values of this document, for the reads whose type the source
    /// does not name ([`crate::custom_plan::unnamed_reads`]): Rust infers that type, which the
    /// installed value fits, so the new value keeps the kind of the installed one, and a list of
    /// addresses only stays a list of addresses only, as a `Vec<Address>` takes it. A value that
    /// the compiled read cannot take would stop every payment that runs the read.
    pub(crate) fn validate_inferred_update(
        &self,
        installed: &std::collections::BTreeMap<String, PolicyValue>,
    ) -> Result<()> {
        use crate::custom_plan::Shape;
        use allowit_core::AllowitValue;

        if self.kind() != WalletKind::Custom
            || self.vault()?.and_then(|vault| vault.rules).is_some()
        {
            return Ok(());
        }
        let shapes = [
            Shape::Bool,
            Shape::Text,
            Shape::Address,
            Shape::List,
            Shape::Addresses,
        ];
        for key in crate::custom_plan::unnamed_reads(&self.policy_source)? {
            let (Some(PolicyValue(held)), Some(PolicyValue(next))) =
                (installed.get(&key), self.params.get(&key))
            else {
                continue;
            };
            let keeps = match held {
                AllowitValue::Int(_) => matches!(next, AllowitValue::Int(_)),
                _ => shapes
                    .iter()
                    .filter(|shape| shape.takes(held))
                    .all(|shape| shape.takes(next)),
            };
            if !keeps {
                return Err(Error::usage(format!(
                    "The policy param {key:?} is read with a type that the policy does not name: an update keeps the type of its installed value, and a list of addresses only a list of addresses only"
                )));
            }
        }
        Ok(())
    }

    /// The token account that the wallet's payments debit.
    pub fn token_account(&self) -> Result<Address> {
        Ok(match self.vault()? {
            Some(vault) => vault.token_account(),
            None => self.roles()?.token_account(),
        })
    }

    /// The wallet kind of the document.
    pub fn kind(&self) -> WalletKind {
        match (self.route, self.tier) {
            (Route::Vault, Some(Tier::Standard)) => WalletKind::Standard,
            (Route::Vault, Some(Tier::Custom)) => WalletKind::Custom,
            (Route::Vault, _) => WalletKind::Simple,
            (Route::Native, _) => WalletKind::Native,
        }
    }

    /// The policy that the vault of this document stores: its source hash and, for Standard,
    /// its rules with their values. A Custom vault stores no rules: it stores its check
    /// program, the account of its owner and policy instance, and calls it on every payment.
    pub fn stored_policy(&self) -> Result<StoredPolicy> {
        let (rules, params) = vault::standard_policy(&self.rules, &self.params)?;
        let check_program = match (self.kind(), self.vault()?) {
            (WalletKind::Custom, Some(vault)) => vault.check_program().to_bytes(),
            _ => [0; 32],
        };
        Ok(StoredPolicy {
            source_hash: self.source_hash,
            check_program,
            rules,
            params,
        })
    }

    /// Check the document by itself: a known network, three keys that can sign, the wallet that
    /// they derive, the token that the network lists, the source that the hash names and a fee
    /// bound within the rail's range. A vault document also names its tier, and a Standard one
    /// rules that the vault can store.
    pub fn validate(&self) -> Result<Wallet> {
        let network = networks::network(&self.network)?.id;
        if network != self.network {
            return Err(invalid("the network is not a canonical id"));
        }
        let wallet = self.roles()?;
        wallet.check()?;
        match self.route {
            Route::Native => {
                if self.tier.is_some() || !self.rules.is_empty() {
                    return Err(invalid("a Native wallet has no tier and no rules"));
                }
                if wallet.token_account().to_string() != self.wallet {
                    return Err(invalid(
                        "the wallet is not the token account of its owner, mint and agent",
                    ));
                }
            }
            Route::Vault => {
                match self.tier {
                    Some(Tier::Simple) if self.rules.is_empty() => {}
                    Some(Tier::Standard) if !self.rules.is_empty() => {}
                    // A Custom vault stores no rules: its check program holds the source's
                    // on-chain part.
                    Some(Tier::Custom) if self.rules.is_empty() => {}
                    _ => {
                        return Err(invalid(
                            "a vault is Simple or Custom without rules, or Standard with its rules",
                        ));
                    }
                }
                self.stored_policy()
                    .map_err(|_| invalid("its rules cannot be stored by the vault"))?;
                // The rules are the checks that Core's derivation keeps on chain, in source
                // order: never a list that the document chose.
                if self.tier == Some(Tier::Standard)
                    && vault::standard_rules(&self.policy_source)? != self.rules
                {
                    return Err(invalid(
                        "its rules are not the standard checks that its source keeps on chain",
                    ));
                }
                let vault = self.vault()?.expect("a vault route");
                if vault.state().to_string() != self.wallet {
                    return Err(invalid(
                        "the wallet is not the vault of its owner and policy instance",
                    ));
                }
                if self.decimals != vault::DECIMALS {
                    return Err(invalid("a vault holds a mint of 6 decimals"));
                }
                // The code of a Simple or Standard vault is the vault program of its wallet. The
                // code of a Custom vault is its check program, built from its source: the document
                // names that code's hash, and the runtime compares it with the ledger's.
                let program = vault::digest_of(&self.network, &vault.program)?;
                if self.tier == Some(Tier::Custom) {
                    if self.module_digest == [0; 32] || self.module_digest == program {
                        return Err(invalid(
                            "a Custom vault names the code of its check program",
                        ));
                    }
                } else if self.module_digest != program {
                    return Err(invalid("the code is not the network's vault program"));
                }
            }
        }
        let token = networks::tokens(network)
            .iter()
            .find(|token| token.issuer == Some(self.mint.as_str()))
            .ok_or_else(|| invalid("the network does not list the mint"))?;
        if token.code != self.asset_symbol || token.decimals != self.decimals {
            return Err(invalid("the asset is not the listed token of the mint"));
        }
        if self.policy_instance == [0; 32] || self.source_hash != source_hash(&self.policy_source) {
            return Err(invalid("the policy binding"));
        }
        if !(MIN_FEE_LAMPORTS..=MAX_EXECUTION_FEE_LAMPORTS).contains(&self.max_fee_lamports) {
            return Err(invalid("the fee bound"));
        }
        Ok(wallet)
    }

    /// Decode and check a retained document.
    pub fn decode(document: &[u8]) -> Result<Self> {
        let config: Self =
            serde_json::from_slice(document).map_err(|_| invalid("not a document of this rail"))?;
        config.validate()?;
        Ok(config)
    }
}

/// The route of a Native wallet's documents.
pub const NATIVE_ROUTE: &str = "native";
/// The route of a vault's documents, and of the draft that creates a vault: the server writes
/// a new vault's draft with this encoding of its custody.
pub const VAULT_ROUTE: &str = "vault";

/// How a custody is written in a document of this rail: the route.
pub fn custody_encoding(custody: Custody) -> Result<Value> {
    match custody {
        Custody::Owner => Ok(json!(NATIVE_ROUTE)),
        Custody::Policy => Ok(json!(VAULT_ROUTE)),
        Custody::Retired => Err(Error::unsupported("The Solana rail has no retired wallets")),
    }
}

/// How a tier is written: a Native wallet has none; a vault is `simple`, `common` or `custom`.
pub fn tier_encoding(tier: Option<Tier>) -> Result<Value> {
    match tier {
        None => Ok(Value::Null),
        Some(tier) => {
            serde_json::to_value(tier).map_err(|_| Error::config("Cannot encode the tier"))
        }
    }
}

/// The rail's fee range, in lamports.
pub fn fee_bounds() -> FeeBounds {
    FeeBounds {
        minimum: MIN_FEE_LAMPORTS,
        maximum_execution: MAX_EXECUTION_FEE_LAMPORTS,
        default_execution: fee(2, crate::packets::PAYMENT_BUDGET),
        default_deployment: DEFAULT_SETUP_LAMPORTS,
        decimals: 9,
        native_symbol: "SOL".into(),
    }
}

fn configured(config: &WalletConfig, document: Box<RawValue>) -> Result<Configuration> {
    let custody = match config.route {
        Route::Native => Custody::Owner,
        Route::Vault => Custody::Policy,
    };
    let info = ConfigurationInfo {
        network: config.network.clone(),
        wallet: config.wallet.clone(),
        owner: config.owner.clone(),
        agent: config.agent.clone(),
        server: config.server.clone(),
        source: config.policy_source.clone(),
        source_hash: config.source_hash,
        // No on-chain part binds a source prefix: the server evaluates the whole source, and a
        // Standard vault stores the values of its rules beside the source's hash.
        binding_hash: [0; 32],
        rules: config.rules.clone(),
        is_retired: false,
        module_digest: config.module_digest,
        policy_instance: config.policy_instance,
        asset: config.mint.clone(),
        asset_symbol: config.asset_symbol.clone(),
        asset_issuer: Some(config.mint.clone()),
        max_fee_units: config.max_fee_lamports,
        is_native_asset: false,
        fee_decimals: 9,
        payment_asset_decimals: u32::from(config.decimals),
        params: config.params.clone(),
        custody,
        custody_encoding: custody_encoding(custody)?,
        tier_encoding: tier_encoding(config.tier)?,
        tier: config.tier,
    };
    Ok(Configuration::new(info, document))
}

/// The configuration of a retained installation document on `network`. The document's own
/// bytes are kept.
pub fn configuration(network: &str, document: &[u8]) -> Result<Configuration> {
    let config = WalletConfig::decode(document)?;
    if networks::network(network)?.id != config.network {
        return Err(Error::config(
            "Retained installation belongs to another network",
        ));
    }
    let raw = std::str::from_utf8(document)
        .ok()
        .and_then(|text| RawValue::from_string(text.into()).ok())
        .ok_or_else(|| invalid("its encoding"))?;
    configured(&config, raw)
}

/// Whether an integer read of the type `ty` takes `value`.
fn int_fits(ty: crate::custom_plan::Type, value: i128) -> bool {
    use crate::custom_plan::Type;
    match ty {
        Type::I128 => true,
        Type::U64 => u64::try_from(value).is_ok(),
        Type::U32 => u32::try_from(value).is_ok(),
    }
}

/// The configuration of `config`, as its canonical document.
pub fn encode(config: &WalletConfig) -> Result<Configuration> {
    config.validate()?;
    let raw = serde_json::to_string(config)
        .ok()
        .and_then(|text| RawValue::from_string(text).ok())
        .ok_or_else(|| invalid("its encoding"))?;
    configured(config, raw)
}

/// The vault installation of `config` with `update` applied to its params: the same vault,
/// roles, source and rules.
pub fn with_params_of(
    config: &WalletConfig,
    update: &allowit_core::vendor::runtime::ParamsUpdate,
) -> Result<WalletConfig> {
    if config.route != Route::Vault {
        return Err(Error::unsupported(
            "A Native wallet's params are the server's: the owner approves a new policy",
        ));
    }
    let mut next = config.clone();
    next.params = update.apply(&config.params)?;
    next.validate()?;
    Ok(next)
}

/// The configuration `c` after its confirmed params update.
pub fn with_params(
    c: &Configuration,
    update: &allowit_core::vendor::runtime::ParamsUpdate,
) -> Result<Configuration> {
    encode(&with_params_of(&WalletConfig::decode(c.bytes())?, update)?)
}

/// A vault installation of the server's portable installation `i`: the vault of its owner and
/// policy instance, which holds the listed token. A Standard vault stores the canonical checks
/// that Core's derivation keeps on chain, with their values.
pub fn vault_installation(
    i: &allowit_core::vendor::runtime::PolicyInstallation,
) -> Result<WalletConfig> {
    use allowit_core::vendor::input::asset::Asset;
    let d = &i.description;
    let network = networks::network(&d.network)?.id;
    // The code that the server's template names for a Simple or Standard vault is the
    // network's vault program, or nothing. A Custom vault's code is its own check program.
    if i.tier != Tier::Custom
        && !d.module_digest.is_empty()
        && d.module_digest != hex32::encode(&vault::program_digest(network)?)
    {
        return Err(Error::config(
            "The template's wallet code is not this network's vault program",
        ));
    }
    let mint = match &i.asset {
        Asset::Token {
            issuer: Some(mint), ..
        }
        | Asset::Contract(mint) => mint.clone(),
        Asset::Installed => d.asset.clone(),
        _ => {
            return Err(Error::usage(
                "A vault holds a listed SPL token, named by its mint",
            ));
        }
    };
    let token = networks::tokens(network)
        .iter()
        .find(|token| token.issuer == Some(mint.as_str()))
        .ok_or_else(|| invalid("the network does not list the mint"))?;
    let rules = match i.tier {
        Tier::Simple => Vec::new(),
        Tier::Standard => {
            let rules = vault::standard_rules(&d.source)?;
            if rules.is_empty() {
                return Err(Error::usage(
                    "A Standard vault enforces at least one standard rule of its source on chain; this source keeps none: choose Simple",
                ));
            }
            rules
        }
        // The check program holds the on-chain part of the source; the vault stores no rules.
        Tier::Custom => Vec::new(),
    };
    // A Custom vault's code is the check program that the owner built from the source: the
    // description names its hash.
    let module_digest = match i.tier {
        Tier::Custom => hex32::decode(&d.module_digest).ok_or_else(|| {
            Error::usage("A Custom vault names the hash of the check program built from its source")
        })?,
        _ => vault::program_digest(network)?,
    };
    let mut config = WalletConfig {
        network: network.into(),
        policy_instance: i.policy_instance,
        wallet: String::new(),
        owner: d.owner.clone(),
        agent: d.agent.clone(),
        server: d.server.clone(),
        route: Route::Vault,
        tier: Some(i.tier),
        rules,
        mint,
        asset_symbol: token.code.into(),
        decimals: token.decimals,
        policy_source: d.source.clone(),
        source_hash: source_hash(&d.source),
        module_digest,
        params: d.params.clone(),
        max_fee_lamports: i.max_fee_units,
    };
    config.wallet = config.vault()?.expect("a vault route").state().to_string();
    if !d.wallet.is_empty() && d.wallet != config.wallet {
        return Err(Error::usage(
            "The installation names another wallet than the vault of its owner and policy instance",
        ));
    }
    config.validate()?;
    Ok(config)
}

/// The installation `c` with the policy that the owner approved. The wallet stays the same
/// account, so the owner, the mint and the agent stay: another agent is another wallet. A
/// vault's policy is on the ledger: it changes by an owner step, not by an approval.
pub fn with_policy(c: &Configuration, identity: PolicyIdentity) -> Result<Configuration> {
    let mut config = WalletConfig::decode(c.bytes())?;
    if config.route == Route::Vault {
        return Err(Error::unsupported(
            "A vault's policy is on the ledger: the owner changes its params by an owner step",
        ));
    }
    if identity.asset != config.mint
        || identity.asset_symbol != config.asset_symbol
        || identity.asset_issuer.as_deref() != Some(config.mint.as_str())
    {
        return Err(Error::usage(
            "The approved policy names another asset than the wallet holds",
        ));
    }
    if identity.agent != config.agent {
        return Err(Error::usage(
            "The approved policy names another agent; a wallet belongs to one agent",
        ));
    }
    config.policy_instance = identity.policy_instance;
    config.module_digest = identity.module_digest;
    config.source_hash = source_hash(&identity.source);
    config.policy_source = identity.source;
    config.params = identity.params;
    config.server = identity.server;
    config.max_fee_lamports = identity.max_fee_units;
    // A new server key is a new delegate; the wallet's own account stays.
    encode(&config)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::networks::{DEVNET, USDC_DEVNET};
    use crate::{KEYS, KeySigner};
    use allowit_core::vendor::{KeyProvider as _, runtime::Signer as _};

    pub(crate) fn address(seed: u8) -> String {
        KeySigner(KEYS.derive(&[seed; 32]).unwrap())
            .identity()
            .to_owned()
    }
    /// A valid installation: owner 1, agent 2, server 3, Devnet USDC.
    pub(crate) fn sample() -> WalletConfig {
        let source = "pub async fn evaluate(ctx:&Context)->PolicyResult{Ok(())}";
        let mut config = WalletConfig {
            network: DEVNET.into(),
            policy_instance: [5; 32],
            wallet: String::new(),
            owner: address(1),
            agent: address(2),
            server: address(3),
            route: Route::Native,
            tier: None,
            rules: Vec::new(),
            mint: USDC_DEVNET.into(),
            asset_symbol: "USDC".into(),
            decimals: 6,
            policy_source: source.into(),
            source_hash: source_hash(source),
            module_digest: [0; 32],
            params: BTreeMap::new(),
            max_fee_lamports: 20_000,
        };
        config.wallet = config.roles().unwrap().token_account().to_string();
        config
    }
    fn document(config: &WalletConfig) -> Vec<u8> {
        serde_json::to_vec(config).unwrap()
    }

    #[test]
    fn a_configuration_states_the_native_wallet_and_keeps_the_documents_bytes() {
        let config = sample();
        let bytes = document(&config);
        let c = configuration(DEVNET, &bytes).unwrap();
        assert_eq!(c.bytes(), bytes);
        assert_eq!(
            (c.custody, c.tier, c.is_retired, c.is_native_asset),
            (Custody::Owner, None, false, false)
        );
        assert_eq!(
            (c.fee_decimals, c.payment_asset_decimals, c.max_fee_units),
            (9, 6, 20_000)
        );
        assert_eq!(c.asset, USDC_DEVNET);
        assert_eq!(c.asset_issuer.as_deref(), Some(USDC_DEVNET));
        assert_eq!(c.custody_encoding, json!("native"));
        assert_eq!(c.wallet, config.wallet);
        assert!(c.rules.is_empty());
        assert_eq!(encode(&config).unwrap().bytes(), bytes);
        assert!(configuration("solana:devnet", &bytes).is_err());
    }

    #[test]
    fn a_document_is_refused_when_any_binding_is_off() {
        let change = |edit: &dyn Fn(&mut WalletConfig)| {
            let mut config = sample();
            edit(&mut config);
            configuration(DEVNET, &document(&config)).is_err()
        };
        // The wallet is the account that its roles derive: another agent or owner is another.
        assert!(change(&|c| c.wallet = address(9)));
        assert!(change(&|c| c.agent = address(9)));
        assert!(change(&|c| c.owner = address(9)));
        // The server takes no part in the wallet's address, but it is none of the other roles.
        assert!(!change(&|c| c.server = address(9)));
        assert!(change(&|c| c.server = c.agent.clone()));
        assert!(change(&|c| c.server = c.owner.clone()));
        assert!(change(&|c| c.network = "solana:devnet".into()));
        assert!(change(&|c| c.asset_symbol = "USDT".into()));
        assert!(change(&|c| c.decimals = 9));
        assert!(change(&|c| c.policy_source.push(' ')));
        assert!(change(&|c| c.policy_instance = [0; 32]));
        assert!(change(&|c| c.max_fee_lamports = 4_999));
        assert!(change(&|c| c.max_fee_lamports = 1_000_001));
        // A mint that the network does not list, with the wallet that it would derive.
        assert!(change(&|c| {
            c.mint = address(8);
            c.wallet = c.roles().unwrap().token_account().to_string();
        }));
        let mut extra: Value = serde_json::to_value(sample()).unwrap();
        extra["tier"] = json!("custom");
        assert!(configuration(DEVNET, &serde_json::to_vec(&extra).unwrap()).is_err());
        let mut upper: Value = serde_json::to_value(sample()).unwrap();
        upper["policyInstance"] = json!("05".repeat(31) + "0A");
        assert!(configuration(DEVNET, &serde_json::to_vec(&upper).unwrap()).is_err());
    }

    #[test]
    fn an_approved_policy_keeps_the_wallet_and_changes_what_the_owner_approved() {
        let config = sample();
        let c = encode(&config).unwrap();
        let identity = |edit: &dyn Fn(&mut PolicyIdentity)| {
            let mut identity = PolicyIdentity {
                policy_instance: [6; 32],
                module_digest: [7; 32],
                source: "pub async fn evaluate(ctx:&Context)->PolicyResult{Err(deny())}".into(),
                params: BTreeMap::new(),
                asset: USDC_DEVNET.into(),
                asset_symbol: "USDC".into(),
                asset_issuer: Some(USDC_DEVNET.into()),
                agent: address(2),
                server: address(4),
                max_fee_units: 30_000,
            };
            edit(&mut identity);
            identity
        };
        let approved = with_policy(&c, identity(&|_| {})).unwrap();
        assert_eq!(approved.wallet, config.wallet);
        assert_eq!(approved.policy_instance, [6; 32]);
        assert_eq!(approved.server, address(4));
        assert_eq!(approved.max_fee_units, 30_000);
        assert_eq!(approved.source_hash, source_hash(&approved.source));
        assert_ne!(approved.source_hash, config.source_hash);
        assert!(with_policy(&c, identity(&|i| i.agent = address(9))).is_err());
        assert!(with_policy(&c, identity(&|i| i.asset = address(8))).is_err());
        assert!(with_policy(&c, identity(&|i| i.asset_symbol = "SOL".into())).is_err());
        assert!(with_policy(&c, identity(&|i| i.server = address(2))).is_err());
        assert!(with_policy(&c, identity(&|i| i.max_fee_units = 1)).is_err());
        assert!(with_policy(&c, identity(&|i| i.policy_instance = [0; 32])).is_err());
    }

    /// A Standard vault of the sample's roles with a payment limit.
    pub(crate) fn vault_sample(tier: Tier) -> WalletConfig {
        let mut config = sample();
        config.route = Route::Vault;
        config.tier = Some(tier);
        config.module_digest = crate::vault::DEVNET_PROGRAM_SHA256;
        if tier == Tier::Standard {
            let source = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    Ok(())
}
";
            config.policy_source = source.into();
            config.source_hash = source_hash(source);
            config.rules = vec!["payment_limit".into()];
            config.params.insert(
                "payment_limit".into(),
                PolicyValue(allowit_core::AllowitValue::Int(5_000_000)),
            );
        }
        config.wallet = config.vault().unwrap().unwrap().state().to_string();
        config
    }

    /// A document of a wallet of the earlier Devnet program names that program by its wallet and
    /// its code hash; a new document names the program of new wallets.
    #[test]
    fn a_vault_document_names_the_program_whose_state_is_its_wallet() {
        let current = vault_sample(Tier::Simple);
        assert_eq!(
            current.vault().unwrap().unwrap().program,
            vault::DEVNET_PROGRAM
        );
        let mut earlier = current.clone();
        let mut held = current.vault().unwrap().unwrap();
        held.program = vault::DEVNET_EARLIER_PROGRAM;
        earlier.wallet = held.state().to_string();
        // The current program's code hash is not the earlier wallet's code.
        assert!(earlier.validate().is_err());
        earlier.module_digest = vault::DEVNET_EARLIER_PROGRAM_SHA256;
        earlier.validate().unwrap();
        assert_eq!(earlier.vault().unwrap().unwrap(), held);
        assert_ne!(
            earlier.token_account().unwrap(),
            current.token_account().unwrap()
        );
        // A wallet that neither program derives is refused.
        let mut neither = earlier.clone();
        neither.wallet = current.owner.clone();
        assert!(neither.validate().is_err());
    }

    /// A Custom document that names the shared rules program's code is a wallet of that program
    /// under the vault program whose state is its wallet: the program of new wallets, or the
    /// earlier one, whose wallets keep working. A Custom document of another code has a check
    /// program of its own under either.
    #[test]
    fn a_rules_document_names_the_rules_program_under_each_vault_program() {
        let mut current = vault_sample(Tier::Simple);
        current.tier = Some(Tier::Custom);
        current.module_digest = vault::RULES_DEVNET_SHA256;
        let mut earlier = current.clone();
        let mut held = current.vault().unwrap().unwrap();
        held.program = vault::DEVNET_EARLIER_PROGRAM;
        earlier.wallet = held.state().to_string();
        for (config, program) in [
            (&current, vault::DEVNET_PROGRAM),
            (&earlier, vault::DEVNET_EARLIER_PROGRAM),
        ] {
            config.validate().unwrap();
            let vault = config.vault().unwrap().unwrap();
            assert_eq!(vault.program, program);
            assert_eq!(vault.rules, Some(vault::RULES_DEVNET));
            assert_eq!(vault.check_program(), vault::RULES_DEVNET);
            assert_eq!(
                config.stored_policy().unwrap().check_program,
                vault::RULES_DEVNET.to_bytes()
            );
            // The rules program takes this vault program's states.
            vault::rules_serve(&config.network, &vault.program).unwrap();
            let mut own = config.clone();
            own.module_digest = [7; 32];
            let own = own.vault().unwrap().unwrap();
            assert_eq!((own.program, own.rules), (program, None));
            assert_eq!(own.check_program(), own.own_check_program());
        }
    }

    /// A Custom document that names the code of the earlier shared rules program of Devnet is a
    /// wallet of that program, at its address: its payments, withdrawals and close name the
    /// check state there. That program takes a state of the earlier vault program only.
    #[test]
    fn a_document_of_the_earlier_rules_program_keeps_that_program() {
        let mut config = vault_sample(Tier::Simple);
        config.tier = Some(Tier::Custom);
        config.module_digest = vault::RULES_DEVNET_EARLIER_SHA256;
        let roles = config.roles().unwrap();
        let mut held = Vault {
            program: vault::DEVNET_EARLIER_PROGRAM,
            owner: roles.owner,
            instance: config.policy_instance,
            mint: roles.mint,
            rules: Some(vault::RULES_DEVNET_EARLIER),
        };
        config.wallet = held.state().to_string();
        config.validate().unwrap();
        let vault = config.vault().unwrap().unwrap();
        assert_eq!(vault.program, vault::DEVNET_EARLIER_PROGRAM);
        assert_eq!(vault.rules, Some(vault::RULES_DEVNET_EARLIER));
        assert_eq!(
            config.stored_policy().unwrap().check_program,
            vault::RULES_DEVNET_EARLIER.to_bytes()
        );
        let rules = config.rules_program().unwrap();
        assert!(!rules.writes);
        // Under the vault program of new wallets it would never be served.
        let mut current = config.clone();
        held.program = vault::DEVNET_PROGRAM;
        current.wallet = held.state().to_string();
        assert!(current.vault().is_err());
    }

    /// A wallet of the interim Devnet rules deployment pays with the plan that the earlier
    /// translator made of its source, where the current translator refuses that source (two
    /// imports of one name), and with the current translator's plan.
    #[test]
    fn an_interim_rules_wallet_pays_with_either_translators_plan() {
        let mut config = vault_sample(Tier::Simple);
        config.tier = Some(Tier::Custom);
        config.module_digest = vault::RULES_DEVNET_INTERIM_SHA256;
        let source = "use allowit::AllowitContext;\nuse allowit::AllowitContext;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n    allowit::payment_limit(ctx, &ctx.params[\"cap\"])?;\n    Ok(())\n}\n";
        config.policy_source = source.into();
        config.source_hash = source_hash(source);
        config.params.insert(
            "cap".into(),
            PolicyValue(allowit_core::AllowitValue::Int(5_000_000)),
        );
        config.wallet = config.vault().unwrap().unwrap().state().to_string();
        config.validate().unwrap();
        assert!(matches!(crate::custom_plan::plan(source), Ok(Err(_))));
        let values = vault::check_values(&config.params).unwrap();
        let steps = crate::custom_plan::earlier_plan(source).unwrap().unwrap();
        let held = crate::custom_plan::values_blob(&steps, &values).unwrap();
        assert!(config.check_values().is_err());
        assert!(config.payment_check_values_hold(&held).unwrap());
        assert!(!config.payment_check_values_hold(&values).unwrap());
        // A source that both translators take pays with the current plan.
        let mut both = config.clone();
        let source = source.replace("use allowit::AllowitContext;\nuse", "use");
        both.policy_source = source.clone();
        both.source_hash = source_hash(&source);
        let current = both.check_values().unwrap();
        assert!(both.payment_check_values_hold(&current).unwrap());
    }

    #[test]
    fn a_vault_document_is_the_vault_of_its_owner_and_instance() {
        for tier in [Tier::Simple, Tier::Standard] {
            let config = vault_sample(tier);
            let bytes = document(&config);
            let c = configuration(DEVNET, &bytes).unwrap();
            assert_eq!(c.bytes(), bytes);
            assert_eq!((c.custody, c.tier), (Custody::Policy, Some(tier)));
            assert_eq!(c.custody_encoding, json!("vault"));
            assert_eq!(c.rules, config.rules);
            assert_ne!(config.token_account().unwrap().to_string(), config.wallet);
        }
        assert_eq!(vault_sample(Tier::Simple).kind(), WalletKind::Simple);
        assert_eq!(vault_sample(Tier::Standard).kind(), WalletKind::Standard);
        assert_eq!(sample().kind(), WalletKind::Native);
        // A Native document keeps its bytes: no tier and no rules are written.
        let native: Value = serde_json::to_value(sample()).unwrap();
        assert!(native.get("tier").is_none() && native.get("rules").is_none());
        let change = |tier: Tier, edit: &dyn Fn(&mut WalletConfig)| {
            let mut config = vault_sample(tier);
            edit(&mut config);
            configuration(DEVNET, &document(&config)).is_err()
        };
        // Another instance or owner is another vault; the agent does not name it.
        assert!(change(Tier::Standard, &|c| c.policy_instance = [6; 32]));
        assert!(change(Tier::Standard, &|c| c.owner = address(9)));
        assert!(!change(Tier::Standard, &|c| c.agent = address(9)));
        assert!(change(Tier::Standard, &|c| c.wallet =
            c.token_account().unwrap().to_string()));
        // Simple has no rules; Standard has rules whose values the vault can store.
        assert!(change(Tier::Simple, &|c| c.rules = vec!["payment_limit".into()]));
        assert!(change(Tier::Standard, &|c| c.rules.clear()));
        assert!(change(Tier::Standard, &|c| c
            .rules
            .push("call_limit".into())));
        assert!(change(Tier::Standard, &|c| c.rules = vec!["note".into()]));
        assert!(change(Tier::Standard, &|c| c.tier = Some(Tier::Custom)));
        assert!(change(Tier::Standard, &|c| c.tier = None));
        // A negative limit is refused before any owner signs it, as the vault refuses it.
        assert!(change(Tier::Standard, &|c| {
            c.params.insert(
                "payment_limit".into(),
                PolicyValue(allowit_core::AllowitValue::Int(-1)),
            );
        }));
        // The rules are the source's kept checks: a source that keeps none is no Standard vault.
        assert!(change(Tier::Standard, &|c| {
            c.policy_source =
                "pub fn execute(ctx: &AllowitContext) -> allowit::Result { Ok(()) }".into();
            c.source_hash = source_hash(&c.policy_source);
        }));
        // A Native document with a tier or rules is refused.
        let mut native = sample();
        native.tier = Some(Tier::Simple);
        assert!(configuration(DEVNET, &document(&native)).is_err());
    }

    #[test]
    fn the_rail_writes_its_routes_and_vault_tiers() {
        assert_eq!(custody_encoding(Custody::Owner).unwrap(), json!("native"));
        assert_eq!(custody_encoding(Custody::Policy).unwrap(), json!("vault"));
        assert!(custody_encoding(Custody::Retired).is_err());
        assert_eq!(tier_encoding(None).unwrap(), Value::Null);
        assert_eq!(tier_encoding(Some(Tier::Simple)).unwrap(), json!("simple"));
        assert_eq!(
            tier_encoding(Some(Tier::Standard)).unwrap(),
            json!("common")
        );
        assert_eq!(tier_encoding(Some(Tier::Custom)).unwrap(), json!("custom"));
        let bounds = fee_bounds();
        assert_eq!(
            (bounds.minimum, bounds.default_execution, bounds.decimals),
            (5_000, 10_001, 9)
        );
        assert!(bounds.default_execution <= bounds.maximum_execution);
    }
}
