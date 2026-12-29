//! The rail's runtime: what a server or a client does with a Native wallet on the ledger.
//!
//! The server evaluates the policy of a Native wallet before it prepares a payment; this runtime
//! builds no policy context. What it guarantees is the rest: the prepared transaction is the
//! requested transfer and nothing else, both keys sign the same bytes, the ledger is asked before
//! anything is called lost, and a receipt is what the ledger moved.
//!
//! A status is `Prepared` again only on the proof of a lapse: a finalized block height past the
//! blockhash's last valid block height with no status for the signature. Until then an unknown
//! outcome stays unknown.
use crate::config::{self, Route, WalletConfig, hex32};
use crate::lifetime::{self, Preparation};
use crate::native::{Address, OwnerStep, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM, Wallet, fee};
use crate::owner::{Account, Ledger, Status as Seen};
use crate::packets::{
    self, CodeDoc, CodeStep, OpKind, OwnerDoc, OwnerSignedDoc, PACKETS, PreparedDoc, ReceiptDoc,
    Received, Request, SignedDoc, SignedPacket, SnapshotDoc, Transfer, VaultOp, check_request,
    decode, message_hash, packet, payment_message, request_hash,
};
use crate::payment::{self, Finalized, Receipts};
use allowit_core::vendor::{
    RuntimeProvider,
    config::ServerAuthority,
    error::{Error, Result},
    profiles::Description,
    runtime::{
        Accounting, Action, Evaluator, ExpenseBound, FeeCeiling, Installation,
        OWNER_TRANSACTION_EXPIRED, ObservedAuthorization, OperationOutcome, OwnerAction,
        OwnerPacket, OwnerSigned, PacketProvider as _, Prepared, Problem, Receipt, RequestPacket,
        Resources, SendingAccounts, Settlement, Signature, Signed, Signer, Snapshot, Status, Terms,
        Usage, Validity, owner::Configuration,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use sha2::{Digest, Sha256};
use solana_hash::Hash;
use std::sync::Arc;

mod owner_pass;
#[cfg(test)]
mod reservation_tests;

type Retain<'a, T> = Box<dyn FnOnce(&T) -> Result<()> + 'a>;
/// An account's balance of a mint before and after a transaction, as its receipt states it.
type BalanceChange<'a> = &'a dyn Fn(&Address, &Address) -> Option<(u64, u64)>;

/// The longest life that the rail states for a prepared payment or owner step, in seconds. It is
/// an upper bound, and not the life itself: that is the life of the blockhash, which is about 36
/// seconds on Devnet (the module `lifetime`). A client refuses a step that states more.
pub const MAX_VALIDITY_SECS: u64 = 60;

/// A finalized bank: its block height, and the time of its block where the node states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bank {
    pub height: u64,
    pub time: Option<u64>,
}

/// A deployed program as the finalized bank holds it: whether nobody can change its code, and
/// the SHA-256 of that code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Program {
    pub immutable: bool,
    pub digest: [u8; 32],
}

/// Everything the runtime reads from and writes to the ledger.
pub trait Chain: Ledger + Receipts + Send + Sync {
    /// The program deployed at `address` under the upgradeable loader, or `None` when the
    /// finalized bank holds no such program there. A ledger that cannot read programs serves
    /// no wallet that needs one.
    fn program(&self, _address: &Address) -> Result<Option<Program>> {
        Ok(None)
    }
    /// Simulate the owner pause and check cleanup without a signature or ledger writes.
    /// False means the check program rejected the cleanup instruction's account list.
    fn supports_check_cleanup(&self, _probe: &crate::native::Prepared) -> Result<bool> {
        Err(Error::uncertain(
            "The ledger cannot check Custom cleanup support",
        ))
    }
    /// The code buffer at `address` under the upgradeable loader, or `None` when the finalized
    /// bank holds no buffer there.
    fn buffer(&self, address: &Address) -> Result<Option<crate::loader::CodeBuffer>> {
        Ok(self
            .loader_account(address)?
            .and_then(|held| crate::loader::buffer(&held.data)))
    }
    /// The account at `address` when the upgradeable loader owns it, from the finalized bank,
    /// whole: a code buffer is far larger than the accounts that [`Ledger::account`] reads.
    /// `None` for no account and for an account of another program.
    fn loader_account(&self, _address: &Address) -> Result<Option<crate::loader::Held>> {
        Ok(None)
    }
    /// The finalized bank now.
    fn bank(&self) -> Result<Bank>;
    /// The block height of the finalized block at `slot`: the ledger of a transaction in that
    /// block, as its receipt names it. Heights count blocks and slots count leader turns, so
    /// the two differ wherever a slot was skipped. A height that cannot be read is an uncertain
    /// error.
    fn block_height(&self, slot: u64) -> Result<u64>;
    /// The account at `address`, if any, as one read of the finalized bank holds it, with the
    /// block height of that bank. A read whose height cannot be established is an uncertain
    /// error.
    fn account_at(&self, address: &Address) -> Result<(u64, Option<Account>)>;
    /// Read accounts from one finalized bank, with its block height. A ledger without a
    /// batch read can use individual reads only when they all report the same height.
    fn accounts_at(&self, addresses: &[Address]) -> Result<(u64, Vec<Option<Account>>)> {
        let mut height = None;
        let mut accounts = Vec::with_capacity(addresses.len());
        for address in addresses {
            let (observed, account) = self.account_at(address)?;
            if height.is_some_and(|height| height != observed) {
                return Err(Error::uncertain(
                    "The wallet changed banks during the read. Try again.",
                ));
            }
            height = Some(observed);
            accounts.push(account);
        }
        let height = height.ok_or_else(|| Error::usage("An account read needs an address"))?;
        Ok((height, accounts))
    }
    /// The signatures of the finalized transactions that name `address` starting at
    /// `start`, newest first, from a node at slot `min_slot` or later.
    /// A read can stop at its own bound before reaching `start`: it then
    /// keeps what it read and says that the history is not complete, which proves no absence.
    fn history(&self, address: &Address, start: HistoryStart, min_slot: u64) -> Result<History>;
    /// [`Self::history`], read a page at a time: after each page the read passes `page` the
    /// signatures that the page added, and it stops when `page` returns `true`. A read that
    /// stops early is not complete. A ledger that reads its history at once passes nothing, and
    /// the caller searches the signatures that it returns.
    fn history_pages(
        &self,
        address: &Address,
        start: HistoryStart,
        min_slot: u64,
        _page: &mut dyn FnMut(&[[u8; 64]]) -> bool,
    ) -> Result<History> {
        self.history(address, start, min_slot)
    }
    /// Read a blockhash's validity window. The prepared height is an optional search hint for
    /// the ledger's implementation. A complete read covers all finalized blocks where the
    /// hash could be used and is taken from a bank past that window. `message` is the message
    /// that a carrier holds: a read that sees the account keys and signatures of each
    /// transaction lists first those with exactly its keys whose fee payer signed `message`,
    /// since only they carry it; the rest stay newest first.
    fn authorization_history(
        &self,
        address: &Address,
        _message: &[u8],
        hash: Hash,
        _last_valid_hint: u64,
        min_slot: u64,
    ) -> Result<History> {
        self.history(address, HistoryStart::Blockhash(hash), min_slot)
    }
    /// Whether the finalized bank of a node at the slot `min_slot` or past it still takes a
    /// transaction with `blockhash`, and the slot of that bank.
    fn blockhash_valid(&self, blockhash: &Hash, min_slot: u64) -> Result<BlockhashRead>;
    /// Whether the confirmed bank takes a transaction with `blockhash`, and the slot of that
    /// bank. A new transaction names a confirmed blockhash, and the finalized bank does not know
    /// it for about 13 seconds. So a `true` here says that a finalized "no" is no expiry. A
    /// `false` proves nothing: only the finalized bank proves an expiry.
    fn blockhash_confirmed(&self, blockhash: &Hash) -> Result<BlockhashRead> {
        self.blockhash_valid(blockhash, 0)
    }
    /// The block time in Unix seconds of the finalized bank at `slot`, if available.
    fn block_time(&self, _slot: u64) -> Option<u64> {
        None
    }
}

/// What one read of a blockhash gave ([`Chain::blockhash_valid`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockhashRead {
    /// The slot of the finalized bank that answered.
    pub slot: u64,
    /// Whether that bank takes a transaction with the blockhash. A bank that does not know the
    /// blockhash, since it is behind the bank that gave it, says no too. A finalized bank does so
    /// for each fresh blockhash.
    pub valid: bool,
}

/// The oldest point a finalized address history needs to include.
#[derive(Clone, Copy, Debug)]
pub enum HistoryStart {
    /// Only for searches that do not prove a payment's absence.
    Time(u64),
    /// A proof covering the full validity window of the signed recent blockhash.
    Blockhash(Hash),
}

/// What one read of an account's history gave ([`Chain::history`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct History {
    /// The signatures that the read listed, newest first.
    pub signatures: Vec<[u8; 64]>,
    /// Whether they are every transaction since the point asked for.
    pub complete: bool,
    /// The finalized bank that the read is of: its slot and its block height. A transaction
    /// that this bank or a bank before it finalized is listed.
    pub slot: u64,
    pub height: u64,
}

/// The transaction that carried a payment's message, if the history held one, and that
/// history ([`Runtime::carried_at`]).
struct Carried {
    finalized: Option<Finalized>,
    history: History,
    lapsed: bool,
}

/// What the reads of a payment's blockhash said ([`Runtime::carried_at`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashState {
    /// The finalized or the confirmed bank still takes a transaction with it.
    Live,
    /// Neither bank takes one with it: it expired, or both are behind the one that gave it.
    Expired,
    /// No bank answered.
    Unknown,
}

impl HashState {
    fn of(read: Option<BlockhashRead>) -> Self {
        match read {
            Some(bank) if bank.valid => Self::Live,
            Some(_) => Self::Expired,
            None => Self::Unknown,
        }
    }
}

fn payment_expired() -> Error {
    Error::usage("The signed payment expired")
}

/// The absence of a transaction in a history that the read did not reach to the end.
fn incomplete() -> Error {
    Error::uncertain(
        "The wallet's finalized history could not be read completely; it does not prove the absence of the payment",
    )
}

/// The agent's own read of a payment authorization ([`Runtime::read_authorization`]).
#[derive(Clone, Debug, Default)]
pub struct AuthorizationRead {
    /// The receipt of the transaction that carried it, a failed one too.
    pub receipt: Option<Receipt>,
    /// That transaction's signature: a later read asks for it by this signature.
    pub carrier: Option<[u8; 64]>,
    /// The slot of a finalized bank that still takes the authorization's blockhash.
    pub valid_at: Option<u64>,
    /// The authorization ended and moved nothing: nobody can settle it any more.
    pub lapsed: bool,
}

/// What the agent's journal knows of a payment authorization, for its own read of it
/// ([`Runtime::read_authorization`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct AuthorizationKnown<'a> {
    /// The signature of the transaction that an earlier read or the server named as its carrier.
    pub carrier: Option<&'a [u8; 64]>,
    /// The slot of the bank, finalized or confirmed, at which the agent's earlier read found its
    /// blockhash valid.
    pub valid_at: Option<u64>,
    /// The Unix time at which the agent signed it, by the agent's clock.
    pub signed_at: Option<u64>,
    /// For an older record without a signing time, the agent's time of its first status read.
    pub legacy_read_at: Option<u64>,
}

/// What a receipt is checked against ([`Runtime::receipt_of`]).
#[derive(Clone, Copy)]
enum Against<'a> {
    /// The retained signed bytes: the ledger's transaction is exactly them.
    Wire(&'a [u8]),
    /// The retained message of a payment authorization: the ledger's transaction carries it,
    /// with the signature of the fee payer that settled it.
    Message(&'a [u8]),
    /// Nothing: the receipt is the ledger's answer as it is.
    Nothing,
}

/// The refusal code of a payment that the rail does not prepare or sign: Core's catalogue entry
/// for an agent's operation that the wallet refused. `details.reason` names the rule.
pub const OPERATION_REFUSED: &str = "operation_refused";

/// No payment is prepared, admitted or signed in the last two minutes of a UTC day (plan, section
/// 7). The daily limits count by UTC day, and a payment signed then can settle on the next day.
pub const DAY_END_MARGIN_SECS: u64 = 120;

/// A payment authorization that the seller's facilitator settles is not prepared, admitted or
/// signed in the last twelve minutes of a UTC day, unless its own deadline assertion ends it
/// with that day. The server counts a payment in the UTC day in which it is signed, and the
/// facilitator can settle the authorization for as long as its blockhash lives: 150 blocks,
/// about 75 seconds, and longer on a ledger that runs late. The margin is the two minutes of
/// every payment and ten more for such a ledger. A ledger that needs longer than that for 150
/// blocks is outside this bound.
pub const AUTHORIZATION_DAY_END_MARGIN_SECS: u64 = 720;

/// Refuse at `now`, in Unix seconds, when the UTC day ends within [`DAY_END_MARGIN_SECS`].
pub fn day_end(now: u64) -> Result<()> {
    day_end_within(now, DAY_END_MARGIN_SECS)
}

/// [`day_end`] for the payment of `request`: a payment authorization without a deadline
/// assertion that ends by the end of the UTC day of `now` takes
/// [`AUTHORIZATION_DAY_END_MARGIN_SECS`]. With such an assertion the ledger fails its
/// transaction on the next day, so it moves nothing there, and it takes the margin of every
/// payment.
pub(crate) fn payment_day_end(request: &Request, now: u64) -> Result<()> {
    let day_ends = now - now % 86_400 + 86_400;
    let settles_later = request.facilitator().is_some()
        && request
            .purchase_deadline()
            .is_none_or(|deadline| deadline > day_ends);
    day_end_within(
        now,
        if settles_later {
            AUTHORIZATION_DAY_END_MARGIN_SECS
        } else {
            DAY_END_MARGIN_SECS
        },
    )
}

fn day_end_within(now: u64, margin: u64) -> Result<()> {
    let left = 86_400 - now % 86_400;
    if left <= margin {
        return Err(Error::coded(
            OPERATION_REFUSED,
            format!(
                "The Solana rail signs no {what} in the last {margin} seconds of a UTC day, because the daily limits count by UTC day. Nothing was signed. Ask again in {left} seconds.",
                what = if margin == DAY_END_MARGIN_SECS {
                    "payment"
                } else {
                    "payment that a seller can settle on the next day"
                }
            ),
        )
        .with_details(json!({"reason": "utc_day_end", "retryAfterSecs": left})));
    }
    Ok(())
}

/// Allowance for a host clock ahead of or behind the ledger's block time, in seconds.
const HISTORY_CLOCK_MARGIN_SECS: u64 = 600;

fn route_custody(route: Route) -> allowit_core::vendor::runtime::owner::Custody {
    use allowit_core::vendor::runtime::owner::Custody;
    match route {
        Route::Native => Custody::Owner,
        Route::Vault => Custody::Policy,
    }
}

/// The public profile of an installed wallet: its installation and the owner's consent to its
/// policy source. A server imports it; an agent's client carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Bundle {
    pub version: u8,
    pub policy_id: String,
    pub config: WalletConfig,
    pub consent: Consent,
}

/// The owner's signature over the consent message of `payload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Consent {
    pub payload: Value,
    /// The owner's signature of the message, base58.
    pub signature: String,
}

/// The text that the owner signs for `payload`: one line that says what it is, then the
/// payload's JSON with its keys in order.
pub fn consent_message(payload: &Value) -> Result<String> {
    Ok(format!(
        "Allowit: I approve this policy source for my wallet.\n{}",
        serde_json::to_string(payload).map_err(|_| Error::config("Cannot encode the consent"))?
    ))
}

/// The consent payload of an installation: what the owner's signature binds.
#[allow(clippy::too_many_arguments)]
pub fn consent_payload(
    config: &WalletConfig,
    policy_id: &str,
    revision: u32,
    ir_hash: &str,
    language: &str,
    rules: &[String],
    params: &Value,
    params_hash: &str,
) -> Value {
    json!({
        "policyId": policy_id,
        "revision": revision,
        "network": config.network,
        "wallet": config.wallet,
        "route": config::custody_encoding(route_custody(config.route)).unwrap_or_default(),
        "policyInstance": hex32::encode(&config.policy_instance),
        "source": config.policy_source,
        "sourceHash": hex32::encode(&config.source_hash),
        "irHash": ir_hash,
        "moduleDigest": hex32::encode(&config.module_digest),
        "mint": config.mint,
        "agent": config.agent,
        "server": config.server,
        "maxFeeLamports": config.max_fee_lamports,
        "language": language,
        "tier": config::tier_encoding(config.tier).unwrap_or_default(),
        "rules": rules,
        "params": params,
        "paramsHash": params_hash,
    })
}

impl Bundle {
    /// Check the bundle by itself: a valid installation, and the owner's signature over a
    /// consent that names this installation.
    pub fn validate(&self) -> Result<Wallet> {
        let bad = |what: &str| Error::config(format!("Invalid Solana wallet profile: {what}"));
        let wallet = self.config.validate()?;
        if self.version != 1 || self.policy_id.is_empty() || self.policy_id.len() > 128 {
            return Err(bad("its version or policy id"));
        }
        let payload = &self.consent.payload;
        let same = |key: &str, value: Value| payload.get(key) == Some(&value);
        if !(same("policyId", json!(self.policy_id))
            && same("network", json!(self.config.network))
            && same("wallet", json!(self.config.wallet))
            && same(
                "route",
                config::custody_encoding(route_custody(self.config.route))?,
            )
            && match self.config.tier {
                // A Native consent written before vaults existed may leave the tier out.
                None => payload.get("tier").is_none_or(Value::is_null),
                Some(_) => same("tier", config::tier_encoding(self.config.tier)?),
            }
            && same(
                "policyInstance",
                json!(hex32::encode(&self.config.policy_instance)),
            )
            && same("source", json!(self.config.policy_source))
            && same("sourceHash", json!(hex32::encode(&self.config.source_hash)))
            && same(
                "moduleDigest",
                json!(hex32::encode(&self.config.module_digest)),
            )
            && same("mint", json!(self.config.mint))
            && same("agent", json!(self.config.agent))
            && same("server", json!(self.config.server))
            && same("maxFeeLamports", json!(self.config.max_fee_lamports)))
        {
            return Err(bad("the consent names another installation"));
        }
        let signature = bs58::decode(&self.consent.signature)
            .into_vec()
            .map_err(|_| bad("the consent's signature"))?;
        payment::verify(
            &wallet.owner,
            consent_message(payload)?.as_bytes(),
            &signature,
        )
        .map_err(|_| bad("the owner did not sign this consent"))?;
        Ok(wallet)
    }
}

/// The name of the server's public wallet descriptor.
pub const DESCRIPTOR_PROFILE: &str = "allowit-wallet-v1";

/// The server's public descriptor of an installed wallet (`allowit-wallet-v1`): the wallet's
/// installation, the policy that the server approved for it, and for a Native wallet the owner's
/// approval of its source. An agent's client imports it, and the server imports it for each
/// payment of a Native wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Descriptor {
    pub version: u8,
    pub profile: String,
    pub network: String,
    pub policy_id: String,
    pub source_hash: String,
    pub ir_hash: String,
    pub module_digest: String,
    pub wallet: String,
    pub route: Value,
    pub config: WalletConfig,
    pub endpoints: Endpoints,
    pub language: String,
    pub portable: Portable,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_approval: Option<SourceApproval>,
}

/// The server's endpoints of a descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoints {
    pub execute: String,
    pub status: String,
}

/// The portable policy of a descriptor, as the server's draft holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Portable {
    pub language: String,
    pub source_hash: String,
    pub tier: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    pub params: serde_json::Map<String, Value>,
    pub params_hash: String,
    /// Display only.
    pub asset: Value,
    pub unresolved: Vec<String>,
    /// Display only.
    pub build: Value,
    /// Display only.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub kinds: std::collections::BTreeMap<String, String>,
}

/// The owner's approval of a Native wallet's policy source, as the server keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceApproval {
    pub revision: u32,
    pub signatures: Vec<DetachedSignature>,
}

/// One signature of an approval: its signer's address and the signature's bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DetachedSignature {
    pub signer: String,
    pub signature: Vec<u8>,
}

impl Descriptor {
    /// Check the descriptor by itself: a valid installation that its own fields name, and for a
    /// Native wallet the owner's signature over the consent that the server's approval names.
    /// A vault has no such approval: its importer reads the vault on the ledger instead.
    pub fn validate(&self) -> Result<Wallet> {
        let bad = |what: &str| Error::config(format!("Invalid Solana wallet profile: {what}"));
        let wallet = self.config.validate()?;
        let c = &self.config;
        if self.version != 1
            || self.profile != DESCRIPTOR_PROFILE
            || self.policy_id.is_empty()
            || self.policy_id.len() > 128
        {
            return Err(bad("its version, profile or policy id"));
        }
        if self.network != c.network
            || self.wallet != c.wallet
            || self.source_hash != hex32::encode(&c.source_hash)
            || self.module_digest != hex32::encode(&c.module_digest)
            || self.route != config::custody_encoding(route_custody(c.route))?
            || self.language != self.portable.language
            || self.portable.source_hash != self.source_hash
            || !self.portable.unresolved.is_empty()
        {
            return Err(bad("its fields name another installation than its config"));
        }
        match (c.route, &self.source_approval) {
            (Route::Vault, None) => Ok(wallet),
            (Route::Vault, Some(_)) => Err(bad("a vault has no source approval")),
            (Route::Native, None) => Err(bad("the owner's approval of its source is missing")),
            (Route::Native, Some(approval)) => {
                if approval.signatures.is_empty() || approval.signatures.len() > 20 {
                    return Err(bad("the owner's approval of its source"));
                }
                let portable = &self.portable;
                let payload = consent_payload(
                    c,
                    &self.policy_id,
                    approval.revision,
                    &self.ir_hash,
                    &portable.language,
                    &portable.rules,
                    &Value::Object(portable.params.clone()),
                    &portable.params_hash,
                );
                let message = consent_message(&payload)?;
                // The owner alone approves a Native wallet's source: every signature is the
                // owner's, over the consent that this descriptor names.
                for signature in &approval.signatures {
                    if signature.signer != c.owner {
                        return Err(bad("its source approval has another signer than the owner"));
                    }
                    payment::verify(&wallet.owner, message.as_bytes(), &signature.signature)
                        .map_err(|_| bad("the owner did not sign this consent"))?;
                }
                Ok(wallet)
            }
        }
    }
}

/// A wallet's public profile, in either form that this rail reads: the owner's own [`Bundle`]
/// (`policy export`), or the server's [`Descriptor`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PublicProfile {
    Owner(Box<Bundle>),
    Server(Box<Descriptor>),
}

impl PublicProfile {
    /// The profile of `bytes`, in either form; nothing else.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let invalid = || Error::config("Invalid Solana wallet profile");
        if let Ok(bundle) = serde_json::from_slice::<Bundle>(bytes) {
            return Ok(Self::Owner(Box::new(bundle)));
        }
        serde_json::from_slice::<Descriptor>(bytes)
            .map(|descriptor| Self::Server(Box::new(descriptor)))
            .map_err(|_| invalid())
    }

    pub fn policy_id(&self) -> &str {
        match self {
            Self::Owner(bundle) => &bundle.policy_id,
            Self::Server(descriptor) => &descriptor.policy_id,
        }
    }

    pub fn config(&self) -> &WalletConfig {
        match self {
            Self::Owner(bundle) => &bundle.config,
            Self::Server(descriptor) => &descriptor.config,
        }
    }

    #[cfg(test)]
    pub(crate) fn config_mut(&mut self) -> &mut WalletConfig {
        match self {
            Self::Owner(bundle) => &mut bundle.config,
            Self::Server(descriptor) => &mut descriptor.config,
        }
    }

    /// Check the profile by itself ([`Bundle::validate`], [`Descriptor::validate`]).
    pub fn validate(&self) -> Result<Wallet> {
        match self {
            Self::Owner(bundle) => bundle.validate(),
            Self::Server(descriptor) => descriptor.validate(),
        }
    }
}

/// The description that hosts read of an installation.
fn description(config: &WalletConfig, policy_id: &str) -> Description {
    Description {
        network: config.network.clone(),
        wallet: config.wallet.clone(),
        agent: config.agent.clone(),
        policy_id: policy_id.into(),
        owner: config.owner.clone(),
        server: config.server.clone(),
        asset: config.mint.clone(),
        asset_symbol: config.asset_symbol.clone(),
        source: config.policy_source.clone(),
        source_hash: hex32::encode(&config.source_hash),
        module_digest: hex32::encode(&config.module_digest),
        params: config.params.clone(),
    }
}

/// What the ledger holds at a wallet's token account.
pub(crate) struct Held {
    pub(crate) delegate: Option<Address>,
    pub(crate) allowance: u64,
    pub(crate) balance: u64,
}

/// The rail's runtime over one network's ledger.
pub struct Runtime {
    pub network: &'static str,
    pub chain: Arc<dyn Chain>,
    /// The server's sending accounts, for a code transaction. On this rail the server's own
    /// key pays and signs each: the buffer of a wallet's check program is an account of that
    /// key, so that the owner's creation finds it from the installation alone.
    pub sender: Option<Arc<dyn SendingAccounts>>,
}

impl Runtime {
    pub fn new(network: &str, chain: Arc<dyn Chain>) -> Result<Self> {
        Ok(Self {
            network: crate::networks::network(network)?.id,
            chain,
            sender: None,
        })
    }

    /// The server's runtime, whose code transactions `sender` signs.
    pub fn with_sender(mut self, sender: Arc<dyn SendingAccounts>) -> Self {
        self.sender = Some(sender);
        self
    }

    /// The installation's document, on this runtime's network.
    fn config(&self, i: &Installation) -> Result<(WalletConfig, Wallet)> {
        let config = WalletConfig::decode(i.config.get().as_bytes())?;
        if config.network != self.network {
            return Err(Error::config(
                "The installation belongs to another network than this runtime",
            ));
        }
        let wallet = config.roles()?;
        Ok((config, wallet))
    }

    /// The wallet's token account as the finalized bank holds it; `None` when it is closed.
    pub(crate) fn held(&self, wallet: &Wallet) -> Result<Option<Held>> {
        self.chain
            .account(&wallet.token_account())?
            .map(|account| Self::held_in(wallet, &account))
            .transpose()
    }

    /// What `account`, read at the wallet's address, holds as the wallet's token account. An
    /// account of another length, or whose bytes are not those of the wallet's token account, is
    /// refused.
    pub(crate) fn held_in(wallet: &Wallet, account: &Account) -> Result<Held> {
        if account.owner != TOKEN_PROGRAM
            || account.data.len() != TOKEN_ACCOUNT_LEN as usize
            || !wallet.is_token_account(&account.data)
        {
            return Err(Error::config(
                "The wallet's address holds another account than its token account",
            ));
        }
        let data = &account.data;
        let u64_at = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().expect("8 bytes"));
        let delegate = (data[72..76] == [1, 0, 0, 0])
            .then(|| Address::new_from_array(data[76..108].try_into().expect("32 bytes")));
        Ok(Held {
            allowance: if delegate.is_some() { u64_at(121) } else { 0 },
            delegate,
            balance: u64_at(64),
        })
    }

    /// The recipient's token account of the wallet's mint, as the finalized bank holds it. A
    /// payment to anything else fails on the ledger and costs the fee, so it is refused before
    /// anything is prepared or signed. Opening that account is the recipient's step.
    pub(crate) fn recipient_ready(&self, wallet: &Wallet, recipient: &str) -> Result<Address> {
        let at: Address = recipient
            .parse()
            .map_err(|_| Error::usage("The recipient is not a Solana address"))?;
        Self::token_account_ready(wallet, recipient, self.chain.account(&at)?)
    }

    /// [`Self::recipient_ready`] for the account that one read of `recipient` gave: the owner
    /// of that ready token account of the wallet's mint.
    fn token_account_ready(
        wallet: &Wallet,
        recipient: &str,
        account: Option<Account>,
    ) -> Result<Address> {
        let refused = |what: String| {
            Error::coded(
                OPERATION_REFUSED,
                format!("The recipient {recipient} {what}. Nothing was signed."),
            )
            .with_details(json!({"reason": "recipient_token_account", "recipient": recipient}))
        };
        let mint = wallet.mint;
        let Some(account) = account else {
            return Err(refused(format!(
                "has no account on the ledger. A payment goes to a token account of the mint {mint}: the recipient opens one, and the agent asks again"
            )));
        };
        if account.owner != TOKEN_PROGRAM || account.data.len() != TOKEN_ACCOUNT_LEN as usize {
            return Err(refused(format!(
                "is not a token account. A payment goes to the recipient's token account of the mint {mint}, not to its wallet address"
            )));
        }
        if account.data[0..32] != mint.to_bytes() {
            return Err(refused(format!(
                "is a token account of another mint than {mint}, the wallet's token"
            )));
        }
        match account.data[108] {
            1 => Ok(Address::new_from_array(
                account.data[32..64].try_into().expect("32 bytes"),
            )),
            2 => Err(refused(
                "is frozen by its mint's freeze authority and can receive nothing".into(),
            )),
            _ => Err(refused("is not an initialized token account".into())),
        }
    }

    /// The account that the Native payment of `request` credits can receive it. A transfer
    /// names the payee's wallet address, as a vault transfer does, and the payment of a
    /// seller's challenge names the seller's: either payment credits the associated token
    /// account of that address and the wallet's mint, which the address must own. A missing
    /// account is refused: opening it is the payee's step, and nothing here creates it. A
    /// token account named in place of the wallet address is refused too.
    pub(crate) fn payee_ready(&self, wallet: &Wallet, request: &Request) -> Result<()> {
        let named = &request.recipient;
        let purchase = request.purchase.is_some();
        let payee: Address = named.parse().map_err(|_| {
            Error::usage(if purchase {
                "The seller's pay-to address is not a Solana address"
            } else {
                "The recipient is not a Solana address"
            })
        })?;
        let mint = wallet.mint;
        let at = crate::x402::associated_token_account(&payee, &mint);
        let refused = |what: String| {
            Error::coded(
                OPERATION_REFUSED,
                format!("The recipient {named} {what}. Nothing was signed."),
            )
            .with_details(json!({
                "reason": "recipient_token_account",
                "recipient": named,
                "destination": at.to_string(),
            }))
        };
        let destination = self.chain.account(&at)?;
        let missing = destination.is_none();
        let owner = match Self::token_account_ready(wallet, &at.to_string(), destination) {
            Ok(owner) => owner,
            Err(mut error) if purchase => {
                error.message = format!(
                    "The seller {named} is paid at its associated token account. {}",
                    error.message
                );
                return Err(error);
            }
            Err(mut error) => {
                // The payee's own account is read only when its destination is not ready, to
                // name a token account that stands in place of the wallet address.
                let token_account = self.chain.account(&payee)?.is_some_and(|account| {
                    account.owner == TOKEN_PROGRAM
                        && account.data.len() == TOKEN_ACCOUNT_LEN as usize
                });
                if token_account {
                    return Err(refused(
                        "is a token account. A payment from this wallet names the payee's wallet address and goes to that address's associated token account".into(),
                    ));
                }
                if missing {
                    return Err(refused(format!(
                        "has no associated token account {at} of the mint {mint}: the recipient opens its associated token account of mint {mint}, and the agent asks again"
                    )));
                }
                error.message = format!(
                    "The recipient {named} is paid at its associated token account. {}",
                    error.message
                );
                return Err(error);
            }
        };
        // The payee can still hand the account to another owner before the payment runs. The
        // payment checks the owner again on the ledger and fails then, so it never credits an
        // account that the payee no longer owns.
        if owner != payee {
            let who = if purchase { "seller" } else { "recipient" };
            return Err(Error::coded(
                OPERATION_REFUSED,
                format!(
                    "The associated token account {at} of the {who} {named} belongs to another owner. Nothing was signed."
                ),
            )
            .with_details(json!({"reason": "recipient_token_account", "recipient": named})));
        }
        Ok(())
    }

    /// The finalized transaction that carried the message of the prepared payment `doc`,
    /// whoever paid its fee. A payment moves the wallet's token account, so its transaction
    /// names it. An incomplete search returns an uncertain error unless it finds the carrier.
    fn carried(&self, doc: &PreparedDoc) -> Result<Option<Finalized>> {
        let read = self.carried_at(doc, 0, None)?;
        if read.finalized.is_none() && !read.history.complete {
            return Err(incomplete());
        }
        Ok(read.finalized)
    }

    /// The carrier of the prepared payment `doc`, or the proof that it lapsed. `hash` is what a
    /// read of its blockhash said; without one the blockhash is read here, at `min_slot`.
    ///
    /// A blockhash that a finalized bank no longer takes: the finalized blocks of its validity
    /// window are read first. They hold every transaction that could carry the payment, so a
    /// complete read of them finds the carrier or proves the lapse, however long the wallet's
    /// history before that window is. Only when those blocks do not answer is the address
    /// index searched for a carrier.
    ///
    /// A blockhash that is still valid, or that no bank answered for: the address index is
    /// searched first, and a complete search without a carrier under a valid blockhash is the
    /// answer. Otherwise the blocks of the window are read. The prepared height only helps
    /// locate archived blocks.
    fn carried_at(
        &self,
        doc: &PreparedDoc,
        min_slot: u64,
        hash: Option<HashState>,
    ) -> Result<Carried> {
        let message = STANDARD
            .decode(&doc.message)
            .map_err(|_| Error::config("Invalid prepared payment"))?;
        let account = doc.config.token_account()?;
        let blockhash = payment::blockhash(&message)?;
        let hash = hash.unwrap_or_else(|| {
            let bank = self.chain.blockhash_valid(&blockhash, min_slot).ok();
            match self.live_ahead(&blockhash, bank) {
                Some(_) => HashState::Live,
                None => HashState::of(bank),
            }
        });
        let window = |from: u64| -> Result<Carried> {
            let mut window = self.chain.authorization_history(
                &account,
                &message,
                blockhash,
                doc.last_valid_block_height,
                from,
            )?;
            let (finalized, readable) = self.find_carrier(&message, &window.signatures);
            window.complete &= readable;
            let lapsed = finalized.is_none() && window.complete;
            Ok(Carried {
                finalized,
                history: window,
                lapsed,
            })
        };
        let expired = (hash == HashState::Expired).then(|| window(min_slot));
        if let Some(Ok(read)) = &expired
            && (read.finalized.is_some() || read.lapsed)
        {
            return expired.expect("read above");
        }
        // Each page of the address index is searched as it arrives: a carrier on the first page
        // is found without reading the wallet's older activity.
        let (mut finalized, mut readable, mut checked) = (None, true, 0);
        let index = self
            .chain
            .history_pages(&account, HistoryStart::Time(0), min_slot, &mut |page| {
                checked += page.len();
                let (found, all_read) = self.find_carrier(&message, page);
                readable &= all_read;
                finalized = found;
                finalized.is_some()
            })
            .map(|mut history| {
                if finalized.is_none() {
                    let rest = history.signatures.get(checked..).unwrap_or_default();
                    let (found, all_read) = self.find_carrier(&message, rest);
                    readable &= all_read;
                    finalized = found;
                }
                history.complete &= readable;
                Carried {
                    finalized,
                    history,
                    lapsed: false,
                }
            });
        if index.as_ref().is_ok_and(|read| read.finalized.is_some()) {
            return index;
        }
        // The blocks of the window were read and gave neither a carrier nor a proof: the index
        // held no carrier either, so their answer stands.
        if let Some(read) = expired {
            return read;
        }
        if hash == HashState::Live && index.as_ref().is_ok_and(|read| read.history.complete) {
            return index;
        }
        window(index.as_ref().map_or(min_slot, |read| read.history.slot))
    }

    /// The slot of a confirmed bank that takes `blockhash`, when the finalized read `bank` does
    /// not say that it is valid. The finalized bank is then only behind the block that gave the
    /// blockhash. This read can only stop a lapse: it never proves one.
    fn live_ahead(&self, blockhash: &Hash, bank: Option<BlockhashRead>) -> Option<u64> {
        if bank.is_some_and(|bank| bank.valid) {
            return None;
        }
        let ahead = self.chain.blockhash_confirmed(blockhash).ok()?;
        ahead.valid.then_some(ahead.slot)
    }

    /// The finalized transaction among `signatures` that carried `message`, and whether every
    /// transaction before it could be read. An unreadable transaction might have been the
    /// carrier: a search that met one proves no absence.
    fn find_carrier(&self, message: &[u8], signatures: &[[u8; 64]]) -> (Option<Finalized>, bool) {
        let mut readable = true;
        for signature in signatures {
            let finalized = match self.chain.transaction(signature) {
                Ok(Some(finalized)) => finalized,
                Ok(None) | Err(_) => {
                    readable = false;
                    continue;
                }
            };
            // Version 1 starts with a version byte and places signatures at the end. A
            // payment authorization signs a legacy message, so a v1 transaction cannot carry
            // it. The answer must be that transaction: its fee payer signed it with the listed
            // signature. A reply that only starts as one, such as a truncated one, could
            // stand in the place of the carrier and shows nothing.
            if finalized.wire.first() == Some(&payment::V1_PREFIX) {
                readable &= payment::v1_fee_payer_signed(&finalized.wire, signature);
                continue;
            }
            let Some(carried_message) = finalized
                .wire
                .first()
                .filter(|count| (1..128).contains(*count))
                .and_then(|count| finalized.wire.get(1 + 64 * usize::from(*count)..))
                .filter(|message| !message.is_empty())
            else {
                readable = false;
                continue;
            };
            // The answer must be the transaction of that signature as the ledger holds it: a
            // message that its fee payer did not sign, such as a truncated one, could be the
            // carrier's and shows nothing.
            if finalized.wire.get(1..65) != Some(&signature[..])
                || !payment::fee_payer_signed(&finalized.wire)
            {
                readable = false;
                continue;
            }
            if carried_message == message {
                let message_at = finalized.wire.len() - message.len();
                let (signatures, _) = finalized.wire[1..message_at].as_chunks::<64>();
                let verified = signatures.len() == usize::from(message[0])
                    && payment::account_keys(message).is_ok_and(|keys| {
                        keys.len() >= signatures.len()
                            && keys.iter().zip(signatures).all(|(key, signature)| {
                                payment::verify(key, message, signature).is_ok()
                            })
                    });
                if !verified {
                    // This answer can prove neither settlement nor absence.
                    readable = false;
                    continue;
                }
                return (Some(finalized), readable);
            }
        }
        (None, readable)
    }

    /// The receipt of the transaction `signature` when it carried the message of the payment
    /// authorization `p`, read by that signature. Later activity of the wallet's token account
    /// can make its history longer than [`Self::carried`] reads; a read by the signature does
    /// not depend on it. `None` when the ledger holds no finalized transaction of that
    /// signature, or one that carried another message.
    pub fn observe_carrier(&self, p: &Signed, signature: &[u8; 64]) -> Result<Option<Receipt>> {
        let not_carried = || Error::config("Only a payment authorization is carried");
        let SignedPacket::Payment(doc) = SignedPacket::read(&p.0)? else {
            return Err(not_carried());
        };
        if doc.validate()?.is_some() {
            return Err(not_carried());
        }
        self.observe_prepared_carrier(&doc.prepared, signature, &doc.agent_signature()?)
    }

    /// Verify a finalized carrier against the prepared payment and the agent's retained
    /// signature. The carrier supplies the server's and the facilitator's signatures.
    pub(crate) fn observe_prepared_carrier(
        &self,
        prepared: &PreparedDoc,
        signature: &[u8; 64],
        agent_signature: &[u8; 64],
    ) -> Result<Option<Receipt>> {
        if prepared.request.facilitator().is_none() {
            return Err(Error::config("Only a payment authorization is carried"));
        }
        if prepared.config.network != self.network {
            return Err(Error::config("The payment belongs to another network"));
        }
        let (wallet, message) = prepared.validate()?;
        let Some(finalized) = self.chain.transaction(signature)? else {
            return Ok(None);
        };
        let places = crate::x402::MAX_SIGNATURES;
        let message_at = 1 + 64 * places;
        if finalized.wire.first().copied().map(usize::from) != Some(places)
            || finalized.wire.get(1..65) != Some(&signature[..])
            || finalized.wire.get(message_at..) != Some(message.as_slice())
        {
            return Ok(None);
        }
        let keys = payment::account_keys(&message)?;
        let (signatures, _) = finalized.wire[1..message_at].as_chunks::<64>();
        for (key, signed) in keys.iter().zip(signatures) {
            if *key == wallet.agent && signed != agent_signature {
                return Ok(None);
            }
            payment::verify(key, &message, signed)?;
        }
        self.receipt_of(
            &finalized,
            Against::Message(&message),
            Some((&wallet, &prepared.config, &prepared.request)),
        )
        .map(Some)
    }

    /// Where a payment authorization stands: the seller's facilitator settles it, so the
    /// ledger is asked for the transaction that carried it. Without one it stays handed over
    /// while its blockhash lives. Past the blockhash's last valid height, with no transaction
    /// of it in the history, it lapsed: it ended and moved nothing. The height is that of the
    /// bank that the history is of: a node that did not finalize the transaction yet is also
    /// before that height, and proves no lapse.
    ///
    /// `Failed` states the lapse and nothing else. A carrier that the ledger failed ends the
    /// authorization by its receipt, which names the facilitator's signature and the fee that
    /// it paid: a status has no place for them, and a caller that took `Failed` without a
    /// receipt for the lapse would lose both. So the authorization of a failed carrier stays
    /// `Submitted` here, and [`RuntimeProvider::observe`] gives the receipt that ends it.
    fn authorization_status(&self, doc: &PreparedDoc) -> Result<Status> {
        let read = self.carried_at(doc, 0, None)?;
        Ok(match read.finalized {
            Some(finalized) if finalized.failed => Status::Submitted,
            Some(_) => Status::Confirmed,
            None if !read.history.complete => return Err(incomplete()),
            None if read.lapsed => {
                // The heights and the history of another network's endpoint prove no lapse.
                self.endpoint_network()?;
                Status::Failed
            }
            None => Status::Submitted,
        })
    }

    /// The agent's own read of the payment authorization `p`, which proves the authorization's
    /// validity window from finalized ledger blocks. The carrier is read by its signature when
    /// the agent's journal names one (`known.carrier`, as [`Self::observe_carrier`]). Then the
    /// blockhash is read, and, when `search` is set, the wallet's history since the ledger
    /// issued that hash. The history checks the issuing block's hash before using it as a
    /// cutoff, including for older records without a signing time. A read
    /// without `search` hands over the authorization without reading the history.
    ///
    /// Without a transaction that carried it, the authorization lapsed when a finalized bank
    /// no longer takes its blockhash, that bank is past the bank that gave the blockhash, and
    /// the finalized history of its validity window holds no transaction of it:
    /// the blockhash then expired, and every transaction that could carry the payment is in
    /// that history. The bank must be later than the slot where the agent found the
    /// blockhash valid. Without that observation, it needs a block time at least
    /// [`HISTORY_CLOCK_MARGIN_SECS`] after the latest time it could have been signed. This
    /// allows for clock skew when ruling out a bank behind the one that issued the blockhash.
    /// A read that finds the blockhash valid returns its bank's slot for the next read. The
    /// confirmed bank answers for a blockhash that the finalized bank does not know yet.
    pub fn read_authorization(
        &self,
        p: &Signed,
        known: AuthorizationKnown<'_>,
        search: bool,
    ) -> Result<AuthorizationRead> {
        if let Some(named) = known.carrier
            && let Ok(Some(receipt)) = self.observe_carrier(p, named)
        {
            return Ok(AuthorizationRead {
                receipt: Some(receipt),
                carrier: Some(*named),
                ..Default::default()
            });
        }
        let SignedPacket::Payment(doc) = SignedPacket::read(&p.0)? else {
            return Err(Error::config("Only a payment authorization is carried"));
        };
        if doc.validate()?.is_some() {
            return Err(Error::config("Only a payment authorization is carried"));
        }
        if doc.prepared.config.network != self.network {
            return Err(Error::config("The payment belongs to another network"));
        }
        let wire = STANDARD
            .decode(&doc.wire)
            .map_err(|_| Error::config("Invalid signed payment"))?;
        let message = wire
            .get(193..)
            .ok_or_else(|| Error::config("Invalid signed payment"))?;
        let blockhash = payment::blockhash(message)?;
        let bank = self
            .chain
            .blockhash_valid(&blockhash, known.valid_at.unwrap_or(0))
            .ok();
        // A finalized bank does not know a fresh blockhash yet. The confirmed bank then says that
        // it is valid, and its slot is kept: a later finalized bank past that slot has either
        // seen the block of the blockhash or finalized another fork, where it never runs.
        let ahead = self.live_ahead(&blockhash, bank);
        let bank = bank.filter(|_| ahead.is_none());
        let valid_at = ahead.or(bank.filter(|bank| bank.valid).map(|bank| bank.slot));
        if !search {
            return Ok(AuthorizationRead {
                valid_at,
                ..Default::default()
            });
        }
        // The finalized history is read as it stands when only the confirmed bank knows the hash.
        let (min_slot, state) = match (ahead, bank) {
            (Some(_), _) => (0, HashState::Live),
            (None, Some(bank)) => (bank.slot, HashState::of(Some(bank))),
            (None, None) => (known.valid_at.unwrap_or(0), HashState::Unknown),
        };
        let read = match self.carried_at(&doc.prepared, min_slot, Some(state)) {
            Ok(read) => read,
            Err(_) if valid_at.is_some() => {
                return Ok(AuthorizationRead {
                    valid_at,
                    ..Default::default()
                });
            }
            Err(error) => return Err(error),
        };
        if let Some(finalized) = read.finalized {
            let carrier: [u8; 64] = finalized
                .wire
                .get(1..65)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| Error::config("Invalid transaction of the ledger"))?;
            let wallet = doc.prepared.config.roles()?;
            let receipt = self.receipt_of(
                &finalized,
                Against::Message(message),
                Some((&wallet, &doc.prepared.config, &doc.prepared.request)),
            )?;
            return Ok(AuthorizationRead {
                receipt: Some(receipt),
                carrier: Some(carrier),
                ..Default::default()
            });
        }
        let Some(bank) = bank.filter(|bank| !bank.valid) else {
            return Ok(AuthorizationRead {
                valid_at,
                ..Default::default()
            });
        };
        let lapsed = read.lapsed
            && match (known.valid_at, known.signed_at.or(known.legacy_read_at)) {
                (Some(valid_at), _) => bank.slot > valid_at,
                (None, Some(signed_by)) => self.chain.block_time(bank.slot).is_some_and(|time| {
                    time >= signed_by.saturating_add(HISTORY_CLOCK_MARGIN_SECS)
                }),
                (None, None) => false,
            };
        if lapsed {
            // The banks and the history of another network's endpoint prove no lapse.
            self.endpoint_network()?;
        }
        Ok(AuthorizationRead {
            lapsed,
            ..Default::default()
        })
    }

    fn observed(
        &self,
        config: &WalletConfig,
        wallet: &Wallet,
        accounting: Option<&Accounting>,
    ) -> Result<Snapshot> {
        if config.route == Route::Vault {
            return self.vault_observed(config, accounting);
        }
        // The server keeps the counters of a Native wallet: the ledger holds none.
        let accounting = accounting.cloned().ok_or_else(|| {
            Error::config("A Native wallet requires the server's own account of its usage")
        })?;
        let bank = self.chain.bank()?;
        let held = self
            .held(wallet)?
            .ok_or_else(|| Error::config("The wallet's token account is closed"))?;
        // A payment needs the wallet's own delegate with an allowance. The owner stops the
        // wallet by approving it nothing, so the wallet keeps naming its server; a wallet without
        // its own delegate was revoked or approved someone else. Neither the agent nor the server
        // can pay then.
        let paused = held.delegate != Some(wallet.delegate()) || held.allowance == 0;
        let evidence = SnapshotDoc {
            config: config.clone(),
            observed_height: bank.height,
            observed_at: bank.time,
            delegate: held.delegate.map(|delegate| delegate.to_string()),
            allowance: held.allowance,
            balance: held.balance,
            vault: None,
        };
        Ok(Snapshot {
            accounting,
            observed_height: bank.height,
            paused,
            params: config.params.clone(),
            state: Default::default(),
            evidence: packet(self.network, &evidence)?,
        })
    }

    fn prepared_doc(
        &self,
        i: &Installation,
        p: &Prepared,
    ) -> Result<(PreparedDoc, Wallet, Vec<u8>)> {
        let (config, _) = self.config(i)?;
        let doc: PreparedDoc = decode(&p.0)?;
        // Only a payment that the rail makes now is admitted or signed.
        let (wallet, message) = doc.validate_signable()?;
        if doc.config != config {
            return Err(Error::config(
                "The prepared payment belongs to another installation",
            ));
        }
        Ok((doc, wallet, message))
    }

    /// The receipt of the finalized transaction `finalized`. Against retained bytes the
    /// receipt is checked: the ledger's transaction is those bytes, and a payment that
    /// succeeded moved exactly what its request asks. Against nothing the receipt is the
    /// ledger's answer as it is: it states what the token balances show, or no transfer where
    /// they show none, and the caller verifies it against its own packet.
    fn receipt_of(
        &self,
        finalized: &Finalized,
        against: Against<'_>,
        transfer: Option<(&Wallet, &WalletConfig, &Request)>,
    ) -> Result<Receipt> {
        let differs = |what: &str| {
            Error::config(format!(
                "The ledger's transaction differs from the retained one: {what}"
            ))
        };
        let checked = !matches!(against, Against::Nothing);
        let wire = &finalized.wire[..];
        let signatures = usize::from(*wire.first().unwrap_or(&0));
        let message = wire
            .get(1 + 64 * signatures..)
            .filter(|message| signatures > 0 && !message.is_empty())
            .ok_or_else(|| differs("its form"))?;
        let same = match against {
            Against::Wire(retained) => wire == retained,
            Against::Message(retained) => message == retained,
            Against::Nothing => true,
        };
        if !same {
            return Err(differs("its bytes"));
        }
        let mut received = None;
        let moved = match transfer {
            Some((wallet, config, request)) if !finalized.failed => {
                match Self::effects(finalized, message, wallet, config, request) {
                    Ok((moved, back)) => {
                        let short = match (&request.operation, &back) {
                            (Some(operation), Some(back)) => back.units < operation.min_out,
                            (None, None) => false,
                            _ => true,
                        };
                        if checked && (moved.units != request.units || short) {
                            return Err(differs("the amount that moved"));
                        }
                        received = back;
                        Some(moved)
                    }
                    Err(what) if checked => return Err(differs(what)),
                    Err(_) => None,
                }
            }
            _ => None,
        };
        packets::receipt(&ReceiptDoc {
            network: self.network.into(),
            transaction_hash: message_hash(message),
            signature: bs58::encode(&wire[1..65]).into_string(),
            failed: finalized.failed,
            slot: finalized.slot,
            block_time: finalized.block_time,
            // The ledger of a receipt is the block that holds its transaction, as Core's
            // settlement names it: the height of that block, which a later read gives again.
            observed_height: self.chain.block_height(finalized.slot)?,
            fee_lamports: finalized.fee,
            transfer: moved,
            wire: STANDARD.encode(wire),
            received,
        })
    }

    /// What the payment of `request` moved in the finalized transaction whose message is
    /// `message`, as the ledger's token balances show it: what left the wallet, and what a vault
    /// operation gave back. A transfer's debit is its recipient's credit. Balances that show no
    /// such movement are an error that names what is missing.
    fn effects(
        finalized: &Finalized,
        message: &[u8],
        wallet: &Wallet,
        config: &WalletConfig,
        request: &Request,
    ) -> std::result::Result<(Transfer, Option<Received>), &'static str> {
        let keys = payment::account_keys(message).map_err(|_| "its form")?;
        let change_of = |account: &Address, mint: &Address| {
            let index = keys.iter().position(|key| key == account)?;
            finalized
                .balances
                .iter()
                .find(|balance| balance.index == index && balance.mint == *mint)
                .map(|balance| (balance.before, balance.after))
        };
        if let Some(operation) = &request.operation {
            let (moved, back) = Self::vault_op_effects(config, request, operation, &change_of)?;
            return Ok((moved, Some(back)));
        }
        // A payment credits the associated token account of the payee's wallet address that it
        // names, from a vault and from a Native wallet alike.
        let recipient: Address = match config.route {
            Route::Native => {
                let named: Address = request.recipient.parse().map_err(|_| "the recipient")?;
                let associated = crate::x402::associated_token_account(&named, &wallet.mint);
                // A transfer of the rail's earlier form credited the token account that it
                // named: its message names no associated token account of that account.
                if request.purchase.is_some() || keys.contains(&associated) {
                    associated
                } else {
                    named
                }
            }
            Route::Vault => {
                Self::vault_destination(config, &request.recipient).map_err(|_| "the recipient")?
            }
        };
        let change = |account: &Address| change_of(account, &wallet.mint);
        let source = config.token_account().map_err(|_| "the wallet's balance")?;
        let (before, after) = change(&source).ok_or("the wallet's balance")?;
        let debit = before.checked_sub(after).ok_or("the wallet's balance")?;
        let (before, after) = change(&recipient).ok_or("the recipient's balance")?;
        let credit = after.checked_sub(before).ok_or("the recipient's balance")?;
        if debit != credit {
            return Err("the amount that moved");
        }
        Ok((
            Transfer {
                mint: config.mint.clone(),
                recipient: request.recipient.clone(),
                units: debit,
            },
            None,
        ))
    }

    /// What a vault operation that succeeded moved, from the change of each token account of
    /// the wallet (`change` gives an account's balance before and after for a mint): what left
    /// the wallet, the assets of a deposit or the shares of a redeem, and what came back. The
    /// caller compares them with the operation's amount and minimum.
    fn vault_op_effects(
        config: &WalletConfig,
        request: &Request,
        operation: &VaultOp,
        change: BalanceChange<'_>,
    ) -> std::result::Result<(Transfer, Received), &'static str> {
        let vault = config
            .vault()
            .ok()
            .flatten()
            .ok_or("a Native wallet makes no vault operation")?;
        let (out, back) = packets::op_tokens(config, request).map_err(|_| "the vault")?;
        let back = back.ok_or("the vault")?;
        let account = |mint: &Address| {
            if *mint == vault.mint {
                vault.token_account()
            } else {
                vault.share_account(mint)
            }
        };
        let (before, after) = change(&account(&out), &out).ok_or("the wallet's balance")?;
        let debit = before.checked_sub(after).ok_or("the wallet's balance")?;
        // A redeem's or a deposit's credit account may be opened by the transaction itself: no
        // balance before it is none.
        let (before, after) = change(&account(&back), &back).ok_or("what the vault gave back")?;
        let credit = after
            .checked_sub(before)
            .ok_or("what the vault gave back")?;
        Ok((
            Transfer {
                mint: out.to_string(),
                recipient: request.recipient.clone(),
                units: debit,
            },
            Received {
                operation: operation.kind,
                mint: back.to_string(),
                units: credit,
            },
        ))
    }

    /// The vault operation of `action` on a vault of `config`, as a request carries it: the
    /// tokenized vault, the amount and the operation. `None` for a transfer.
    fn vault_op_of(action: &Action) -> Result<Option<(String, u64, VaultOp)>> {
        let positive = |value: i128, what: &str| -> Result<u64> {
            u64::try_from(value)
                .ok()
                .filter(|units| *units > 0)
                .ok_or_else(|| Error::usage(format!("{what} is a positive count of base units")))
        };
        Ok(match action {
            Action::Transfer { .. } => None,
            Action::Deposit {
                vault,
                assets,
                min_shares,
            } => Some((
                vault.clone(),
                positive(*assets, "A deposit's assets")?,
                VaultOp {
                    kind: OpKind::Deposit,
                    min_out: positive(*min_shares, "A deposit's least shares")?,
                },
            )),
            Action::Redeem {
                vault,
                shares,
                min_assets,
            } => Some((
                vault.clone(),
                positive(*shares, "A redeem's shares")?,
                VaultOp {
                    kind: OpKind::Redeem,
                    min_out: positive(*min_assets, "A redeem's least assets")?,
                },
            )),
        })
    }

    /// What a vault operation of `request` adds to its wallet's figures, as the vault counts
    /// it: Core's amount of the operation (a deposit's assets, a redeem's least assets), no gas,
    /// since the server's key pays the fee, and the conversion that the payment binds as spent.
    /// `None` for a transfer, whose debit the server counts.
    pub(crate) fn vault_op_usage(doc: &PreparedDoc) -> Option<Usage> {
        let operation = doc.request.operation.as_ref()?;
        let conversion = doc.vault.as_ref().map_or(0, |binding| binding.conversion);
        Some(Usage {
            amount_units: i128::from(match operation.kind {
                OpKind::Deposit => doc.request.units,
                OpKind::Redeem => operation.min_out,
            }),
            gas_units: 0,
            spent_units: i128::from(conversion),
            unpriced: false,
        })
    }

    /// The signed packet `p`, when it is this network's and `now` is before its end.
    fn in_time(&self, p: &Signed, now: u64) -> Result<SignedPacket> {
        let doc = SignedPacket::read(&p.0)?;
        doc.validate_for_submission()?;
        if doc.network() != self.network {
            return Err(Error::config("The payment belongs to another network"));
        }
        if now >= doc.expires_at() {
            return Err(payment_expired());
        }
        Ok(doc)
    }

    /// Send `wire` once and say what is known afterwards.
    fn send(&self, wire: &[u8], signature: &[u8; 64]) -> Result<Status> {
        if self.chain.submit(wire).is_ok() {
            return Ok(Status::Submitted);
        }
        // A refusal proves nothing by itself: the ledger says whether it holds the transaction.
        // A read that fails after it proves nothing either: the node may have taken the
        // transaction and lost its answer. The submission is unknown then, never an error that
        // a host could read as a rejection and answer with a second signature.
        Ok(
            match self.chain.observe(signature).map(|seen| seen.status) {
                Ok(Seen::Finalized { .. } | Seen::Pending) => Status::Submitted,
                Ok(Seen::Unknown) | Err(_) => Status::SubmissionUnknown,
            },
        )
    }

    /// [`RuntimeProvider::prepare_code_within`] and [`RuntimeProvider::prepare_code_until`] for a
    /// Custom wallet. The transaction's own bound is `validity.expires_at`, and at most one
    /// blockhash from `validity.now`; a bound that is not after `validity.now` signs nothing.
    fn prepare_check_code(
        &self,
        config: &WalletConfig,
        code: &[u8],
        max_fee: u64,
        validity: Validity,
    ) -> Result<Option<Signed>> {
        if validity.expires_at <= validity.now {
            return Err(Error::usage(
                "The time bound of the code transaction is not after its start: nothing was signed",
            ));
        }
        let preparation = Preparation::begin(validity.now);
        let upload = self.check_buffer_pieces(config, code)?;
        let Some(piece) = upload.pieces.first() else {
            return Ok(None);
        };
        let sender = self.sender.as_ref().ok_or_else(|| {
            Error::unsupported(
                "This runtime has no sending account of the server: it prepares no code transaction",
            )
        })?;
        // The buffer is an account of the server's key, so that key pays and signs.
        let account = sender.account()?;
        if account != config.server {
            return Err(Error::config(
                "On the Solana rail the server's own key sends a code transaction: the sending account is another key",
            ));
        }
        if max_fee < config::MIN_FEE_LAMPORTS {
            return Err(Error::usage(
                "The fee limit is below the fee of one signature",
            ));
        }
        self.endpoint_network()?;
        let (recent, ends_at) = preparation.blockhash(&*self.chain)?;
        let message = crate::native::Prepared::new(
            &upload.instructions(piece),
            &upload.server,
            recent.blockhash,
        )?;
        let bytes = message.message_bytes();
        let signature = sender.sign_bytes(&account, bytes)?;
        payment::verify(&upload.server, bytes, &signature)?;
        let mut wire = vec![1u8];
        wire.extend_from_slice(&signature);
        wire.extend_from_slice(bytes);
        let step = match piece {
            crate::loader::Piece::Create | crate::loader::Piece::TakeOver { .. } => {
                CodeStep::Create
            }
            crate::loader::Piece::Write { offset, bytes } => CodeStep::Write {
                offset: *offset,
                len: bytes.len() as u32,
                digest: Sha256::digest(bytes).into(),
            },
            crate::loader::Piece::HandOver => CodeStep::HandOver {
                owner: config.owner.clone(),
            },
        };
        let doc = CodeDoc {
            version: 1,
            network: self.network.into(),
            wallet: config.wallet.clone(),
            account,
            buffer: upload.buffer_at.to_string(),
            step,
            transaction_hash: message_hash(bytes),
            last_valid_block_height: recent.last_valid_height,
            created_at: validity.now,
            expires_at: validity.expires_at.min(ends_at),
            wire: STANDARD.encode(wire),
        };
        doc.validate()?;
        Ok(Some(Signed(packet(self.network, &doc)?)))
    }

    /// The ledger's endpoint serves this runtime's network: the network's id is the head of its
    /// genesis hash. An endpoint of another network decides nothing of a step and gets no signed
    /// bytes. A read that fails is the caller's to classify.
    pub(crate) fn endpoint_network(&self) -> Result<()> {
        crate::owner::endpoint_network(&*self.chain, self.network)
    }

    fn vault_reservation_lapsed(&self, doc: &PreparedDoc) -> Result<bool> {
        let (Some(binding), Some(vault)) = (&doc.vault, doc.config.vault()?) else {
            return Ok(false);
        };
        self.endpoint_network()?;
        let bank = self.chain.bank()?;
        vault_lapse_proved(
            bank,
            doc.last_valid_block_height,
            binding.expires_at,
            (binding.created_slot, binding.nonce),
            || {
                let (height, account) = self.chain.account_at(&vault.state())?;
                let Some(account) = account.filter(|account| account.owner == vault.program) else {
                    return Ok(None);
                };
                let state = crate::vault::VaultState::decode(&account.data)?;
                Ok(Some((height, state.created_slot, state.nonce)))
            },
        )
    }

    /// Whether the ledger proves that the signed payment never ran and can no longer run,
    /// whatever height the server gave for its blockhash and whether or not the node still knows
    /// its signature. A vault refuses it from the expiry that the message binds, and its nonce
    /// shows that it did not run. Another wallet's proof is [`RuntimeProvider::lapsed`]: the
    /// message's own blockhash expired, and the linked blocks since it hold no such message.
    pub(crate) fn payment_ended(&self, doc: &SignedDoc, packet: &Signed) -> Result<bool> {
        let prepared = packets::prepared(&doc.prepared)?;
        if doc.prepared.vault.is_some() {
            self.reservation_lapsed(&prepared, Some(packet), Some(Status::Prepared))
        } else {
            self.lapsed(&prepared)
        }
    }

    fn owner_doc(&self, p: &OwnerSigned) -> Result<(OwnerSignedDoc, Vec<u8>, [u8; 64])> {
        let doc: OwnerSignedDoc = decode(&p.0)?;
        let signature = doc.validate()?;
        if doc.original.network != self.network {
            return Err(Error::config("The owner step belongs to another network"));
        }
        let wire = STANDARD
            .decode(&doc.wire)
            .map_err(|_| Error::config("Invalid owner step"))?;
        Ok((doc, wire, signature))
    }
}

fn vault_lapse_proved(
    bank: Bank,
    last_valid_height: u64,
    expiry: u64,
    original: (u64, u64),
    read: impl FnOnce() -> Result<Option<(u64, u64, u64)>>,
) -> Result<bool> {
    if bank.height <= last_valid_height || bank.time.is_none_or(|time| time < expiry) {
        return Ok(false);
    }
    Ok(read()?.is_some_and(|(height, created, nonce)| {
        height >= bank.height && (created, nonce) == original
    }))
}

fn unsupported(what: &str) -> Error {
    Error::unsupported(format!("A Native wallet of the Solana rail {what}"))
}

fn units(value: i128) -> Result<u64> {
    u64::try_from(value)
        .ok()
        .filter(|units| *units > 0)
        .ok_or_else(|| Error::usage("An amount is a positive count of base units"))
}

impl RuntimeProvider for Runtime {
    fn verify_endpoint(&self) -> Result<()> {
        self.endpoint_network()
    }

    /// A ledger read that the network did not answer, or that its node turned away before it
    /// read it (HTTP 429), decided nothing: the server answers 503 `network_unavailable`, and
    /// the caller sends the same request ID again. An owner step that the owner's account cannot
    /// pay for keeps its code. Any other error is Core's default refusal.
    fn problem(&self, error: &Error) -> Problem {
        if error.code == crate::plugin::NETWORK_UNAVAILABLE && error.api_code.is_none() {
            return Problem {
                status: 503,
                code: allowit_core::vendor::owner_session::NETWORK_UNAVAILABLE,
                message: error.to_string(),
                details: Some(json!({"retry": "same_request_id"})),
            };
        }
        let low = error.api_code.as_deref() == Some(crate::owner::OWNER_BALANCE_LOW);
        Problem {
            status: 409,
            code: if low {
                crate::owner::OWNER_BALANCE_LOW
            } else {
                ""
            },
            message: error.to_string(),
            details: None,
        }
    }

    fn discover_snapshot(
        &self,
        configuration: &Configuration,
        accounting: Option<&Accounting>,
    ) -> Result<Snapshot> {
        let config = WalletConfig::decode(configuration.bytes())?;
        if config.network != self.network {
            return Err(Error::config(
                "The installation belongs to another network than this runtime",
            ));
        }
        self.observed(&config, &config.roles()?, accounting)
    }

    fn current_height(&self) -> Result<u64> {
        Ok(self.chain.bank()?.height)
    }

    /// A Solana transaction is looked up by its signature, which a 32-byte name does not hold:
    /// the caller observes the signed packet instead ([`Self::observe_transaction`]).
    fn observe_hash(&self, _: &[u8; 32]) -> Result<Option<Receipt>> {
        Err(Error::unsupported(
            "The Solana rail looks a transaction up by its signed packet, not by a 32-byte hash",
        ))
    }

    /// The receipt of the transaction of the signed packet `p`, found by the packet's own
    /// signature, or `None` while the finalized ledger holds none. The receipt is the ledger's
    /// answer and is not checked against `p`: it states the transaction that the ledger holds
    /// under that signature and what its token balances show, and the caller verifies it. An
    /// endpoint of another network answers nothing of the transaction, so it is refused before
    /// the read.
    fn observe_transaction(&self, p: &Signed) -> Result<Option<Receipt>> {
        let doc = SignedPacket::read(&p.0)?;
        let signature = doc.validate()?;
        if doc.network() != self.network {
            return Err(Error::config("The payment belongs to another network"));
        }
        self.endpoint_network()?;
        let finalized = match (signature, &doc) {
            (Some(signature), _) => self.chain.transaction(&signature)?,
            // A payment authorization has no signature of its transaction: the ledger is asked
            // for the transaction that carried its message.
            (None, SignedPacket::Payment(doc)) => self.carried(&doc.prepared)?,
            (None, SignedPacket::Code(_)) => None,
        };
        let Some(finalized) = finalized else {
            return Ok(None);
        };
        let doc = match doc {
            SignedPacket::Payment(doc) => doc,
            // A code transaction moves no tokens: its receipt is its status and its fee.
            SignedPacket::Code(_) => {
                return self
                    .receipt_of(&finalized, Against::Nothing, None)
                    .map(Some);
            }
        };
        let wallet = doc.prepared.config.roles()?;
        self.receipt_of(
            &finalized,
            Against::Nothing,
            Some((&wallet, &doc.prepared.config, &doc.prepared.request)),
        )
        .map(Some)
    }

    /// Import a wallet's public profile for the server `authority`: the installation is valid,
    /// the owner consented to its source, the server is this authority, and the ledger holds
    /// the wallet's token account. A vault's descriptor from the server is imported only while
    /// the ledger holds its params: in the vault state, and for a Custom vault in its check state.
    fn import(&self, authority: &ServerAuthority, bytes: &[u8]) -> Result<Installation> {
        let profile = PublicProfile::decode(bytes)?;
        let wallet = profile.validate()?;
        let (config, policy_id) = (profile.config(), profile.policy_id());
        if config.network != self.network || authority.network() != self.network {
            return Err(Error::config(
                "The wallet profile belongs to another network than this runtime",
            ));
        }
        if authority.public_key() != config.server {
            return Err(Error::config(
                "The wallet profile names another server than the configured authority",
            ));
        }
        let closed = match config.route {
            Route::Native => self.held(&wallet)?.is_none(),
            Route::Vault => self.vault_held(config)?.is_none(),
        };
        if closed {
            return Err(Error::config("The wallet's token account is closed"));
        }
        // The server's descriptor of a vault carries no signature, so the ledger confirms its
        // params. A Custom vault keeps them in its check state, not in the vault state that
        // `vault_held` compares: the descriptor is imported only while the check state holds
        // exactly its values.
        if matches!(profile, PublicProfile::Server(_)) && config.route == Route::Vault {
            self.check_values_ready(config)?;
        }
        let raw = |text: String| {
            RawValue::from_string(text).map_err(|_| Error::config("Cannot retain the installation"))
        };
        Ok(Installation {
            description: description(config, policy_id),
            config: raw(serde_json::to_string(config)
                .map_err(|_| Error::config("Cannot encode the installation"))?)?,
            export: Some(raw(String::from_utf8(bytes.to_vec())
                .map_err(|_| Error::config("Invalid Solana wallet profile"))?)?),
            authority: Some(authority.clone()),
        })
    }

    fn request(
        &self,
        i: &Installation,
        id: [u8; 32],
        a: Action,
        accounting: Option<&Accounting>,
    ) -> Result<RequestPacket> {
        let (config, wallet) = self.config(i)?;
        let request = match Self::vault_op_of(&a)? {
            Some(_) if config.route == Route::Native => {
                return Err(unsupported("makes transfers only"));
            }
            Some((vault, amount, operation)) => Request {
                policy_instance: config.policy_instance,
                nonce: id,
                recipient: vault,
                units: amount,
                operation: Some(operation),
                purchase: None,
            },
            None => {
                let Action::Transfer {
                    recipient,
                    units: amount,
                } = a
                else {
                    unreachable!("a vault operation is above");
                };
                Request {
                    policy_instance: config.policy_instance,
                    nonce: id,
                    recipient,
                    units: units(amount)?,
                    operation: None,
                    purchase: None,
                }
            }
        };
        if self.observed(&config, &wallet, accounting)?.paused {
            return Err(Error::usage(
                "The owner stopped this wallet: its delegate may spend nothing",
            ));
        }
        // The message is built once here, so a request that cannot become a payment is refused.
        check_request(&wallet, &config, &request)?;
        Ok(RequestPacket(packet(self.network, &request)?))
    }

    fn read_request(&self, i: &Installation, bytes: &[u8]) -> Result<RequestPacket> {
        let (config, wallet) = self.config(i)?;
        let request: Request = serde_json::from_slice(bytes)
            .map_err(|_| Error::usage("Invalid Solana payment request"))?;
        if request.policy_instance != config.policy_instance {
            return Err(Error::usage("The request belongs to another installation"));
        }
        check_request(&wallet, &config, &request)?;
        let raw = std::str::from_utf8(bytes)
            .ok()
            .and_then(|text| RawValue::from_string(text.into()).ok())
            .ok_or_else(|| Error::usage("Invalid Solana payment request"))?;
        Ok(RequestPacket(
            allowit_core::vendor::runtime::Packet::from_raw(self.network, raw, &PACKETS),
        ))
    }

    fn snapshot(&self, i: &Installation, a: Option<&Accounting>) -> Result<Snapshot> {
        let (config, wallet) = self.config(i)?;
        self.observed(&config, &wallet, a)
    }

    fn admission_snapshot(
        &self,
        i: &Installation,
        p: &Prepared,
        a: Option<&Accounting>,
    ) -> Result<Snapshot> {
        let (payment, _, _) = self.prepared_doc(i, p)?;
        let bound = payment
            .vault
            .as_ref()
            .ok_or_else(|| unsupported("has no vault admission snapshot"))?;
        // The snapshot and the vault that it is compared by are one read of the ledger.
        let (snapshot, held) = self.vault_observed_bound(&payment.config, a)?;
        if snapshot.paused
            || snapshot.observed_height < payment.observed_height
            || held != bound.bound()
        {
            return Err(Error::usage(
                "The vault changed during policy evaluation. Prepare again.",
            ));
        }
        Ok(snapshot)
    }

    fn action(&self, i: &Installation, r: &RequestPacket) -> Result<Action> {
        let (config, _) = self.config(i)?;
        let request: Request = decode(&r.0)?;
        if request.policy_instance != config.policy_instance {
            return Err(Error::usage("The request belongs to another installation"));
        }
        // The policy evaluates the recipient that the request names, with no ledger read: the
        // payee's wallet address, for a Native wallet and a vault alike. The payment credits
        // that address's associated token account of the wallet's mint, which the address must
        // own when the payment runs. A deposit's or a redeem's is the tokenized vault's state.
        Ok(match request.operation {
            None => Action::Transfer {
                recipient: request.recipient,
                units: i128::from(request.units),
            },
            Some(VaultOp {
                kind: OpKind::Deposit,
                min_out,
            }) => Action::Deposit {
                vault: request.recipient,
                assets: i128::from(request.units),
                min_shares: i128::from(min_out),
            },
            Some(VaultOp {
                kind: OpKind::Redeem,
                min_out,
            }) => Action::Redeem {
                vault: request.recipient,
                shares: i128::from(request.units),
                min_assets: i128::from(min_out),
            },
        })
    }

    /// A Native wallet has no code: it is present while its token account is.
    fn resources(&self, i: &Installation) -> Result<Resources> {
        let (config, wallet) = self.config(i)?;
        if config.route == Route::Vault {
            return self.vault_resources(&config);
        }
        Ok(Resources {
            code_present: true,
            wallet_present: self.held(&wallet)?.is_some(),
            lifetime: None,
        })
    }

    /// What `shares` of the tokenized vault `vault` redeem for now, in units of the wallet's
    /// asset, as the vault's own preview computes them: rounded down. Only a contract wallet
    /// holds shares, of a vault of the program that the vault program pins and of its asset.
    fn redeemable(&self, i: &Installation, vault: &str, shares: i128) -> Result<i128> {
        let (config, _) = self.config(i)?;
        if config.route == Route::Native {
            return Err(unsupported("holds no vault shares"));
        }
        let shares = u64::try_from(shares)
            .map_err(|_| Error::usage("Shares are a count of base units that fits 64 bits"))?;
        let tokenized = self.tokenized_vault(&config, vault)?;
        tokenized
            .preview_redeem(shares)
            .map(i128::from)
            .ok_or_else(|| Error::usage("The redeem's value is out of range"))
    }

    fn finish<'a>(
        &self,
        _: &Installation,
        _: &Prepared,
        _: Retain<'a, Prepared>,
    ) -> Result<Prepared> {
        Err(unsupported(
            "has no on-chain policy to simulate after the authorization",
        ))
    }

    /// Build the payment of `r` on a recent blockhash. Nothing is signed. The payment lives as
    /// long as its blockhash: its validity ends there or before, and the blockhash is read after
    /// the reads that decide the payment.
    fn prepare(
        &self,
        i: &Installation,
        r: &RequestPacket,
        t: &Terms,
        a: Option<&Accounting>,
        v: Validity,
    ) -> Result<Prepared> {
        let preparation = Preparation::begin(v.now);
        let (config, wallet) = self.config(i)?;
        let request: Request = decode(&r.0)?;
        if request.policy_instance != config.policy_instance {
            return Err(Error::usage("The request belongs to another installation"));
        }
        if t.gas_carry_units != 0 {
            return Err(unsupported("repays no network fee, so it carries none"));
        }
        if v.expires_at <= v.now {
            return Err(Error::usage("The payment's validity is already over"));
        }
        payment_day_end(&request, v.now)?;
        if config.route == Route::Vault {
            return self.vault_prepare(&config, request, t, a, v);
        }
        if request.operation.is_some() {
            return Err(unsupported("makes transfers only"));
        }
        let snapshot = self.observed(&config, &wallet, a)?;
        if snapshot.paused {
            return Err(Error::usage(
                "The owner stopped this wallet: its delegate may spend nothing",
            ));
        }
        self.payee_ready(&wallet, &request)?;
        let (recent, ends_at) = preparation.blockhash(&*self.chain)?;
        // A payment that the seller's facilitator settles lapses within the seller's settlement
        // time. The seller must allow the whole life of the blockhash: the blocks from the
        // height of the bank that gave it to its last valid height. The time of the bank read
        // decides nothing, so the same offer is taken or refused whenever it comes. The height
        // that the payment records is read after the blockhash, and the blockhash must still
        // be valid at it.
        let observed_height = match request.facilitator() {
            None => snapshot.observed_height,
            Some(facilitator) => {
                let born = recent
                    .last_valid_height
                    .saturating_sub(crate::x402::MAX_VALID_BLOCKS);
                let height = self.chain.bank()?.height.max(born);
                [born, height]
                    .into_iter()
                    .try_for_each(|block_height| {
                        crate::x402::check_expiry(
                            facilitator.settle_within,
                            &crate::x402::Recent {
                                blockhash: recent.blockhash,
                                last_valid_block_height: recent.last_valid_height,
                                block_height,
                            },
                        )
                        .map(drop)
                    })
                    .map_err(|bound| {
                    Error::coded(
                        OPERATION_REFUSED,
                        format!(
                            "{} The server signs a payment on the newest confirmed blockhash and takes no older one, so it pays no seller that allows less time. Nothing was signed.",
                            bound.message
                        ),
                    )
                    .with_details(json!({"reason": "settlement_time"}))
                })?;
                height
            }
        };
        let message = payment_message(&wallet, &config, &request, recent.blockhash, None)?;
        packets::prepared(&PreparedDoc {
            version: 1,
            request_hash: request_hash(&request)?,
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: message_hash(message.message_bytes()),
            last_valid_block_height: recent.last_valid_height,
            observed_height,
            created_at: v.now,
            expires_at: v.expires_at.min(ends_at),
            config,
            request,
            vault: None,
        })
    }

    /// The server's admission of a prepared payment. The server evaluated the policy before it
    /// prepared; this runtime builds no policy context, so it refuses an evaluator instead of
    /// passing a payment whose policy it did not run.
    fn authorize_preparation(
        &self,
        i: &Installation,
        p: &Prepared,
        signer: &dyn Signer,
        evaluator: Option<Evaluator<'_>>,
        now: u64,
    ) -> Result<Prepared> {
        let (doc, _, _) = self.prepared_doc(i, p)?;
        if signer.identity() != doc.config.server {
            return Err(Error::usage("Only the wallet's server admits a payment"));
        }
        if now >= doc.expires_at {
            return Err(Error::usage("The prepared payment expired"));
        }
        payment_day_end(&doc.request, now)?;
        if evaluator.is_some() {
            return Err(unsupported(
                "is admitted by the server's own evaluation; the rail evaluates no policy",
            ));
        }
        Ok(p.clone())
    }

    fn finalize<'a>(
        &self,
        _: &Installation,
        _: &Prepared,
        _: &dyn Signer,
        _: Option<Evaluator<'_>>,
        _: u64,
        _: Retain<'a, Prepared>,
    ) -> Result<Prepared> {
        Err(unsupported("has no on-chain policy to finalize"))
    }

    /// Before anyone signs: the payment is still the installation's, in time, on a live
    /// blockhash, and the wallet can still pay it.
    fn revalidate(&self, i: &Installation, p: &Prepared, now: u64) -> Result<Prepared> {
        let (doc, wallet, _) = self.prepared_doc(i, p)?;
        if doc.vault.is_some() {
            self.vault_revalidate(&doc, now)?;
            return Ok(p.clone());
        }
        if now >= doc.expires_at || self.chain.bank()?.height > doc.last_valid_block_height {
            return Err(Error::usage("The prepared payment expired"));
        }
        payment_day_end(&doc.request, now)?;
        self.payee_ready(&wallet, &doc.request)?;
        let held = self
            .held(&wallet)?
            .ok_or_else(|| Error::uncertain("The wallet closed before signing"))?;
        if held.delegate != Some(wallet.delegate())
            || held.allowance < doc.request.units
            || held.balance < doc.request.units
        {
            return Err(Error::uncertain(
                "The wallet changed before signing: its delegate, allowance or balance no longer covers the payment",
            ));
        }
        // SPL Token clears the delegate of an account whose allowance a transfer spends whole.
        // The wallet would then name no server on the ledger, and the owner could tell its
        // server from an earlier one, whose multisig SPL Token keeps, by nothing there: no
        // refill would be held to the server, and a setup again could hand the wallet to that
        // earlier server. A payment therefore leaves the last base unit of the allowance. Its
        // transaction holds it on the ledger too (`Wallet::payment_keeping_delegate`): of two
        // payments that each leave a unit here and together spend the rest, the second fails.
        if held.allowance == doc.request.units {
            return Err(Error::usage(
                "A payment leaves one base unit of the wallet's allowance, so that the wallet keeps naming its server: the owner refills it",
            ));
        }
        Ok(p.clone())
    }

    /// The signature of the agent or the server over the payment's whole message.
    fn sign(&self, i: &Installation, p: &Prepared, s: &dyn Signer, now: u64) -> Result<Signature> {
        let (doc, wallet, message) = self.prepared_doc(i, p)?;
        if now >= doc.expires_at {
            return Err(Error::usage("The prepared payment expired"));
        }
        // A vault payment binds the vault's state: it is signed only while the ledger holds it.
        if doc.vault.is_some() {
            self.vault_revalidate(&doc, now)?;
        }
        payment_day_end(&doc.request, now)?;
        let key = if s.identity() == doc.config.agent {
            wallet.agent
        } else if s.identity() == doc.config.server {
            wallet.server
        } else {
            return Err(Error::usage(
                "Only the wallet's agent and server sign a payment",
            ));
        };
        let bytes = s.sign_bytes(&message)?;
        payment::verify(&key, &message, &bytes)?;
        Ok(Signature {
            identity: s.identity().into(),
            bytes,
        })
    }

    /// The signed payment: exactly the agent's and the server's signatures of the message. A
    /// payment that the seller's facilitator settles keeps the fee payer's place empty.
    fn authorize(
        &self,
        i: &Installation,
        p: &Prepared,
        s: &[Signature],
        now: u64,
    ) -> Result<Signed> {
        let (doc, wallet, message) = self.prepared_doc(i, p)?;
        if now >= doc.expires_at {
            return Err(Error::usage("The prepared payment expired"));
        }
        let of = |identity: &str, key: &Address| -> Result<[u8; 64]> {
            let mut found = s.iter().filter(|signature| signature.identity == identity);
            let (Some(signature), None) = (found.next(), found.next()) else {
                return Err(Error::usage(
                    "A payment needs one signature of the agent and one of the server",
                ));
            };
            payment::verify(key, &message, &signature.bytes)?;
            Ok(signature.bytes[..].try_into().expect("64 bytes"))
        };
        if s.len() != 2 {
            return Err(Error::usage(
                "A payment needs one signature of the agent and one of the server",
            ));
        }
        let by_server = of(&doc.config.server, &wallet.server)?;
        let by_agent = of(&doc.config.agent, &wallet.agent)?;
        let mut wire = Vec::with_capacity(193 + message.len());
        if doc.request.facilitator().is_none() {
            wire.push(2);
            wire.extend_from_slice(&by_server);
            wire.extend_from_slice(&by_agent);
        } else {
            // The facilitator's place is the first; the agent and the server follow in the
            // order of their keys in the message.
            let keys = payment::account_keys(&message)?;
            wire.push(3);
            wire.extend_from_slice(&[0u8; 64]);
            for key in keys.iter().skip(1).take(2) {
                wire.extend_from_slice(if *key == wallet.agent {
                    &by_agent
                } else {
                    &by_server
                });
            }
        }
        wire.extend_from_slice(&message);
        packets::signed(&SignedDoc {
            prepared: doc,
            wire: STANDARD.encode(wire),
        })
    }

    /// The check before a send, and before the caller records that the bytes are possibly sent.
    ///
    /// Besides the time, it reads the newest block height. A transaction that this server sends is
    /// refused when no later block can take it. The refusal is safe: on a first send the caller
    /// has recorded and sent nothing, and on a later one the caller keeps the status that the
    /// ledger gave and omits only a copy that cannot land. It proves no lapse and releases
    /// nothing. No margin is added here, since this check does not know whether the bytes left
    /// before; the time `expires_at` holds the margin already.
    fn validate_signed(&self, p: &Signed, now: u64) -> Result<()> {
        let doc = self.in_time(p, now)?;
        if doc.validate()?.is_some()
            && lifetime::too_late(&*self.chain, doc.last_valid_block_height(), 0)
        {
            return Err(payment_expired());
        }
        Ok(())
    }

    /// Send the signed bytes once. A payment authorization is not sent: the seller's
    /// facilitator signs it as fee payer and sends it, and `Submitted` says that the server
    /// handed it over.
    fn broadcast(&self, p: &Signed, now: u64) -> Result<Status> {
        // The height was checked before the caller recorded the send. A refusal by height here
        // would come after that record.
        let doc = self.in_time(p, now)?;
        let Some(signature) = doc.validate()? else {
            return Ok(Status::Submitted);
        };
        // A code transaction is the server's alone: like an owner step, it goes to no endpoint
        // of another network.
        if matches!(doc, SignedPacket::Code(_)) {
            self.endpoint_network()?;
        }
        let wire = STANDARD
            .decode(doc.wire())
            .map_err(|_| Error::config("Invalid signed payment"))?;
        self.send(&wire, &signature)
    }

    fn status(&self, p: &Signed) -> Result<Status> {
        let doc = SignedPacket::read(&p.0)?;
        let signature = match (doc.validate()?, &doc) {
            (Some(signature), _) => signature,
            (None, SignedPacket::Payment(doc)) => {
                return self.authorization_status(&doc.prepared);
            }
            (None, SignedPacket::Code(_)) => {
                return Err(Error::config("Invalid signed payment"));
            }
        };
        let seen = self.chain.observe(&signature)?;
        Ok(match seen.status {
            Seen::Finalized { failed: false } => Status::Confirmed,
            Seen::Finalized { failed: true } => Status::Failed,
            Seen::Pending => Status::Submitted,
            // The lapse: the bytes never ran and can no longer run. What an endpoint of another
            // network lacks proves none.
            Seen::Unknown if seen.finalized_height > doc.last_valid_block_height() => {
                self.endpoint_network()?;
                Status::Prepared
            }
            Seen::Unknown => Status::SubmissionUnknown,
        })
    }

    fn observe(&self, p: &Signed) -> Result<Option<Receipt>> {
        let doc = SignedPacket::read(&p.0)?;
        let signature = doc.validate()?;
        let wire = STANDARD
            .decode(doc.wire())
            .map_err(|_| Error::config("Invalid signed payment"))?;
        let doc = match doc {
            SignedPacket::Payment(doc) => doc,
            // A code transaction moves no tokens: its receipt is its status and its fee.
            SignedPacket::Code(_) => {
                let signature = signature.ok_or_else(|| Error::config("Invalid signed payment"))?;
                let Some(finalized) = self.chain.transaction(&signature)? else {
                    return Ok(None);
                };
                return self
                    .receipt_of(&finalized, Against::Wire(&wire), None)
                    .map(Some);
            }
        };
        let wallet = doc.prepared.config.roles()?;
        let payment = Some((&wallet, &doc.prepared.config, &doc.prepared.request));
        let Some(signature) = signature else {
            // A payment authorization: the receipt of the transaction that carried its message.
            // The facilitator's signature is the ledger's; the message is the retained one.
            let Some(finalized) = self.carried(&doc.prepared)? else {
                return Ok(None);
            };
            return self
                .receipt_of(&finalized, Against::Message(&wire[193..]), payment)
                .map(Some);
        };
        let Some(finalized) = self.chain.transaction(&signature)? else {
            return Ok(None);
        };
        self.receipt_of(&finalized, Against::Wire(&wire), payment)
            .map(Some)
    }

    /// The lapse of a prepared payment, signed or not: its blockhash expired at the finalized
    /// bank, and the wallet's finalized history since its preparation, read after that, holds no
    /// transaction of its message. A payment moves the wallet's token account, so a transaction
    /// that carried it names that account whoever paid its fee. A transaction of the message
    /// that the ledger holds, a failed one too, is no lapse: its receipt settles the operation.
    fn lapsed(&self, p: &Prepared) -> Result<bool> {
        let doc: PreparedDoc = decode(&p.0)?;
        doc.validate()?;
        if doc.config.network != self.network {
            return Err(Error::config("The payment belongs to another network"));
        }
        let read = self.carried_at(&doc, 0, None)?;
        if read.finalized.is_some() {
            return Ok(false);
        }
        if !read.history.complete {
            return Err(incomplete());
        }
        if read.lapsed {
            // The heights and the history of another network's endpoint prove no lapse.
            self.endpoint_network()?;
        }
        Ok(read.lapsed)
    }

    fn reservation_lapsed(
        &self,
        p: &Prepared,
        retained: Option<&Signed>,
        observed: Option<Status>,
    ) -> Result<bool> {
        let doc: PreparedDoc = decode(&p.0)?;
        doc.validate()?;
        if doc.config.network != self.network {
            return Err(Error::config("The payment belongs to another network"));
        }
        let Some(retained) = retained else {
            return if doc.vault.is_some() && observed.is_none() {
                self.lapsed(p)
            } else {
                Ok(false)
            };
        };
        if !matches!(observed, Some(Status::Prepared | Status::Failed)) {
            return Ok(false);
        }
        let signed: SignedDoc = decode(&retained.0)?;
        if signed.prepared.config.network != self.network
            || signed.prepared.config.wallet != doc.config.wallet
            || signed.prepared.request.nonce != doc.request.nonce
        {
            return Ok(false);
        }
        let Some(signature) = signed.validate()? else {
            return Ok(false);
        };
        if signed.prepared.transaction_hash != doc.transaction_hash {
            // The status belongs to another variant. Only ordinary history can prove this
            // vault preparation never ran.
            return if doc.vault.is_some() {
                self.lapsed(p)
            } else {
                Ok(false)
            };
        }
        if doc.vault.is_some() {
            return self.vault_reservation_lapsed(&doc);
        }
        if observed != Some(Status::Prepared) {
            return Ok(false);
        }
        self.endpoint_network()?;
        self.chain.never_ran(
            &signature,
            &signed.prepared.config.token_account()?,
            signed.prepared.last_valid_block_height,
        )
    }

    /// The settlements of the payment authorizations among `prepared`: for each one that the
    /// seller's facilitator settled, the authorization as the ledger carried it, with the fee
    /// payer's place empty, and the receipt of that transaction. Nobody else settles a payment
    /// that the server sends itself, so such a payment gives none.
    fn observe_authorizations(&self, prepared: &[Prepared]) -> Result<Vec<ObservedAuthorization>> {
        let mut observed = Vec::new();
        for p in prepared {
            let doc: PreparedDoc = decode(&p.0)?;
            let (wallet, message) = doc.validate()?;
            if doc.config.network != self.network {
                return Err(Error::config("The payment belongs to another network"));
            }
            if doc.request.facilitator().is_none() {
                continue;
            }
            let Some(finalized) = self.carried(&doc)? else {
                continue;
            };
            let receipt = self.receipt_of(
                &finalized,
                Against::Message(&message),
                Some((&wallet, &doc.config, &doc.request)),
            )?;
            let mut wire = finalized.wire.clone();
            if let Some(place) = wire.get_mut(1..65) {
                place.fill(0);
            }
            observed.push(ObservedAuthorization {
                signed: packets::signed(&SignedDoc {
                    prepared: doc,
                    wire: STANDARD.encode(wire),
                })?,
                receipt,
                status: if finalized.failed {
                    Status::Failed
                } else {
                    Status::Confirmed
                },
            });
        }
        Ok(observed)
    }

    fn settle_receipt(
        &self,
        p: &Prepared,
        signed: &Signed,
        r: &Receipt,
        accounting: Option<&Accounting>,
        carry: u128,
    ) -> Result<Settlement> {
        PACKETS.verify_receipt(&r.0, &signed.0)?;
        let doc: SignedDoc = decode(&signed.0)?;
        if doc.prepared != decode::<PreparedDoc>(&p.0)? {
            return Err(Error::usage(
                "The signed packet carries another operation than the prepared one",
            ));
        }
        // A vault refuses a replay by itself (its own nonce in its state): the server keeps no
        // nonce of it, and Core asks for no next nonce. A Native wallet's server keeps one.
        let next_nonce = if doc.prepared.vault.is_some() {
            None
        } else {
            let accounting = accounting.ok_or_else(|| {
                Error::config("A Native wallet requires the server's own account of its usage")
            })?;
            Some(accounting.nonce)
        };
        let receipt: ReceiptDoc = decode(&r.0)?;
        let executed = !receipt.failed;
        let next_nonce = next_nonce.map(|nonce| nonce + u64::from(executed));
        // The transaction that the receipt shows: the signed packet's own, or, for a payment
        // authorization, the one that the seller's facilitator signed and sent.
        let transaction = receipt.validate()?.to_vec();
        // A vault operation counts its conversion as spent, not its debit, and no gas: the
        // server's key pays its fee, which the rail states as the host's own.
        if let Some(usage) = Self::vault_op_usage(&doc.prepared) {
            return Ok(Settlement {
                transaction,
                outcome: if executed {
                    OperationOutcome::Executed
                } else {
                    OperationOutcome::Failed
                },
                usage: executed.then_some(usage),
                fee_units: 0,
                counted_gas: None,
                next_nonce,
                gas_carry: carry,
                host_fee_units: Some(u128::from(receipt.fee_lamports)),
            });
        }
        Ok(Settlement {
            transaction,
            outcome: if executed {
                OperationOutcome::Executed
            } else {
                OperationOutcome::Failed
            },
            // The server counts the debit. The server's key pays the whole fee of the transaction
            // and the wallet repays none of it, so the wallet is charged no fee.
            usage: None,
            fee_units: 0,
            counted_gas: None,
            next_nonce,
            gas_carry: carry,
            // The fee that the ledger debited from the server's key, also for a failed payment:
            // the caller charges it to the request, apart from the wallet's limits. The seller's
            // facilitator paid the fee of a payment that it settled: the rail states none.
            host_fee_units: doc
                .prepared
                .request
                .facilitator()
                .is_none()
                .then_some(u128::from(receipt.fee_lamports)),
        })
    }

    /// A vault operation's usage: its conversion as spent and no gas. A transfer's is the
    /// server's own count of its debit.
    fn usage(&self, p: &Prepared) -> Result<Option<Usage>> {
        let doc: PreparedDoc = decode(&p.0)?;
        doc.validate()?;
        if doc.config.network != self.network {
            return Err(Error::config("The payment belongs to another network"));
        }
        Ok(Self::vault_op_usage(&doc))
    }

    fn check_retained_fee(&self, p: &Prepared, max_fee_units: u128) -> Result<()> {
        let doc: PreparedDoc = decode(&p.0)?;
        let metadata = p.metadata()?;
        let installation = Installation {
            description: description(&doc.config, ""),
            config: metadata.configuration.document().to_owned(),
            export: None,
            authority: None,
        };
        let action = self.action(&installation, &metadata.request)?;
        self.expense(
            &installation,
            &action,
            &FeeCeiling {
                max_fee_units,
                gas_units: 0,
                observed_height: doc.observed_height,
                day: metadata.created_at / allowit_core::DAY,
            },
        )
        .map(drop)
    }

    fn expense(
        &self,
        i: &Installation,
        action: &Action,
        ceiling: &FeeCeiling,
    ) -> Result<ExpenseBound> {
        let (config, _) = self.config(i)?;
        if let Some((vault, amount, operation)) = Self::vault_op_of(action)? {
            if config.route == Route::Native {
                return Err(unsupported("makes transfers only"));
            }
            if !config
                .vault()?
                .is_some_and(|vault| crate::vault::runs_vault_ops(&vault.program))
            {
                return Err(crate::vault::vault_ops_refused());
            }
            if ceiling.max_fee_units < u128::from(fee(2, packets::VAULT_OP_BUDGET))
                || ceiling.max_fee_units > u128::from(config.max_fee_lamports)
            {
                return Err(Error::usage(
                    "The fee ceiling is outside what this wallet's payments can be signed with",
                ));
            }
            let conversion = self.vault_op_conversion(&config, &vault, amount, &operation)?;
            // The server's key pays the fee of a vault operation: the wallet counts no gas.
            return Ok(ExpenseBound {
                gas_units: 0,
                conversion_units: i128::from(conversion),
                spent_units: i128::from(conversion),
                max_fee_units: ceiling.max_fee_units,
                observed_height: ceiling.observed_height,
                day: ceiling.day,
            });
        }
        let Action::Transfer { units: amount, .. } = action else {
            return Err(unsupported("makes transfers only"));
        };
        // The fee of a payment is fixed when it is built; the ceiling must cover it and stay
        // within what the installation allows.
        if ceiling.max_fee_units < u128::from(fee(2, packets::payment_budget(&config)))
            || ceiling.max_fee_units > u128::from(config.max_fee_lamports)
        {
            return Err(Error::usage(
                "The fee ceiling is outside what this wallet's payments can be signed with",
            ));
        }
        // The server's key pays the fee and the wallet repays none of it: the fee ceiling bounds
        // what the transaction may cost the server, and nothing of the wallet's spending.
        Ok(ExpenseBound {
            gas_units: 0,
            conversion_units: 0,
            spent_units: i128::from(units(*amount)?),
            max_fee_units: ceiling.max_fee_units,
            observed_height: ceiling.observed_height,
            day: ceiling.day,
        })
    }

    /// The owner's steps: pause, resume, refill, recover and close ([`Self::native_owner_steps`]).
    /// A pause moves the allowance to an address that cannot sign and that names the wallet's
    /// agent and server ([`Wallet::paused_delegate`]): the wallet keeps naming its server, so a
    /// resume and a refill are held to that server and to no earlier one, whose multisig SPL Token
    /// keeps. A refill ([`OwnerStep::Fund`]) moves the amount of the request from the owner's
    /// associated token account into the wallet and approves the wallet's own delegate for what
    /// it may still spend and that amount, in one owner transaction; the approval asserts the
    /// allowance that it raises, so what the delegate spends while the owner signs is not
    /// approved again. A refill of a paused wallet resumes it. An owner whose associated token
    /// account holds less than the amount is refused with `owner_balance_low` before anything is
    /// signed. So is every step of an owner whose account holds less SOL than the step needs.
    fn prepare_owner(
        &self,
        i: &Installation,
        a: OwnerAction,
        fee_limit: u64,
        now: u64,
    ) -> Result<OwnerPacket> {
        let preparation = Preparation::begin(now);
        let (config, wallet) = self.config(i)?;
        if config.route == Route::Vault {
            return self.vault_prepare_owner(&config, a, fee_limit, preparation);
        }
        if fee_limit < config::MIN_FEE_LAMPORTS {
            return Err(Error::usage(
                "The fee limit is below the fee of one owner signature",
            ));
        }
        let (action, steps) = self.native_owner_steps(&config, &wallet, a, false)?;
        self.check_native_owner_sol(&wallet, &steps)?;
        let (recent, expires_at) = preparation.blockhash(&*self.chain)?;
        // The tag separates this step from the same step prepared on the same blockhash.
        let tag = format!(
            "allowit:owner:{}",
            hex32::encode(&Sha256::digest(format!("{action}:{now}:{}", config.wallet)).into())
        );
        let message = wallet.owner_steps_tagged(&steps, &tag, recent.blockhash)?;
        packets::owner_packet(&OwnerDoc {
            network: self.network.into(),
            action: action.into(),
            owner: config.owner,
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: message_hash(message.message_bytes()),
            last_valid_block_height: recent.last_valid_height,
            expires_at,
        })
    }

    /// The owner's wallet returns the signed transaction as base64 text.
    fn read_owner_signed(&self, p: &OwnerPacket, signed_payload: &[u8]) -> Result<OwnerSigned> {
        let original: OwnerDoc = decode(&p.0)?;
        let wire = std::str::from_utf8(signed_payload)
            .map_err(|_| Error::usage("The signed owner step is base64 text"))?
            .trim();
        packets::owner_signed(&OwnerSignedDoc {
            original,
            wire: wire.into(),
        })
    }

    fn observe_owner(&self, p: &OwnerSigned) -> Result<Option<Receipt>> {
        let (_, wire, signature) = self.owner_doc(p)?;
        let Some(finalized) = self.chain.transaction(&signature)? else {
            return Ok(None);
        };
        self.receipt_of(&finalized, Against::Wire(&wire), None)
            .map(Some)
    }

    fn validate_owner_signed(
        &self,
        p: &OwnerSigned,
        _: Option<&Installation>,
        now: u64,
    ) -> Result<()> {
        let (doc, _, _) = self.owner_doc(p)?;
        // By the clock, or by the newest height when no later block can take the step. The refusal
        // is of this send alone: a step that possibly left before still ends only by its receipt
        // or its lapse.
        if now >= doc.original.expires_at
            || lifetime::too_late(&*self.chain, doc.original.last_valid_block_height, 0)
        {
            return Err(Error::coded(
                OWNER_TRANSACTION_EXPIRED,
                "The owner step is past its send cutoff",
            ));
        }
        Ok(())
    }

    fn broadcast_owner(
        &self,
        p: &OwnerSigned,
        on: Option<&Installation>,
        now: u64,
    ) -> Result<Status> {
        self.validate_owner_signed(p, on, now)?;
        let (_, wire, signature) = self.owner_doc(p)?;
        self.send(&wire, &signature)
    }

    /// One pass of an owner-signed step through the caller's journal: the order of a pass and
    /// the rail's record are in the module `owner_pass`.
    fn run_owner_step(
        &self,
        journal: &mut dyn allowit_core::vendor::runtime::OwnerStepJournal,
        p: &OwnerSigned,
        on: Option<&Installation>,
        now: u64,
    ) -> Result<allowit_core::vendor::runtime::OwnerStepPass> {
        self.owner_pass(journal, p, on, now)
    }

    fn owner_status(&self, p: &OwnerSigned) -> Result<Status> {
        let (_, _, signature) = self.owner_doc(p)?;
        Ok(match self.chain.observe(&signature)?.status {
            Seen::Finalized { .. } | Seen::Pending => Status::Submitted,
            Seen::Unknown => Status::SubmissionUnknown,
        })
    }

    /// The lapse of a signed owner step: no status at a finalized height past its blockhash,
    /// and the owner's own finalized history proves that the step never ran. The hosts discard
    /// a lapsed step and may prepare it again, and a refill or a withdrawal would then take
    /// effect twice: a node that keeps a short history answers no status for a step that ran.
    /// Every owner step names the owner as its fee payer, so the owner's history lists it. A
    /// history that proves nothing, or that the node refuses, is no lapse: the step stays.
    fn owner_step_lapsed(&self, p: &OwnerSigned, _: u64) -> Result<bool> {
        let (doc, _, signature) = self.owner_doc(p)?;
        // What an endpoint of another network holds or lacks proves no lapse.
        self.endpoint_network()?;
        let seen = self.chain.observe(&signature)?;
        if seen.status != Seen::Unknown
            || seen.finalized_height <= doc.original.last_valid_block_height
        {
            return Ok(false);
        }
        let owner: Address = doc
            .original
            .owner
            .parse()
            .map_err(|_| Error::config("Invalid owner step"))?;
        Ok(self
            .chain
            .never_ran(&signature, &owner, doc.original.last_valid_block_height)
            .unwrap_or(false))
    }

    /// A wallet is closed when its account is gone: the token account of a Native wallet, the
    /// state account of a vault. One dated read decides ([`Chain::account_at`]): the account, or
    /// none, of one finalized bank, with that bank's block height. With no account at a height at
    /// or after `since` the wallet is closed, and the answer is that height; with the wallet's
    /// account at such a height it is present. A read of a height before `since` comes from a
    /// node that trails what the caller knows: it decides nothing and is an uncertain error.
    fn wallet_closed(&self, i: &Installation, since: u64) -> Result<Option<u64>> {
        let (config, wallet) = self.config(i)?;
        let address = match config.vault()? {
            Some(vault) if config.route == Route::Vault => vault.state(),
            _ => wallet.token_account(),
        };
        let (height, account) = self.chain.account_at(&address)?;
        if height < since {
            return Err(Error::uncertain(
                "The network answered the read of the wallet from a height before the one that the caller last knows the wallet at. The read decides nothing; read again.",
            ));
        }
        match account {
            // An account that another network's endpoint lacks is no closed wallet.
            None => self.endpoint_network().map(|()| Some(height)),
            // A vault's account is checked as every read of a vault checks it.
            Some(_) if config.route == Route::Vault => self.vault_held(&config).map(|_| None),
            Some(account) => Self::held_in(&wallet, &account).map(|_| None),
        }
    }

    /// A vault's params change by an owner step at its next version. A Native wallet's params
    /// are the server's: a new policy is approved by the owner, not written to the ledger.
    fn prepare_params_update(
        &self,
        i: &Installation,
        update: &allowit_core::vendor::runtime::ParamsUpdate,
        fee_limit: u64,
        now: u64,
    ) -> Result<OwnerPacket> {
        let preparation = Preparation::begin(now);
        let (config, _) = self.config(i)?;
        if config.route != Route::Vault {
            return Err(unsupported(
                "keeps its params on the server: the owner approves a new policy",
            ));
        }
        self.vault_prepare_params_update(&config, update, fee_limit, preparation)
    }

    /// The next transaction of the server's upload of a Custom wallet's check program to its
    /// buffer, signed by the server's key, or `None` when nothing is left: the owner holds the
    /// buffer with the code, or the ledger holds the program. The upload is many transactions,
    /// since one holds about a thousand bytes of code: the caller sends this one, follows it to
    /// its receipt and asks again, until the answer is `None`. Each answer is made from what the
    /// finalized ledger holds, so a run that stopped goes on from there. The last one hands the
    /// buffer to the owner. The fee of one signature must be within `max_fee`.
    ///
    /// The vault program of a Simple or a Standard wallet is immutable and deployed once per
    /// network: no code to upload. A vault installation names it by its hash, and the creation
    /// by its address.
    fn prepare_code_within(
        &self,
        i: &Installation,
        code: &[u8],
        max_fee: u64,
        now: u64,
    ) -> Result<Option<Signed>> {
        let (config, _) = self.config(i)?;
        if config.kind() == allowit_core::vendor::kinds::WalletKind::Custom {
            let validity = Validity {
                now,
                expires_at: now + MAX_VALIDITY_SECS,
            };
            return self.prepare_check_code(&config, code, max_fee, validity);
        }
        let vault = config.vault()?.ok_or_else(|| unsupported("has no code"))?;
        if !code.is_empty() && <[u8; 32]>::from(Sha256::digest(code)) != config.module_digest {
            return Err(Error::usage(
                "The code is not the vault program that the installation names",
            ));
        }
        if self
            .chain
            .account(&vault.program)?
            .is_none_or(|program| program.data.is_empty())
        {
            return Err(Error::config(
                "The vault program is not on this network; the rail deploys none",
            ));
        }
        Ok(None)
    }

    /// A code transaction is needed while the ledger lacks what it does: the buffer for its
    /// creation, these bytes for a write, the owner as the buffer's authority for the hand-over.
    fn code_needed(&self, p: &Signed) -> Result<bool> {
        let SignedPacket::Code(doc) = SignedPacket::read(&p.0)? else {
            return Err(Error::usage("A payment is no code transaction"));
        };
        doc.validate()?;
        if doc.network != self.network {
            return Err(Error::config(
                "The code transaction belongs to another network",
            ));
        }
        self.endpoint_network()?;
        let parse = |text: &str| -> Result<Address> {
            text.parse()
                .map_err(|_| Error::config("Invalid code transaction"))
        };
        let (buffer_at, account) = (parse(&doc.buffer)?, parse(&doc.account)?);
        let held = self.chain.loader_account(&buffer_at)?;
        let buffer = held
            .as_ref()
            .and_then(|held| Some((crate::loader::buffer(&held.data)?, held)));
        Ok(match (&doc.step, buffer) {
            (CodeStep::Create, held) => held.is_none(),
            // Without a buffer of the server no write and no hand-over can run.
            (_, None) => false,
            (_, Some((state, _))) if state.authority != Some(account) => false,
            (
                CodeStep::Write {
                    offset,
                    len,
                    digest,
                },
                Some((_, held)),
            ) => {
                let from = crate::loader::BUFFER_HEAD + *offset as usize;
                held.data
                    .get(from..from + *len as usize)
                    .is_some_and(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)) != *digest)
            }
            (CodeStep::HandOver { .. }, Some(_)) => true,
        })
    }

    fn prepare_code_until(
        &self,
        i: &Installation,
        code: &[u8],
        max_fee: u64,
        validity: Validity,
    ) -> Result<Option<Signed>> {
        let (config, _) = self.config(i)?;
        if config.kind() == allowit_core::vendor::kinds::WalletKind::Custom {
            return self.prepare_check_code(&config, code, max_fee, validity);
        }
        self.prepare_code_within(i, code, max_fee, validity.now)
    }

    fn prepare_close(&self, i: &Installation, fee_limit: u64, now: u64) -> Result<OwnerPacket> {
        let preparation = Preparation::begin(now);
        let (config, wallet) = self.config(i)?;
        if fee_limit < config::MIN_FEE_LAMPORTS {
            return Err(Error::usage(
                "The fee limit is below the fee of one owner signature",
            ));
        }
        if config.route == Route::Vault {
            return self.vault_prepare_close(&config, preparation);
        }
        let action = OwnerAction::Recover {
            units: None,
            recipient: None,
        };
        let (_, steps) = self.native_owner_steps(&config, &wallet, action, true)?;
        self.check_native_owner_sol(&wallet, &steps)?;
        let (recent, expires_at) = preparation.blockhash(&*self.chain)?;
        let tag = format!("allowit:owner:close:{now}");
        let message = wallet.owner_steps_tagged(&steps, &tag, recent.blockhash)?;
        packets::owner_packet(&OwnerDoc {
            network: self.network.into(),
            action: "close".into(),
            owner: config.owner,
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: message_hash(message.message_bytes()),
            last_valid_block_height: recent.last_valid_height,
            expires_at,
        })
    }
}

impl Runtime {
    pub(crate) fn native_owner_steps(
        &self,
        config: &WalletConfig,
        wallet: &Wallet,
        action: OwnerAction,
        close: bool,
    ) -> Result<(&'static str, Vec<OwnerStep>)> {
        let held = self
            .held(wallet)?
            .ok_or_else(|| Error::usage("The wallet's token account is closed"))?;
        let allowance = held.allowance;
        let decimals = config.decimals;
        let own_delegate = held.delegate == Some(wallet.delegate());
        if (close || matches!(action, OwnerAction::Recover { .. })) && held.delegate.is_some() {
            if !own_delegate && held.delegate != Some(wallet.paused_delegate()) {
                return Err(Error::config("The wallet's delegate has different roles"));
            }
            self.check_native_delegate(wallet)?;
        }
        if close && held.balance == 0 {
            return Ok(("close", vec![OwnerStep::Close]));
        }
        let step = match action {
            OwnerAction::SetPause { paused: true } => {
                if !own_delegate {
                    return Err(Error::usage("The wallet is paused already"));
                }
                (
                    "pause",
                    OwnerStep::Pause {
                        allowance,
                        decimals,
                    },
                )
            }
            OwnerAction::SetPause { paused: false } => {
                if held.delegate != Some(wallet.paused_delegate()) {
                    return Err(Error::usage(
                        "Resume requires the allowance saved by Pause. Use Fund to set a new allowance.",
                    ));
                }
                self.check_native_delegate(wallet)?;
                (
                    "resume",
                    OwnerStep::Resume {
                        allowance,
                        decimals,
                    },
                )
            }
            OwnerAction::Recover {
                units: amount,
                recipient,
            } => {
                let all = amount.is_none() && !close;
                let amount = amount.map(units).transpose()?.unwrap_or(held.balance);
                if amount == 0 {
                    return Err(Error::coded(
                        "nothing_to_return",
                        "The wallet holds nothing to return",
                    ));
                }
                if amount > held.balance {
                    return Err(Error::usage("The withdrawal exceeds the wallet's balance"));
                }
                let owner_ata = crate::vault::associated_token_account(&wallet.owner, &wallet.mint);
                let to = match recipient.as_deref() {
                    None => owner_ata,
                    Some(text) if text == config.owner => owner_ata,
                    Some(text) => text.parse().map_err(|_| {
                        Error::usage("The recipient is not a token account address")
                    })?,
                };
                if all && to != owner_ata {
                    return Err(Error::usage(
                        "The full balance must return to the owner's associated token account",
                    ));
                }
                let mut steps = Vec::new();
                if to == owner_ata {
                    steps.push(OwnerStep::OpenOwnerTokenAccount);
                }
                steps.push(if all {
                    OwnerStep::RecoverAll {
                        to,
                        amount,
                        decimals,
                    }
                } else {
                    OwnerStep::Recover {
                        to,
                        amount,
                        decimals,
                    }
                });
                if close {
                    steps.push(OwnerStep::Close);
                }
                return Ok((if close { "close" } else { "withdraw" }, steps));
            }
            OwnerAction::Fund { units: amount } => {
                // The network names the wallet's server only by the delegate that the wallet
                // names: its own multisig, or the address of a pause. A revoked wallet is set up
                // again, and takes no refill.
                if !own_delegate && held.delegate != Some(wallet.paused_delegate()) {
                    return Err(Error::usage(
                        "The wallet names no delegate of this installation: set it up again",
                    ));
                }
                self.check_native_delegate(wallet)?;
                // The refill moves the amount from the owner's associated token account into the
                // wallet and raises what the delegate may still spend by it, in the one
                // transaction that the owner signs. The approval asserts the delegate and the
                // allowance that it raises, so what the delegate spends meanwhile fails the step.
                let amount = units(amount)?;
                crate::owner::check_owner_tokens(&*self.chain, wallet, amount)?;
                (
                    "fund",
                    OwnerStep::Fund {
                        amount,
                        allowance,
                        decimals,
                        paused: !own_delegate,
                    },
                )
            }
            OwnerAction::Create { .. } | OwnerAction::Extend => {
                return Err(unsupported("has no code to create or extend"));
            }
        };
        Ok((step.0, vec![step.1]))
    }

    /// The owner of `wallet` holds the SOL that `steps` need, or they are refused with
    /// `owner_balance_low` before a signature.
    pub(crate) fn check_native_owner_sol(
        &self,
        wallet: &Wallet,
        steps: &[OwnerStep],
    ) -> Result<()> {
        let ixs = wallet.owner_step_ixs(steps)?;
        crate::owner_sol::check(&*self.chain, &wallet.owner, None, &ixs)
    }

    pub(crate) fn check_native_update_installation(&self, wallet: &Wallet) -> Result<()> {
        let delegate = self.held(wallet)?.and_then(|held| held.delegate);
        if delegate != Some(wallet.delegate()) && delegate != Some(wallet.paused_delegate()) {
            return Err(Error::usage(
                "The wallet's delegate does not belong to the reviewed installation. Nothing was signed.",
            ));
        }
        self.check_native_delegate(wallet)
    }

    pub(crate) fn check_native_delegate(&self, wallet: &Wallet) -> Result<()> {
        let account = self
            .chain
            .account(&wallet.delegate())?
            .ok_or_else(|| Error::config("The wallet's delegate is missing"))?;
        if account.owner != TOKEN_PROGRAM || !wallet.is_delegate(&account.data) {
            return Err(Error::config("The wallet's delegate has different roles"));
        }
        Ok(())
    }
}
