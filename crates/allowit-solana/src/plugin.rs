//! The Solana rail plugin: the one value that the SDK registers.
//!
//! It connects the Native and vault runtimes, the server hooks, the agent's execution and status
//! reads, and the owner's setup and management workflows to the host interfaces.
#[cfg(any(test, feature = "test-support"))]
mod boundary_fixture;

use crate::client::{Client, HttpBackend, Record};
use crate::config::{Route, WalletConfig, source_hash};
use crate::lifetime;
use crate::networks::{self, DEVNET, USDC_DEVNET};
use crate::owner_runtime::OWNER_RUNTIME;
use crate::packets::{self, Facilitator, OpKind, PACKETS, VaultOp};
use crate::rpc::Rpc;
use crate::runtime::{
    Bundle, Consent, DESCRIPTOR_PROFILE, Descriptor, DetachedSignature, Endpoints, Portable,
    PublicProfile, Runtime, SourceApproval, consent_message, consent_payload,
};
use crate::server::HOOKS;
use crate::{KEYS, KeySigner, keys, proof};
use allowit_core::{
    transport::rpc::{ErrorKind, RpcClient},
    vendor::{
        KeyProvider, OwnerProvider, RuntimeProvider,
        error::{Error, Result},
        execution::{
            Binding, Capabilities, LimitReport, Outcome, Recovery, RecoveryBinding, Request,
        },
        generation::{GenerateRequest, GeneratedDraft},
        input::{
            Formats,
            asset::{Amount, AssetDisplay, ResolvedAsset, Token},
        },
        kinds::WalletKind,
        owner,
        paid_service::{Challenge, PaidService, PaidServiceProvider, SettledBy},
        plugin::{
            Deadlines, ExecutionProvider, Feature, Fixtures, GenerateContext, LinkKind,
            OwnerRuntime, RailPlugin, ServerHooks, StoreOpener, TestSupport,
        },
        profiles::{Description, Profile, ProfileBinding},
        request_proof::Protocol,
        routing::RailInfo,
        runtime::{
            Installation, Kind, Packet, PacketProvider as _, PolicyInstallation, Signer as _,
            Transport,
        },
        wallet::{MessageSignature, Signer},
    },
};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey};
use serde_json::{Value, json, value::RawValue};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

/// The rail's plugin.
pub static PLUGIN: Plugin = Plugin;
pub struct Plugin;

impl Plugin {
    /// Read a Native wallet's current limits from its configured authority. The per-payment
    /// cap is available independently of the counters returned by `ExecutionProvider::limits`.
    pub fn wallet_limits(
        &self,
        profile: &Profile,
        signer: Arc<dyn Signer>,
    ) -> Result<crate::client::WalletLimits> {
        with_agent_backend(profile, signer, |backend, _, bundle| {
            crate::client::wallet_limits(backend, bundle)
        })
    }
}

struct Execution;
static EXECUTION: Execution = Execution;
struct Owner;
static OWNER: Owner = Owner;
struct Messages;
static MESSAGES: Messages = Messages;
static PAID_SERVICE: crate::x402::PaidService = crate::x402::PaidService;

/// The error code of a call that got no answer, shared by every rail: nothing was observed, so
/// a retry with the same request ID is safe.
pub const NETWORK_UNAVAILABLE: i32 = 7;

/// The JSON-RPC error code of a Solana node that refuses a read for a bank (`minContextSlot`)
/// that it has not reached.
pub const MIN_CONTEXT_SLOT_NOT_REACHED: i64 = -32016;

/// The mint that names SOL as a token.
pub const WRAPPED_SOL_MINT: &str = "So11111111111111111111111111111111111111112";

/// The name of the rail's text-message signature: a Solana wallet's `signMessage`.
pub const MESSAGE_SIGNATURE_METHOD: &str = "solana-sign-message";

/// The verbs of the rail, in the order of the hosts' list.
const VERBS: &[&str] = &[
    "wallet setup",
    "policy deploy",
    "wallet import",
    "policy fund",
    "policy activate",
    "policy export",
    "policy export-pair",
    "policy params set",
    "policy revise",
    "policy update",
    "policy verify",
    "policy pause",
    "policy resume",
    "policy withdraw",
    "policy close",
    "policy owner-status",
    "wallet show",
    "policy show",
    "policy generate",
    "exec",
    "status",
];

static TEST_SUPPORT: TestSupport = TestSupport {
    network: DEVNET,
    skips: &[
        (Feature::Live, "the rail has no funded Devnet key in tests"),
        (
            Feature::KeysFund,
            "Devnet keys are funded outside the rail's operations",
        ),
        (Feature::Swap, "the rail prices and makes no swap"),
        (
            Feature::Deposit,
            "the shared tests' wallet is a Native wallet, which makes transfers only; a Simple or Standard wallet deposits (ledger tests)",
        ),
        (
            Feature::Redeem,
            "the shared tests' wallet is a Native wallet, which makes transfers only; a Simple or Standard wallet redeems (ledger tests)",
        ),
        (
            Feature::Deploy,
            "the shared deploy test needs a replaceable program for the Simple wallet; Solana Simple wallets use the shared vault program",
        ),
    ],
    fixtures,
};

fn address_bytes(text: &str) -> Option<[u8; 32]> {
    keys::public_key(text).ok()
}
fn any_address(text: &str) -> bool {
    address_bytes(text).is_some()
}
fn signer_address(text: &str) -> bool {
    address_bytes(text).is_some_and(|key| keys::signer_identity(&key).is_ok())
}
fn wallet_error(address: &str) -> Option<String> {
    if any_address(address) {
        return None;
    }
    let mut clipped: String = address.chars().take(64).collect();
    if clipped.len() < address.len() {
        clipped.push('…');
    }
    Some(format!(
        "{clipped} is not a valid Solana address: base58 of 32 bytes."
    ))
}
fn address_candidate(token: &str) -> bool {
    (32..=44).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
}
fn asset_code(code: &str) -> bool {
    !code.is_empty() && code.len() <= 10 && code.bytes().all(|b| b.is_ascii_alphanumeric())
}
/// The decimals of a mint that a network of the rail lists.
fn asset_contract(mint: &str) -> Option<u8> {
    networks::NETWORKS.iter().find_map(|network| {
        networks::tokens(network.id)
            .iter()
            .find(|token| token.issuer == Some(mint))
            .map(|token| token.decimals)
    })
}
/// The identity of an asset: the listed token of `symbol`, or the one whose mint is `issuer`.
/// SOL is named by its wrapped mint, as every token program names it; a wallet of this rail
/// holds a listed SPL token, so an installation with SOL is refused where it is checked.
fn resolve_asset(
    network: &str,
    symbol: &str,
    issuer: Option<&str>,
    known_default: bool,
) -> Result<ResolvedAsset> {
    let token = networks::tokens(networks::network(network)?.id)
        .iter()
        .find(|token| {
            token.code == symbol
                && match issuer {
                    Some(mint) => token.issuer.unwrap_or(WRAPPED_SOL_MINT) == mint,
                    None => known_default,
                }
        })
        .ok_or_else(|| {
            Error::usage(format!(
                "The Solana rail lists no token {symbol} with that mint on this network"
            ))
        })?;
    Ok(ResolvedAsset {
        symbol: token.code.into(),
        address: token.issuer.unwrap_or(WRAPPED_SOL_MINT).into(),
        decimals: u32::from(token.decimals),
    })
}

/// Solana address and asset formats: every address is base58 of 32 bytes, and a token is named
/// by its mint.
pub static FORMATS: Formats = Formats {
    account: (signer_address, "a base58 Solana address of a key"),
    wallet: (any_address, "a base58 Solana address"),
    wallet_error,
    recipient: (
        any_address,
        "a base58 Solana address: the payee's wallet address, whose associated token account the payment credits",
    ),
    token: (any_address, "a base58 Solana mint address"),
    // A Solana wallet signs the bytes of a text, not a digest of it: see `MESSAGES`. This is the
    // 32-byte name of a text for hosts that key a statement by one.
    signing_digest: |message| packets::message_hash(message.as_bytes()),
    account_key: address_bytes,
    address_candidate,
    resolve_asset,
    same_wallet: |a, b| a == b,
    asset_code,
    asset_contract,
    issuer_decimals: None,
};

impl MessageSignature for Messages {
    /// A Solana wallet signs the exact bytes of the text.
    fn sign_message(&self, signer: &dyn Signer, message: &str) -> Result<Vec<u8>> {
        signer.sign_hash(message.as_bytes())
    }
    fn verify_message(
        &self,
        network: &str,
        address: &str,
        message: &str,
        signature: &[u8],
    ) -> Result<()> {
        HOOKS.verify_sign_in(network, address, message.as_bytes(), signature)
    }
    fn method(&self) -> Result<&'static str> {
        Ok(MESSAGE_SIGNATURE_METHOD)
    }
}

/// The caller's bounded HTTP transport to a Solana RPC endpoint.
struct HttpTransport {
    client: RpcClient,
    endpoint: String,
}
/// The performance samples of each endpoint. A server makes a transport for each request, so
/// the samples are kept outside it.
static SAMPLES: lifetime::SampleCache = lifetime::SampleCache::new();
impl Transport for HttpTransport {
    fn call(&self, method: &str, params: Value) -> Result<Value> {
        if method == lifetime::SAMPLES_METHOD {
            return SAMPLES.read(&self.endpoint, std::time::Instant::now(), || {
                self.ask(method, &params)
            });
        }
        self.ask(method, &params)
    }
}
impl HttpTransport {
    fn ask(&self, method: &str, params: &Value) -> Result<Value> {
        self.client.call(method, params).map_err(|error| match error.kind {
            // Nothing was observed, and a deadline that expires before the send sent nothing:
            // the same request may be sent again.
            ErrorKind::Timeout | ErrorKind::Connection | ErrorKind::Deadline => {
                let mut unavailable = Error::uncertain(format!(
                    "Solana RPC {method}: network unavailable; retry with the same request ID"
                ));
                unavailable.code = NETWORK_UNAVAILABLE;
                unavailable
            }
            // The request left and no whole answer came back: the outcome is unknown.
            ErrorKind::Transport | ErrorKind::Read => Error::uncertain(format!(
                "The Solana RPC did not answer {method}: {error} The result is unknown; look it up before any replacement."
            )),
            // A node behind the bank that the read names refuses it: another node, or the same
            // one later, answers. The read decides nothing.
            ErrorKind::Refused if error.rpc_code == Some(MIN_CONTEXT_SLOT_NOT_REACHED) => {
                Error::uncertain(format!(
                    "The Solana RPC answered {method} from a node behind the bank that the read needs; read again"
                ))
            }
            // A node that limits the rate of its callers answers HTTP 429 before it reads the
            // call: nothing was processed, and the same request may be sent again later.
            ErrorKind::Http if error.http_status == Some(429) => {
                let mut limited = Error::uncertain(format!(
                    "Solana RPC {method}: rate limited (HTTP 429); nothing was processed; retry with the same request ID"
                ));
                limited.code = NETWORK_UNAVAILABLE;
                limited
            }
            // The node answered and refused, or answered in another form.
            _ => Error::config(format!("The Solana RPC refused {method}: {error}")),
        })
    }
}

/// A wallet's public profile as the binding of a client profile: the profile, and the bytes
/// that it was read from, which the import checks again.
pub(crate) struct Imported {
    pub(crate) profile: PublicProfile,
    bytes: Vec<u8>,
}

impl ProfileBinding for Imported {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    /// The ledger at `endpoint` holds this wallet for these roles, as the runtime's import reads
    /// the profile's own bytes: a Native wallet's token account, a vault with the installation's
    /// roles, kind and params.
    fn verify_import(&self, endpoint: &str) -> Result<()> {
        let config = self.profile.config();
        let runtime =
            PLUGIN.runtime(&config.network, PLUGIN.connect(&config.network, endpoint)?)?;
        let authority = allowit_core::vendor::config::ServerAuthority::validated(
            &config.network,
            "https://localhost",
            &config.server,
        )?;
        runtime.import(&authority, &self.bytes).map(|_| ())
    }
    fn verify_server_role(&self, server: &str) -> Result<()> {
        if self.profile.config().server != server {
            return Err(Error::config(
                "The wallet profile names another server than the configured authority",
            ));
        }
        Ok(())
    }
    fn wallet_kind(&self) -> Option<WalletKind> {
        Some(self.profile.config().kind())
    }
}

impl RailPlugin for Plugin {
    fn id(&self) -> &'static str {
        networks::ID
    }
    fn networks(&self) -> &'static [RailInfo] {
        networks::NETWORKS
    }
    /// Verbs the client workflow serves. Every wallet transfers. Simple and Standard wallets
    /// also deposit and redeem.
    fn capabilities(&self, _: &str) -> Capabilities {
        Capabilities {
            curve: keys::KEY_TYPE,
            address_is_key: true,
            operations: &["transfer", "deposit", "redeem"],
            build_only: true,
            verbs: VERBS,
        }
    }
    fn test_support(&self) -> &'static TestSupport {
        &TEST_SUPPORT
    }
    fn formats(&self) -> &'static Formats {
        &FORMATS
    }
    fn tokens(&self, network: &str) -> &'static [Token] {
        networks::tokens(network)
    }
    fn native_asset(&self, network: &str) -> Result<AssetDisplay> {
        networks::network(network)?;
        Ok(networks::native_display())
    }
    fn explorer(&self, network: &str, kind: LinkKind, id: &str) -> Option<String> {
        networks::explorer(network, kind, id)
    }
    fn deadlines(&self, network: &str) -> Deadlines {
        networks::deadlines(network)
    }
    fn keys(&self) -> &'static dyn KeyProvider {
        &KEYS
    }
    fn fund_key(&self, network: &str, _: &str, _: Option<&str>) -> Result<String> {
        networks::network(network)?;
        Err(Error::unsupported(
            "Fund a Solana Devnet key through the faucet web form or a funded Devnet account",
        ))
    }
    fn draft_params(
        &self,
        network: &str,
        document: &Value,
    ) -> Result<allowit_core::vendor::plugin::DraftParams> {
        crate::activation::draft_params(network, document)
    }
    fn decode_profile(
        &self,
        network: &str,
        bytes: &[u8],
    ) -> Result<(Description, Box<dyn ProfileBinding>)> {
        // A public profile holds no key. A document that carries signing material is refused by
        // that name, before anything of it is read or shown.
        let secret = |value: &Value| {
            ["signingSeed", "secretKey", "privateKey", "seed"]
                .iter()
                .any(|key| value.get(key).is_some())
        };
        if serde_json::from_slice::<Value>(bytes)
            .is_ok_and(|document| secret(&document) || secret(&document["config"]))
        {
            return Err(Error::config(
                "The public Solana wallet profile must not contain signing material",
            ));
        }
        // The owner's own profile (`policy export`) or the server's descriptor of the wallet.
        let profile = PublicProfile::decode(bytes)?;
        profile.validate()?;
        if networks::network(network)?.id != profile.config().network {
            return Err(Error::config(
                "Public profile belongs to another selected rail",
            ));
        }
        let c = profile.config();
        let description = Description {
            network: c.network.clone(),
            wallet: c.wallet.clone(),
            agent: c.agent.clone(),
            policy_id: profile.policy_id().into(),
            owner: c.owner.clone(),
            server: c.server.clone(),
            asset: c.mint.clone(),
            asset_symbol: c.asset_symbol.clone(),
            source: c.policy_source.clone(),
            source_hash: crate::config::hex32::encode(&c.source_hash),
            module_digest: crate::config::hex32::encode(&c.module_digest),
            params: c
                .params
                .iter()
                .filter(|(key, _)| crate::activation::display_profile_param(key))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        };
        Ok((
            description,
            Box::new(Imported {
                profile,
                bytes: bytes.to_vec(),
            }),
        ))
    }
    fn generate(&self, cx: &GenerateContext<'_>, r: &GenerateRequest) -> Result<GeneratedDraft> {
        crate::generation::generate(cx, r)
    }
    fn execution(&self) -> &'static dyn ExecutionProvider {
        &EXECUTION
    }
    fn owner(&self) -> &'static dyn OwnerProvider {
        &OWNER
    }
    /// The build of a Custom wallet's check program from its policy source.
    fn custom_wallet_build(
        &self,
    ) -> Option<&'static dyn allowit_core::vendor::custom_build::CustomWalletBuild> {
        Some(&crate::custom_build::CUSTOM_BUILD)
    }
    fn owner_runtime(&self) -> &'static dyn OwnerRuntime {
        &OWNER_RUNTIME
    }
    fn connect(&self, network: &str, endpoint: &str) -> Result<Arc<dyn Transport>> {
        networks::network(network)?;
        let client = RpcClient::new(endpoint, Duration::from_secs(15), 2 * 1024 * 1024)
            .map_err(|_| Error::config("Invalid Solana RPC endpoint"))?;
        Ok(Arc::new(HttpTransport {
            client,
            endpoint: endpoint.into(),
        }))
    }
    fn runtime(
        &self,
        network: &str,
        transport: Arc<dyn Transport>,
    ) -> Result<Box<dyn RuntimeProvider>> {
        Ok(Box::new(Runtime::new(network, Arc::new(Rpc(transport)))?))
    }
    /// The server's runtime: `sender` signs the code transactions of a Custom wallet's upload.
    /// On this rail the server's own key sends them, so the runtime refuses another account when
    /// it prepares one. A payment needs no sending account: the server's key pays its fee.
    fn sending_runtime(
        &self,
        network: &str,
        transport: Arc<dyn Transport>,
        sender: Arc<dyn allowit_core::vendor::runtime::SendingAccounts>,
    ) -> Result<Box<dyn RuntimeProvider>> {
        Ok(Box::new(
            Runtime::new(network, Arc::new(Rpc(transport)))?.with_sender(sender),
        ))
    }
    /// A vault (Simple, Standard) of the server's portable installation. A Native wallet is
    /// installed by its owner's setup instead, whose document the server registers.
    fn install(&self, i: PolicyInstallation) -> Result<Installation> {
        let config = crate::config::vault_installation(&i)?;
        let raw = serde_json::to_string(&config)
            .ok()
            .and_then(|text| RawValue::from_string(text).ok())
            .ok_or_else(|| Error::config("Cannot encode the installation"))?;
        let mut description = i.description;
        description.wallet = config.wallet.clone();
        description.asset = config.mint.clone();
        description.asset_symbol = config.asset_symbol.clone();
        description.source_hash = crate::config::hex32::encode(&config.source_hash);
        description.module_digest = crate::config::hex32::encode(&config.module_digest);
        Ok(Installation {
            description,
            config: raw,
            export: None,
            authority: None,
        })
    }
    fn restore(&self, kind: Kind, raw: Box<RawValue>) -> Result<Packet> {
        packets::restore(kind, raw)
    }
    fn request_proof_protocol(&self) -> Protocol {
        proof::request_proof_protocol()
    }
    fn signer_identity(&self, key: &[u8; 32]) -> Result<String> {
        keys::signer_identity(key)
    }
    fn request_id(&self, packet: &Packet) -> Result<[u8; 32]> {
        PACKETS.request_id(packet)
    }
    fn server(&self) -> &'static dyn ServerHooks {
        &HOOKS
    }
    fn message_signature(&self) -> Option<&'static dyn MessageSignature> {
        Some(&MESSAGES)
    }
    /// Finalized balance and Devnet test-vault price observations for policies and the CLI.
    fn policy_functions(
        &self,
    ) -> &'static [(&'static str, allowit_core::vendor::plugin::PolicyFunction)] {
        &[
            (crate::price::FUNCTION, crate::price::price),
            (crate::balance::FUNCTION, crate::balance::balance),
        ]
    }
    /// The x402 `exact` scheme: the seller's challenge that this rail reads and the proof that
    /// it builds. The payment itself is an operation of the wallet.
    fn paid_service(&self) -> Option<&'static dyn PaidServiceProvider> {
        Some(&PAID_SERVICE)
    }
    /// The Allowit facilitator for x402 `exact` on Solana Devnet. A fee within the host's
    /// ceiling bounds a transaction that fails after its simulation; an
    /// offer past its `expiresAt` is refused; the ledger bounds a blockhash's last valid height.
    fn settlement_service(
        &self,
    ) -> Option<&'static dyn allowit_core::vendor::settlement_service::SettlementProvider> {
        Some(&crate::settlement_service::SERVICE)
    }
}

/// The agent's key as the signer of the rail's own documents: its identity is its address, and
/// it signs the bytes that it is given.
struct AgentKey(Arc<dyn Signer>);
impl allowit_core::vendor::runtime::Signer for AgentKey {
    fn identity(&self) -> &str {
        self.0.address()
    }
    fn sign_hash(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        self.0.sign_hash(digest)
    }
    fn sign_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        self.0.sign_hash(bytes)
    }
}

/// The Unix time of this machine, for request proofs and the expiry of a prepared payment.
fn clock() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| Error::config("The system clock is before 1970"))
}

/// The wallet profile that a client profile binds.
fn imported(profile: &Profile) -> Result<&Imported> {
    profile
        .binding
        .as_any()
        .downcast_ref::<Imported>()
        .ok_or_else(|| Error::config("Public profile belongs to another selected rail"))
}

/// The wallet profile that a client profile binds.
fn bundle(profile: &Profile) -> Result<&PublicProfile> {
    imported(profile).map(|imported| &imported.profile)
}

/// What a host request asks for: its recipient, its amount in base units and, for a deposit or
/// a redeem, the vault operation. A transfer and a deposit spend the wallet's own token; a
/// redeem spends vault shares, INTEGER base units. A deposit's minimum is shares, INTEGER base
/// units; a redeem's is the wallet's token. Only a Simple or Standard wallet deposits or redeems.
fn operation(config: &WalletConfig, request: &Request) -> Result<(String, u64, Option<VaultOp>)> {
    use allowit_core::vendor::input::asset::Asset;
    use allowit_core::vendor::kinds::WalletKind;
    let kind = match request.op.as_str() {
        "transfer" => return transfer(config, request).map(|(to, units)| (to, units, None)),
        "deposit" => OpKind::Deposit,
        "redeem" => OpKind::Redeem,
        op => {
            return Err(Error::unsupported(format!(
                "exec --op {op} is not available on Solana"
            )));
        }
    };
    match config.kind() {
        WalletKind::Simple | WalletKind::Standard => {}
        WalletKind::Custom => {
            return Err(Error::unsupported(format!(
                "A Custom wallet's check program reads transfers only: a {} needs a Simple or Standard wallet",
                kind.name()
            )));
        }
        _ => {
            return Err(Error::unsupported(format!(
                "A Native wallet of the Solana rail makes transfers only: a {} needs a Simple or Standard wallet",
                kind.name()
            )));
        }
    }
    if request.args.is_some() {
        return Err(Error::usage("--args applies to custom operations"));
    }
    if request.paid_service.is_some() {
        return Err(Error::usage("Only a transfer pays a seller's challenge"));
    }
    if request
        .wallet
        .as_deref()
        .is_some_and(|wallet| wallet != config.wallet)
    {
        return Err(Error::usage(
            "The request names another wallet than the profile's",
        ));
    }
    let minimum = request.token_out.as_ref().ok_or_else(|| {
        Error::usage(match kind {
            OpKind::Deposit => {
                "A deposit needs --token-out MIN_SHARES, the fewest vault shares to receive"
            }
            OpKind::Redeem => {
                "A redeem needs --token-out ASSET:MIN, the least of the wallet's token to receive"
            }
        })
    })?;
    let shares = |amount: &Amount| -> Result<u64> {
        if amount.asset != Asset::Installed || amount.decimals.is_some() {
            return Err(Error::usage(format!(
                "{} is not a share amount; vault shares are INTEGER base units",
                amount.text
            )));
        }
        positive_units(amount)
    };
    let (units, min_out) = match kind {
        OpKind::Deposit => (own_units(config, &request.amount)?, shares(minimum)?),
        OpKind::Redeem => (shares(&request.amount)?, own_units(config, minimum)?),
    };
    if min_out == 0 {
        return Err(Error::usage(format!(
            "A {} needs a positive --token-out minimum",
            kind.name()
        )));
    }
    Ok((request.to.clone(), units, Some(VaultOp { kind, min_out })))
}

/// The base units of `amount` when it names the wallet's own token: an INTEGER of base units,
/// or the token by its code or mint with its decimals.
fn own_units(config: &WalletConfig, amount: &Amount) -> Result<u64> {
    use allowit_core::vendor::input::asset::Asset;
    let own = match &amount.asset {
        Asset::Installed => true,
        Asset::Token { code, issuer } => {
            *code == config.asset_symbol && issuer.as_deref().is_none_or(|mint| mint == config.mint)
        }
        Asset::Contract(mint) => *mint == config.mint,
        Asset::Native { .. } => false,
    };
    if !own
        || amount
            .decimals
            .is_some_and(|decimals| decimals != config.decimals)
    {
        return Err(Error::usage(format!(
            "This wallet holds {} only; {} names another asset",
            config.asset_symbol, amount.text
        )));
    }
    u64::try_from(amount.units()).map_err(|_| Error::usage("The amount is out of range"))
}

/// The base units of `amount`, positive and within 64 bits.
fn positive_units(amount: &Amount) -> Result<u64> {
    u64::try_from(amount.units())
        .ok()
        .filter(|units| *units > 0)
        .ok_or_else(|| Error::usage("The amount is out of range"))
}

/// The transfer that a host request asks for: its recipient and its amount in base units of
/// the wallet's own token.
fn transfer(config: &WalletConfig, request: &Request) -> Result<(String, u64)> {
    use allowit_core::vendor::input::asset::Asset;
    if request.op != "transfer" || request.token_out.is_some() || request.args.is_some() {
        return Err(Error::unsupported(
            "A transfer of the Solana rail takes no --token-out and no --args",
        ));
    }
    // A vault pays a seller that takes a settled payment as proof; an x402 `exact` offer is
    // settled by the seller's facilitator from the payer's own token account.
    if request.paid_service.as_ref().is_some_and(|context| {
        context.settled_by == SettledBy::Seller && config.route == Route::Vault
    }) {
        return Err(Error::unsupported(packets::EXACT_NEEDS_NATIVE));
    }
    if request
        .wallet
        .as_deref()
        .is_some_and(|wallet| wallet != config.wallet)
    {
        return Err(Error::usage(
            "The request names another wallet than the profile's",
        ));
    }
    let own = match &request.amount.asset {
        Asset::Installed => true,
        Asset::Token { code, issuer } => {
            *code == config.asset_symbol && issuer.as_deref().is_none_or(|mint| mint == config.mint)
        }
        Asset::Contract(mint) => *mint == config.mint,
        Asset::Native { .. } => false,
    };
    if !own
        || request
            .amount
            .decimals
            .is_some_and(|decimals| decimals != config.decimals)
    {
        return Err(Error::usage(format!(
            "This wallet pays in {} only",
            config.asset_symbol
        )));
    }
    let units = u64::try_from(request.amount.units())
        .ok()
        .filter(|units| *units > 0)
        .ok_or_else(|| Error::usage("The amount is out of range"))?;
    // The payment of a challenge is exactly the challenge's transfer.
    if request
        .paid_service
        .as_ref()
        .is_some_and(|context| context.pay_to != request.to || context.amount != units.to_string())
    {
        return Err(Error::usage(
            "The payment names another recipient or amount than the seller's challenge",
        ));
    }
    Ok((request.to.clone(), units))
}

/// The facilitator that the payment of `challenge` under `request_id` names.
fn facilitated(challenge: &Challenge, request_id: &str) -> Result<Facilitator> {
    let (fee_payer, memo, settle_within) = crate::x402::facilitated(challenge, request_id)?;
    Ok(Facilitator {
        fee_payer: fee_payer.to_string(),
        memo,
        settle_within,
    })
}

/// The refusal of a new payment whose challenge this process does not hold.
fn not_at_hand() -> Error {
    Error::usage(
        "The seller's challenge of this payment is not at hand: the rail reads the seller's facilitator and the end of the offer from the challenge, in the process that reads it. Nothing was signed. Request the resource again with a new request ID.",
    )
}

/// The rail's request of the host request `request` under `request_id`: a transfer, a deposit
/// or a redeem, or the payment of a seller's challenge. A retained purchase keeps its terms.
fn rail_request(
    bundle: &PublicProfile,
    request_id: &str,
    request: &Request,
    retained: &dyn Fn(&PaidService) -> Result<Option<packets::Purchase>>,
) -> Result<packets::Request> {
    let (recipient, units, op) = operation(bundle.config(), request)?;
    let Some(context) = &request.paid_service else {
        return crate::agent::operation(bundle, request_id, &recipient, units, op);
    };
    if bundle.config().route == Route::Vault && context.settled_by == SettledBy::Seller {
        return crate::agent::purchase(bundle, request_id, context, None);
    }
    let purchase = if let Some(kept) = retained(context)? {
        kept
    } else {
        let offer = crate::x402::remembered(context)?.ok_or_else(not_at_hand)?;
        let settled_by = (context.settled_by == SettledBy::Seller)
            .then(|| facilitated(&offer, request_id))
            .transpose()?;
        packets::Purchase {
            settled_by,
            guard: Some(packets::PurchaseGuard {
                expires_at: offer.expires_at,
            }),
        }
    };
    crate::agent::purchase_with_guard(
        bundle,
        request_id,
        context,
        purchase.settled_by,
        purchase.guard,
    )
}

/// Open the authenticated backend of the configured authority.
fn with_agent_backend<T>(
    profile: &Profile,
    signer: Arc<dyn Signer>,
    work: impl FnOnce(&HttpBackend<'_>, &AgentKey, &PublicProfile) -> Result<T>,
) -> Result<T> {
    let imported = imported(profile)?;
    let bundle = &imported.profile;
    if signer.network() != bundle.config().network {
        return Err(Error::config(
            "Agent signer belongs to another profile rail",
        ));
    }
    let authority = profile.require_authority()?;
    if authority.network() != bundle.config().network {
        return Err(Error::config("Server authority belongs to another rail"));
    }
    imported.verify_server_role(authority.public_key())?;
    let agent = AgentKey(signer);
    if agent.identity() != bundle.config().agent {
        return Err(Error::config(
            "The agent key differs from the wallet profile's agent",
        ));
    }
    let backend = HttpBackend::new(authority.origin(), &agent, &clock)?;
    work(&backend, &agent, bundle)
}

/// Run `work` with the agent's backend, journal and optional ledger endpoint.
fn with_client<T>(
    profile: &Profile,
    signer: Arc<dyn Signer>,
    store: StoreOpener<'_>,
    rpc: Option<&str>,
    work: impl FnOnce(&Client<'_>, &PublicProfile) -> Result<T>,
) -> Result<T> {
    with_agent_backend(profile, signer, |backend, agent, bundle| {
        // The agent's own RPC, when it has one: the ledger then decides, not the server.
        let chain = rpc
            .filter(|endpoint| !endpoint.is_empty())
            .map(|endpoint| {
                Runtime::new(
                    &bundle.config().network,
                    Arc::new(Rpc(PLUGIN.connect(&bundle.config().network, endpoint)?)),
                )
            })
            .transpose()?;
        let records = store()?;
        work(
            &Client {
                backend,
                records: &records,
                profile: bundle,
                agent,
                clock: &clock,
                chain: chain.as_ref(),
                sleep: &std::thread::sleep,
            },
            bundle,
        )
    })
}

/// A retained request as what a host recovers.
struct Retained(Record);
impl RecoveryBinding for Retained {
    fn binding(&self) -> Binding {
        Binding {
            wallet: self.0.profile.config().wallet.clone(),
            policy: format!(
                "{}@{}",
                self.0.profile.policy_id(),
                crate::config::hex32::encode(&self.0.profile.config().module_digest)
            ),
        }
    }
    fn signed(&self) -> bool {
        self.0.agent_signature.is_some()
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any + Send + Sync> {
        self
    }
}

impl ExecutionProvider for Execution {
    /// What the rail can execute at all, from the operation's flags alone: a transfer to an
    /// address without extra args or minimum; a deposit or a redeem with a tokenized vault's
    /// state, a positive minimum and no args. Which wallet may run it is the profile's to say.
    fn check(
        &self,
        network: &str,
        op: &str,
        to: &str,
        minimum: Option<&Amount>,
        args: bool,
    ) -> Result<()> {
        networks::network(network)?;
        if args {
            return Err(Error::usage("--args applies to custom operations"));
        }
        match (op, minimum) {
            ("transfer", None) => {}
            ("transfer", Some(_)) => {
                return Err(Error::usage(
                    "--token-out applies to deposit and redeem, not transfer",
                ));
            }
            ("deposit", None) => {
                return Err(Error::usage(
                    "A deposit needs --token-out MIN_SHARES, the fewest vault shares to receive",
                ));
            }
            ("redeem", None) => {
                return Err(Error::usage(
                    "A redeem needs --token-out ASSET:MIN, the least of the wallet's token to receive",
                ));
            }
            ("deposit" | "redeem", Some(min)) if min.units() == 0 => {
                return Err(Error::usage(format!(
                    "A {op} needs a positive --token-out minimum"
                )));
            }
            ("deposit" | "redeem", Some(_)) => {}
            (op, _) => {
                return Err(Error::unsupported(format!(
                    "exec --op {op} is not available on Solana"
                )));
            }
        }
        if !any_address(to) {
            return Err(Error::usage(if op == "transfer" {
                "The recipient is not a Solana address"
            } else {
                "The vault is not a Solana address: name the state of a tokenized vault"
            }));
        }
        Ok(())
    }
    /// The request that the client would send, without sending or retaining anything.
    fn build(
        &self,
        profile: &Profile,
        _: StoreOpener<'_>,
        _: Option<&str>,
        request: &Request,
    ) -> Result<Value> {
        let bundle = bundle(profile)?;
        let input = rail_request(bundle, &request.request_id, request, &|_| Ok(None))?;
        Ok(json!({"requestId": request.request_id, "input": input}))
    }
    fn execute(
        &self,
        profile: Profile,
        signer: Arc<dyn Signer>,
        store: StoreOpener<'_>,
        rpc: Option<String>,
        request: &Request,
    ) -> Result<Outcome> {
        with_client(&profile, signer, store, rpc.as_deref(), |client, bundle| {
            let (recipient, units, op) = operation(bundle.config(), request)?;
            let id = &request.request_id;
            let Some(context) = &request.paid_service else {
                return client.execute_operation(id, &recipient, units, op, request.wait);
            };
            // A repeat of a request goes on with what the journal retains for this purchase:
            // its facilitator and the end of its offer, whatever offer this process read since.
            // A new request takes both from the challenge that this process read, and is
            // refused without it: the context identifies the offer without carrying its terms.
            let (facilitator, expires_at) = match client.retained_purchase(id, context)? {
                Some(record) => (
                    record.request.facilitator().cloned(),
                    record.offer_expires_at,
                ),
                None => {
                    let read = crate::x402::remembered(context)?.ok_or_else(not_at_hand)?;
                    let facilitator = (context.settled_by == SettledBy::Seller
                        && bundle.config().route == Route::Native)
                        .then(|| facilitated(&read, id))
                        .transpose()?;
                    (facilitator, read.expires_at)
                }
            };
            client.pay_seller(id, context, facilitator, expires_at, request.wait)
        })
    }
    fn status(
        &self,
        profile: Profile,
        signer: Arc<dyn Signer>,
        store: StoreOpener<'_>,
        rpc: Option<String>,
        id: &str,
        wait: Duration,
    ) -> Result<Outcome> {
        with_client(&profile, signer, store, rpc.as_deref(), |client, _| {
            client.status(id, wait)
        })
    }
    fn limits(
        &self,
        profile: Profile,
        signer: Arc<dyn Signer>,
        _: StoreOpener<'_>,
        _: Option<String>,
    ) -> Result<Option<Vec<LimitReport>>> {
        Ok(PLUGIN.wallet_limits(&profile, signer)?.limits)
    }
    /// The request that the journal retains under `id` for `network`, and for `wallet` when the
    /// caller names one. Two wallets may use one id, so more than one match is refused.
    fn retained(
        &self,
        store: StoreOpener<'_>,
        network: &str,
        wallet: Option<&str>,
        id: &str,
    ) -> Result<Option<Recovery>> {
        let network = networks::network(network)?.id;
        let mut found = store()?
            .entries::<Value>()?
            .into_iter()
            .filter_map(|entry| serde_json::from_value::<Record>(entry).ok())
            .filter(|record| {
                record.version == 1
                    && record.request_id == id
                    && record.profile.config().network == network
                    && wallet.is_none_or(|wallet| wallet == record.profile.config().wallet)
            });
        let Some(record) = found.next() else {
            return Ok(None);
        };
        if found.next().is_some() {
            return Err(Error::usage(
                "More than one wallet retains this request ID; name the wallet",
            ));
        }
        record.profile.validate()?;
        Ok(Some(Recovery {
            binding: Box::new(Retained(record)),
        }))
    }
    /// Read the payment of a retained request from the backend that the journal names. It only
    /// reads: a request that the agent never signed is continued by `execute`, with the current
    /// profile and authority, not from history.
    fn recover(
        &self,
        original: Recovery,
        signer: Arc<dyn Signer>,
        backend: &str,
        store: StoreOpener<'_>,
        id: &str,
        wait: Duration,
        request: Option<&Request>,
    ) -> Result<Outcome> {
        let Retained(record) = *original
            .binding
            .into_any()
            .downcast::<Retained>()
            .map_err(|_| Error::config("Retained operation belongs to another selected rail"))?;
        if record.request_id != id {
            return Err(Error::usage(
                "The retained operation has another request ID",
            ));
        }
        if let Some(request) = request {
            let asked = rail_request(&record.profile, id, request, &|context| {
                Ok((record.paid_service.as_ref() == Some(context)).then(|| {
                    record
                        .request
                        .purchase
                        .clone()
                        .unwrap_or(packets::Purchase {
                            settled_by: None,
                            guard: None,
                        })
                }))
            })?;
            if asked != record.request || request.paid_service != record.paid_service {
                return Err(Error::usage(
                    "Original request ID already binds different input",
                ));
            }
        }
        let agent = AgentKey(signer);
        let origin = allowit_core::vendor::config::parse_origin(backend)?;
        if origin != record.origin {
            return Err(Error::config(
                "The retained operation belongs to another server than the selected one",
            ));
        }
        let backend = HttpBackend::new(&origin, &agent, &clock)?;
        let records = store()?;
        Client {
            backend: &backend,
            records: &records,
            profile: &record.profile,
            agent: &agent,
            clock: &clock,
            chain: None,
            sleep: &std::thread::sleep,
        }
        .status(id, wait)
    }
}

impl OwnerProvider for Owner {
    fn wallet_step(&self, cx: &owner::Context<'_>, r: owner::WalletStep<'_>) -> Result<Value> {
        crate::owner_client::steps::wallet_step(cx, r)
    }
    fn edit_params(&self, cx: &owner::Context<'_>, r: owner::EditParams<'_>) -> Result<Value> {
        crate::owner_client::params::edit(cx, r)
    }
    fn revise(&self, cx: &owner::Context<'_>, r: owner::Revise<'_>) -> Result<Value> {
        crate::owner_client::params::revise(cx, r)
    }
    fn update_params(&self, cx: &owner::Context<'_>, r: owner::UpdateParams<'_>) -> Result<Value> {
        crate::owner_client::params::update(cx, r)
    }
    fn verify(&self, cx: &owner::Context<'_>, document: &[u8]) -> Result<owner::Verification> {
        crate::owner_client::params::verify(cx, document)
    }
    fn paired_export(&self, network: &str, document: &[u8]) -> Result<owner::PairedExport> {
        crate::owner_client::params::paired_export(network, document)
    }
    /// The deployment of a vault draft: one owner transaction creates and funds the vault. A
    /// Native wallet is set up instead (`wallet setup`).
    fn deploy(&self, cx: &owner::Context<'_>, r: owner::Deploy<'_>) -> Result<Value> {
        crate::vault_client::deploy(cx, r)
    }
    fn fund(
        &self,
        cx: &owner::Context<'_>,
        document: &[u8],
        id: &str,
        amount: &str,
        fee_limit: &str,
    ) -> Result<Value> {
        crate::owner_client::fund(cx, document, id, amount, fee_limit)
    }
    fn activate(&self, cx: &owner::Context<'_>, r: owner::Activate<'_>) -> Result<Value> {
        crate::owner_client::activate(
            cx,
            crate::activation::ActivateRequest {
                document: r.document,
                agent: r.agent,
                server: r.server,
                request_id: r.request_id,
            },
        )
    }
    fn export(&self, cx: &owner::Context<'_>, document: &[u8], id: &str) -> Result<Box<RawValue>> {
        crate::owner_client::export(cx, document, id)
    }
    fn setup(&self, cx: &owner::Context<'_>, r: owner::Setup<'_>) -> Result<Value> {
        crate::owner_client::setup(cx, r)
    }
    fn native_wallet_asset(&self, cx: &owner::Context<'_>) -> Result<owner::NativeWalletAsset> {
        crate::owner_client::native_wallet_asset(cx)
    }
    fn question(&self, network: &str, step: owner::Question<'_>) -> Option<String> {
        crate::owner_client::question(network, step)
    }
    fn status(
        &self,
        store: &allowit_core::client::store::Store,
        network: &str,
        rpc: &str,
        id: &str,
    ) -> Result<Value> {
        crate::owner_client::status(store, network, rpc, id)
    }
}

/// A valid public profile of fixed test keys: owner 1, agent 2, server 3, Devnet USDC.
fn fixture_bundle() -> Bundle {
    let key = |seed: u8| KeySigner(KEYS.derive(&[seed; 32]).expect("a fixed seed"));
    let source = "pub async fn evaluate(ctx:&Context)->PolicyResult{Ok(())}";
    let mut config = WalletConfig {
        network: DEVNET.into(),
        policy_instance: [5; 32],
        wallet: String::new(),
        owner: key(1).identity().into(),
        agent: key(2).identity().into(),
        server: key(3).identity().into(),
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
    config.wallet = config
        .roles()
        .expect("fixed addresses")
        .token_account()
        .to_string();
    let payload = consent_payload(
        &config,
        "fixture-policy",
        1,
        "",
        "portable",
        &[],
        &json!({}),
        "",
    );
    let message = consent_message(&payload).expect("a JSON payload");
    let signature = key(1)
        .sign_bytes(message.as_bytes())
        .expect("a fixed key signs");
    Bundle {
        version: 1,
        policy_id: "fixture-policy".into(),
        config,
        consent: Consent {
            payload,
            signature: bs58::encode(signature).into_string(),
        },
    }
}

/// The server's descriptor of the fixture wallet (`allowit-wallet-v1`), as the server exports a
/// Native wallet: its installation, its portable policy and the owner's approval of its source.
pub(crate) fn fixture_descriptor() -> Descriptor {
    let config = fixture_bundle().config;
    let source_hash = crate::config::hex32::encode(&config.source_hash);
    let mut descriptor = Descriptor {
        version: 1,
        profile: DESCRIPTOR_PROFILE.into(),
        network: config.network.clone(),
        policy_id: "fixture-policy".into(),
        source_hash: source_hash.clone(),
        ir_hash: String::new(),
        module_digest: crate::config::hex32::encode(&config.module_digest),
        wallet: config.wallet.clone(),
        route: json!("native"),
        endpoints: Endpoints {
            execute: "/api/native/execute".into(),
            status: "/api/native/execute/status".into(),
        },
        language: "allowit-portable-v1".into(),
        portable: Portable {
            language: "allowit-portable-v1".into(),
            source_hash,
            tier: "standard".into(),
            rules: Vec::new(),
            params: serde_json::Map::new(),
            params_hash: String::new(),
            asset: json!({"address": config.mint, "decimals": config.decimals, "symbol": config.asset_symbol}),
            unresolved: Vec::new(),
            build: json!({"prefix": [], "writesState": false, "libraryRevision": "", "attempts": 1}),
            kinds: BTreeMap::new(),
        },
        config,
        source_approval: None,
    };
    descriptor.source_approval = Some(fixture_approval(&descriptor, 1, &[1; 32]));
    descriptor
}

/// The approval of `descriptor`'s source at `revision`, signed by the key of `seed`.
pub(crate) fn fixture_approval(
    descriptor: &Descriptor,
    revision: u32,
    seed: &[u8; 32],
) -> SourceApproval {
    let portable = &descriptor.portable;
    let payload = consent_payload(
        &descriptor.config,
        &descriptor.policy_id,
        revision,
        &descriptor.ir_hash,
        &portable.language,
        &portable.rules,
        &Value::Object(portable.params.clone()),
        &portable.params_hash,
    );
    let message = consent_message(&payload).expect("a JSON payload");
    let signer = KeySigner(KEYS.derive(seed).expect("a fixed seed"));
    SourceApproval {
        revision,
        signatures: vec![DetachedSignature {
            signer: signer.identity().into(),
            signature: signer
                .sign_bytes(message.as_bytes())
                .expect("a fixed key signs"),
        }],
    }
}

/// A Devnet ledger without the fixture wallet, for the shared tests that run offline: the
/// finalized bank at block height 1,000, a blockhash valid to height 1,150, the deposits of a
/// token account and a multisig, no account and no signature. Any other method is refused.
struct OfflineLedger;
impl Transport for OfflineLedger {
    fn call(&self, method: &str, params: Value) -> Result<Value> {
        let context = json!({"slot": 1_200});
        Ok(match method {
            "getEpochInfo" => json!({"blockHeight": 1_000, "absoluteSlot": 1_200, "epoch": 0}),
            "getLatestBlockhash" => json!({"context": context, "value": {
                "blockhash": solana_hash::Hash::new_from_array([7; 32]).to_string(),
                "lastValidBlockHeight": 1_150}}),
            "getMinimumBalanceForRentExemption" => {
                let len = params[0].as_u64().unwrap_or(0);
                json!((len + 128) * 6_960)
            }
            "getAccountInfo" => json!({"context": context, "value": null}),
            "getSignatureStatuses" => json!({"context": context, "value": [null]}),
            _ => {
                return Err(Error::config(format!(
                    "The offline Solana ledger has no answer for {method}"
                )));
            }
        })
    }
}

/// A generation reply for the fixture wallet: a Native policy with a per-payment and a daily
/// limit in Devnet USDC.
fn fixture_generation(config: &WalletConfig) -> Value {
    let source = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx)?;
    allowit::daily_spending_limit(ctx)?;
    Ok(())
}";
    let hash = crate::config::hex32::encode(&source_hash(source));
    json!({"policy": {
        "id": "fixture-policy", "revision": 1, "network": DEVNET, "code": source, "status": "draft",
        "sourceHash": hash, "irHash": "",
        "runtime": {"instanceBinding": {
            "route": "native", "policyInstance": "05".repeat(32), "moduleDigest": "00".repeat(32),
            "wallet": config.wallet, "asset": config.mint, "assetSymbol": config.asset_symbol,
            "assetIssuer": config.mint, "maxFeeUnits": config.max_fee_lamports,
            "portable": {
                "language": "allowit-portable-v1", "sourceHash": hash, "tier": "standard",
                "rules": ["payment_limit", "daily_spending_limit"],
                "params": {"payment_limit": {"Int": "5000000"},
                    "daily_spending_limit": {"Int": "20000000"}},
                "paramsHash": "", "unresolved": [],
            },
        }},
    }})
}

fn fixtures() -> Fixtures {
    let bundle = fixture_bundle();
    #[cfg(any(test, feature = "test-support"))]
    let chain = Arc::new(boundary_fixture::Replay::default());
    #[cfg(not(any(test, feature = "test-support")))]
    let chain = Arc::new(OfflineLedger);
    let mut invalid = bundle.config.owner.clone();
    invalid.push('0');
    Fixtures {
        account: bundle.config.owner.clone(),
        wallet: bundle.config.wallet.clone(),
        recipient: solana_address::Address::new_from_array([8; 32]).to_string(),
        invalid_address: invalid,
        token: networks::tokens(DEVNET)[0],
        agent_seed: [2; 32],
        // The server's descriptor, as an agent imports it with `wallet import --policy`.
        public_profile: serde_json::to_vec(&fixture_descriptor()).expect("a profile encodes"),
        owner_generation: fixture_generation(&bundle.config),
        chain: Some(chain),
        live: None,
        wallet_code: crate::custom_build::fixture_wallet_code(),
    }
}

/// Verify `signature` of `address` over the exact bytes of `message`.
pub fn verify_message(address: &str, message: &[u8], signature: &[u8]) -> Result<()> {
    let key = keys::public_key(address)?;
    let invalid = || Error::usage("The message signature is invalid");
    VerifyingKey::from_bytes(&key)
        .map_err(|_| invalid())?
        .verify_strict(
            message,
            &Ed25519Signature::from_slice(signature).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deployment_outcome_contains_the_registered_policy_document() {
        let replay = (PLUGIN.test_support().fixtures)().chain.unwrap();
        let deployment = replay
            .call("allowitReplay_deployOutcome", Value::Null)
            .unwrap();
        let original = &deployment["draft"];
        let policy = &deployment["outcome"]["selection"]["policy"];
        assert_eq!(policy["code"], original["code"]);
        let kept = PLUGIN.draft_params(DEVNET, policy).unwrap();
        let expected = PLUGIN.draft_params(DEVNET, original).unwrap();
        assert_eq!(kept.params, expected.params);
    }

    /// A Solana node on a local socket that answers each call with the JSON-RPC `error`.
    fn refusing_node(error: Value) -> (Arc<dyn Transport>, std::thread::JoinHandle<()>) {
        answering_node(move |id| {
            let body =
                serde_json::to_string(&serde_json::json!({"jsonrpc":"2.0","id":id,"error":error}))
                    .unwrap();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        })
    }

    /// A Solana node on a local socket that answers one call with the whole HTTP reply that
    /// `reply` gives for the call's id.
    fn answering_node(
        reply: impl FnOnce(&Value) -> String + Send + 'static,
    ) -> (Arc<dyn Transport>, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let node = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut seen = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let read = stream.read(&mut buffer).unwrap();
                seen.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&seen);
                if let Some(head) = text.find("\r\n\r\n") {
                    let length = text
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|value| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if seen.len() >= head + 4 + length {
                        break;
                    }
                }
                if read == 0 {
                    break;
                }
            }
            let request: Value = serde_json::from_slice(
                &seen[String::from_utf8_lossy(&seen).find("\r\n\r\n").unwrap() + 4..],
            )
            .unwrap();
            stream.write_all(reply(&request["id"]).as_bytes()).unwrap();
        });
        (PLUGIN.connect(DEVNET, &endpoint).unwrap(), node)
    }

    /// A node that has not reached the bank that a read names refuses it with JSON-RPC code
    /// -32016: the read decides nothing, as when no node answers, and is no error of the
    /// caller's input. Another refusal is still the node's refusal.
    #[test]
    fn a_node_behind_the_bank_that_a_read_names_decides_nothing() {
        let (node, server) = refusing_node(serde_json::json!({
            "code": MIN_CONTEXT_SLOT_NOT_REACHED,
            "message": "Minimum context slot has not been reached",
            "data": {"contextSlot": 100},
        }));
        let behind = node
            .call("getSignaturesForAddress", serde_json::json!([]))
            .unwrap_err();
        server.join().unwrap();
        assert_eq!(behind.code, Error::uncertain("").code, "{}", behind.message);
        assert!(!behind.config);
        let (node, server) = refusing_node(serde_json::json!({
            "code": -32602,
            "message": "Invalid params",
        }));
        let refused = node
            .call("getSignaturesForAddress", serde_json::json!([]))
            .unwrap_err();
        server.join().unwrap();
        assert!(refused.config, "{}", refused.message);
    }

    /// The public Devnet node limits the rate of its callers: it answers HTTP 429 with a
    /// `Retry-After` and a JSON-RPC error before it reads the call. Nothing was processed, so the
    /// call is retried with the same request ID as when no node answers: it is no refusal of
    /// the node and no error of the configuration.
    #[test]
    fn a_rate_limited_call_was_not_processed_and_is_retried() {
        let limiting_node = || {
            answering_node(|_| {
                let body = r#"{"jsonrpc":"2.0","error":{"code":429,"message":"Too many requests for a specific RPC call"},"id":1}"#;
                format!(
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            })
        };
        let (node, server) = limiting_node();
        let limited = node
            .call("getAccountInfo", serde_json::json!([]))
            .unwrap_err();
        server.join().unwrap();
        assert_eq!(limited.code, NETWORK_UNAVAILABLE, "{}", limited.message);
        assert!(!limited.config, "{}", limited.message);
        assert!(limited.message.contains("HTTP 429"), "{}", limited.message);
        // A read that proves a state keeps the code of a call that got no answer.
        let (node, server) = limiting_node();
        let read = crate::owner::Ledger::network_genesis(&crate::rpc::Rpc(node)).unwrap_err();
        server.join().unwrap();
        assert_eq!(read.code, NETWORK_UNAVAILABLE, "{}", read.message);
        assert!(!read.config, "{}", read.message);
    }

    /// The server answers a ledger read that got no answer as 503 `network_unavailable`, which
    /// a caller retries with the same request ID: Core's default would answer 409 with no code.
    #[test]
    fn a_network_that_did_not_answer_is_the_servers_503() {
        struct Unused;
        impl Transport for Unused {
            fn call(&self, _: &str, _: Value) -> Result<Value> {
                unreachable!("a problem reads no ledger")
            }
        }
        let runtime =
            crate::runtime::Runtime::new(DEVNET, Arc::new(crate::rpc::Rpc(Arc::new(Unused))))
                .unwrap();
        let mut unavailable = Error::uncertain("Solana RPC getAccountInfo: network unavailable");
        unavailable.code = NETWORK_UNAVAILABLE;
        let problem = runtime.problem(&unavailable);
        assert_eq!((problem.status, problem.code), (503, "network_unavailable"));
        assert_eq!(
            problem.details,
            Some(serde_json::json!({"retry": "same_request_id"}))
        );
        let refused = runtime.problem(&Error::config("The wallet's vault is closed"));
        assert_eq!((refused.status, refused.code), (409, ""));
        // A typed refusal of the rail keeps Core's default, whatever its exit code.
        let mut coded = Error::coded("operation_refused", "x");
        coded.code = NETWORK_UNAVAILABLE;
        assert_eq!(runtime.problem(&coded).status, 409);
    }

    #[test]
    fn the_plugin_serves_devnet_with_the_native_wallet_and_two_vaults() {
        assert_eq!(PLUGIN.id(), "solana");
        assert_eq!(PLUGIN.networks().len(), 1);
        assert_eq!(
            PLUGIN.wallet_kinds(DEVNET),
            [
                WalletKind::Native,
                WalletKind::Simple,
                WalletKind::Standard,
                WalletKind::Custom
            ]
        );
        assert_eq!(PLUGIN.native_asset(DEVNET).unwrap().symbol, "SOL");
        assert_eq!(PLUGIN.asset_display(DEVNET, "USDC").unwrap().decimals, 6);
        assert_eq!(
            PLUGIN.asset_display(DEVNET, USDC_DEVNET).unwrap().symbol,
            "USDC"
        );
        assert!(PLUGIN.native_asset("solana:devnet").is_err());
        assert_eq!(
            PLUGIN.capabilities(DEVNET).operations,
            ["transfer", "deposit", "redeem"]
        );
        // Every verb of the owner's and the agent's workflow but the two that a Native wallet on
        // Devnet cannot serve.
        let verbs = PLUGIN.capabilities(DEVNET).verbs;
        for verb in [
            "wallet setup",
            "policy fund",
            "policy activate",
            "policy export",
            "policy owner-status",
            "policy generate",
            "policy deploy",
            "wallet import",
            "exec",
            "status",
        ] {
            assert!(verbs.contains(&verb), "{verb}");
        }
        assert!(!verbs.contains(&"keys fund"));
        assert!(PLUGIN.fund_key(DEVNET, USDC_DEVNET, None).is_err());
    }

    #[test]
    fn a_native_consent_signed_without_a_tier_stays_valid() {
        let mut bundle = fixture_bundle();
        bundle
            .consent
            .payload
            .as_object_mut()
            .unwrap()
            .remove("tier");
        let message = consent_message(&bundle.consent.payload).unwrap();
        let owner = KeySigner(KEYS.derive(&[1; 32]).unwrap());
        bundle.consent.signature =
            bs58::encode(owner.sign_bytes(message.as_bytes()).unwrap()).into_string();
        bundle.validate().unwrap();
        // A vault's consent names its tier.
        let mut vault = bundle.clone();
        vault.config =
            crate::config::tests::vault_sample(allowit_core::vendor::runtime::Tier::Simple);
        assert!(vault.validate().is_err());
    }

    #[test]
    fn a_vault_profile_is_its_kind_and_sends_exact_offers_to_a_native_wallet() {
        use allowit_core::vendor::runtime::Tier;
        let mut bundle = fixture_bundle();
        bundle.config = crate::config::tests::vault_sample(Tier::Standard);
        assert_eq!(Some(bundle.config.kind()), Some(WalletKind::Standard));
        bundle.config = crate::config::tests::vault_sample(Tier::Simple);
        assert_eq!(Some(bundle.config.kind()), Some(WalletKind::Simple));
        let mut request = ask(units(
            allowit_core::vendor::input::asset::Asset::Installed,
            1_000,
        ));
        request.paid_service = Some(
            serde_json::from_value(json!({
                "resource": "https://seller.example/report",
                "payTo": solana_address::Address::new_from_array([8; 32]).to_string(),
                "amount": "1000",
                "asset": USDC_DEVNET,
                "settledBy": "seller",
            }))
            .unwrap(),
        );
        let refused = transfer(&bundle.config, &request).unwrap_err();
        assert!(
            refused.message.contains("Native wallet"),
            "{}",
            refused.message
        );
        // A seller that takes a settled payment as proof is paid by a transfer to its address.
        request.paid_service.as_mut().unwrap().settled_by = SettledBy::Payer;
        assert_eq!(
            transfer(&bundle.config, &request).unwrap(),
            (request.to.clone(), 1_000)
        );
    }

    #[test]
    fn the_request_of_a_paid_call_names_the_seller_and_who_settles_the_payment() {
        use allowit_core::vendor::{input::asset::Asset, paid_service::SellerReply};
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        const RESOURCE: &str = "https://seller.example/report";
        let profile = fixture_profile();
        let opener = || -> Result<allowit_core::client::store::Store> {
            Err(Error::config("building a request opens no store"))
        };
        let build = |request: Request| PLUGIN.execution().build(&profile, &opener, None, &request);
        let seller = solana_address::Address::new_from_array([8; 32]).to_string();
        let paid = |context: PaidService| Request {
            paid_service: Some(context),
            request_id: "call-0001".into(),
            ..ask(units(Asset::Installed, 1_000))
        };
        let document = json!({
            "x402Version": 1, "accepts": [{
                "scheme": "exact", "network": DEVNET, "resource": RESOURCE,
                "maxAmountRequired": "1000", "payTo": seller, "asset": USDC_DEVNET,
                "maxTimeoutSeconds": 600,
                "extra": {"proof": "settled-transaction", "challengeId": "c-1"},
            }],
        });
        let headers = vec![(
            "X-PAYMENT-REQUIRED".to_owned(),
            STANDARD.encode(serde_json::to_vec(&document).unwrap()),
        )];
        let settled = PLUGIN
            .paid_service()
            .unwrap()
            .challenge(
                DEVNET,
                RESOURCE,
                &SellerReply {
                    status: 402,
                    headers: &headers,
                    body: b"",
                },
            )
            .unwrap()
            .context();
        // The payer settles: the Native wallet's request names the seller's wallet address and
        // marks the purchase, so that the payment credits its associated token account.
        let built = build(paid(settled.clone())).unwrap();
        assert_eq!(built["input"]["recipient"], seller);
        assert_eq!(built["input"]["units"], "1000");
        assert_eq!(built["input"]["purchase"], json!({"guard":{}}));
        // The payment is exactly the challenge's transfer of the wallet's own token.
        let mut dearer = paid(settled.clone());
        dearer.amount = units(Asset::Installed, 1_001);
        let mut elsewhere = paid(settled.clone());
        elsewhere.to = solana_address::Address::new_from_array([9; 32]).to_string();
        let mut foreign = settled.clone();
        foreign.asset = WRAPPED_SOL_MINT.into();
        for refused in [dearer, elsewhere, paid(foreign)] {
            assert!(build(refused).is_err());
        }

        // The seller settles: the request names the facilitator, which only the challenge
        // states. A process that did not read the challenge builds no such request.
        let facilitator = KeySigner(KEYS.derive(&[21; 32]).unwrap());
        let accepted = json!({
            "scheme": "exact", "network": DEVNET, "amount": "1000", "asset": USDC_DEVNET,
            "payTo": seller, "maxTimeoutSeconds": 600,
            "extra": {"feePayer": facilitator.identity(), "challengeId": "c-2", "expiresAt": 4_000_000_000u64},
        });
        let document =
            json!({"x402Version": 2, "resource": {"url": RESOURCE}, "accepts": [accepted]});
        let mut exact: PaidService = serde_json::from_value(json!({
            "resource": RESOURCE, "challengeId": "c-2", "payTo": seller, "amount": "1000",
            "asset": USDC_DEVNET, "settledBy": "seller", "settleWithin": 600,
        }))
        .unwrap();
        let unread = build(paid(exact.clone())).unwrap_err();
        assert!(unread.message.contains("challenge"), "{}", unread.message);
        let headers = vec![(
            "PAYMENT-REQUIRED".to_owned(),
            STANDARD.encode(serde_json::to_vec(&document).unwrap()),
        )];
        let challenge = PLUGIN
            .paid_service()
            .unwrap()
            .challenge(
                DEVNET,
                RESOURCE,
                &SellerReply {
                    status: 402,
                    headers: &headers,
                    body: b"",
                },
            )
            .unwrap();
        exact.challenge_id = challenge.id.clone();
        assert_eq!(challenge.context(), exact);
        let built = build(paid(exact.clone())).unwrap();
        assert_eq!(built["input"]["recipient"], seller);
        assert_eq!(
            built["input"]["purchase"],
            json!({"guard": {"expiresAt": 4_000_000_000u64}, "settledBy": {
                "feePayer": facilitator.identity(),
                "memo": crate::x402::purchase_memo(&challenge, "call-0001").unwrap(),
                "settleWithin": 600,
            }})
        );
        // A run in another process goes on with the facilitator of the request that the
        // journal retains for the same purchase, and with no other.
        let bundle = fixture_bundle();
        let kept = Facilitator {
            fee_payer: facilitator.identity().to_owned(),
            memo: crate::x402::purchase_memo(&challenge, "call-0002").unwrap(),
            settle_within: 600,
        };
        let mut never_read = exact.clone();
        never_read.challenge_id = Some("c-3".into());
        let retained = |context: &PaidService| {
            Ok((*context == never_read).then(|| packets::Purchase {
                settled_by: Some(kept.clone()),
                guard: Some(packets::PurchaseGuard {
                    expires_at: challenge.expires_at,
                }),
            }))
        };
        let resumed = rail_request(
            &PublicProfile::Owner(Box::new(bundle.clone())),
            "call-0002",
            &paid(never_read.clone()),
            &retained,
        );
        let resumed = resumed.unwrap();
        assert_eq!(resumed.facilitator(), Some(&kept));
        assert_eq!(
            resumed.purchase.unwrap().guard.unwrap().expires_at,
            challenge.expires_at
        );
        let mut another = never_read.clone();
        another.challenge_id = Some("c-4".into());
        assert!(
            rail_request(
                &PublicProfile::Owner(Box::new(bundle.clone())),
                "call-0002",
                &paid(another),
                &retained
            )
            .is_err()
        );
    }

    #[test]
    fn a_repeated_request_keeps_its_facilitator_when_the_seller_reads_another_offer() {
        use allowit_core::vendor::paid_service::SellerReply;
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        const RESOURCE: &str = "https://seller.example/rotating";
        let seller = solana_address::Address::new_from_array([8; 32]).to_string();
        // Two offers without a seller challenge id that differ only in the facilitator.
        let offer = |seed: u8| {
            let facilitator = KeySigner(KEYS.derive(&[seed; 32]).unwrap());
            let accepted = json!({
                "scheme": "exact", "network": DEVNET, "amount": "1000", "asset": USDC_DEVNET,
                "payTo": seller, "maxTimeoutSeconds": 600,
                "extra": {"feePayer": facilitator.identity()},
            });
            let document =
                json!({"x402Version": 2, "resource": {"url": RESOURCE}, "accepts": [accepted]});
            let headers = vec![(
                "PAYMENT-REQUIRED".to_owned(),
                STANDARD.encode(serde_json::to_vec(&document).unwrap()),
            )];
            let challenge = PLUGIN
                .paid_service()
                .unwrap()
                .challenge(
                    DEVNET,
                    RESOURCE,
                    &SellerReply {
                        status: 402,
                        headers: &headers,
                        body: b"",
                    },
                )
                .unwrap();
            (facilitator.identity().to_owned(), challenge)
        };
        let (first, read) = offer(22);
        let context = read.context();
        let kept = Facilitator {
            fee_payer: first.clone(),
            memo: crate::x402::purchase_memo(&read, "call-0001").unwrap(),
            settle_within: 600,
        };
        let (second, again) = offer(23);
        assert_ne!(again.context(), context);
        assert_ne!(first, second);
        let bundle = fixture_bundle();
        let request = Request {
            paid_service: Some(context),
            ..ask(units(
                allowit_core::vendor::input::asset::Asset::Installed,
                1_000,
            ))
        };
        // A new request for the original context still uses the first facilitator.
        let fresh = rail_request(
            &PublicProfile::Owner(Box::new(bundle.clone())),
            "call-0002",
            &request,
            &|_| Ok(None),
        )
        .unwrap();
        assert_eq!(fresh.facilitator().unwrap().fee_payer, first);
        // The request that the journal retains goes on with its own.
        let retained = |_: &PaidService| {
            Ok(Some(packets::Purchase {
                settled_by: Some(kept.clone()),
                guard: None,
            }))
        };
        let resumed = rail_request(
            &PublicProfile::Owner(Box::new(bundle.clone())),
            "call-0001",
            &request,
            &retained,
        )
        .unwrap();
        assert_eq!(resumed.facilitator(), Some(&kept));
    }

    #[test]
    fn the_fixture_profile_decodes_as_a_native_wallet_of_its_roles() {
        let fixtures = (PLUGIN.test_support().fixtures)();
        let (description, binding) = PLUGIN
            .decode_profile(DEVNET, &fixtures.public_profile)
            .unwrap();
        assert_eq!(description.wallet, fixtures.wallet);
        assert_eq!(description.owner, fixtures.account);
        assert_eq!(description.asset_symbol, "USDC");
        assert_eq!(binding.wallet_kind(), Some(WalletKind::Native));
        assert_eq!(
            PLUGIN
                .wallet_kind(DEVNET, &fixtures.public_profile)
                .unwrap(),
            WalletKind::Native
        );
        binding.verify_server_role(&description.server).unwrap();
        assert!(binding.verify_server_role(&description.agent).is_err());
        assert!(
            PLUGIN
                .decode_profile("solana:devnet", &fixtures.public_profile)
                .is_err()
        );
        // The agent of the fixture is the key of its seed, and the invalid address is refused.
        assert_eq!(
            KEYS.derive(&fixtures.agent_seed).unwrap().address(),
            description.agent
        );
        assert!((FORMATS.wallet.0)(&fixtures.wallet));
        assert!((FORMATS.account.0)(&fixtures.account));
        assert!(!(FORMATS.wallet.0)(&fixtures.invalid_address));
        assert!((FORMATS.wallet_error)(&fixtures.invalid_address).is_some());
        // A profile whose consent was signed for another fee bound is no profile.
        let mut changed: Descriptor = serde_json::from_slice(&fixtures.public_profile).unwrap();
        changed.config.max_fee_lamports += 1;
        assert!(
            PLUGIN
                .decode_profile(DEVNET, &serde_json::to_vec(&changed).unwrap())
                .is_err()
        );
    }

    /// The server's descriptor in the form that the engine writes it (`exported`: these keys, a
    /// signature as its bytes) is the profile that an agent imports. The owner's own profile
    /// stays one, and both bind the same wallet.
    #[test]
    fn the_servers_descriptor_decodes_as_the_engine_writes_it() {
        let d = fixture_descriptor();
        let signed = &d.source_approval.as_ref().unwrap().signatures[0];
        let document = json!({"version": 1, "profile": "allowit-wallet-v1",
            "network": d.config.network, "policyId": d.policy_id, "sourceHash": d.source_hash,
            "irHash": "", "moduleDigest": d.module_digest, "wallet": d.config.wallet,
            "route": "native", "config": d.config,
            "endpoints": {"execute": "/api/native/execute", "status": "/api/native/execute/status"},
            "language": "allowit-portable-v1",
            "portable": {"language": "allowit-portable-v1", "sourceHash": d.source_hash,
                "tier": "standard", "params": {}, "paramsHash": "",
                "asset": {"address": d.config.mint, "decimals": 6, "symbol": "USDC"},
                "unresolved": [], "build": {"prefix": [], "writesState": false,
                    "libraryRevision": "", "attempts": 1}},
            "sourceApproval": {"revision": 1,
                "signatures": [{"signer": signed.signer, "signature": signed.signature}]}});
        let bytes = serde_json::to_vec(&document).unwrap();
        let (description, binding) = PLUGIN.decode_profile(DEVNET, &bytes).unwrap();
        assert_eq!(description.policy_id, "fixture-policy");
        assert_eq!(description.wallet, d.config.wallet);
        assert_eq!(binding.wallet_kind(), Some(WalletKind::Native));
        let imported = binding.as_any().downcast_ref::<Imported>().unwrap();
        // The import checks the bytes that were read, not a copy of them.
        assert_eq!(imported.bytes, bytes);
        assert_eq!(imported.profile, PublicProfile::Server(Box::new(d.clone())));
        let (owner, _) = PLUGIN
            .decode_profile(DEVNET, &serde_json::to_vec(&fixture_bundle()).unwrap())
            .unwrap();
        assert_eq!(owner.wallet, description.wallet);
        // The display of its params is a public profile's.
        assert!(PLUGIN.draft_params(DEVNET, &document).is_ok());
        // An approval that another key signed, or none, is no profile of a Native wallet.
        let mut other = d.clone();
        other.source_approval = Some(fixture_approval(&d, 1, &[2; 32]));
        let mut none = d.clone();
        none.source_approval = None;
        for refused in [other, none] {
            assert!(
                PLUGIN
                    .decode_profile(DEVNET, &serde_json::to_vec(&refused).unwrap())
                    .is_err()
            );
        }
        // A descriptor that carries signing material is refused by that name.
        let mut secret = document.clone();
        secret["config"]["signingSeed"] = json!(vec![1u8; 32]);
        let refused = PLUGIN
            .decode_profile(DEVNET, &serde_json::to_vec(&secret).unwrap())
            .err()
            .unwrap();
        assert!(
            refused
                .message
                .contains("must not contain signing material")
        );
    }

    #[test]
    fn formats_name_a_token_by_its_mint() {
        let resolved = (FORMATS.resolve_asset)(DEVNET, "USDC", None, true).unwrap();
        assert_eq!(
            (resolved.address.as_str(), resolved.decimals),
            (USDC_DEVNET, 6)
        );
        (FORMATS.resolve_asset)(DEVNET, "USDC", Some(USDC_DEVNET), false).unwrap();
        // No default without the caller's word, and no other mint under a listed code.
        assert!((FORMATS.resolve_asset)(DEVNET, "USDC", None, false).is_err());
        let other = solana_address::Address::new_from_array([7; 32]).to_string();
        assert!((FORMATS.resolve_asset)(DEVNET, "USDC", Some(&other), true).is_err());
        assert!((FORMATS.resolve_asset)(DEVNET, "USDT", None, true).is_err());
        // SOL is named by its wrapped mint.
        let sol = (FORMATS.resolve_asset)(DEVNET, "SOL", None, true).unwrap();
        assert_eq!((sol.address.as_str(), sol.decimals), (WRAPPED_SOL_MINT, 9));
        assert!(any_address(WRAPPED_SOL_MINT));
        assert_eq!((FORMATS.asset_contract)(USDC_DEVNET), Some(6));
        assert_eq!((FORMATS.asset_contract)(&other), None);
        assert!((FORMATS.address_candidate)(USDC_DEVNET));
        assert!(!(FORMATS.address_candidate)("0OIl"));
        assert!((FORMATS.asset_code)("USDC") && !(FORMATS.asset_code)("US DC"));
    }

    #[test]
    fn a_text_message_is_signed_as_a_solana_wallet_signs_it() {
        let key = KeySigner(KEYS.derive(&[7; 32]).unwrap());
        let messages = PLUGIN.message_signature().unwrap();
        assert_eq!(messages.method().unwrap(), MESSAGE_SIGNATURE_METHOD);
        let signature = messages
            .sign_message(
                &Held(KeySigner(KEYS.derive(&[7; 32]).unwrap())),
                "a statement",
            )
            .unwrap();
        messages
            .verify_message(DEVNET, key.identity(), "a statement", &signature)
            .unwrap();
        verify_message(key.identity(), b"a statement", &signature).unwrap();
        assert!(
            messages
                .verify_message(DEVNET, key.identity(), "another statement", &signature)
                .is_err()
        );
    }

    #[test]
    fn the_plugin_reads_x402_challenges_and_offers_its_settlement_service() {
        use allowit_core::vendor::paid_service::SellerReply;
        let hook = PLUGIN.paid_service().unwrap();
        assert!(PLUGIN.test_support().skip(Feature::PaidService).is_none());
        assert!(PLUGIN.settlement_service().is_some());
        // A reply that offers no payment that the rail can settle is refused, not guessed.
        let reply = SellerReply {
            status: 402,
            headers: &[],
            body: b"{}",
        };
        assert!(
            hook.challenge(DEVNET, "https://seller.example/report", &reply)
                .is_err()
        );
    }

    /// A client profile of the fixture wallet, without a server authority.
    fn fixture_profile() -> Profile {
        let bytes = (PLUGIN.test_support().fixtures)().public_profile;
        let (description, binding) = PLUGIN.decode_profile(DEVNET, &bytes).unwrap();
        Profile {
            description,
            backend: "https://allowit.example".into(),
            binding,
            descriptor: RawValue::from_string(String::from_utf8(bytes).unwrap()).unwrap(),
            authority: None,
        }
    }
    fn ask(amount: Amount) -> Request {
        Request {
            op: "transfer".into(),
            to: solana_address::Address::new_from_array([8; 32]).to_string(),
            amount,
            token_out: None,
            args: None,
            request_id: "r1".into(),
            wait: Duration::ZERO,
            build_only: true,
            wallet: None,
            paid_service: None,
        }
    }
    fn units(asset: allowit_core::vendor::input::asset::Asset, quantity: u128) -> Amount {
        Amount {
            asset,
            quantity,
            decimals: None,
            text: quantity.to_string(),
        }
    }

    #[test]
    fn the_client_builds_the_request_that_the_server_derives_and_pays_in_the_wallets_token_only() {
        use allowit_core::vendor::{input::asset::Asset, typed_request::operation_nonce};
        let profile = fixture_profile();
        let opener = || -> Result<allowit_core::client::store::Store> {
            Err(Error::config("building a request opens no store"))
        };
        let built = PLUGIN
            .execution()
            .build(
                &profile,
                &opener,
                None,
                &ask(units(Asset::Installed, 2_000_000)),
            )
            .unwrap();
        assert_eq!(built["requestId"], "r1");
        assert_eq!(built["input"]["units"], "2000000");
        assert_eq!(
            built["input"]["nonce"],
            crate::config::hex32::encode(&operation_nonce("fixture-policy", "r1"))
        );
        let build = |request: Request| PLUGIN.execution().build(&profile, &opener, None, &request);
        let usdc = |issuer: Option<&str>| Asset::Token {
            code: "USDC".into(),
            issuer: issuer.map(str::to_owned),
        };
        build(ask(units(usdc(None), 1))).unwrap();
        build(ask(units(usdc(Some(USDC_DEVNET)), 1))).unwrap();
        build(ask(units(Asset::Contract(USDC_DEVNET.into()), 1))).unwrap();
        // Another token, SOL, a zero or oversized amount, other decimals, another wallet.
        assert!(build(ask(units(usdc(Some(WRAPPED_SOL_MINT)), 1))).is_err());
        assert!(build(ask(units(Asset::Native { code: "SOL".into() }, 1))).is_err());
        assert!(build(ask(units(Asset::Installed, 0))).is_err());
        assert!(build(ask(units(Asset::Installed, u128::from(u64::MAX) + 1))).is_err());
        let mut other_decimals = units(Asset::Installed, 1);
        other_decimals.decimals = Some(9);
        assert!(build(ask(other_decimals)).is_err());
        let mut elsewhere = ask(units(Asset::Installed, 1));
        elsewhere.wallet = Some(profile.description.owner.clone());
        assert!(build(elsewhere).is_err());
        let mut swap = ask(units(Asset::Installed, 1));
        swap.op = "swap".into();
        assert!(build(swap).is_err());
        // A fresh execution needs the configured server authority before anything is sent.
        let key: Arc<dyn Signer> = Arc::new(Held(KeySigner(KEYS.derive(&[2; 32]).unwrap())));
        let refused = PLUGIN.execution().execute(
            fixture_profile(),
            key,
            &opener,
            None,
            &ask(units(Asset::Installed, 1)),
        );
        assert!(refused.err().unwrap().message.contains("authority"));
    }

    /// `exec --op deposit --to VAULT --amount ASSET:N --token-out MIN` and `--op redeem --amount
    /// SHARES --token-out ASSET:MIN`: the flags alone, then what a wallet's profile takes.
    #[test]
    fn a_deposit_and_a_redeem_take_their_amounts_in_the_wallets_token_and_in_shares() {
        use allowit_core::vendor::{input::asset::Asset, runtime::Tier};
        let vault = solana_address::Address::new_from_array([20; 32]).to_string();
        let usdc = |quantity: u128| Amount {
            asset: Asset::Token {
                code: "USDC".into(),
                issuer: None,
            },
            quantity,
            decimals: Some(6),
            text: format!("USDC:{quantity}"),
        };
        let shares = |quantity: u128| units(Asset::Installed, quantity);
        let check = |op: &str, to: &str, minimum: Option<&Amount>, args: bool| {
            PLUGIN.execution().check(DEVNET, op, to, minimum, args)
        };
        check("deposit", &vault, Some(&shares(5)), false).unwrap();
        check("redeem", &vault, Some(&usdc(5)), false).unwrap();
        for (op, minimum, args) in [
            ("deposit", None, false),
            ("redeem", None, false),
            ("deposit", Some(shares(0)), false),
            ("redeem", Some(usdc(0)), false),
            ("deposit", Some(shares(5)), true),
            ("transfer", Some(usdc(5)), false),
            ("swap", Some(usdc(5)), false),
        ] {
            assert!(check(op, &vault, minimum.as_ref(), args).is_err(), "{op}");
        }
        assert!(check("deposit", "not an address", Some(&shares(5)), false).is_err());

        let ask_op = |op: &str, amount: Amount, minimum: Option<Amount>| Request {
            op: op.into(),
            to: vault.clone(),
            token_out: minimum,
            ..ask(amount)
        };
        let mut bundle = fixture_bundle();
        for tier in [Tier::Simple, Tier::Standard] {
            bundle.config = crate::config::tests::vault_sample(tier);
            let (to, amount, op) = operation(
                &bundle.config,
                &ask_op("deposit", usdc(2_000_000), Some(shares(1_900_000))),
            )
            .unwrap();
            assert_eq!((to.as_str(), amount), (vault.as_str(), 2_000_000));
            assert_eq!(
                op,
                Some(VaultOp {
                    kind: OpKind::Deposit,
                    min_out: 1_900_000
                })
            );
            let (_, amount, op) = operation(
                &bundle.config,
                &ask_op("redeem", shares(1_000_000), Some(usdc(900_000))),
            )
            .unwrap();
            assert_eq!(amount, 1_000_000);
            assert_eq!(
                op,
                Some(VaultOp {
                    kind: OpKind::Redeem,
                    min_out: 900_000
                })
            );
            // A redeem's minimum without an asset is base units of the wallet's token.
            assert_eq!(
                operation(
                    &bundle.config,
                    &ask_op("redeem", shares(1), Some(shares(9)))
                )
                .unwrap()
                .2,
                Some(VaultOp {
                    kind: OpKind::Redeem,
                    min_out: 9
                })
            );
            // Shares are INTEGER base units, the minimum of a redeem is the wallet's token, and
            // a minimum is positive.
            for refused in [
                ask_op("deposit", usdc(1), Some(usdc(1))),
                ask_op("deposit", usdc(1), None),
                ask_op("deposit", usdc(1), Some(shares(0))),
                ask_op(
                    "deposit",
                    units(Asset::Native { code: "SOL".into() }, 1),
                    Some(shares(1)),
                ),
                ask_op("redeem", usdc(1), Some(usdc(1))),
                ask_op("redeem", shares(0), Some(usdc(1))),
                ask_op("redeem", shares(1), Some(usdc(0))),
                ask_op("redeem", shares(u128::from(u64::MAX) + 1), Some(usdc(1))),
            ] {
                assert!(
                    operation(&bundle.config, &refused).is_err(),
                    "{tier:?} {}",
                    refused.op
                );
            }
            let mut with_args = ask_op("deposit", usdc(1), Some(shares(1)));
            with_args.args = Some(json!({}));
            assert!(operation(&bundle.config, &with_args).is_err());
        }
        // A Native or a Custom wallet makes transfers only.
        for tier in [None, Some(Tier::Custom)] {
            let mut bundle = fixture_bundle();
            if let Some(tier) = tier {
                bundle.config = crate::config::tests::vault_sample(tier);
            }
            let refused = operation(&bundle.config, &ask_op("deposit", usdc(1), Some(shares(1))))
                .unwrap_err();
            assert!(
                refused.message.contains("transfers only"),
                "{}",
                refused.message
            );
        }
    }

    /// A key as a host's wallet signer.
    struct Held(KeySigner);
    impl Signer for Held {
        fn network(&self) -> &str {
            DEVNET
        }
        fn address(&self) -> &str {
            self.0.identity()
        }
        fn sign_hash(&self, bytes: &[u8]) -> Result<Vec<u8>> {
            self.0.sign_bytes(bytes)
        }
    }

    #[test]
    fn the_native_wallets_features_run_the_shared_tests_and_the_rest_are_named_as_skipped() {
        let support = PLUGIN.test_support();
        assert!(PLUGIN.capabilities(DEVNET).build_only);
        assert!(
            PLUGIN
                .policy_functions()
                .iter()
                .any(|(name, _)| *name == "balance")
        );
        for feature in [
            Feature::Transfer,
            Feature::Recover,
            Feature::OwnerSetup,
            Feature::Fund,
            Feature::Activate,
            Feature::Export,
            Feature::Limits,
            Feature::DraftDisplay,
            Feature::ExplorerLinks,
            Feature::PaidService,
            Feature::EditParams,
            Feature::Verify,
            Feature::PairedExport,
            Feature::UpdateParams,
        ] {
            assert!(support.skip(feature).is_none(), "{feature:?}");
        }
        for feature in [Feature::Deploy, Feature::Swap] {
            assert!(support.skip(feature).is_some(), "{feature:?}");
        }
        let draft = fixture_generation(&fixture_bundle().config);
        let pair = crate::owner_client::params::paired_export(
            DEVNET,
            &serde_json::to_vec(&draft["policy"]).unwrap(),
        )
        .unwrap();
        assert_eq!(pair.host.rules, ["payment_limit", "daily_spending_limit"]);
        assert_eq!(pair.host.params.len(), 2);
        assert!(pair.native.rules.is_empty() && pair.native.params.is_empty());
        PLUGIN
            .execution()
            .check(DEVNET, "transfer", USDC_DEVNET, None, false)
            .unwrap();
        assert!(
            PLUGIN
                .execution()
                .check(DEVNET, "swap", USDC_DEVNET, None, false)
                .is_err()
        );
        assert!(
            PLUGIN
                .execution()
                .check(DEVNET, "transfer", "not an address", None, false)
                .is_err()
        );
        assert!(
            PLUGIN
                .execution()
                .check(DEVNET, "transfer", USDC_DEVNET, None, true)
                .is_err()
        );
    }

    /// The offline ledger of the fixtures answers the rail's own reads, and the fixtures' drafts
    /// print their params in USDC.
    #[test]
    fn the_fixtures_serve_the_rails_reads_and_print_their_params() {
        use crate::owner::{Ledger as _, Status};
        let fx = fixtures();
        let ledger = Rpc(fx.chain.clone().expect("an offline ledger"));
        assert_eq!(ledger.recent().unwrap().last_valid_height, 1_150);
        assert_eq!(ledger.deposit(165).unwrap(), 2_039_280);
        assert_eq!(ledger.deposit(355).unwrap(), 3_361_680);
        let wallet: solana_address::Address = fx.wallet.parse().unwrap();
        assert_eq!(ledger.account(&wallet).unwrap(), None);
        assert_eq!(ledger.observe(&[7; 64]).unwrap().status, Status::Unknown);
        assert!(ledger.submit(&[0]).is_err());

        let draft = PLUGIN.draft_params(DEVNET, &fx.owner_generation).unwrap();
        assert_eq!(draft.asset.symbol, "USDC");
        assert_eq!(draft.asset.decimals, 6);
        assert_eq!(draft.params.len(), 2);
        let profile: Value = serde_json::from_slice(&fx.public_profile).unwrap();
        assert_eq!(
            PLUGIN.draft_params(DEVNET, &profile).unwrap().asset.symbol,
            "USDC"
        );
        assert!(PLUGIN.draft_params(DEVNET, &json!({})).is_err());
        // An installation, alone as a refill reads it or in the document that the setup prints,
        // holds its params and its token: a fresh setup's are none, in USDC.
        let installed = serde_json::to_value(&fixture_bundle().config).unwrap();
        let alone = PLUGIN.draft_params(DEVNET, &installed).unwrap();
        assert_eq!(alone.asset.symbol, "USDC");
        assert_eq!(alone.params.len(), fixture_bundle().config.params.len());
        let setup = json!({"action": "native_setup", "configuration": installed});
        assert_eq!(PLUGIN.draft_params(DEVNET, &setup).unwrap(), alone);
        let mut fresh = installed.clone();
        fresh["params"] = json!({});
        assert!(
            PLUGIN
                .draft_params(DEVNET, &fresh)
                .unwrap()
                .params
                .is_empty()
        );
        assert!(
            PLUGIN
                .draft_params("unknown:none", &fx.owner_generation)
                .is_err()
        );
        // The generation reply is a policy that the owner's approval reads.
        let config = &fixture_bundle().config;
        crate::activation::approval(
            DEVNET,
            &fx.owner_generation["policy"],
            &config.owner,
            &config.agent,
            &config.server,
        )
        .unwrap();
    }

    #[test]
    fn wallet_show_omits_a_superseded_vault_daily_limit() {
        use allowit_core::vendor::runtime::Tier;
        use allowit_core::{AllowitValue, DAILY_SPENDING_LIMIT, EXPIRES_AT, policy::PolicyValue};

        let mut bundle = fixture_bundle();
        let c = &mut bundle.config;
        c.route = Route::Vault;
        c.tier = Some(Tier::Standard);
        c.policy_source = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::daily_spending_limit(ctx)?;
    Ok(())
}"
        .into();
        c.source_hash = source_hash(&c.policy_source);
        c.module_digest = crate::vault::program_digest(DEVNET).unwrap();
        c.rules = vec![DAILY_SPENDING_LIMIT.into()];
        c.params.insert(
            DAILY_SPENDING_LIMIT.into(),
            PolicyValue(AllowitValue::Int(10_000_000)),
        );
        c.params.insert(
            "payment_cap".into(),
            PolicyValue(AllowitValue::Int(5_000_000)),
        );
        c.params.insert(
            EXPIRES_AT.into(),
            PolicyValue(AllowitValue::Int(1_800_000_000)),
        );
        c.wallet = c.vault().unwrap().unwrap().state().to_string();
        let params = json!(c.params);
        let payload = consent_payload(
            c,
            &bundle.policy_id,
            1,
            "",
            "portable",
            &c.rules,
            &params,
            "",
        );
        let message = consent_message(&payload).unwrap();
        let signature = crate::packets::tests::key(1)
            .sign_bytes(message.as_bytes())
            .unwrap();
        bundle.consent = Consent {
            payload,
            signature: bs58::encode(signature).into_string(),
        };

        let document = json!(bundle);
        let (description, binding) = PLUGIN
            .decode_profile(DEVNET, &serde_json::to_vec(&document).unwrap())
            .unwrap();
        assert_eq!(binding.wallet_kind(), Some(WalletKind::Standard));
        assert_eq!(
            description.params.into_keys().collect::<Vec<_>>(),
            [EXPIRES_AT]
        );
        let display = PLUGIN.draft_params(DEVNET, &document).unwrap();
        assert_eq!(
            display
                .params
                .into_iter()
                .map(|(key, _)| key)
                .collect::<Vec<_>>(),
            [EXPIRES_AT]
        );
        assert!(
            PLUGIN
                .draft_params(DEVNET, &document["config"])
                .unwrap()
                .params
                .iter()
                .any(|(key, _)| key == DAILY_SPENDING_LIMIT)
        );
    }

    #[test]
    fn a_profile_that_carries_signing_material_is_refused_by_that_name() {
        let fx = fixtures();
        let mut profile: Value = serde_json::from_slice(&fx.public_profile).unwrap();
        PLUGIN.decode_profile(DEVNET, &fx.public_profile).unwrap();
        for at in ["/signingSeed", "/config/secretKey"] {
            let mut with = profile.clone();
            let (parent, key) = at.rsplit_once('/').unwrap();
            let target = if parent.is_empty() {
                &mut with
            } else {
                with.pointer_mut(parent).unwrap()
            };
            target[key] = json!("must-remain-local");
            let Err(refused) = PLUGIN.decode_profile(DEVNET, &serde_json::to_vec(&with).unwrap())
            else {
                panic!("{at}: a profile with a key is decoded");
            };
            assert!(
                refused
                    .message
                    .contains("must not contain signing material"),
                "{}",
                refused.message
            );
            assert!(!refused.message.contains("must-remain-local"));
        }
        // Any other unknown field is still no profile.
        profile["extra"] = json!(1);
        assert!(
            PLUGIN
                .decode_profile(DEVNET, &serde_json::to_vec(&profile).unwrap())
                .is_err()
        );
    }
}
