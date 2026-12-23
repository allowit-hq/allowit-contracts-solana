//! The rail's retained documents and what a host may read from them: a request, a prepared and
//! a signed payment, a receipt, an owner step before and after the owner signed, and the
//! evidence of a wallet's state.
//!
//! Every reader validates the document first. A prepared payment is not trusted for what it
//! says: its message is built again from its installation and its request and compared byte for
//! byte, so the transaction is the requested transfer from that wallet and nothing else.
//!
//! A Solana transaction is named by its first signature, 64 bytes, which exists only once the
//! fee payer signed. Where Core names a transaction by 32 bytes, the rail gives the SHA-256 of
//! the message: one message, one hash, and the signature is read from the signed bytes.
use crate::config::{self, Route, WalletConfig, hex32};
use crate::native::{self, Address, Budget, Prepared as Message, Wallet};
use crate::payment;
use crate::vault::Bound;
use allowit_core::vendor::{
    error::{Error, Result},
    input::asset::units_decimal,
    runtime::{
        Debit, Fee, Kind, OwnerInfo, OwnerPacket, OwnerSigned, OwnerSignedInfo, Packet, PacketInfo,
        PacketProvider, Prepared, PreparedMetadata, Receipt, ReceiptInfo, RequestPacket, Signature,
        Signed, Snapshot, Status,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The owning provider of every packet of this rail.
pub static PACKETS: Packets = Packets;
pub struct Packets;

/// An amount in base units as canonical decimal text.
pub mod dec {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    pub fn serialize<S: Serializer>(units: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(units)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let text = String::deserialize(d)?;
        let units = text.parse::<u64>().map_err(D::Error::custom)?;
        if units.to_string() != text {
            return Err(D::Error::custom("Expected canonical decimal text"));
        }
        Ok(units)
    }
}

/// What the agent asks for: a transfer of `units` to the token account `recipient`, as the
/// operation `nonce` of the installation `policy_instance`. A contract wallet's deposit or
/// redeem names its `operation`: `recipient` is then the tokenized vault's state, and `units`
/// the assets of a deposit or the shares of a redeem. A transfer names none, so its document
/// and its hash are those of a request before vault operations existed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    #[serde(with = "hex32")]
    pub policy_instance: [u8; 32],
    /// The operation id: one request, one transaction.
    #[serde(with = "hex32")]
    pub nonce: [u8; 32],
    pub recipient: String,
    #[serde(with = "dec")]
    pub units: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<VaultOp>,
    /// What a Native wallet's payment of a seller's challenge adds; `None` for every other
    /// request, so their documents and hashes are those of a request before purchases existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purchase: Option<Purchase>,
}

impl Request {
    /// The seller's facilitator, when it settles this request's payment.
    pub fn facilitator(&self) -> Option<&Facilitator> {
        self.purchase.as_ref()?.settled_by.as_ref()
    }

    /// The seller's deadline, when the request binds one.
    pub(crate) fn purchase_deadline(&self) -> Option<u64> {
        self.purchase.as_ref()?.guard?.expires_at
    }
}

/// What a request adds when it pays a seller's challenge. The request's `recipient` is the
/// seller's wallet address, and the payment credits that address's associated token account.
/// A contract wallet uses its usual transfer and binds the seller's deadline in its expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Purchase {
    /// The seller's facilitator, when it settles the payment (x402 `exact`): it signs the
    /// transaction as fee payer and sends it, and the wallet's server sends nothing. `None`
    /// when the server sends the payment and the client presents the settled transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settled_by: Option<Facilitator>,
    /// Assertions carried by the signed transfer. Earlier purchase packets used an ATA
    /// owner check and carried no expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<PurchaseGuard>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PurchaseGuard {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

/// The seller's facilitator of an x402 `exact` payment, as the request of the payment names it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Facilitator {
    /// The fee payer of the payment: the facilitator's key.
    pub fee_payer: String,
    /// The memo that names the purchase ([`crate::x402::purchase_memo`]).
    pub memo: String,
    /// The seller's bound on the time from the payment to its settlement, in seconds: the
    /// payment's blockhash expires within it ([`crate::x402::check_expiry`]).
    pub settle_within: u64,
}

/// The refusal of a contract wallet's payment of an x402 `exact` offer (plan decision D6): the
/// facilitator settles such an offer from the payer's own token account, which only a Native
/// wallet has.
pub const EXACT_NEEDS_NATIVE: &str = "A Simple or Standard wallet pays only sellers that accept a settled payment as proof; this seller's x402 `exact` offer needs a Native wallet";

/// A vault operation of a request: its kind and the fewest units that it must give back, the
/// shares of a deposit or the assets of a redeem.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultOp {
    pub kind: OpKind,
    #[serde(with = "dec")]
    pub min_out: u64,
}

/// The kind of a vault operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OpKind {
    Deposit,
    Redeem,
}

impl OpKind {
    /// The operation's name, as Core and the policies name it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Deposit => "deposit",
            Self::Redeem => "redeem",
        }
    }
    /// The operation byte of the vault program.
    pub fn byte(self) -> u8 {
        match self {
            Self::Deposit => crate::vault::DEPOSIT,
            Self::Redeem => crate::vault::REDEEM,
        }
    }
}

fn is_zero(units: &u64) -> bool {
    *units == 0
}

/// What a vault payment binds of the vault, as the server read it before preparing: the
/// state's nonce, version and creation slot, the time from which the vault refuses it, and the
/// payee that the request names: the owner of the destination token account, which is the
/// recipient that the policy evaluates. A deposit or a redeem names the tokenized vault's state
/// there, and binds its `conversion`: the most that the conversion may lose, in asset units,
/// which the wallet counts as spent. A transfer converts nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultBinding {
    pub nonce: u64,
    pub version: u32,
    pub created_slot: u64,
    pub expires_at: u64,
    pub recipient_owner: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub conversion: u64,
}

impl VaultBinding {
    pub fn bound(&self) -> Bound {
        Bound {
            nonce: self.nonce,
            version: self.version,
            created_slot: self.created_slot,
        }
    }
}

/// A payment that the server built and nobody signed yet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreparedDoc {
    pub version: u8,
    pub config: WalletConfig,
    pub request: Request,
    #[serde(with = "hex32")]
    pub request_hash: [u8; 32],
    /// The transaction message, base64: the bytes that the agent and the server sign.
    pub message: String,
    #[serde(with = "hex32")]
    pub transaction_hash: [u8; 32],
    pub last_valid_block_height: u64,
    /// The finalized block height that the server read before it built the payment. For a
    /// payment that the seller's facilitator settles it is read after the blockhash, so that
    /// the two heights bound the payment's life as the seller's settlement time bounds it.
    pub observed_height: u64,
    pub created_at: u64,
    pub expires_at: u64,
    /// What a vault payment binds of the vault; `None` for a Native payment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultBinding>,
}

/// A payment with the agent's and the server's signatures. A payment that the server sends is
/// the bytes that the ledger accepts. A payment that the seller's facilitator settles is a
/// payment authorization: the fee payer's place, the first, is empty until the facilitator
/// signs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedDoc {
    pub prepared: PreparedDoc,
    pub wire: String,
}

/// A code transaction of the server with its signature: one transaction of the upload of a
/// Custom wallet's check program to its buffer. The server's key pays it and signs it alone.
/// It takes the path of a signed payment: the caller sends it and reads its receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CodeDoc {
    pub version: u8,
    pub network: String,
    /// The wallet whose check program the buffer holds.
    pub wallet: String,
    /// The account that pays and signs the transaction: the server's key.
    pub account: String,
    pub buffer: String,
    pub step: CodeStep,
    #[serde(with = "hex32")]
    pub transaction_hash: [u8; 32],
    pub last_valid_block_height: u64,
    pub created_at: u64,
    pub expires_at: u64,
    /// The signed transaction, base64: one signature, then the message.
    pub wire: String,
}

/// What a code transaction does to the buffer, so that the ledger says whether it is still
/// needed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", deny_unknown_fields)]
pub enum CodeStep {
    /// Make the account a buffer of the server.
    Create,
    /// Write `len` bytes with the SHA-256 `digest` at `offset` of the code.
    Write {
        offset: u32,
        len: u32,
        #[serde(with = "hex32")]
        digest: [u8; 32],
    },
    /// Hand the buffer to the wallet's owner.
    HandOver { owner: String },
}

impl CodeDoc {
    /// Check the document by itself: `wire` is one signature of `account` over a message whose
    /// hash is the document's. Returns the transaction's signature.
    pub fn validate(&self) -> Result<[u8; 64]> {
        crate::networks::network(&self.network)?;
        let address =
            |text: &str, what: &str| -> Result<Address> { text.parse().map_err(|_| bad(what)) };
        let account = address(&self.account, "the account of a code transaction")?;
        address(&self.buffer, "the buffer of a code transaction")?;
        address(&self.wallet, "the wallet of a code transaction")?;
        if let CodeStep::HandOver { owner } = &self.step {
            address(owner, "the owner of a code transaction")?;
        }
        let wire = STANDARD.decode(&self.wire).map_err(|_| bad("the wire"))?;
        let (signature, message) = match wire.split_first() {
            Some((1, rest)) if rest.len() > 64 => rest.split_at(64),
            _ => return Err(bad("a code transaction has one signature")),
        };
        if self.version != 1
            || message_hash(message) != self.transaction_hash
            || self.last_valid_block_height == 0
            || self.expires_at <= self.created_at
        {
            return Err(bad("the code transaction"));
        }
        payment::verify(&account, message, signature)?;
        Ok(signature.try_into().expect("64 bytes"))
    }
}

/// A signed packet of this rail: a payment, or a code transaction of the server.
pub enum SignedPacket {
    Payment(Box<SignedDoc>),
    Code(Box<CodeDoc>),
}

impl SignedPacket {
    /// The document of `text`. The two documents share no shape: each refuses unknown fields.
    pub fn parse(text: &str) -> Result<Self> {
        serde_json::from_str::<SignedDoc>(text)
            .map(|doc| Self::Payment(Box::new(doc)))
            .or_else(|_| serde_json::from_str::<CodeDoc>(text).map(|doc| Self::Code(Box::new(doc))))
            .map_err(|_| bad("not a document of its kind"))
    }
    pub fn read(packet: &Packet) -> Result<Self> {
        Self::parse(packet.document().get())
    }
    /// Check the document by itself. Returns the transaction's signature, or `None` for a
    /// payment authorization, whose transaction the seller's facilitator signs.
    pub fn validate(&self) -> Result<Option<[u8; 64]>> {
        match self {
            Self::Payment(doc) => doc.validate(),
            Self::Code(doc) => doc.validate().map(Some),
        }
    }
    pub(crate) fn validate_for_submission(&self) -> Result<()> {
        match self {
            Self::Payment(doc) => doc.validate_with(false).map(|_| ()),
            Self::Code(doc) => doc.validate().map(|_| ()),
        }
    }
    pub fn network(&self) -> &str {
        match self {
            Self::Payment(doc) => &doc.prepared.config.network,
            Self::Code(doc) => &doc.network,
        }
    }
    pub fn wire(&self) -> &str {
        match self {
            Self::Payment(doc) => &doc.wire,
            Self::Code(doc) => &doc.wire,
        }
    }
    pub fn expires_at(&self) -> u64 {
        match self {
            Self::Payment(doc) => doc.prepared.expires_at,
            Self::Code(doc) => doc.expires_at,
        }
    }
    pub fn last_valid_block_height(&self) -> u64 {
        match self {
            Self::Payment(doc) => doc.prepared.last_valid_block_height,
            Self::Code(doc) => doc.last_valid_block_height,
        }
    }
}

/// What the ledger did with a transaction of this rail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiptDoc {
    pub network: String,
    #[serde(with = "hex32")]
    pub transaction_hash: [u8; 32],
    /// The transaction's first signature, base58: its id on the ledger.
    pub signature: String,
    pub failed: bool,
    pub slot: u64,
    pub block_time: Option<u64>,
    /// The block height of the finalized block that holds the transaction: the ledger that the
    /// receipt names ([`ReceiptInfo::observed_height`]), in the count of every height that the
    /// rail reads of the bank. `slot` is that block's slot.
    pub observed_height: u64,
    pub fee_lamports: u64,
    /// The transfer that the transaction made, if it was a payment that succeeded. For a vault
    /// operation, what left the wallet: the assets of a deposit, the shares of a redeem, with
    /// the tokenized vault as the recipient.
    pub transfer: Option<Transfer>,
    pub wire: String,
    /// What a vault operation that succeeded gave the wallet back; `None` for a transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received: Option<Received>,
}

/// What a vault operation gave the wallet back, as the ledger's token balances show it: the
/// shares of a deposit, the assets of a redeem.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Received {
    pub operation: OpKind,
    pub mint: String,
    #[serde(with = "dec")]
    pub units: u64,
}

/// The effect of a settled payment, as the ledger's token balances show it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Transfer {
    pub mint: String,
    pub recipient: String,
    #[serde(with = "dec")]
    pub units: u64,
}

/// An owner step that the server built for the owner's wallet to sign.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnerDoc {
    pub network: String,
    pub action: String,
    pub owner: String,
    pub message: String,
    #[serde(with = "hex32")]
    pub transaction_hash: [u8; 32],
    pub last_valid_block_height: u64,
    pub expires_at: u64,
}

/// An owner step with the owner's signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OwnerSignedDoc {
    pub original: OwnerDoc,
    pub wire: String,
}

/// The evidence of a snapshot: the wallet's installation and what the ledger held of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotDoc {
    pub config: WalletConfig,
    pub observed_height: u64,
    pub observed_at: Option<u64>,
    /// The delegate of the wallet's token account: `None` while the owner stopped it.
    pub delegate: Option<String>,
    #[serde(with = "dec")]
    pub allowance: u64,
    #[serde(with = "dec")]
    pub balance: u64,
    /// What the ledger held of a vault's state; `None` for a Native wallet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultSeen>,
}

/// A vault's state as a snapshot saw it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VaultSeen {
    pub version: u32,
    pub nonce: u64,
    pub paused: bool,
    /// The slot of the vault's creation: a vault created again at its address is another one.
    /// Evidence of an earlier release states none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_slot: Option<u64>,
}

fn bad(what: &str) -> Error {
    Error::config(format!("Invalid Solana packet: {what}"))
}

pub(crate) fn decode<T: DeserializeOwned>(packet: &Packet) -> Result<T> {
    serde_json::from_str(packet.document().get()).map_err(|_| bad("not a document of its kind"))
}

pub(crate) fn packet(network: &str, value: &impl Serialize) -> Result<Packet> {
    Packet::new(network, value, &PACKETS)
}

/// The 32-byte name of a transaction message.
pub fn message_hash(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
}

/// The compute budget of a Native transfer: its transfer, the transfer of nothing that keeps the
/// wallet's delegate ([`Wallet::payment_keeping_delegate`]), the check that the payee owns the
/// credited account ([`payment::GUARD_UNITS`]) and its 72-byte memo, which the deployed Memo
/// program takes about 27,000 units for ([`payment::memo_units`]). The priority fee stays one
/// lamport, so the fee of a payment is the same as with a smaller limit.
pub const PAYMENT_BUDGET: Budget = Budget {
    units: DIRECT_PAYMENT_BUDGET.units + payment::GUARD_UNITS,
    micro_lamports_per_unit: 1,
};

/// The compute budget of a Native transfer that the rail made before a transfer named the
/// payee's wallet address: the transfer to the token account that the request named, the
/// transfer of nothing that keeps the wallet's delegate and the memo. Such a payment can be on
/// the ledger, and its retained packet still reads ([`PreparedDoc::validate`]); the rail signs
/// none any more ([`PreparedDoc::validate_signable`]).
pub const DIRECT_PAYMENT_BUDGET: Budget = Budget {
    units: 46_000,
    micro_lamports_per_unit: 1,
};

/// The compute budget of a Native payment that the rail made before its payments kept the
/// wallet's delegate: the plain `exact` transfer and the memo. Such a payment can be on the
/// ledger, and its retained packet still reads ([`PreparedDoc::validate`]); the rail signs none
/// any more ([`PreparedDoc::validate_signable`]). Its fee is the same, 10,001 lamports.
pub const PLAIN_PAYMENT_BUDGET: Budget = Budget {
    units: 40_000,
    micro_lamports_per_unit: 1,
};

/// The compute budget of a Native wallet's purchase: [`PAYMENT_BUDGET`] and the check that the
/// seller owns the credited account, with room for the deadline assertion. The fee is the same as a
/// payment's: the priority fee rounds up to one lamport.
pub const PURCHASE_BUDGET: Budget = Budget {
    units: 60_000,
    micro_lamports_per_unit: 1,
};

/// The compute budget of a vault payment: the vault's `Execute` with a Standard vault's rules,
/// its `TransferChecked` by the PDA and the memo: the ledger tests run such a payment within it. The fee
/// is the same as a Native payment's: the priority fee rounds up to one lamport.
pub const VAULT_PAYMENT_BUDGET: Budget = Budget {
    units: 200_000,
    micro_lamports_per_unit: 1,
};

/// The compute budget of a vault's deposit or redeem: the share account's idempotent creation,
/// the vault's `VaultOp` with a Standard vault's rules, the tokenized vault's deposit or redeem
/// and its preview, and the memo. Measured in LiteSVM (`vault_ops_ledger`) with one rule: a
/// Standard deposit that opens the share account takes 100,765 units, a redeem 84,803. The
/// limit leaves room for more rules and the deployed Memo program's cost. The fee is the same as
/// a payment's: the priority fee rounds up to one lamport.
pub const VAULT_OP_BUDGET: Budget = Budget {
    units: 300_000,
    micro_lamports_per_unit: 1,
};

/// The compute budget of a payment of `config`'s wallet.
pub fn payment_budget(config: &WalletConfig) -> Budget {
    match config.route {
        Route::Native => PAYMENT_BUDGET,
        Route::Vault => VAULT_PAYMENT_BUDGET,
    }
}

/// The memo of a payment: its operation id, so that two operations are never one transaction.
fn memo(request: &Request) -> String {
    format!("allowit:{}", hex32::encode(&request.nonce))
}

/// The message of `request` from `config`'s wallet on `blockhash`, paid by the wallet's server.
/// A vault payment also needs what it binds of the vault.
pub fn payment_message(
    wallet: &Wallet,
    config: &WalletConfig,
    request: &Request,
    blockhash: solana_hash::Hash,
    binding: Option<&VaultBinding>,
) -> Result<Message> {
    payment_message_with(wallet, config, request, blockhash, binding, false)
}

fn payment_message_with(
    wallet: &Wallet,
    config: &WalletConfig,
    request: &Request,
    blockhash: solana_hash::Hash,
    binding: Option<&VaultBinding>,
    legacy_payee_guard: bool,
) -> Result<Message> {
    let recipient: Address = request
        .recipient
        .parse()
        .map_err(|_| bad("the recipient is not an address"))?;
    if let Some(vault) = config.vault()? {
        let binding = binding.ok_or_else(|| bad("a vault payment names what it binds"))?;
        if request.facilitator().is_some() {
            return Err(Error::unsupported(EXACT_NEEDS_NATIVE));
        }
        if request.purchase.is_some()
            && (request.operation.is_some()
                || request
                    .purchase_deadline()
                    .is_none_or(|deadline| binding.expires_at > deadline))
        {
            return Err(bad(
                "a vault purchase must be a transfer that expires by the seller's deadline",
            ));
        }
        if let Some(operation) = &request.operation {
            return vault_op_message(
                wallet, config, &vault, request, operation, &recipient, binding, blockhash,
            );
        }
        if binding.conversion != 0 {
            return Err(bad("a transfer binds no conversion"));
        }
        // A vault payment names the payee's wallet address. Its destination is that address's
        // associated token account of the wallet's mint, and the policy evaluates the address.
        let destination = crate::vault::associated_token_account(&recipient, &wallet.mint);
        if destination == vault.token_account()
            || recipient == vault.state()
            || recipient == vault.token_account()
        {
            return Err(Error::usage(
                "A payment goes to another account than the wallet's own",
            ));
        }
        if request.units == 0 {
            return Err(Error::usage("A payment moves a positive amount"));
        }
        if binding.recipient_owner != request.recipient {
            return Err(bad("the payment binds another recipient than its request"));
        }
        let expires_at =
            i64::try_from(binding.expires_at).map_err(|_| bad("the vault's expiry"))?;
        let budget = VAULT_PAYMENT_BUDGET;
        // A Custom vault calls its check program with the wallet's check state, which holds
        // the owner's values: the transaction names both.
        let check = (config.kind() == allowit_core::vendor::kinds::WalletKind::Custom)
            .then(|| (vault.check_program(), vault.check_state()));
        let payee_guard = if legacy_payee_guard {
            vault.legacy_payee_guard(&wallet.agent, &recipient)
        } else {
            native::token_owner_guard(&destination, &recipient)
        };
        let ixs = [
            native::compute_unit_limit(budget.units),
            native::compute_unit_price(budget.micro_lamports_per_unit),
            // The policy evaluated the payee's wallet address. This instruction fails, and the
            // payment with it, unless that address owns the credited account at execution.
            payee_guard,
            vault.execute(
                &wallet.agent,
                &wallet.server,
                &destination,
                request.units,
                binding.bound(),
                expires_at,
                check
                    .as_ref()
                    .map(|(program, state)| (program, Some(state))),
            ),
            solana_instruction::Instruction::new_with_bytes(
                native::MEMO_PROGRAM,
                memo(request).as_bytes(),
                vec![],
            ),
        ];
        return Message::new(&ixs, &wallet.server, blockhash);
    }
    if binding.is_some() {
        return Err(bad("a Native payment binds no vault"));
    }
    if request.operation.is_some() {
        return Err(Error::unsupported(
            "A Native wallet of the Solana rail makes transfers only: a deposit or a redeem needs a Simple or Standard wallet",
        ));
    }
    let Some(purchase) = &request.purchase else {
        // A transfer names the payee's wallet address, as a vault transfer does: the payment
        // credits that address's associated token account of the wallet's mint, and fails
        // unless the address still owns it when the payment runs. SPL Token clears the delegate
        // of an account whose allowance a transfer spends whole: the payment fails instead, so
        // the wallet keeps naming its server on the ledger.
        return wallet.guarded_payment_keeping_delegate(
            &recipient,
            request.units,
            config.decimals,
            PAYMENT_BUDGET,
            &memo(request),
            &wallet.server,
            blockhash,
        );
    };
    // A purchase names the seller's wallet address: the payment credits that address's
    // associated token account of the wallet's mint, and fails unless the address still owns
    // it when the payment runs.
    let Some(facilitator) = &purchase.settled_by else {
        if let Some(guard) = purchase.guard {
            return wallet.guarded_purchase(
                &recipient,
                request.units,
                config.decimals,
                PURCHASE_BUDGET,
                &memo(request),
                &wallet.server,
                blockhash,
                guard.expires_at,
            );
        }
        return wallet.purchase(
            &recipient,
            request.units,
            config.decimals,
            PURCHASE_BUDGET,
            Some(&memo(request)),
            &wallet.server,
            blockhash,
        );
    };
    let fee_payer: Address = facilitator
        .fee_payer
        .parse()
        .map_err(|_| Error::usage("The facilitator of the payment is not a Solana address"))?;
    if !crate::x402::is_purchase_memo(&facilitator.memo) {
        return Err(Error::usage(
            "The memo of the payment is not the memo of a purchase",
        ));
    }
    // The seller allows the whole life of a fresh blockhash, whatever heights a server reports
    // for the one that it took.
    if !(crate::x402::MIN_SETTLE_WITHIN..=allowit_core::vendor::paid_service::MAX_SETTLE_WITHIN)
        .contains(&facilitator.settle_within)
    {
        return Err(Error::usage(format!(
            "The settlement time of the payment is out of range: a seller's facilitator is paid only when the seller allows at least {} seconds, the whole life of a blockhash",
            crate::x402::MIN_SETTLE_WITHIN
        )));
    }
    // The facilitator pays the fee of this budget. It covers the transfer, the check of the
    // seller's account and the purchase memo.
    crate::x402::transfer_with_guard(
        wallet,
        &recipient,
        request.units,
        config.decimals,
        &crate::x402::Facilitated {
            fee_payer,
            memo: &facilitator.memo,
            budget: PURCHASE_BUDGET,
        },
        blockhash,
        purchase.guard,
    )
}

/// The message of the vault operation `operation` of `request` from the vault of `config`: the
/// compute budget, for a deposit the idempotent creation of the wallet's share account, which
/// the server funds, the vault's `VaultOp`, and the memo. The tokenized vault is the state that
/// the request names, under the program that the vault program pins.
#[allow(clippy::too_many_arguments)]
fn vault_op_message(
    wallet: &Wallet,
    config: &WalletConfig,
    vault: &crate::vault::Vault,
    request: &Request,
    operation: &VaultOp,
    tokenized_state: &Address,
    binding: &VaultBinding,
    blockhash: solana_hash::Hash,
) -> Result<Message> {
    if config.kind() == allowit_core::vendor::kinds::WalletKind::Custom {
        return Err(Error::unsupported(
            "A Custom wallet's check program reads transfers only: it makes no deposit or redeem",
        ));
    }
    if !crate::vault::runs_vault_ops(&vault.program) {
        return Err(crate::vault::vault_ops_refused());
    }
    if request.units == 0 || operation.min_out == 0 {
        return Err(Error::usage(format!(
            "A {} moves a positive amount for a positive minimum",
            operation.kind.name()
        )));
    }
    if *tokenized_state == vault.state() || *tokenized_state == vault.token_account() {
        return Err(Error::usage(format!(
            "A {} names a tokenized vault, not the wallet's own account",
            operation.kind.name()
        )));
    }
    if binding.recipient_owner != request.recipient {
        return Err(bad("the operation binds another vault than its request"));
    }
    if operation.kind == OpKind::Deposit && binding.conversion > request.units {
        return Err(Error::usage(
            "A deposit's conversion loss is at most the assets that it deposits",
        ));
    }
    let expires_at = i64::try_from(binding.expires_at).map_err(|_| bad("the vault's expiry"))?;
    let tokenized = crate::vault::Tokenized::of(tokenized_state, &wallet.mint);
    let budget = VAULT_OP_BUDGET;
    let mut ixs = vec![
        native::compute_unit_limit(budget.units),
        native::compute_unit_price(budget.micro_lamports_per_unit),
    ];
    // A deposit credits the wallet's share account: the server opens it, as it pays the fee.
    if operation.kind == OpKind::Deposit {
        ixs.push(vault.open_share_account(&wallet.server, &tokenized.share_mint));
    }
    ixs.push(vault.vault_op(
        &wallet.agent,
        &wallet.server,
        &tokenized,
        operation.kind.byte(),
        request.units,
        operation.min_out,
        binding.conversion,
        binding.bound(),
        expires_at,
    ));
    ixs.push(solana_instruction::Instruction::new_with_bytes(
        native::MEMO_PROGRAM,
        memo(request).as_bytes(),
        vec![],
    ));
    Message::new(&ixs, &wallet.server, blockhash)
}

/// Refuse a request that cannot become a payment of `config`'s wallet. A vault payment is
/// built with a stand-in for what it binds of the vault, which only the server reads.
pub fn check_request(wallet: &Wallet, config: &WalletConfig, request: &Request) -> Result<()> {
    let stand_in = config.vault()?.map(|_| VaultBinding {
        nonce: 0,
        version: 0,
        created_slot: 0,
        expires_at: 0,
        recipient_owner: request.recipient.clone(),
        conversion: 0,
    });
    payment_message(
        wallet,
        config,
        request,
        solana_hash::Hash::default(),
        stand_in.as_ref(),
    )
    .map(|_| ())
}

/// The canonical hash of a request: what both signers and the receipt are bound to.
pub fn request_hash(request: &Request) -> Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(request).map_err(|_| bad("the request"))?).into())
}

impl PreparedDoc {
    /// Check the document by itself and return its wallet and message bytes. The message is the
    /// payment that the rail makes, the plain payment of a Native wallet that the rail made
    /// before its payments kept the wallet's delegate ([`PLAIN_PAYMENT_BUDGET`]), or a vault
    /// transfer under the earlier check of the payee: a payment signed before the upgrade can
    /// settle after it, and its packet is read for its status, its receipt and its settlement.
    pub fn validate(&self) -> Result<(Wallet, Vec<u8>)> {
        self.checked().map(|(wallet, message, _)| (wallet, message))
    }

    /// [`PreparedDoc::validate`] for a payment that is admitted or signed now: its message is the
    /// payment that the rail makes now, never an earlier one: the plain Native payment, whose
    /// last transfer could clear the wallet's delegate, or the vault transfer whose check could
    /// open the payee's account.
    pub fn validate_signable(&self) -> Result<(Wallet, Vec<u8>)> {
        match self.checked()? {
            (wallet, message, true) => Ok((wallet, message)),
            _ => Err(bad(
                "the payment is of the rail's earlier form, which is no longer signed",
            )),
        }
    }

    /// [`PreparedDoc::validate`] for a payment that is sent now: the payment that the rail makes
    /// now, or the plain Native payment that was signed before the upgrade, which moves only what
    /// its request names. A vault transfer under the earlier check is not sent: its check could
    /// open the payee's account.
    fn validate_sendable(&self) -> Result<(Wallet, Vec<u8>)> {
        match self.checked()? {
            (wallet, message, current) if current || self.vault.is_none() => Ok((wallet, message)),
            _ => Err(bad(
                "the payment is of the rail's earlier form, which is no longer sent",
            )),
        }
    }

    /// The wallet, the message, and whether the message is the payment that the rail makes now.
    fn checked(&self) -> Result<(Wallet, Vec<u8>, bool)> {
        let wallet = self.config.validate()?;
        if self.version != 1 || self.request.policy_instance != self.config.policy_instance {
            return Err(bad("the payment belongs to another installation"));
        }
        if self.request_hash != request_hash(&self.request)?
            || self.created_at > self.expires_at
            || self.last_valid_block_height == 0
        {
            return Err(bad("the payment's own bindings"));
        }
        let message = STANDARD
            .decode(&self.message)
            .map_err(|_| bad("the message"))?;
        if message_hash(&message) != self.transaction_hash {
            return Err(bad("the message is not the one that the hash names"));
        }
        if let Some(binding) = &self.vault
            && binding.expires_at != self.expires_at
        {
            return Err(bad("the vault's expiry is not the payment's"));
        }
        let blockhash = payment::blockhash(&message)?;
        let expected = payment_message(
            &wallet,
            &self.config,
            &self.request,
            blockhash,
            self.vault.as_ref(),
        )?;
        // The payment that the rail makes now, or one that it made before and that can still
        // be on the ledger: such a payment is read for its status, its receipt and its
        // settlement, and never signed or sent again.
        let current = if expected.message_bytes() == message {
            true
        } else if self.vault.is_some()
            && self.request.operation.is_none()
            // A vault transfer under the earlier check of the payee, which could open the
            // payee's account.
            && payment_message_with(
                &wallet,
                &self.config,
                &self.request,
                blockhash,
                self.vault.as_ref(),
                true,
            )?
            .message_bytes()
                == message
        {
            false
        } else if self.vault.is_none()
            && self.request.operation.is_none()
            && self.request.purchase.is_none()
        {
            // A Native transfer as the rail made it before, to the token account that the
            // request named: with the transfer of nothing after it and no check of the payee,
            // or, earlier still, the same transfer and memo alone, under the earlier compute
            // limit.
            let recipient: Address = self
                .request
                .recipient
                .parse()
                .map_err(|_| bad("the recipient is not an address"))?;
            let memo = memo(&self.request);
            let direct = wallet.payment_keeping_delegate(
                &recipient,
                self.request.units,
                self.config.decimals,
                DIRECT_PAYMENT_BUDGET,
                Some(&memo),
                &wallet.server,
                blockhash,
            )?;
            let plain = wallet.payment(
                &recipient,
                self.request.units,
                self.config.decimals,
                PLAIN_PAYMENT_BUDGET,
                Some(&memo),
                &wallet.server,
                blockhash,
            )?;
            if direct.message_bytes() != message && plain.message_bytes() != message {
                return Err(bad("the message is not the requested payment"));
            }
            false
        } else {
            return Err(bad("the message is not the requested payment"));
        };
        // A payment that the seller's facilitator settles lapses within the seller's settlement
        // time, by the heights that the server read for its blockhash.
        if let Some(facilitator) = self.request.facilitator() {
            crate::x402::check_expiry(
                facilitator.settle_within,
                &crate::x402::Recent {
                    blockhash,
                    last_valid_block_height: self.last_valid_block_height,
                    block_height: self.observed_height,
                },
            )
            .map_err(|_| bad("the payment outlives the seller's settlement time"))?;
        }
        Ok((wallet, message, current))
    }
}

impl SignedDoc {
    /// Check the prepared payment and that `wire` is its message with the server's and the
    /// agent's valid signatures. Returns the transaction's signature: the server's, which pays
    /// the fee. A payment that the seller's facilitator settles has none yet and returns
    /// `None`: it is a payment authorization, with the fee payer's place empty and the two
    /// signatures in the places of their keys.
    pub fn validate(&self) -> Result<Option<[u8; 64]>> {
        self.validate_with(true)
    }

    /// With `allow_legacy`, every form that [`PreparedDoc::validate`] reads; without it, only a
    /// form that is still sent ([`PreparedDoc::validate_sendable`]).
    fn validate_with(&self, allow_legacy: bool) -> Result<Option<[u8; 64]>> {
        let (wallet, message) = if allow_legacy {
            self.prepared.validate()?
        } else {
            self.prepared.validate_sendable()?
        };
        let wire = STANDARD.decode(&self.wire).map_err(|_| bad("the wire"))?;
        if self.prepared.request.facilitator().is_none() {
            let (server, agent, signed) = payment::parts(&wire)?;
            if signed != message {
                return Err(bad("the signed bytes are not the prepared message"));
            }
            payment::verify(&wallet.server, signed, server)?;
            payment::verify(&wallet.agent, signed, agent)?;
            return Ok(Some(server.try_into().expect("64 bytes")));
        }
        let places = crate::x402::MAX_SIGNATURES;
        if wire.len() != 1 + 64 * places + message.len()
            || usize::from(wire[0]) != places
            || usize::from(message[0]) != places
            || wire[1 + 64 * places..] != message[..]
        {
            return Err(bad("the signed bytes are not the prepared message"));
        }
        if wire[1..65] != [0u8; 64] {
            return Err(bad(
                "a payment authorization holds no signature of its fee payer",
            ));
        }
        payment::verify(
            &wallet.server,
            &message,
            &self.signature_of(&wallet.server)?,
        )?;
        payment::verify(&wallet.agent, &message, &self.signature_of(&wallet.agent)?)?;
        Ok(None)
    }

    /// The agent's signature in the signed bytes.
    pub fn agent_signature(&self) -> Result<[u8; 64]> {
        let agent = self.prepared.config.roles()?.agent;
        self.signature_of(&agent)
    }

    /// The signature in the place of `signer` among the message's signers.
    fn signature_of(&self, signer: &Address) -> Result<[u8; 64]> {
        let wire = STANDARD.decode(&self.wire).map_err(|_| bad("the wire"))?;
        let places = usize::from(*wire.first().ok_or_else(|| bad("the wire"))?);
        let message = wire.get(1 + 64 * places..).ok_or_else(|| bad("the wire"))?;
        let at = payment::account_keys(message)?
            .iter()
            .take(places)
            .position(|key| key == signer)
            .ok_or_else(|| bad("a signer of the payment has no place in it"))?;
        Ok(wire[1 + 64 * at..65 + 64 * at]
            .try_into()
            .expect("64 bytes"))
    }
}

impl OwnerDoc {
    /// Check the step by itself and return its message bytes.
    pub fn validate(&self) -> Result<Vec<u8>> {
        crate::networks::network(&self.network)?;
        let message = STANDARD
            .decode(&self.message)
            .map_err(|_| bad("the message"))?;
        if message_hash(&message) != self.transaction_hash
            || self.action.is_empty()
            || self.action.len() > 64
            || self.last_valid_block_height == 0
        {
            return Err(bad("the owner step's own bindings"));
        }
        // The owner pays the fee: the first account key of the message.
        let keys = payment::account_keys(&message)?;
        if keys.first().map(|key| key.to_string()) != Some(self.owner.clone()) || message[0] != 1 {
            return Err(bad("the owner step is not signed by its owner alone"));
        }
        Ok(message)
    }
}

impl OwnerSignedDoc {
    /// Check the step and the owner's signature over it. Returns the signature.
    pub fn validate(&self) -> Result<[u8; 64]> {
        let message = self.original.validate()?;
        let wire = STANDARD.decode(&self.wire).map_err(|_| bad("the wire"))?;
        if wire.len() != 65 + message.len() || wire[0] != 1 || wire[65..] != message[..] {
            return Err(bad("the signed bytes are not the owner step"));
        }
        let owner: Address = self
            .original
            .owner
            .parse()
            .map_err(|_| bad("the owner is not an address"))?;
        payment::verify(&owner, &message, &wire[1..65])?;
        Ok(wire[1..65].try_into().expect("64 bytes"))
    }
}

impl ReceiptDoc {
    pub fn validate(&self) -> Result<[u8; 64]> {
        crate::networks::network(&self.network)?;
        let wire = STANDARD.decode(&self.wire).map_err(|_| bad("the wire"))?;
        let signatures = usize::from(*wire.first().ok_or_else(|| bad("the wire"))?);
        let at = 1 + 64 * signatures;
        if signatures == 0 || wire.len() <= at || message_hash(&wire[at..]) != self.transaction_hash
        {
            return Err(bad("the receipt's transaction"));
        }
        let signature: [u8; 64] = wire[1..65].try_into().expect("64 bytes");
        if bs58::encode(signature).into_string() != self.signature
            || (self.failed && self.transfer.is_some())
            || (self.received.is_some() && self.transfer.is_none())
        {
            return Err(bad("the receipt's own bindings"));
        }
        Ok(signature)
    }
}

fn debit(config: &WalletConfig, recipient: &str, units: u64) -> Debit {
    Debit {
        units: i128::from(units),
        token: config.mint.clone(),
        recipient: recipient.into(),
        kind: "transfer".into(),
        display_amount: units_decimal(u128::from(units), config.decimals),
        display_token: config.asset_symbol.clone(),
    }
}

/// The token that a request's operation moves out of the wallet and the token that it gives
/// back: the wallet's mint for a transfer (nothing back), the mint and the tokenized vault's
/// share mint for a deposit, the reverse for a redeem.
pub fn op_tokens(config: &WalletConfig, request: &Request) -> Result<(Address, Option<Address>)> {
    let mint = config.roles()?.mint;
    let Some(operation) = &request.operation else {
        return Ok((mint, None));
    };
    let state: Address = request
        .recipient
        .parse()
        .map_err(|_| bad("the vault is not an address"))?;
    let shares = crate::vault::Tokenized::of(&state, &mint).share_mint;
    Ok(match operation.kind {
        OpKind::Deposit => (mint, Some(shares)),
        OpKind::Redeem => (shares, Some(mint)),
    })
}

/// The debit of a vault operation: the assets of a deposit, or the shares of a redeem, which are
/// shown in base units of the share mint, to the tokenized vault.
fn op_debit(config: &WalletConfig, request: &Request, operation: &VaultOp) -> Result<Debit> {
    let (token, _) = op_tokens(config, request)?;
    let units = request.units;
    let mut debit = debit(config, &request.recipient, units);
    debit.kind = operation.kind.name().into();
    if operation.kind == OpKind::Redeem {
        debit.token = token.to_string();
        debit.display_amount = units.to_string();
        debit.display_token = format!("{token} base units");
    }
    Ok(debit)
}

fn snapshot(s: &Snapshot) -> Result<SnapshotDoc> {
    let doc: SnapshotDoc = decode(&s.evidence)?;
    doc.config.validate()?;
    Ok(doc)
}

impl PacketProvider for Packets {
    fn request_id(&self, p: &Packet) -> Result<[u8; 32]> {
        Ok(decode::<Request>(p)?.nonce)
    }

    /// The owner signs the message: the payload is its base64 text.
    fn owner_info(&self, p: &Packet) -> Result<OwnerInfo> {
        let step: OwnerDoc = decode(p)?;
        step.validate()?;
        Ok(OwnerInfo {
            action: step.action,
            signing_payload: step.message.into_bytes(),
            transaction_hash: step.transaction_hash,
            expires_at: step.expires_at,
        })
    }

    fn prepared_metadata(&self, p: &Packet) -> Result<PreparedMetadata> {
        let prepared: PreparedDoc = decode(p)?;
        prepared.validate()?;
        Ok(PreparedMetadata {
            configuration: config::encode(&prepared.config)?,
            request: RequestPacket(packet(p.network(), &prepared.request)?),
            operation_id: prepared.request.nonce,
            created_at: prepared.created_at,
            expires_at: prepared.expires_at,
            transaction_hash: prepared.transaction_hash,
            // The assets of a transfer or a deposit, the shares of a redeem.
            debit_units: i128::from(prepared.request.units),
            request_hash: prepared.request_hash,
            // The recipient that the policy evaluated: a vault's is the payee's wallet address,
            // the owner of the destination, which is also what its request names. A deposit's
            // or a redeem's is the tokenized vault.
            debit: match &prepared.request.operation {
                Some(operation) => op_debit(&prepared.config, &prepared.request, operation)?,
                None => debit(
                    &prepared.config,
                    prepared
                        .vault
                        .as_ref()
                        .map_or(&prepared.request.recipient, |vault| &vault.recipient_owner),
                    prepared.request.units,
                ),
            },
            seller_settles: prepared.request.facilitator().is_some(),
        })
    }

    fn info(&self, p: &Packet, k: Kind) -> Result<PacketInfo> {
        let prepared = match k {
            Kind::Prepared => decode::<PreparedDoc>(p)?,
            Kind::Signed => match SignedPacket::read(p)? {
                SignedPacket::Payment(doc) => doc.prepared,
                // A code transaction is its own operation: its identity is its transaction hash.
                SignedPacket::Code(doc) => {
                    doc.validate()?;
                    return Ok(PacketInfo {
                        operation_id: doc.transaction_hash,
                        transaction_hash: doc.transaction_hash,
                        wallet: doc.wallet,
                        expires_at: doc.expires_at,
                    });
                }
            },
            _ => return Err(bad("only a payment has an operation")),
        };
        prepared.validate()?;
        Ok(PacketInfo {
            operation_id: prepared.request.nonce,
            transaction_hash: prepared.transaction_hash,
            wallet: prepared.config.wallet,
            expires_at: prepared.expires_at,
        })
    }

    fn validate_signed(&self, p: &Packet) -> Result<()> {
        SignedPacket::read(p)?.validate().map(|_| ())
    }

    fn signed_preparation(&self, p: &Packet) -> Result<Prepared> {
        let signed: SignedDoc = decode(p)?;
        signed.validate()?;
        Ok(Prepared(packet(p.network(), &signed.prepared)?))
    }

    /// The owner's consent: a signature of the wallet's owner over the exact text, as a Solana
    /// wallet signs a message.
    fn verify_consent(&self, s: &Snapshot, message: &str, signatures: &[Signature]) -> Result<()> {
        let doc = snapshot(s)?;
        let owner: Address = doc
            .config
            .owner
            .parse()
            .map_err(|_| bad("the owner is not an address"))?;
        signatures
            .iter()
            .filter(|signature| signature.identity == doc.config.owner)
            .find_map(|signature| {
                payment::verify(&owner, message.as_bytes(), &signature.bytes).ok()
            })
            .ok_or_else(|| Error::usage("The wallet's owner did not sign this consent"))
    }

    /// The owner alone decides about the wallet; the agent and the server each hold half of a
    /// payment. The weights say that in the terms of a three-of-three-or-two account.
    fn signer_weight(&self, s: &Snapshot, identity: &str) -> Result<u32> {
        let config = snapshot(s)?.config;
        Ok(if identity == config.owner {
            3
        } else if identity == config.agent || identity == config.server {
            1
        } else {
            0
        })
    }

    fn authority_document(&self, s: &Snapshot) -> Result<Value> {
        let doc = snapshot(s)?;
        let wallet = doc.config.roles()?;
        Ok(json!({
            "wallet": doc.config.wallet,
            "owner": doc.config.owner,
            "agent": doc.config.agent,
            "server": doc.config.server,
            "expectedDelegate": wallet.delegate().to_string(),
            "delegate": doc.delegate,
            "payment": {"signers": [doc.config.agent, doc.config.server], "threshold": 2},
        }))
    }

    /// The same authority: the same installation with the same delegate on the account.
    fn same_snapshot(&self, a: &Snapshot, b: &Snapshot) -> Result<bool> {
        let (a, b) = (snapshot(a)?, snapshot(b)?);
        Ok(a.config == b.config && a.delegate == b.delegate && a.vault == b.vault)
    }

    /// `r` is the receipt of the transaction of `p`: a payment, signed or not, an owner step, or
    /// a code transaction of the server, which moves no tokens.
    fn verify_receipt(&self, r: &Packet, p: &Packet) -> Result<()> {
        let receipt: ReceiptDoc = decode(r)?;
        let signature = receipt.validate()?;
        let other = || bad("the receipt belongs to another transaction");
        if let Ok(signed) = decode::<SignedDoc>(p) {
            // A payment authorization has no signature of its own transaction: the receipt is
            // that of the transaction which carried its message, whoever paid the fee.
            let ours = signed.validate()?;
            if ours.is_some_and(|ours| ours != signature)
                || signed.prepared.transaction_hash != receipt.transaction_hash
            {
                return Err(other());
            }
            let request = &signed.prepared.request;
            let wire = STANDARD
                .decode(&receipt.wire)
                .map_err(|_| bad("the wire"))?;
            let signed_wire = STANDARD.decode(&signed.wire).map_err(|_| bad("the wire"))?;
            // An authorization's transaction is the one that its facilitator signed as fee
            // payer: the receipt holds that signature over the payment's message, and in the
            // other places the agent's and the server's signatures that the authorization
            // holds. The authorization itself, with the fee payer's place empty, is no
            // transaction, and neither is a wire that lacks a signature the ledger requires.
            if ours.is_none() {
                let payer: Address = request
                    .facilitator()
                    .ok_or_else(other)?
                    .fee_payer
                    .parse()
                    .map_err(|_| bad("the facilitator is not an address"))?;
                // The authorization's own layout, which its validation checked: the count of
                // signatures, the fee payer's empty place, the other places and the message.
                let message = &signed_wire[1 + 64 * crate::x402::MAX_SIGNATURES..];
                if wire.len() != signed_wire.len()
                    || wire[0] != signed_wire[0]
                    || wire[65..] != signed_wire[65..]
                    || payment::account_keys(message)?.first() != Some(&payer)
                    || payment::verify(&payer, message, &signature).is_err()
                {
                    return Err(bad(
                        "the receipt is no transaction of the payment that its facilitator signed",
                    ));
                }
            } else if wire != signed_wire {
                return Err(other());
            }
            // What left the wallet: the transfer's amount, a deposit's assets or a redeem's
            // shares, to the request's recipient; and what a vault operation gave back, at
            // least its minimum.
            let (out, back) = op_tokens(&signed.prepared.config, request)?;
            let moved = receipt.transfer.as_ref().is_some_and(|transfer| {
                transfer.mint == out.to_string()
                    && transfer.recipient == request.recipient
                    && transfer.units == request.units
            });
            let returned = match (&request.operation, back, &receipt.received) {
                (None, _, None) => true,
                (Some(operation), Some(back), Some(received)) => {
                    received.operation == operation.kind
                        && received.mint == back.to_string()
                        && received.units >= operation.min_out
                }
                _ => false,
            };
            if !receipt.failed && !(moved && returned) {
                return Err(bad("the ledger moved another amount than the payment"));
            }
            return Ok(());
        }
        if let Ok(step) = decode::<OwnerSignedDoc>(p) {
            if step.validate()? != signature
                || step.original.transaction_hash != receipt.transaction_hash
            {
                return Err(other());
            }
            return Ok(());
        }
        if let Ok(code) = decode::<CodeDoc>(p) {
            if code.validate()? != signature
                || code.transaction_hash != receipt.transaction_hash
                || code.network != receipt.network
                || receipt.transfer.is_some()
            {
                return Err(other());
            }
            return Ok(());
        }
        Err(bad("a receipt is verified against signed bytes"))
    }

    fn receipt_info(&self, p: &Packet) -> Result<ReceiptInfo> {
        let receipt: ReceiptDoc = decode(p)?;
        receipt.validate()?;
        Ok(ReceiptInfo {
            transaction_hash: receipt.transaction_hash,
            status: if receipt.failed {
                Status::Failed
            } else {
                Status::Confirmed
            },
            observed_height: receipt.observed_height,
            fee: Fee {
                native_units: u128::from(receipt.fee_lamports),
                ..Fee::default()
            },
            debits: receipt
                .transfer
                .iter()
                .map(|transfer| Debit {
                    units: i128::from(transfer.units),
                    token: transfer.mint.clone(),
                    recipient: transfer.recipient.clone(),
                    kind: receipt
                        .received
                        .as_ref()
                        .map_or("transfer", |received| received.operation.name())
                        .into(),
                    display_amount: transfer.units.to_string(),
                    display_token: transfer.mint.clone(),
                })
                .collect(),
            settlement_hash: None,
        })
    }

    fn receipt_settled_at(&self, p: &Packet) -> Result<Option<u64>> {
        let receipt: ReceiptDoc = decode(p)?;
        receipt.validate()?;
        Ok(receipt.block_time)
    }

    fn snapshot_observed_at(&self, s: &Snapshot) -> Result<Option<u64>> {
        Ok(snapshot(s)?.observed_at)
    }

    /// A signed owner step is named by its signature: the transaction's id on the ledger.
    fn owner_signed_info(&self, p: &Packet) -> Result<OwnerSignedInfo> {
        let step: OwnerSignedDoc = decode(p)?;
        let signature = step.validate()?;
        Ok(OwnerSignedInfo {
            action: step.original.action,
            identity: signature.to_vec(),
            expires_at: step.original.expires_at,
        })
    }
}

/// Restore a retained packet of `kind`: decode it, validate it and keep its literal bytes. A
/// request is restored through its installation, which says what it may ask.
pub fn restore(kind: Kind, raw: Box<serde_json::value::RawValue>) -> Result<Packet> {
    let text = raw.get();
    let read = |what: &str| bad(&format!("the retained {what}"));
    let network = match kind {
        Kind::Prepared => {
            let doc: PreparedDoc = serde_json::from_str(text).map_err(|_| read("payment"))?;
            doc.validate()?;
            doc.config.network
        }
        Kind::Signed => {
            let doc = SignedPacket::parse(text).map_err(|_| read("signed transaction"))?;
            doc.validate()?;
            doc.network().to_owned()
        }
        Kind::Receipt => {
            let doc: ReceiptDoc = serde_json::from_str(text).map_err(|_| read("receipt"))?;
            doc.validate()?;
            doc.network
        }
        Kind::Owner => {
            let doc: OwnerDoc = serde_json::from_str(text).map_err(|_| read("owner step"))?;
            doc.validate()?;
            doc.network
        }
        Kind::OwnerSigned => {
            let doc: OwnerSignedDoc =
                serde_json::from_str(text).map_err(|_| read("signed owner step"))?;
            doc.validate()?;
            doc.original.network
        }
        Kind::Request => {
            return Err(Error::usage(
                "Restore a request through its selected installation",
            ));
        }
    };
    Ok(Packet::from_raw(&network, raw, &PACKETS))
}

/// The carriers of a validated owner step.
pub fn owner_packet(step: &OwnerDoc) -> Result<OwnerPacket> {
    step.validate()?;
    Ok(OwnerPacket(packet(&step.network, step)?))
}
pub fn owner_signed(step: &OwnerSignedDoc) -> Result<OwnerSigned> {
    step.validate()?;
    Ok(OwnerSigned(packet(&step.original.network, step)?))
}
pub fn receipt(doc: &ReceiptDoc) -> Result<Receipt> {
    doc.validate()?;
    Ok(Receipt(packet(&doc.network, doc)?))
}
pub fn signed(doc: &SignedDoc) -> Result<Signed> {
    doc.validate()?;
    Ok(Signed(packet(&doc.prepared.config.network, doc)?))
}
pub fn prepared(doc: &PreparedDoc) -> Result<Prepared> {
    doc.validate()?;
    Ok(Prepared(packet(&doc.config.network, doc)?))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::tests::sample;
    use crate::{KEYS, KeySigner};
    use allowit_core::vendor::{KeyProvider as _, runtime::Signer as _};
    use serde_json::value::RawValue;
    use solana_hash::Hash;

    pub(crate) fn key(seed: u8) -> KeySigner {
        KeySigner(KEYS.derive(&[seed; 32]).unwrap())
    }
    pub(crate) fn request(config: &WalletConfig, units: u64) -> Request {
        Request {
            policy_instance: config.policy_instance,
            nonce: [4; 32],
            recipient: Address::new_from_array([8; 32]).to_string(),
            units,
            operation: None,
            purchase: None,
        }
    }
    /// A prepared payment of `units` from the sample wallet, and its message.
    pub(crate) fn prepared_doc(units: u64) -> (PreparedDoc, Message) {
        let config = sample();
        let request = request(&config, units);
        let wallet = config.roles().unwrap();
        let message = payment_message(
            &wallet,
            &config,
            &request,
            Hash::new_from_array([3; 32]),
            None,
        )
        .unwrap();
        let doc = PreparedDoc {
            version: 1,
            request_hash: request_hash(&request).unwrap(),
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: message_hash(message.message_bytes()),
            last_valid_block_height: 250,
            observed_height: 100,
            created_at: 1_800_000_000,
            expires_at: 1_800_000_060,
            config,
            request,
            vault: None,
        };
        (doc, message)
    }
    pub(crate) fn signed_doc(units: u64) -> SignedDoc {
        let (prepared, message) = prepared_doc(units);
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
    fn a_legacy_vault_payment_can_be_read_but_cannot_be_signed_or_sent() {
        use allowit_core::vendor::runtime::Tier;

        let (mut prepared, seed) = prepared_doc(1_000_000);
        prepared.config = crate::config::tests::vault_sample(Tier::Standard);
        prepared.vault = Some(VaultBinding {
            nonce: 0,
            version: 1,
            created_slot: 100,
            expires_at: prepared.expires_at,
            recipient_owner: prepared.request.recipient.clone(),
            conversion: 0,
        });
        let wallet = prepared.config.validate().unwrap();
        let blockhash = payment::blockhash(seed.message_bytes()).unwrap();
        for legacy in [true, false] {
            let message = payment_message_with(
                &wallet,
                &prepared.config,
                &prepared.request,
                blockhash,
                prepared.vault.as_ref(),
                legacy,
            )
            .unwrap();
            prepared.message = STANDARD.encode(message.message_bytes());
            prepared.transaction_hash = message_hash(message.message_bytes());
            let server = message.sign(&key(3)).unwrap();
            let agent = message.sign(&key(2)).unwrap();
            let wire = message.wire(&[server, agent]).unwrap();
            let signed = SignedPacket::Payment(Box::new(SignedDoc {
                prepared: prepared.clone(),
                wire: STANDARD.encode(wire),
            }));
            assert!(signed.validate().unwrap().is_some());
            assert_eq!(prepared.validate_signable().is_ok(), !legacy);
            assert_eq!(signed.validate_for_submission().is_ok(), !legacy);
        }
    }

    fn raw(value: &impl Serialize) -> Box<RawValue> {
        RawValue::from_string(serde_json::to_string(value).unwrap()).unwrap()
    }
    fn receipt_of(signed: &SignedDoc, units: Option<u64>) -> ReceiptDoc {
        let wire = STANDARD.decode(&signed.wire).unwrap();
        ReceiptDoc {
            network: signed.prepared.config.network.clone(),
            transaction_hash: signed.prepared.transaction_hash,
            signature: bs58::encode(&wire[1..65]).into_string(),
            failed: units.is_none(),
            slot: 42,
            block_time: Some(1_800_000_030),
            observed_height: 120,
            fee_lamports: 10_001,
            transfer: units.map(|units| Transfer {
                mint: signed.prepared.config.mint.clone(),
                recipient: signed.prepared.request.recipient.clone(),
                units,
            }),
            wire: signed.wire.clone(),
            received: None,
        }
    }

    #[test]
    fn the_payment_budget_covers_the_memo_that_the_deployed_program_meters() {
        let memo = memo(&request(&sample(), 1));
        assert_eq!(memo.len(), 72);
        // The payment's transfer, the transfer of nothing that keeps the delegate, and the memo.
        assert!(PAYMENT_BUDGET.units >= payment::min_units(memo.len()) + payment::TRANSFER_UNITS);
        // The measured costs on Devnet stay under the bound for each measured length.
        for (len, measured) in [
            (8, 4_273),
            (32, 12_775),
            (72, 27_043),
            (78, 29_269),
            (100, 36_890),
        ] {
            assert!(payment::memo_units(len) >= measured, "{len}");
        }
        // A larger limit at one micro-lamport a unit still rounds to one lamport of priority fee.
        assert_eq!(crate::native::fee(2, PAYMENT_BUDGET), 10_001);
    }

    /// A transfer names no operation: its document and its hash are those that a request had
    /// before vault operations, so a stored request, prepared payment or receipt reads the same.
    #[test]
    fn a_transfer_request_keeps_its_bytes_and_its_hash() {
        let request = Request {
            policy_instance: [5; 32],
            nonce: [4; 32],
            recipient: Address::new_from_array([8; 32]).to_string(),
            units: 2_000_000,
            operation: None,
            purchase: None,
        };
        let text = serde_json::to_string(&request).unwrap();
        assert_eq!(
            text,
            format!(
                r#"{{"policyInstance":"{}","nonce":"{}","recipient":"YMN9Qj5jPNp7j14VPcML1B6xGgcPWVZUGLFU3Mnyfaf","units":"2000000"}}"#,
                "05".repeat(32),
                "04".repeat(32)
            )
        );
        // The hash of the same request on the main branch before vault operations.
        assert_eq!(
            hex32::encode(&request_hash(&request).unwrap()),
            "8a99c25de552af30d1a5666fdc30bdd2064152adbdd5da071ca6e8f14e4be0c5"
        );
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request);
        // A deposit names its operation; its minimum is decimal text.
        let deposit = Request {
            operation: Some(VaultOp {
                kind: OpKind::Deposit,
                min_out: 7,
            }),
            ..request.clone()
        };
        let text = serde_json::to_string(&deposit).unwrap();
        assert!(
            text.ends_with(r#""units":"2000000","operation":{"kind":"deposit","minOut":"7"}}"#),
            "{text}"
        );
        assert_ne!(
            request_hash(&deposit).unwrap(),
            request_hash(&request).unwrap()
        );
        assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), deposit);
        assert!(serde_json::from_str::<Request>(&text.replace("deposit", "swap")).is_err());
        assert!(serde_json::from_str::<Request>(&text.replace(r#""7""#, "7")).is_err());
        // A vault transfer's binding converts nothing and names no conversion.
        let binding = VaultBinding {
            nonce: 1,
            version: 2,
            created_slot: 3,
            expires_at: 4,
            recipient_owner: "payee".into(),
            conversion: 0,
        };
        let text = serde_json::to_string(&binding).unwrap();
        assert_eq!(
            text,
            r#"{"nonce":1,"version":2,"createdSlot":3,"expiresAt":4,"recipientOwner":"payee"}"#
        );
        assert_eq!(
            serde_json::from_str::<VaultBinding>(&text).unwrap(),
            binding
        );
    }

    #[test]
    fn a_prepared_payment_is_its_request_and_nothing_else() {
        let (doc, _) = prepared_doc(2_000_000);
        let packet = prepared(&doc).unwrap();
        let metadata = packet.0.provider().prepared_metadata(&packet.0).unwrap();
        assert_eq!(metadata.operation_id, [4; 32]);
        assert_eq!(metadata.debit_units, 2_000_000);
        assert_eq!(
            (
                metadata.debit.display_amount.as_str(),
                metadata.debit.display_token.as_str()
            ),
            ("2", "USDC")
        );
        assert_eq!(metadata.request.operation_id().unwrap(), [4; 32]);
        assert_eq!(metadata.configuration.wallet, doc.config.wallet);
        // Every field that the message binds: a change of one without the message is refused.
        let refused = |edit: &dyn Fn(&mut PreparedDoc)| {
            let mut changed = doc.clone();
            edit(&mut changed);
            changed.request_hash = request_hash(&changed.request).unwrap();
            changed.validate().is_err()
        };
        assert!(refused(&|d| d.request.units += 1));
        assert!(refused(
            &|d| d.request.recipient = Address::new_from_array([7; 32]).to_string()
        ));
        assert!(refused(&|d| d.request.nonce = [5; 32]));
        assert!(refused(&|d| d.request.policy_instance = [9; 32]));
        assert!(refused(&|d| d.version = 2));
        assert!(refused(&|d| d.transaction_hash = [1; 32]));
        assert!(refused(&|d| d.expires_at = d.created_at - 1));
        // Another server is another fee payer and another delegate signer: another message.
        assert!(refused(
            &|d| d.config.server = crate::config::tests::address(9)
        ));
        // A message of another payment under the right hash.
        assert!(refused(&|d| {
            let other = prepared_doc(1).0;
            d.message = other.message;
            d.transaction_hash = other.transaction_hash;
        }));
        let mut stale = doc.clone();
        stale.request_hash = [0; 32];
        assert!(stale.validate().is_err());
    }

    #[test]
    fn a_signed_payment_holds_both_signatures_of_its_own_message() {
        let doc = signed_doc(2_000_000);
        let packet = signed(&doc).unwrap();
        let provider = packet.0.provider();
        provider.validate_signed(&packet.0).unwrap();
        let info = provider.info(&packet.0, Kind::Signed).unwrap();
        assert_eq!(info.wallet, doc.prepared.config.wallet);
        assert_eq!(info.transaction_hash, doc.prepared.transaction_hash);
        let again = provider.signed_preparation(&packet.0).unwrap();
        assert_eq!(decode::<PreparedDoc>(&again.0).unwrap(), doc.prepared);
        let wire = STANDARD.decode(&doc.wire).unwrap();
        let with = |edit: &dyn Fn(&mut Vec<u8>)| {
            let mut wire = wire.clone();
            edit(&mut wire);
            SignedDoc {
                prepared: doc.prepared.clone(),
                wire: STANDARD.encode(wire),
            }
            .validate()
            .is_err()
        };
        assert!(with(&|w| w[1] ^= 1));
        assert!(with(&|w| w[65] ^= 1));
        assert!(with(&|w| w[65..129].fill(0)));
        assert!(with(&|w| {
            let last = w.len() - 1;
            w[last] ^= 1
        }));
        // The two signatures in each other's place.
        assert!(with(&|w| {
            let (server, agent) = (w[1..65].to_vec(), w[65..129].to_vec());
            w[1..65].copy_from_slice(&agent);
            w[65..129].copy_from_slice(&server);
        }));
    }

    #[test]
    fn a_receipt_is_verified_against_the_signed_bytes_and_what_moved() {
        let doc = signed_doc(2_000_000);
        let packet = signed(&doc).unwrap();
        let provider = packet.0.provider();
        let verify = |receipt: &ReceiptDoc| {
            provider.verify_receipt(
                &super::packet(&receipt.network, receipt).unwrap(),
                &packet.0,
            )
        };
        let settled = receipt_of(&doc, Some(2_000_000));
        verify(&settled).unwrap();
        let info = provider
            .receipt_info(&receipt(&settled).unwrap().0)
            .unwrap();
        assert_eq!(info.status, Status::Confirmed);
        assert_eq!(info.fee.native_units, 10_001);
        assert_eq!(info.debits[0].units, 2_000_000);
        assert_eq!(
            provider
                .receipt_settled_at(&receipt(&settled).unwrap().0)
                .unwrap(),
            Some(1_800_000_030)
        );
        // A failed transaction moved nothing and is still this payment's receipt.
        let failed = receipt_of(&doc, None);
        verify(&failed).unwrap();
        assert_eq!(
            provider
                .receipt_info(&receipt(&failed).unwrap().0)
                .unwrap()
                .status,
            Status::Failed
        );
        // Another amount, recipient or mint moved; or the receipt of another payment.
        assert!(verify(&receipt_of(&doc, Some(1_999_999))).is_err());
        let mut other = settled.clone();
        other.transfer.as_mut().unwrap().recipient = Address::new_from_array([7; 32]).to_string();
        assert!(verify(&other).is_err());
        let mut other = settled.clone();
        other.transfer.as_mut().unwrap().mint = Address::new_from_array([7; 32]).to_string();
        assert!(verify(&other).is_err());
        let mut silent = settled.clone();
        silent.transfer = None;
        assert!(verify(&silent).is_err());
        assert!(verify(&receipt_of(&signed_doc(1), Some(1))).is_err());
        let mut forged = settled.clone();
        forged.signature = bs58::encode([1u8; 64]).into_string();
        assert!(verify(&forged).is_err());
        let mut both = failed.clone();
        both.transfer = settled.transfer.clone();
        assert!(both.validate().is_err());
    }

    fn owner_step() -> (OwnerDoc, Message) {
        let config = sample();
        let wallet = config.roles().unwrap();
        let message = wallet
            .owner_steps_tagged(
                &[crate::native::OwnerStep::Stop],
                "allowit:stop-1",
                Hash::new_from_array([3; 32]),
            )
            .unwrap();
        let doc = OwnerDoc {
            network: config.network,
            action: "pause".into(),
            owner: config.owner,
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: message_hash(message.message_bytes()),
            last_valid_block_height: 250,
            expires_at: 1_800_000_060,
        };
        (doc, message)
    }

    #[test]
    fn an_owner_step_is_signed_by_its_owner_and_named_by_that_signature() {
        let (step, message) = owner_step();
        let unsigned = owner_packet(&step).unwrap();
        let info = unsigned.0.provider().owner_info(&unsigned.0).unwrap();
        assert_eq!(info.signing_payload, step.message.as_bytes());
        assert_eq!(info.transaction_hash, step.transaction_hash);
        let wire = message.wire(&[message.sign(&key(1)).unwrap()]).unwrap();
        let done = OwnerSignedDoc {
            original: step.clone(),
            wire: STANDARD.encode(&wire),
        };
        let packet = owner_signed(&done).unwrap();
        let named = packet.0.provider().owner_signed_info(&packet.0).unwrap();
        assert_eq!(named.identity, wire[1..65].to_vec());
        assert_eq!(named.action, "pause");
        // Another key's signature, changed bytes, or a step that names another owner.
        let mut forged = wire.clone();
        forged[1] ^= 1;
        assert!(
            OwnerSignedDoc {
                original: step.clone(),
                wire: STANDARD.encode(&forged)
            }
            .validate()
            .is_err()
        );
        let mut other = step.clone();
        other.owner = crate::config::tests::address(9);
        assert!(other.validate().is_err());
        let mut renamed = step.clone();
        renamed.transaction_hash = [1; 32];
        assert!(renamed.validate().is_err());
    }

    #[test]
    fn a_retained_packet_is_restored_only_as_what_it_is() {
        let doc = signed_doc(2_000_000);
        let restored = restore(Kind::Signed, raw(&doc)).unwrap();
        assert_eq!(restored.network(), doc.prepared.config.network);
        restore(Kind::Prepared, raw(&doc.prepared)).unwrap();
        restore(Kind::Receipt, raw(&receipt_of(&doc, Some(2_000_000)))).unwrap();
        restore(Kind::Owner, raw(&owner_step().0)).unwrap();
        assert!(restore(Kind::Prepared, raw(&doc)).is_err());
        assert!(restore(Kind::Signed, raw(&doc.prepared)).is_err());
        assert!(restore(Kind::Request, raw(&doc.prepared.request)).is_err());
        let mut tampered = doc.clone();
        tampered.prepared.request.units += 1;
        assert!(restore(Kind::Signed, raw(&tampered)).is_err());
    }

    #[test]
    fn a_snapshots_evidence_names_who_may_do_what() {
        let config = sample();
        let evidence = SnapshotDoc {
            config: config.clone(),
            observed_height: 100,
            observed_at: Some(1_800_000_000),
            delegate: Some(config.roles().unwrap().delegate().to_string()),
            allowance: 5_000_000,
            balance: 10_000_000,
            vault: None,
        };
        let snapshot = |doc: &SnapshotDoc| Snapshot {
            accounting: Default::default(),
            observed_height: doc.observed_height,
            paused: doc.delegate.is_none(),
            params: Default::default(),
            state: Default::default(),
            evidence: packet(&doc.config.network, doc).unwrap(),
        };
        let s = snapshot(&evidence);
        assert_eq!(PACKETS.signer_weight(&s, &config.owner).unwrap(), 3);
        assert_eq!(PACKETS.signer_weight(&s, &config.agent).unwrap(), 1);
        assert_eq!(PACKETS.signer_weight(&s, &config.server).unwrap(), 1);
        assert_eq!(PACKETS.signer_weight(&s, &config.wallet).unwrap(), 0);
        assert_eq!(
            PACKETS.snapshot_observed_at(&s).unwrap(),
            Some(1_800_000_000)
        );
        let authority = PACKETS.authority_document(&s).unwrap();
        assert_eq!(authority["delegate"], authority["expectedDelegate"]);
        assert_eq!(authority["payment"]["threshold"], 2);
        let mut stopped = evidence.clone();
        stopped.delegate = None;
        assert!(!PACKETS.same_snapshot(&s, &snapshot(&stopped)).unwrap());
        let mut later = evidence.clone();
        later.observed_height = 200;
        later.balance = 1;
        assert!(PACKETS.same_snapshot(&s, &snapshot(&later)).unwrap());
        // The owner's consent is the owner's signature over the exact text.
        let consent = |seed: u8, text: &str| Signature {
            identity: key(seed).identity().to_owned(),
            bytes: key(seed).sign_bytes(text.as_bytes()).unwrap(),
        };
        PACKETS
            .verify_consent(
                &s,
                "I approve",
                &[consent(2, "I approve"), consent(1, "I approve")],
            )
            .unwrap();
        assert!(
            PACKETS
                .verify_consent(&s, "I approve", &[consent(2, "I approve")])
                .is_err()
        );
        assert!(
            PACKETS
                .verify_consent(&s, "I approve", &[consent(1, "I refuse")])
                .is_err()
        );
        let mut forged = consent(2, "I approve");
        forged.identity = config.owner.clone();
        assert!(PACKETS.verify_consent(&s, "I approve", &[forged]).is_err());
    }

    /// The facilitator of an `exact` payment, as a request names it: key 9, a purchase memo.
    fn facilitator(settle_within: u64) -> Facilitator {
        let digest = "0123456789abcdef0123456789abcdef";
        Facilitator {
            fee_payer: key(9).identity().to_owned(),
            memo: format!("allowit:x402:{digest}:{digest}"),
            settle_within,
        }
    }
    /// The sample wallet's payment of a seller's challenge: a prepared payment and its message.
    fn purchase_doc(settled_by: Option<Facilitator>) -> (PreparedDoc, Message) {
        let config = sample();
        let request = Request {
            purchase: Some(Purchase {
                settled_by,
                guard: None,
            }),
            ..request(&config, 2_000_000)
        };
        let wallet = config.roles().unwrap();
        let message = payment_message(
            &wallet,
            &config,
            &request,
            Hash::new_from_array([3; 32]),
            None,
        )
        .unwrap();
        let doc = PreparedDoc {
            version: 1,
            request_hash: request_hash(&request).unwrap(),
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: message_hash(message.message_bytes()),
            last_valid_block_height: 250,
            observed_height: 100,
            created_at: 1_800_000_000,
            expires_at: 1_800_000_060,
            config,
            request,
            vault: None,
        };
        (doc, message)
    }

    #[test]
    fn a_purchase_names_the_sellers_wallet_address_and_pays_its_associated_token_account() {
        let config = sample();
        let wallet = config.roles().unwrap();
        let transfer = request(&config, 2_000_000);
        let (bought, to_seller) = purchase_doc(None);
        // A purchase adds its mark after the transfer's own fields: a transfer's document and
        // hash stay those of a request before purchases existed.
        let text = serde_json::to_string(&bought.request).unwrap();
        assert!(
            text.ends_with(r#""units":"2000000","purchase":{}}"#),
            "{text}"
        );
        assert_eq!(
            serde_json::from_str::<Request>(&text).unwrap(),
            bought.request
        );
        assert_ne!(bought.request_hash, request_hash(&transfer).unwrap());
        // The transfer and the purchase both credit the associated token account of the
        // wallet address that they name. The transfer names that address only in the data of
        // its check that the address owns the account, not among its accounts.
        let seller: Address = transfer.recipient.parse().unwrap();
        let account = crate::x402::associated_token_account(&seller, &wallet.mint);
        let blockhash = Hash::new_from_array([3; 32]);
        let to_account = payment_message(&wallet, &config, &transfer, blockhash, None).unwrap();
        let keys = |message: &Message| payment::account_keys(message.message_bytes()).unwrap();
        assert!(keys(&to_account).contains(&account) && !keys(&to_account).contains(&seller));
        assert!(
            to_account
                .message()
                .instructions
                .iter()
                .any(|ix| ix.data.windows(32).any(|bytes| bytes == seller.as_ref()))
        );
        // The wallet's own token account named as the payee is refused before anything is
        // signed: its associated token account would hold the payment where no key moves it.
        let mut own = request(&config, 1_000_000);
        own.recipient = wallet.token_account().to_string();
        let err = payment_message(&wallet, &config, &own, blockhash, None).unwrap_err();
        assert_eq!(
            err.message,
            "A payment goes to another account than the wallet's own"
        );
        // It names the seller's address only in the check that the address owns that account
        // when the payment runs: the Associated Token Account program's `CreateIdempotent`.
        assert!(keys(&to_seller).contains(&account) && keys(&to_seller).contains(&seller));
        let compiled = to_seller.message();
        let guard = &compiled.instructions[3];
        assert_eq!(
            compiled.account_keys[usize::from(guard.program_id_index)],
            crate::x402::ASSOCIATED_TOKEN_PROGRAM
        );
        assert_eq!(guard.data, [native::OWNER_GUARD_TAG]);
        assert_eq!(
            compiled.account_keys[usize::from(guard.accounts[2])],
            seller
        );
        // The server pays and sends it, as it does a transfer.
        assert_eq!(to_seller.signers(), [wallet.server, wallet.agent]);
        bought.validate().unwrap();
        let metadata = PACKETS
            .prepared_metadata(&prepared(&bought).unwrap().0)
            .unwrap();
        assert!(!metadata.seller_settles);
        assert_eq!(metadata.debit.recipient, transfer.recipient);

        // With the seller's facilitator, that key pays the fee and signs first; the purchase
        // memo names the purchase.
        let (exact, authorized) = purchase_doc(Some(facilitator(600)));
        let text = serde_json::to_string(&exact.request).unwrap();
        assert!(
            text.contains(r#""purchase":{"settledBy":{"feePayer":""#)
                && text.ends_with(r#"","settleWithin":600}}}"#),
            "{text}"
        );
        let payer: Address = key(9).identity().parse().unwrap();
        assert_eq!(authorized.signers()[0], payer);
        assert_eq!(authorized.signers().len(), 3);
        assert!(keys(&authorized).contains(&account));
        let memo = facilitator(600).memo;
        assert!(
            authorized
                .message_bytes()
                .windows(memo.len())
                .any(|bytes| bytes == memo.as_bytes())
        );
        exact.validate().unwrap();
        let metadata = PACKETS
            .prepared_metadata(&prepared(&exact).unwrap().0)
            .unwrap();
        assert!(metadata.seller_settles);
        assert_eq!(metadata.debit.recipient, transfer.recipient);
        // The seller's settlement time bounds the life of the blockhash: 150 blocks are left
        // here, and 75 seconds admit them. A seller that allows less is refused whatever
        // heights the server reports, even a blockhash with no block left: a fresh blockhash
        // lives 150 blocks.
        let within = |seconds: u64, observed_height: u64| {
            let mut doc = exact.clone();
            doc.request.purchase = Some(Purchase {
                settled_by: Some(facilitator(seconds)),
                guard: None,
            });
            doc.request_hash = request_hash(&doc.request).unwrap();
            doc.observed_height = observed_height;
            doc.validate()
        };
        within(75, 100).unwrap();
        assert!(within(75, 99).is_err());
        for observed_height in [100, 130, 250] {
            assert!(within(74, observed_height).is_err(), "{observed_height}");
            assert!(within(60, observed_height).is_err(), "{observed_height}");
        }

        // A facilitator that is one of the wallet's keys, a memo of another form and a
        // settlement time out of range are refused.
        let refused = |change: &dyn Fn(&mut Facilitator)| {
            let mut named = facilitator(600);
            change(&mut named);
            let request = Request {
                purchase: Some(Purchase {
                    settled_by: Some(named),
                    guard: None,
                }),
                ..transfer.clone()
            };
            check_request(&wallet, &config, &request).is_err()
        };
        assert!(!refused(&|_| {}));
        assert!(refused(&|named| named.fee_payer = config.server.clone()));
        assert!(refused(&|named| named.fee_payer = config.agent.clone()));
        assert!(refused(&|named| named.fee_payer = "facilitator".into()));
        assert!(refused(&|named| named.memo = "allowit:0000".into()));
        assert!(refused(&|named| named.settle_within = 0));
        assert!(refused(&|named| named.settle_within = 74));
        assert!(refused(&|named| named.settle_within = 86_401));
        // A facilitator whose key is the seller's address would be named in the check of the
        // seller's account: the payment is refused.
        assert!(refused(
            &|named| named.fee_payer = transfer.recipient.clone()
        ));
        // A contract wallet's transfer names the payee's wallet address already. An `exact`
        // offer is not for it: the refusal names the wallet kind that pays one.
        let vault = crate::config::tests::vault_sample(allowit_core::vendor::runtime::Tier::Simple);
        let of_vault = |purchase: Purchase| Request {
            policy_instance: vault.policy_instance,
            purchase: Some(purchase),
            ..transfer.clone()
        };
        let exact = check_request(
            &vault.roles().unwrap(),
            &vault,
            &of_vault(Purchase {
                settled_by: Some(facilitator(600)),
                guard: None,
            }),
        )
        .unwrap_err();
        assert_eq!(exact.message, EXACT_NEEDS_NATIVE);
        assert!(
            check_request(
                &vault.roles().unwrap(),
                &vault,
                &of_vault(Purchase {
                    settled_by: None,
                    guard: None
                })
            )
            .is_err()
        );
    }

    #[test]
    fn a_payment_authorization_has_both_signatures_and_an_empty_place_for_its_fee_payer() {
        let (prepared, message) = purchase_doc(Some(facilitator(600)));
        let by_agent = message.sign(&key(2)).unwrap();
        let by_server = message.sign(&key(3)).unwrap();
        let wire = message.wire(&[by_agent, by_server]).unwrap();
        assert_eq!((wire[0], &wire[1..65]), (3, &[0u8; 64][..]));
        let authorization = SignedDoc {
            prepared: prepared.clone(),
            wire: STANDARD.encode(&wire),
        };
        // It has no signature of its transaction yet: the facilitator's is the first.
        assert_eq!(authorization.validate().unwrap(), None);
        assert_eq!(
            authorization.agent_signature().unwrap(),
            <[u8; 64]>::from(by_agent.1)
        );
        let packet = signed(&authorization).unwrap();
        PACKETS.validate_signed(&packet.0).unwrap();
        assert!(
            PACKETS
                .signed_preparation(&packet.0)
                .unwrap()
                .0
                .document()
                .get()
                == super::prepared(&prepared).unwrap().0.document().get()
        );
        restore(Kind::Signed, raw(&authorization)).unwrap();
        let with = |wire: &[u8]| SignedDoc {
            prepared: prepared.clone(),
            wire: STANDARD.encode(wire),
        };
        // A signature in the fee payer's place, a missing signature, the signatures in each
        // other's places and other bytes are no authorization.
        let by_payer = message.sign(&key(9)).unwrap();
        let settled = message.wire(&[by_payer, by_agent, by_server]).unwrap();
        assert!(with(&settled).validate().is_err());
        assert!(
            with(&message.wire(&[by_agent]).unwrap())
                .validate()
                .is_err()
        );
        let mut swapped = wire.clone();
        let (first, second) = (wire[65..129].to_vec(), wire[129..193].to_vec());
        swapped[65..129].copy_from_slice(&second);
        swapped[129..193].copy_from_slice(&first);
        assert!(with(&swapped).validate().is_err());
        let mut cut = wire.clone();
        cut.pop();
        assert!(with(&cut).validate().is_err());
        assert!(with(&[]).validate().is_err());
        // A payment that the server sends still names its transaction by the server's signature.
        let sent = signed_doc(2_000_000);
        let sent_wire = STANDARD.decode(&sent.wire).unwrap();
        assert_eq!(sent.validate().unwrap().unwrap()[..], sent_wire[1..65]);
        assert_eq!(sent.agent_signature().unwrap()[..], sent_wire[65..129]);

        // The receipt of an authorization is that of the transaction which carried its message:
        // the facilitator's signature names it, and it moved the purchase's amount to the seller.
        let receipt_with = |units: Option<u64>| ReceiptDoc {
            signature: bs58::encode(&settled[1..65]).into_string(),
            wire: STANDARD.encode(&settled),
            fee_lamports: 15_001,
            ..receipt_of(&authorization, units)
        };
        let verify = |receipt: &ReceiptDoc| {
            PACKETS.verify_receipt(
                &super::packet(&receipt.network, receipt).unwrap(),
                &packet.0,
            )
        };
        verify(&receipt_with(Some(2_000_000))).unwrap();
        verify(&receipt_with(None)).unwrap();
        assert!(verify(&receipt_with(Some(1_999_999))).is_err());
        // The authorization itself, with the fee payer's place still empty, settled nothing:
        // a receipt of it is refused, whatever debit it claims. So is a receipt whose first
        // signature is another key's than the facilitator's.
        let unsigned = ReceiptDoc {
            signature: bs58::encode([0u8; 64]).into_string(),
            wire: STANDARD.encode(&wire),
            ..receipt_with(Some(2_000_000))
        };
        unsigned.validate().unwrap();
        assert!(verify(&unsigned).is_err());
        assert!(
            verify(&ReceiptDoc {
                failed: true,
                transfer: None,
                ..unsigned
            })
            .is_err()
        );
        let by_other = key(8).sign_bytes(message.message_bytes()).unwrap();
        let mut other = settled.clone();
        other[1..65].copy_from_slice(&by_other);
        assert!(
            verify(&ReceiptDoc {
                signature: bs58::encode(&other[1..65]).into_string(),
                wire: STANDARD.encode(&other),
                ..receipt_with(Some(2_000_000))
            })
            .is_err()
        );
        // The facilitator's signature with the agent's and the server's places empty, or with
        // another signature in one of them, is no transaction that the ledger takes.
        for place in [65..129, 129..193] {
            for fill in [0u8, 7] {
                let mut lacking = settled.clone();
                lacking[place.clone()].fill(fill);
                assert!(
                    verify(&ReceiptDoc {
                        wire: STANDARD.encode(&lacking),
                        ..receipt_with(Some(2_000_000))
                    })
                    .is_err()
                );
            }
        }
        // The receipt of another transaction, such as the server-sent payment, is not its own.
        assert!(verify(&receipt_of(&sent, Some(2_000_000))).is_err());
    }
}
