//! x402 `exact` payments on Solana from a Native wallet: the client side, and the check of a
//! signed payment that both the client's proof and a facilitator use.
//!
//! A seller answers a request for a paid resource with HTTP 402 and the base64 JSON of the
//! `PAYMENT-REQUIRED` header (x402 version 2). On Solana the `exact` scheme is settled by the
//! seller's facilitator: the client signs a transaction that pays the seller's associated token
//! account with `TransferChecked`, the facilitator signs it as fee payer and submits it. A Native
//! wallet's transfer has two client signatures, the agent's and the server's, so with the
//! facilitator's it needs three; a facilitator that accepts two signatures only refuses it, and the
//! Allowit facilitator accepts three.
//!
//! This module reads the requirement for Solana Devnet into a [`Challenge`], builds the Native
//! wallet's payment for it, checks a signed payment against its requirement ([`check_payment`]),
//! and builds the proof header from the signed payment that the operation recorded. Version 1,
//! whose network names are not CAIP-2 ids, is refused.
//!
//! A seller can also take the proof of a settled transfer: the payer sends the transfer itself
//! and presents its signature. Such a seller states the offer in the `X-PAYMENT-REQUIRED`
//! header: x402 version 1 with the CAIP-2 network id, one `exact` entry and
//! `extra.proof: settled-transaction`. The payer settles ([`SettledBy::Payer`]), so a wallet of
//! every kind pays it, a contract wallet too. A reply that states this offer is read as it,
//! also beside a version 2 offer: the rail reads a challenge before it knows the wallet, and
//! this is the offer that every wallet pays. The proof is the `X-PAYMENT` header with the
//! signature of the settled transaction and the seller's challenge id.
//!
//! An operation gets only the context of its challenge ([`Challenge::context`]), which does not
//! carry all the terms. The context of an `exact` offer carries a digest of its terms as its
//! id, and the hook keeps the full challenges that this process read ([`remembered`]).
//!
//! A payment names its purchase and expires at a block height. Its memo binds the challenge and
//! the request ID of the operation that pays it, which a retry of the operation keeps: two
//! purchases on the same terms sign two transactions, and a retry signs the same one for the same
//! blockhash. The proof reads the request ID from the receipt and checks the memo again.
//!
//! The payment's blockhash stops being valid after a block height, which is the payment's expiry.
//! The seller's `settle_within` admits a blockhash that expires within `settle_within` seconds of
//! blocks at [`BLOCK_MILLIS`]. The ledger binds the payment to that height, not to a time: blocks
//! that come more slowly, or a halted network, reach it after `settle_within`, and no part of the
//! transaction can stop the transfer then; the operation that signs a payment accounts for that.
//! [`check_expiry`] checks a signed blockhash against the bound from the block heights that the
//! ledger reported for it: the operation's record of them in a proof, the facilitator's own read.
//!
//! A restored challenge is the record that Core keeps of what [`challenge`] read, and Core
//! deserializes it: this module sees its terms only as values, never as the seller's bytes. It
//! checks that they are consistent and within the proof's size bound. Whether the record is the
//! one that this module produced is the integrity of the host's store.
//!
//! [`check_payment`] checks what the signed message alone determines. Whether its accounts hold
//! what the transfer needs (the source a token account of the mint with the amount, the
//! recipient's account created) is the ledger's to say: the facilitator simulates the payment
//! before it signs.
use crate::{
    keys::signer_identity,
    native::{
        Address, Budget, COMPUTE_BUDGET_PROGRAM, MAX_MEMO_BYTES, MAX_TRANSACTION_BYTES,
        MEMO_PROGRAM, Prepared, TOKEN_PROGRAM, Wallet,
    },
    networks::{self, DEVNET},
};
use allowit_core::vendor::{
    error::{Error, Result},
    execution::Quantity,
    input::asset::AssetDisplay,
    paid_service::{
        Challenge, MAX_CHALLENGE_BYTES, MAX_SETTLE_WITHIN, PaidServiceProvider, Proof, SellerReply,
        SettledBy, challenge_id, resource_url,
    },
    request::request_id_valid,
    typed_request::validate_json,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solana_address::address;
use solana_hash::Hash;

/// The payment scheme.
pub const SCHEME: &str = "exact";
/// The response header of a challenge.
pub const CHALLENGE_HEADER: &str = "PAYMENT-REQUIRED";
/// The request header of a proof.
pub const PROOF_HEADER: &str = "PAYMENT-SIGNATURE";
/// The response header of a challenge that takes the proof of a settled transfer.
pub const SETTLED_CHALLENGE_HEADER: &str = "X-PAYMENT-REQUIRED";
/// The request header of the proof of a settled transfer.
pub const SETTLED_PROOF_HEADER: &str = "X-PAYMENT";
/// The mark of a requirement that takes the proof of a settled transfer: its `extra.proof`.
pub const SETTLED_PROOF: &str = "settled-transaction";
/// The key under which an operation's outcome holds the signed payment that the facilitator
/// submits.
pub const AUTHORIZATION_KEY: &str = "paymentAuthorization";
/// The SPL Associated Token Account program.
pub const ASSOCIATED_TOKEN_PROGRAM: Address =
    address!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
/// The settlement time of a seller that states none, in seconds.
pub const DEFAULT_SETTLE_WITHIN: u64 = 60;
/// The block time that bounds a payment's expiry. Slots are 400 ms, and the block height grows
/// more slowly when slots are skipped; the longer time gives the earlier block height.
pub const BLOCK_MILLIS: u64 = 500;
/// The most blocks for which a blockhash stays valid.
pub const MAX_VALID_BLOCKS: u64 = 150;
/// The shortest settlement time of a seller whose facilitator a Native wallet pays, in seconds:
/// the whole life of a fresh blockhash at the estimated block time [`BLOCK_MILLIS`]. The client
/// applies this minimum even when the server reports fewer blocks left.
pub const MIN_SETTLE_WITHIN: u64 = MAX_VALID_BLOCKS * BLOCK_MILLIS / 1000;
/// The smallest compute-unit limit of a payment: [`Budget::PAYMENT`], which the ledger test shows
/// is enough for a Native payment with its memo.
pub const MIN_COMPUTE_UNITS: u32 = Budget::PAYMENT.units;
/// The accounts that the runtime reserves (Agave's reserved account keys): it never write-locks
/// them, so none can pay a fee or move tokens. A test keeps the list equal to Agave's.
const RESERVED: [Address; 31] = [
    address!("AddressLookupTab1e1111111111111111111111111"),
    address!("BPFLoader2111111111111111111111111111111111"),
    address!("BPFLoader1111111111111111111111111111111111"),
    address!("BPFLoaderUpgradeab1e11111111111111111111111"),
    address!("ComputeBudget111111111111111111111111111111"),
    address!("Config1111111111111111111111111111111111111"),
    address!("Ed25519SigVerify111111111111111111111111111"),
    address!("Feature111111111111111111111111111111111111"),
    address!("LoaderV411111111111111111111111111111111111"),
    address!("KeccakSecp256k11111111111111111111111111111"),
    address!("Secp256r1SigVerify1111111111111111111111111"),
    address!("StakeConfig11111111111111111111111111111111"),
    address!("Stake11111111111111111111111111111111111111"),
    address!("11111111111111111111111111111111"),
    address!("Vote111111111111111111111111111111111111111"),
    address!("ZkE1Gama1Proof11111111111111111111111111111"),
    address!("ZkTokenProof1111111111111111111111111111111"),
    address!("SysvarC1ock11111111111111111111111111111111"),
    address!("SysvarEpochRewards1111111111111111111111111"),
    address!("SysvarEpochSchedu1e111111111111111111111111"),
    address!("SysvarFees111111111111111111111111111111111"),
    address!("Sysvar1nstructions1111111111111111111111111"),
    address!("SysvarLastRestartS1ot1111111111111111111111"),
    address!("SysvarRecentB1ockHashes11111111111111111111"),
    address!("SysvarRent111111111111111111111111111111111"),
    address!("SysvarRewards111111111111111111111111111111"),
    address!("SysvarS1otHashes111111111111111111111111111"),
    address!("SysvarS1otHistory11111111111111111111111111"),
    address!("SysvarStakeHistory1111111111111111111111111"),
    address!("NativeLoader1111111111111111111111111111111"),
    address!("Sysvar1111111111111111111111111111111111111"),
];

/// Whether the runtime reserves `key`.
fn is_reserved(key: &Address) -> bool {
    RESERVED.contains(key)
}

/// The most signers of an SPL Token multisig.
const MAX_MULTISIG_SIGNERS: usize = 11;
/// The largest network fee, in lamports, of a payment that a proof presents for the facilitator
/// to pay: three signatures and 200,000 compute units at 1,000,000 micro-lamports a unit.
pub const MAX_FEE: u64 = 215_000;
/// The most signatures that an `exact` payment of this rail carries: the fee payer's, the
/// agent's and the server's.
pub const MAX_SIGNATURES: usize = 3;
const MAX_REQUIREMENTS: usize = 32;
/// The largest accepted terms, as JSON. The proof echoes them.
pub const MAX_TERMS_BYTES: usize = 4096;
/// The deepest nesting of accepted terms. serde_json reads at most 128 levels; a record that holds
/// a challenge nests its terms a few levels deeper, and this bound leaves it the room.
pub const MAX_TERMS_DEPTH: usize = 32;
/// The prefix of the memo that names a purchase.
pub const MEMO_PREFIX: &str = "allowit:x402:";
const PURCHASE_DOMAIN: &[u8] = b"allowit-solana-x402-purchase-v1";

fn unsupported(message: impl Into<String>) -> Error {
    Error::unsupported(message)
}

/// The associated token account of `owner` for `mint`: where an `exact` payment pays.
pub fn associated_token_account(owner: &Address, mint: &Address) -> Address {
    Address::find_program_address(
        &[owner.as_ref(), TOKEN_PROGRAM.as_ref(), mint.as_ref()],
        &ASSOCIATED_TOKEN_PROGRAM,
    )
    .0
}

/// A 32-byte base58 address, at most 44 characters.
fn parse_address(text: &str) -> Option<Address> {
    if text.is_empty() || text.len() > 44 {
        return None;
    }
    text.parse().ok()
}

/// The key prefix that serde_json, with the `arbitrary_precision` and `raw_value` features that
/// Core enables, reads as a number or a raw value instead of an object.
const RESERVED_KEY: &str = "$serde_json::private::";

/// Whether no object key in the JSON `bytes`, once unescaped, starts with [`RESERVED_KEY`], so
/// that the parsed document keeps the literal types that the seller sent. A key is a string that a
/// colon follows; string values may hold anything. Malformed JSON passes here and fails to parse.
fn free_of_reserved_keys(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        i += 1;
        let mut text = String::new();
        while i < bytes.len() && bytes[i] != b'"' {
            let (c, step) = if bytes[i] == b'\\' {
                match bytes.get(i + 1) {
                    Some(b'u') => {
                        let code = bytes
                            .get(i + 2..i + 6)
                            .and_then(|hex| std::str::from_utf8(hex).ok())
                            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                            .and_then(char::from_u32);
                        (code.unwrap_or('\u{fffd}'), 6)
                    }
                    Some(b'b') => ('\u{8}', 2),
                    Some(b'f') => ('\u{c}', 2),
                    Some(b'n') => ('\n', 2),
                    Some(b'r') => ('\r', 2),
                    Some(b't') => ('\t', 2),
                    Some(other) => (char::from(*other), 2),
                    None => break,
                }
            } else {
                (char::from(bytes[i]), 1)
            };
            if text.len() < RESERVED_KEY.len() {
                text.push(c);
            }
            i += step;
        }
        i += 1;
        let next = bytes
            .get(i..)
            .unwrap_or_default()
            .iter()
            .find(|b| !b" \t\n\r".contains(b));
        if next == Some(&b':') && text.starts_with(RESERVED_KEY) {
            return false;
        }
    }
    true
}

/// How deeply `value` nests: 1 for a scalar, one more for each array or object around it.
fn depth(value: &Value) -> usize {
    1 + match value {
        Value::Array(items) => items.iter().map(depth).max().unwrap_or(0),
        Value::Object(map) => map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// The JSON of `value` when it fits in `max` bytes: the writer stops at the bound, so a large
/// value is never encoded whole.
fn encoded_within(value: &Value, max: usize) -> Option<Vec<u8>> {
    struct Bounded(Vec<u8>, usize);
    impl std::io::Write for Bounded {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.0.len() + buf.len() > self.1 {
                return Err(std::io::Error::other("over the bound"));
            }
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut out = Bounded(Vec::new(), max);
    serde_json::to_writer(&mut out, value).ok()?;
    Some(out.0)
}

/// The requirements document that a 402 reply states in the header `name`, or `None` for a
/// reply without that header.
fn requirements(reply: &SellerReply<'_>, name: &str) -> Result<Option<Value>> {
    let Some(header) = reply.header(name) else {
        return Ok(None);
    };
    if header.len() > MAX_CHALLENGE_BYTES {
        return Err(Error::usage("The seller's payment challenge is too large."));
    }
    let invalid = || Error::usage("The seller's payment challenge is not valid x402 JSON.");
    let bytes = STANDARD.decode(header.trim()).map_err(|_| invalid())?;
    // One unambiguous object: no key twice at any depth (a seller that reads the first of two
    // would expect another payment than the last that Value keeps), and no reserved key.
    if validate_json(&bytes, MAX_CHALLENGE_BYTES).is_err() || !free_of_reserved_keys(&bytes) {
        return Err(invalid());
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    if !value.is_object() {
        return Err(invalid());
    }
    Ok(Some(value))
}

/// The token of `network` whose mint is `asset`, with its display.
fn token(network: &str, asset: &str) -> Option<AssetDisplay> {
    networks::tokens(network)
        .iter()
        .find(|t| !t.native && t.issuer == Some(asset))
        .map(AssetDisplay::from)
}

/// A positive token amount as canonical decimal text.
fn token_units(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    if text.starts_with('0') || text.starts_with('+') {
        return None;
    }
    text.parse::<u64>().ok().filter(|units| *units > 0)
}

/// The fee payer that `accepted` names, when it is a key that can sign and an account that the
/// runtime write-locks.
fn fee_payer(accepted: &Value) -> Option<Address> {
    accepted["extra"]["feePayer"]
        .as_str()
        .and_then(parse_address)
        .filter(|key| signer_identity(&key.to_bytes()).is_ok() && !is_reserved(key))
}

/// The seller's settlement time of `accepted`, in seconds: `maxTimeoutSeconds`, or the default.
pub fn settle_within(accepted: &Value) -> Result<u64> {
    match &accepted["maxTimeoutSeconds"] {
        Value::Null => Ok(DEFAULT_SETTLE_WITHIN),
        value => value
            .as_u64()
            .filter(|seconds| (1..=MAX_SETTLE_WITHIN).contains(seconds))
            .ok_or_else(|| Error::usage("The seller's payment challenge has an invalid timeout.")),
    }
}

/// Read one requirement for Solana Devnet. `Ok(None)` means that it is for another network.
fn requirement(resource: &str, document: &Value, accepted: &Value) -> Result<Option<Challenge>> {
    if accepted["network"].as_str() != Some(DEVNET) {
        return Ok(None);
    }
    if accepted["scheme"] != SCHEME {
        return Err(unsupported(format!(
            "The seller's payment scheme is not {SCHEME}."
        )));
    }
    let extra = &accepted["extra"];
    let Some(named_fee_payer) = fee_payer(accepted) else {
        return Err(unsupported(
            "The seller's payment challenge names no fee payer that can sign.",
        ));
    };
    // An omitted resource is the requested one; a stated one must be it.
    match document.get("resource") {
        None | Some(Value::Null) => {}
        Some(named) if named["url"].as_str() == Some(resource) => {}
        Some(_) => {
            return Err(Error::usage(
                "The seller's payment challenge names another resource.",
            ));
        }
    }
    let pay_to = accepted["payTo"].as_str().unwrap_or_default();
    if parse_address(pay_to).is_none() {
        return Err(Error::usage(
            "The seller's payment challenge names an invalid recipient.",
        ));
    }
    // A listed token by its mint; an unlisted mint has no known unit and is never paid.
    let asset = accepted["asset"].as_str().unwrap_or_default();
    let Some(display) = token(DEVNET, asset) else {
        return Err(unsupported(
            "The seller's payment challenge names an asset that this network does not list.",
        ));
    };
    let units = token_units(&accepted["amount"])
        .ok_or_else(|| Error::usage("The seller's payment challenge names an invalid amount."))?;
    // The fee payer appears in no instruction of the payment.
    let mint = parse_address(asset)
        .ok_or_else(|| Error::usage("The seller's payment challenge names an invalid mint."))?;
    let recipient = parse_address(pay_to).expect("checked above");
    if [
        mint,
        TOKEN_PROGRAM,
        MEMO_PROGRAM,
        COMPUTE_BUDGET_PROGRAM,
        crate::native::LIGHTHOUSE_PROGRAM,
        crate::native::CLOCK_SYSVAR,
        associated_token_account(&recipient, &mint),
    ]
    .contains(&named_fee_payer)
    {
        return Err(unsupported(
            "The seller's payment challenge names an account of the payment as the fee payer.",
        ));
    }
    // The seller's facilitator takes a payment only when its one memo is the memo that the
    // requirement names. A payment carries its own purchase memo, so it never pays such a
    // requirement: the next one is read instead.
    if extra.get("memo").is_some_and(truthy) {
        return Err(unsupported(
            "The seller's payment challenge requires its own memo, which a payment of this rail does not carry.",
        ));
    }
    named_id(extra)?;
    let expires_at = named_expiry(extra)?;
    // The seller's bound on the time from the payment to its settlement: the payment's blockhash
    // expires within it (see the module documentation).
    let settle_within = settle_within(accepted)?;
    let mut terms = json!({"x402Version": 2, "accepted": accepted});
    if document["resource"].is_object() {
        terms["resource"] = document["resource"].clone();
    }
    presentable(&terms)?;
    let mut encoded = Vec::new();
    canonical(&terms, &mut encoded)?;
    let id = format!("{EXACT_CONTEXT_PREFIX}{}", digest(&[b"offer", &encoded]));
    Ok(Some(Challenge {
        id: Some(id),
        resource: resource.to_owned(),
        network: DEVNET.to_owned(),
        scheme: SCHEME.to_owned(),
        pay_to: pay_to.to_owned(),
        amount: Quantity::new(i128::from(units), display),
        asset: asset.to_owned(),
        expires_at,
        settled_by: SettledBy::Seller,
        settle_within: Some(settle_within),
        terms,
    }))
}

/// Whether `value` is true in a JavaScript condition, as the x402 reference facilitator reads
/// a requirement's `extra.memo`.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64().is_none_or(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// The challenge id that `extra` names: its `challengeId`, else its `nonce`. A null id is an
/// absent one.
fn named_id(extra: &Value) -> Result<Option<String>> {
    let named = |key: &str| extra.get(key).filter(|value| !value.is_null());
    match named("challengeId").or_else(|| named("nonce")) {
        None => Ok(None),
        Some(value) => {
            let id = value.as_str().unwrap_or_default();
            challenge_id(id)
                .map_err(|_| Error::usage("The seller's payment challenge has an invalid id."))?;
            Ok(Some(id.to_owned()))
        }
    }
}

/// The Unix time after which the seller no longer accepts the payment, when `extra` names one.
fn named_expiry(extra: &Value) -> Result<Option<u64>> {
    match extra.get("expiresAt") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|&at| i64::try_from(at).is_ok())
            .map(Some)
            .ok_or_else(|| Error::usage("The seller's payment challenge has an invalid expiry.")),
    }
}

/// Refuse terms that a record or a proof does not carry: larger than [`MAX_TERMS_BYTES`] or
/// nested deeper than [`MAX_TERMS_DEPTH`].
fn presentable(terms: &Value) -> Result<()> {
    if serde_json::to_vec(terms).map_or(true, |encoded| encoded.len() > MAX_TERMS_BYTES)
        || depth(terms) > MAX_TERMS_DEPTH
    {
        return Err(Error::usage(
            "The seller's payment terms are too large to present as a proof.",
        ));
    }
    Ok(())
}

/// Read one requirement that takes the proof of a settled transfer on Solana Devnet: the
/// payer sends `maxAmountRequired` of the asset to the recipient itself. `Ok(None)` means that
/// it is for another network.
fn settled_requirement(resource: &str, accepted: &Value) -> Result<Option<Challenge>> {
    if accepted["network"].as_str() != Some(DEVNET) {
        return Ok(None);
    }
    let extra = &accepted["extra"];
    if accepted["scheme"] != SCHEME || extra["proof"] != SETTLED_PROOF {
        return Err(unsupported(
            "The seller's requirement does not take the proof of a settled transfer.",
        ));
    }
    // An omitted resource is the requested one; a stated one must be it.
    match accepted.get("resource") {
        None | Some(Value::Null) => {}
        Some(named) if named.as_str() == Some(resource) => {}
        Some(_) => {
            return Err(Error::usage(
                "The seller's payment challenge names another resource.",
            ));
        }
    }
    let pay_to = accepted["payTo"].as_str().unwrap_or_default();
    if parse_address(pay_to).is_none() {
        return Err(Error::usage(
            "The seller's payment challenge names an invalid recipient.",
        ));
    }
    let asset = accepted["asset"].as_str().unwrap_or_default();
    let Some(display) = token(DEVNET, asset) else {
        return Err(unsupported(
            "The seller's payment challenge names an asset that this network does not list.",
        ));
    };
    let units = token_units(&accepted["maxAmountRequired"])
        .ok_or_else(|| Error::usage("The seller's payment challenge names an invalid amount."))?;
    named_id(extra)?;
    let expires_at = named_expiry(extra)?;
    let terms = json!({"x402Version": 1, "accepted": accepted});
    presentable(&terms)?;
    let mut encoded = Vec::new();
    canonical(&terms, &mut encoded)?;
    let id = format!("{SETTLED_CONTEXT_PREFIX}{}", digest(&[b"offer", &encoded]));
    Ok(Some(Challenge {
        id: Some(id),
        resource: resource.to_owned(),
        network: DEVNET.to_owned(),
        scheme: SCHEME.to_owned(),
        pay_to: pay_to.to_owned(),
        amount: Quantity::new(i128::from(units), display),
        asset: asset.to_owned(),
        expires_at,
        settled_by: SettledBy::Payer,
        settle_within: None,
        terms,
    }))
}

/// The seller's challenge for `resource` on `network`. An offer that takes the proof of a
/// settled transfer on Solana Devnet comes first: a wallet of every kind pays it. Without one,
/// the first `exact` requirement of Solana Devnet that this rail can pay. Keep the selected
/// offer for the operation that pays it.
pub fn challenge(network: &str, resource: &str, reply: &SellerReply<'_>) -> Result<Challenge> {
    challenge_at(network, resource, reply, unix_now()?)
}

/// Read and retain the seller's challenge at the caller's Unix time.
pub fn challenge_at(
    network: &str,
    resource: &str,
    reply: &SellerReply<'_>,
    now: u64,
) -> Result<Challenge> {
    let read = select_challenge(network, resource, reply, now)?;
    remember(&read);
    Ok(read)
}

/// The Unix time now, in seconds.
fn unix_now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::config("The system clock is before 1970."))?
        .as_secs())
}

/// Refuse `challenge` when the seller's `expiresAt` has passed at `now`: the seller no longer
/// accepts its payment.
fn live(challenge: &Challenge, now: u64) -> Result<()> {
    if challenge.expires_at.is_some_and(|at| at <= now) {
        return Err(Error::usage("The seller's payment offer has expired."));
    }
    Ok(())
}

/// [`challenge`] at the Unix time `now`: an offer whose `expiresAt` has passed gives way to the
/// next one.
fn select_challenge(
    network: &str,
    resource: &str,
    reply: &SellerReply<'_>,
    now: u64,
) -> Result<Challenge> {
    networks::network(network)?;
    resource_url(resource)?;
    if reply.status != 402 {
        return Err(Error::usage(
            "The seller's reply is not a payment challenge (HTTP 402).",
        ));
    }
    // The offer that every wallet kind pays is read first. A settled-transfer header that
    // states no such offer leaves the version 2 offer to decide.
    let settled = match offer(reply, SETTLED_CHALLENGE_HEADER, 1, now, &|_, accepted| {
        settled_requirement(resource, accepted)
    }) {
        Ok(Some(challenge)) => return Ok(challenge),
        other => other,
    };
    let exact = offer(reply, CHALLENGE_HEADER, 2, now, &|document, accepted| {
        let candidate = requirement(resource, document, accepted)?;
        if candidate
            .as_ref()
            .and_then(|challenge| challenge.settle_within)
            .is_some_and(|seconds| seconds < MIN_SETTLE_WITHIN)
        {
            return Err(unsupported(format!(
                "A seller's facilitator is paid only when the seller allows at least {MIN_SETTLE_WITHIN} seconds, the whole life of a blockhash."
            )));
        }
        Ok(candidate)
    })?;
    match (exact, settled) {
        (Some(challenge), _) => Ok(challenge),
        (None, Err(refusal)) => Err(refusal),
        (None, Ok(_)) => Err(unsupported(
            "The seller's payment challenge is not x402 version 2.",
        )),
    }
}

/// The first requirement that `read` accepts and that is still live at `now`, from the x402
/// document of `version` in the header `name` of `reply`. `Ok(None)` means that the reply has
/// no such header; a header without a usable requirement is an error that says why.
fn offer(
    reply: &SellerReply<'_>,
    name: &str,
    version: u64,
    now: u64,
    read: &dyn Fn(&Value, &Value) -> Result<Option<Challenge>>,
) -> Result<Option<Challenge>> {
    let Some(document) = requirements(reply, name)? else {
        return Ok(None);
    };
    if document["x402Version"].as_u64() != Some(version) {
        return Err(unsupported(format!(
            "The seller's payment challenge is not x402 version {version}."
        )));
    }
    let accepts = document["accepts"]
        .as_array()
        .filter(|accepts| !accepts.is_empty() && accepts.len() <= MAX_REQUIREMENTS)
        .ok_or_else(|| Error::usage("The seller's payment challenge lists no requirement."))?;
    let mut refusal = None;
    for accepted in accepts {
        match read(&document, accepted) {
            Ok(Some(challenge)) => match live(&challenge, now) {
                Ok(()) => return Ok(Some(challenge)),
                Err(expired) => refusal = refusal.or(Some(expired)),
            },
            Ok(None) => {}
            Err(error) => refusal = refusal.or(Some(error)),
        }
    }
    Err(refusal.unwrap_or_else(|| unsupported("The seller offers no payment on Solana Devnet.")))
}

/// The terms of a challenge, checked against its own fields: what a payment for it pays.
struct Terms {
    mint: Address,
    pay_to: Address,
    fee_payer: Address,
    units: u64,
    decimals: u8,
    settle_within: u64,
}

/// A restored challenge is read again from its own terms, as from the seller's reply, and must
/// be exactly what that reading gives.
fn reread(challenge: &Challenge) -> Result<()> {
    resource_url(&challenge.resource)?;
    if encoded_within(&challenge.terms, MAX_TERMS_BYTES).is_none() {
        return Err(Error::usage(
            "The payment challenge's terms are larger than a proof carries.",
        ));
    }
    let accepted = &challenge.terms["accepted"];
    let read = match challenge.terms["x402Version"].as_u64() {
        Some(2) => requirement(&challenge.resource, &challenge.terms, accepted)?,
        Some(1) => settled_requirement(&challenge.resource, accepted)?,
        _ => None,
    };
    if let Some(mut read) = read {
        if &read == challenge {
            return Ok(());
        }
        // Older records used the seller's optional id.
        read.id = named_id(&accepted["extra"])?;
        if &read == challenge {
            return Ok(());
        }
    }
    Err(Error::usage(
        "The payment challenge is not what its terms say.",
    ))
}

fn terms(challenge: &Challenge) -> Result<Terms> {
    reread(challenge)?;
    if challenge.settled_by != SettledBy::Seller {
        return Err(Error::usage(
            "The payment challenge is no `exact` offer that the seller's facilitator settles.",
        ));
    }
    let accepted = &challenge.terms["accepted"];
    let display = token(DEVNET, &challenge.asset)
        .ok_or_else(|| unsupported("The payment challenge names an unlisted asset."))?;
    Ok(Terms {
        mint: parse_address(&challenge.asset)
            .ok_or_else(|| Error::usage("The payment challenge names an invalid mint."))?,
        pay_to: parse_address(&challenge.pay_to)
            .ok_or_else(|| Error::usage("The payment challenge names an invalid recipient."))?,
        fee_payer: fee_payer(accepted)
            .ok_or_else(|| Error::usage("The payment challenge names no fee payer."))?,
        units: token_units(&accepted["amount"])
            .ok_or_else(|| Error::usage("The payment challenge names an invalid amount."))?,
        decimals: display.decimals,
        settle_within: settle_within(accepted)?,
    })
}

/// The JSON of `value` with every object's keys in sorted order and arrays in their order, so
/// that a digest of it depends on the value, not on the map order of the serializer.
fn canonical(value: &Value, out: &mut Vec<u8>) -> Result<()> {
    let unencodable = |_| Error::config("The payment challenge cannot be encoded.");
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push(b'{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, key).map_err(unencodable)?;
                out.push(b':');
                canonical(&map[key], out)?;
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical(item, out)?;
            }
            out.push(b']');
        }
        scalar => serde_json::to_writer(&mut *out, scalar).map_err(unencodable)?,
    }
    Ok(())
}

/// 16 bytes of the SHA-256 of `parts`, each with its length, as lowercase hex.
fn digest(parts: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    hash.update(PURCHASE_DOMAIN);
    for part in parts {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The memo that names one purchase: `allowit:x402:<challenge>:<request>`. The first part binds the
/// challenge's operation context and its whole terms, which the proof echoes; the second the
/// request ID of the operation that pays it.
pub fn purchase_memo(challenge: &Challenge, request_id: &str) -> Result<String> {
    if !request_id_valid(request_id) {
        return Err(Error::usage("The payment names no valid request ID."));
    }
    let context = serde_json::to_vec(&challenge.context())
        .map_err(|_| Error::config("The payment challenge cannot be encoded."))?;
    let mut terms = Vec::new();
    canonical(&challenge.terms, &mut terms)?;
    Ok(format!(
        "{MEMO_PREFIX}{}:{}",
        digest(&[b"challenge", &context, &terms]),
        digest(&[b"request", request_id.as_bytes()])
    ))
}

/// A blockhash as the ledger reported it, and the ledger's block height when it was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recent {
    pub blockhash: Hash,
    /// The last block height at which a transaction with `blockhash` is valid.
    pub last_valid_block_height: u64,
    /// The ledger's block height.
    pub block_height: u64,
}

/// Check that a payment signed with `recent.blockhash` expires within `settle_within` seconds of
/// blocks at [`BLOCK_MILLIS`]: it is still valid at the reported block height (the last valid
/// height included), and it has at most that many blocks to go.
/// Returns its expiry, the last block height at which it can settle.
pub fn check_expiry(settle_within: u64, recent: &Recent) -> Result<u64> {
    let admitted = (settle_within.saturating_mul(1000) / BLOCK_MILLIS).min(MAX_VALID_BLOCKS);
    let remaining = recent
        .last_valid_block_height
        .checked_sub(recent.block_height)
        .ok_or_else(|| Error::usage("The payment's blockhash has expired."))?;
    if remaining > admitted {
        return Err(Error::usage(format!(
            "The payment's blockhash is valid for {remaining} blocks; the seller allows {admitted}. Take an older blockhash."
        )));
    }
    Ok(recent.last_valid_block_height)
}

/// A payment to sign, and the last block height at which it can settle.
#[derive(Clone, Debug)]
pub struct Payment {
    pub prepared: Prepared,
    pub expires_height: u64,
}

/// The Native wallet's payment of `challenge` for the operation of `request_id`: a transfer of
/// exactly its amount of its mint to the associated token account of its recipient, with the
/// purchase memo, and the seller's facilitator as fee payer. The facilitator is never one of the
/// wallet's own keys: the wallet would then pay a fee that the facilitator pays, and sign its
/// place. `recent` must expire within the seller's settlement time: a blockhash that is valid for
/// longer is refused, and the caller takes an older one.
pub fn payment(
    wallet: &Wallet,
    challenge: &Challenge,
    request_id: &str,
    budget: Budget,
    recent: Recent,
) -> Result<Payment> {
    payment_at(wallet, challenge, request_id, budget, recent, unix_now()?)
}

/// [`payment`] at the Unix time `now`: an offer whose `expiresAt` has passed is never signed.
fn payment_at(
    wallet: &Wallet,
    challenge: &Challenge,
    request_id: &str,
    budget: Budget,
    recent: Recent,
    now: u64,
) -> Result<Payment> {
    let t = terms(challenge)?;
    live(challenge, now)?;
    if [wallet.owner, wallet.agent, wallet.server].contains(&t.fee_payer) {
        return Err(Error::usage(
            "The payment challenge names one of the wallet's keys as the facilitator.",
        ));
    }
    if t.mint != wallet.mint {
        return Err(Error::usage(
            "The payment challenge asks for another asset than the wallet holds.",
        ));
    }
    let memo = purchase_memo(challenge, request_id)?;
    let prepared = transfer_with_guard(
        wallet,
        &t.pay_to,
        t.units,
        t.decimals,
        &Facilitated {
            fee_payer: t.fee_payer,
            memo: &memo,
            budget,
        },
        recent.blockhash,
        Some(crate::packets::PurchaseGuard {
            expires_at: challenge.expires_at,
        }),
    )?;
    let expires_height = check_expiry(t.settle_within, &recent)?;
    Ok(Payment {
        prepared,
        expires_height,
    })
}

/// What the seller's facilitator adds to a Native wallet's transfer: its key as the fee payer,
/// the memo of the purchase, and the compute budget, whose fee the facilitator pays.
#[derive(Clone, Copy, Debug)]
pub struct Facilitated<'a> {
    pub fee_payer: Address,
    pub memo: &'a str,
    pub budget: Budget,
}

/// The message of a Native wallet's `exact` payment: `units` of the wallet's mint to the
/// associated token account of `pay_to`, which fails unless `pay_to` owns that account when it
/// runs ([`crate::native::Wallet::purchase`]), as `settlement` states it. The fee payer is a key that
/// can sign, none of the wallet's own keys and no account of the payment; the budget is one
/// that a proof can present. [`payment`] builds this message for a challenge; a server that
/// holds only the request of such a payment builds the same bytes from it.
pub fn transfer(
    wallet: &Wallet,
    pay_to: &Address,
    units: u64,
    decimals: u8,
    settlement: &Facilitated<'_>,
    blockhash: Hash,
) -> Result<Prepared> {
    transfer_with_guard(wallet, pay_to, units, decimals, settlement, blockhash, None)
}

pub(crate) fn transfer_with_guard(
    wallet: &Wallet,
    pay_to: &Address,
    units: u64,
    decimals: u8,
    settlement: &Facilitated<'_>,
    blockhash: Hash,
    guard: Option<crate::packets::PurchaseGuard>,
) -> Result<Prepared> {
    let fee_payer = settlement.fee_payer;
    if signer_identity(&fee_payer.to_bytes()).is_err() || is_reserved(&fee_payer) {
        return Err(Error::usage(
            "The payment names no facilitator that can sign and pay its fee.",
        ));
    }
    if [wallet.owner, wallet.agent, wallet.server].contains(&fee_payer) {
        return Err(Error::usage(
            "The payment challenge names one of the wallet's keys as the facilitator.",
        ));
    }
    // A payment that a proof could not present is never signed.
    let budget = settlement.budget;
    if budget.units < MIN_COMPUTE_UNITS {
        return Err(Error::usage(format!(
            "The payment's compute-unit limit is below {MIN_COMPUTE_UNITS}."
        )));
    }
    let fee = crate::native::fee(MAX_SIGNATURES as u8, budget);
    if fee > MAX_FEE {
        return Err(Error::usage(format!(
            "The payment's network fee of {fee} lamports is above the bound of {MAX_FEE}."
        )));
    }
    let prepared = if let Some(guard) = guard {
        wallet.guarded_purchase(
            pay_to,
            units,
            decimals,
            budget,
            settlement.memo,
            &fee_payer,
            blockhash,
            guard.expires_at,
        )?
    } else {
        wallet.purchase(
            pay_to,
            units,
            decimals,
            budget,
            Some(settlement.memo),
            &fee_payer,
            blockhash,
        )?
    };
    // The fee payer signs first and appears in no instruction: not as the mint, a program or
    // an account of the transfer.
    let message = prepared.message();
    if message
        .instructions
        .iter()
        .any(|ix| ix.program_id_index == 0 || ix.accounts.contains(&0))
    {
        return Err(Error::usage(
            "The payment challenge names an account of the payment as the facilitator.",
        ));
    }
    Ok(prepared)
}

/// Whether `memo` has the form of a purchase memo ([`purchase_memo`]): the prefix and two
/// digests of 32 lowercase hex digits.
pub fn is_purchase_memo(memo: &str) -> bool {
    let digest = |part: &str| {
        part.len() == 32
            && part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    memo.strip_prefix(MEMO_PREFIX)
        .and_then(|rest| rest.split_once(':'))
        .is_some_and(|(challenge, request)| digest(challenge) && digest(request))
}

/// What the request of an `exact` payment of `challenge` names beside its transfer, for the
/// operation of `request_id`: the facilitator's key, the purchase memo and the seller's
/// settlement time in seconds. An offer that the seller no longer accepts gives none.
pub fn facilitated(challenge: &Challenge, request_id: &str) -> Result<(Address, String, u64)> {
    facilitated_at(challenge, request_id, unix_now()?)
}

/// [`facilitated`] at the caller's Unix time `now`.
pub fn facilitated_at(
    challenge: &Challenge,
    request_id: &str,
    now: u64,
) -> Result<(Address, String, u64)> {
    let t = terms(challenge)?;
    live(challenge, now)?;
    Ok((
        t.fee_payer,
        purchase_memo(challenge, request_id)?,
        t.settle_within,
    ))
}

/// The most challenges that the hook keeps whole.
const MAX_REMEMBERED: usize = 64;
const EXACT_CONTEXT_PREFIX: &str = "exact:";
const SETTLED_CONTEXT_PREFIX: &str = "settled:";

/// The server deduplicates purchases by the seller's own challenge id, when present.
pub(crate) fn server_context(
    challenge: &Challenge,
) -> Result<allowit_core::vendor::paid_service::PaidService> {
    let mut server = challenge.context();
    server.challenge_id = named_id(&challenge.terms["accepted"]["extra"])?;
    Ok(server)
}

struct Remembered {
    context: allowit_core::vendor::paid_service::PaidService,
    challenge: Challenge,
}

static MEMORY: std::sync::Mutex<Vec<Remembered>> = std::sync::Mutex::new(Vec::new());

fn remember(challenge: &Challenge) {
    let mut memory = MEMORY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    keep(&mut memory, challenge);
}

fn keep(memory: &mut Vec<Remembered>, challenge: &Challenge) {
    let context = challenge.context();
    if let Some(index) = memory.iter().position(|known| known.context == context) {
        memory.remove(index);
    }
    if memory.len() == MAX_REMEMBERED {
        memory.remove(0);
    }
    memory.push(Remembered {
        context,
        challenge: challenge.clone(),
    });
}

/// The challenge that the hook read in this process whose operation context is `context`, and
/// that the seller still accepts. An operation gets only that context, and its payment needs
/// what the context does not name: the facilitator and the terms of an `exact` offer, the end
/// of every offer (see the module documentation). `Ok(None)` in a process that did not read the
/// challenge, or whose memory of it gave way to 64 later ones: the payment of such a context
/// needs the request that the journal retains for it.
///
/// Each offer's context binds its terms, including its deadline. The journal binds a request
/// to its original offer across cache eviction.
pub fn remembered(
    context: &allowit_core::vendor::paid_service::PaidService,
) -> Result<Option<Challenge>> {
    remembered_at(context, unix_now()?)
}

/// [`remembered`] at the Unix time `now`.
pub fn remembered_at(
    context: &allowit_core::vendor::paid_service::PaidService,
    now: u64,
) -> Result<Option<Challenge>> {
    let memory = MEMORY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(seen) = memory.iter().find(|seen| seen.context == *context) else {
        return Ok(None);
    };
    live(&seen.challenge, now)?;
    Ok(Some(seen.challenge.clone()))
}

/// A signed `exact` payment, parsed and checked against its requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentCheck {
    /// The identity of the payment: the SHA-256 of its message.
    pub id: [u8; 32],
    /// The fee payer: the facilitator that signs last.
    pub fee_payer: Address,
    /// The token account that pays and the associated token account that receives.
    pub source: Address,
    pub destination: Address,
    pub units: u64,
    /// The required signatures, the fee payer's included.
    pub signatures: usize,
    pub compute_units: u32,
    pub micro_lamports_per_unit: u64,
    /// The network fee that the fee payer pays, in lamports.
    pub fee: u64,
    pub memo: Option<String>,
    /// The signed blockhash: [`check_expiry`] bounds its validity.
    pub blockhash: Hash,
}

fn invalid(what: &str) -> Error {
    Error::usage(format!("The payment transaction is invalid: {what}."))
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| invalid("truncated"))?;
        let out = &self.bytes[self.at..end];
        self.at = end;
        Ok(out)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    /// A canonical compact-u16 length.
    fn short(&mut self) -> Result<usize> {
        let mut value = 0usize;
        for i in 0..3 {
            let byte = self.byte()?;
            value |= usize::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                if (i > 0 && byte == 0) || value > 0xffff {
                    return Err(invalid("a length is not canonical"));
                }
                return Ok(value);
            }
        }
        Err(invalid("a length is too long"))
    }
}

struct Instruction<'a> {
    program: Address,
    accounts: Vec<usize>,
    data: &'a [u8],
}

struct Wire<'a> {
    signatures: Vec<[u8; 64]>,
    message: &'a [u8],
    required: usize,
    readonly_signed: usize,
    readonly_unsigned: usize,
    keys: Vec<Address>,
    blockhash: Hash,
    instructions: Vec<Instruction<'a>>,
}

impl Wire<'_> {
    /// Whether the message lets its instructions write account `i`.
    fn writable(&self, i: usize) -> bool {
        if i < self.required {
            i < self.required - self.readonly_signed
        } else {
            i < self.keys.len() - self.readonly_unsigned
        }
    }
}

/// The program and data of the last instruction of a legacy `message` that one key signs.
pub(crate) fn last_instruction(message: &[u8]) -> Result<(Address, Vec<u8>)> {
    let mut wire = Vec::with_capacity(65 + message.len());
    wire.push(1);
    wire.extend_from_slice(&[0; 64]);
    wire.extend_from_slice(message);
    let tx = parse(&wire)?;
    let last = tx
        .instructions
        .last()
        .ok_or_else(|| invalid("it holds no instruction"))?;
    Ok((last.program, last.data.to_vec()))
}

/// The wire format of a legacy transaction, parsed by hand and with bounds, so that no
/// deserializer decides what is checked.
fn parse(wire: &[u8]) -> Result<Wire<'_>> {
    if wire.len() > MAX_TRANSACTION_BYTES {
        return Err(invalid("it is larger than a transaction"));
    }
    let mut r = Reader { bytes: wire, at: 0 };
    let count = r.short()?;
    if count == 0 || count > MAX_SIGNATURES {
        return Err(invalid(
            "its signature count is not that of an exact payment",
        ));
    }
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push(r.take(64)?.try_into().expect("64 bytes"));
    }
    let message_start = r.at;
    let header = r.take(3)?;
    if header[0] & 0x80 != 0 {
        return Err(invalid("it is not a legacy message"));
    }
    let required = usize::from(header[0]);
    let keys_len = r.short()?;
    let mut keys = Vec::with_capacity(keys_len.min(64));
    for _ in 0..keys_len {
        keys.push(Address::new_from_array(
            r.take(32)?.try_into().expect("32 bytes"),
        ));
    }
    let blockhash = Hash::new_from_array(r.take(32)?.try_into().expect("32 bytes"));
    let ix_count = r.short()?;
    let mut instructions = Vec::with_capacity(ix_count.min(8));
    for _ in 0..ix_count {
        let program = usize::from(r.byte()?);
        let accounts_len = r.short()?;
        let accounts: Vec<usize> = r
            .take(accounts_len)?
            .iter()
            .map(|i| usize::from(*i))
            .collect();
        let data_len = r.short()?;
        let data = r.take(data_len)?;
        if program >= keys.len() || accounts.iter().any(|i| *i >= keys.len()) {
            return Err(invalid(
                "an instruction names an account that the message lacks",
            ));
        }
        instructions.push(Instruction {
            program: keys[program],
            accounts,
            data,
        });
    }
    if r.at != wire.len() {
        return Err(invalid("bytes follow the message"));
    }
    let (readonly_signed, readonly_unsigned) = (usize::from(header[1]), usize::from(header[2]));
    if count != required
        || required > keys.len()
        || readonly_signed >= required
        || required + readonly_unsigned > keys.len()
    {
        return Err(invalid(
            "its header does not match its signatures and accounts",
        ));
    }
    let mut sorted = keys.clone();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != keys.len() {
        return Err(invalid("an account appears twice"));
    }
    Ok(Wire {
        signatures,
        message: &wire[message_start..],
        required,
        readonly_signed,
        readonly_unsigned,
        keys,
        blockhash,
        instructions,
    })
}

fn read_u64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("8 bytes"))
}

/// Check `wire`, a client's signed payment with the fee payer's place empty, against `accepted`,
/// the requirement that the seller accepted: a legacy message of the compute-unit limit, the
/// compute-unit price, one `TransferChecked` of exactly the required amount of the required mint
/// to the recipient's associated token account, an optional check that the recipient owns that
/// account ([`crate::native::owner_guard`]), an optional Clock assertion of the requirement's
/// deadline, and an optional UTF-8 memo; the fee payer is the
/// one that the requirement names and appears in no instruction; every other required signature
/// is present and valid; the network fee is at most `max_fee` lamports.
pub fn check_payment(wire: &[u8], accepted: &Value, max_fee: u64) -> Result<PaymentCheck> {
    check_payment_wire(wire, accepted, max_fee, false)
}

fn check_payment_wire(
    wire: &[u8],
    accepted: &Value,
    max_fee: u64,
    require_purchase_guards: bool,
) -> Result<PaymentCheck> {
    if accepted["scheme"] != SCHEME || accepted["network"] != DEVNET {
        return Err(unsupported(
            "The payment is not an exact payment on Solana Devnet.",
        ));
    }
    let named_fee_payer = fee_payer(accepted)
        .ok_or_else(|| Error::usage("The requirement names no fee payer that can sign."))?;
    let asset = accepted["asset"].as_str().unwrap_or_default();
    let display = token(DEVNET, asset).ok_or_else(|| {
        unsupported("The requirement names an asset that this network does not list.")
    })?;
    let mint = parse_address(asset)
        .ok_or_else(|| Error::usage("The requirement names an invalid mint."))?;
    let pay_to = accepted["payTo"]
        .as_str()
        .and_then(parse_address)
        .ok_or_else(|| Error::usage("The requirement names an invalid recipient."))?;
    let units = token_units(&accepted["amount"])
        .ok_or_else(|| Error::usage("The requirement names an invalid amount."))?;

    let tx = parse(wire)?;
    if tx.keys[0] != named_fee_payer {
        return Err(Error::usage(
            "The payment's fee payer is not the facilitator that the requirement names.",
        ));
    }
    if tx
        .instructions
        .iter()
        .any(|ix| ix.accounts.contains(&0) || ix.program == named_fee_payer)
    {
        return Err(Error::usage(
            "The payment uses the fee payer's key in an instruction.",
        ));
    }
    let [limit, price, transfer, rest @ ..] = tx.instructions.as_slice() else {
        return Err(invalid(
            "it does not hold the instructions of an exact payment",
        ));
    };
    if limit.program != COMPUTE_BUDGET_PROGRAM
        || !limit.accounts.is_empty()
        || limit.data.len() != 5
        || limit.data[0] != 2
    {
        return Err(invalid(
            "its first instruction is not the compute-unit limit",
        ));
    }
    if price.program != COMPUTE_BUDGET_PROGRAM
        || !price.accounts.is_empty()
        || price.data.len() != 9
        || price.data[0] != 3
    {
        return Err(invalid(
            "its second instruction is not the compute-unit price",
        ));
    }
    if transfer.program != TOKEN_PROGRAM
        || transfer.data.len() != 10
        || transfer.data[0] != 12
        || transfer.accounts.len() < 4
    {
        return Err(invalid(
            "its third instruction is not a token TransferChecked",
        ));
    }
    // After the transfer, the check that the recipient owns the credited account, then the
    // memo; each is optional.
    let (legacy_guard, rest) = match rest {
        [guard, rest @ ..] if guard.program == ASSOCIATED_TOKEN_PROGRAM => (Some(guard), rest),
        _ => (None, rest),
    };
    let (owner_guard, rest) = match rest {
        [guard, rest @ ..] if guard.program == crate::native::LIGHTHOUSE_PROGRAM => {
            (Some(guard), rest)
        }
        _ => (None, rest),
    };
    let (expiry_guard, rest) = match rest {
        [guard, rest @ ..] if guard.program == crate::native::LIGHTHOUSE_PROGRAM => {
            (Some(guard), rest)
        }
        _ => (None, rest),
    };
    let memo = match rest {
        [] => None,
        [memo]
            if memo.program == MEMO_PROGRAM
                && memo.accounts.is_empty()
                && memo.data.len() <= MAX_MEMO_BYTES =>
        {
            Some(
                std::str::from_utf8(memo.data)
                    .map_err(|_| invalid("its memo is not UTF-8"))?
                    .to_owned(),
            )
        }
        _ => return Err(invalid("it holds more than a payment and a memo")),
    };
    let account = |i: usize| tx.keys[transfer.accounts[i]];
    if account(1) != mint || transfer.data[9] != display.decimals {
        return Err(Error::usage(
            "The payment moves another mint than the requirement.",
        ));
    }
    if account(2) != associated_token_account(&pay_to, &mint) {
        return Err(Error::usage(
            "The payment pays another account than the recipient's associated token account.",
        ));
    }
    if account(0) == account(2) {
        return Err(Error::usage(
            "The payment pays the recipient's account from itself.",
        ));
    }
    // The check of the recipient's account is the Associated Token Account program's
    // `CreateIdempotent` of exactly that account for the recipient and the mint, funded by a
    // signer of the payment other than the fee payer, which no writable account lets it pay:
    // it creates nothing, and fails unless the recipient owns the account.
    if let Some(guard) = legacy_guard {
        let named = |i: usize| guard.accounts.get(i).map(|a| tx.keys[*a]);
        let funder = guard.accounts.first().copied().unwrap_or(0);
        if guard.data != [crate::native::OWNER_GUARD_TAG]
            || guard.accounts.len() != 6
            || guard.accounts[1] != transfer.accounts[2]
            || named(2) != Some(pay_to)
            || named(3) != Some(mint)
            || named(4) != Some(crate::native::SYSTEM_PROGRAM)
            || named(5) != Some(TOKEN_PROGRAM)
            || !(1..tx.required).contains(&funder)
        {
            return Err(invalid(
                "its fourth instruction is not the check of the recipient's account",
            ));
        }
    }
    if let Some(guard) = owner_guard {
        let expected = crate::native::token_owner_guard(&account(2), &pay_to);
        if legacy_guard.is_some()
            || guard.accounts != [transfer.accounts[2]]
            || guard.data != expected.data
        {
            return Err(invalid("its owner assertion differs from the recipient"));
        }
    }
    let deadline = named_expiry(&accepted["extra"])?;
    if require_purchase_guards && deadline.is_some() && expiry_guard.is_none() {
        return Err(invalid("it omits the requirement's deadline assertion"));
    }
    if require_purchase_guards && legacy_guard.is_none() && owner_guard.is_none() {
        return Err(invalid(
            "it omits the check of the recipient's account owner",
        ));
    }
    if let Some(guard) = expiry_guard {
        let expected = crate::native::seller_expiry_guard(
            deadline.ok_or_else(|| invalid("its deadline is not in the requirement"))?,
        )?;
        if guard.accounts.len() != 1
            || tx.keys[guard.accounts[0]] != crate::native::CLOCK_SYSVAR
            || guard.data != expected.data
        {
            return Err(invalid(
                "its deadline assertion differs from the requirement",
            ));
        }
    }
    // The transfer's accounts are distinct, and none is a program of the transaction: the source
    // is not the mint, and a multisig signer is listed once.
    let mut distinct = transfer.accounts.clone();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() != transfer.accounts.len()
        || transfer
            .accounts
            .iter()
            .any(|a| tx.instructions.iter().any(|ix| ix.program == tx.keys[*a]))
    {
        return Err(invalid(
            "the transfer names an account twice or names a program",
        ));
    }
    if !tx.writable(transfer.accounts[0]) || !tx.writable(transfer.accounts[2]) {
        return Err(invalid("the transfer's accounts are not writable"));
    }
    // The runtime never write-locks a reserved account, such as a builtin program or a sysvar,
    // whatever the header says.
    if is_reserved(&account(0)) || is_reserved(&account(2)) {
        return Err(invalid(
            "the transfer names an account that the runtime reserves",
        ));
    }
    // The fee payer, the source and the destination are the only writable accounts: the
    // transaction locks nothing else, such as the mint, for writing.
    if (0..tx.keys.len()).filter(|i| tx.writable(*i)).count() != 3 {
        return Err(invalid(
            "it writes other accounts than the fee payer, the source and the destination",
        ));
    }
    // Every other account is a program or an account of an instruction: the message names no
    // signer that the facilitator would pay for and no account that it locks for nothing.
    let used = |i: usize| {
        tx.instructions
            .iter()
            .any(|ix| ix.program == tx.keys[i] || ix.accounts.contains(&i))
    };
    if !(1..tx.keys.len()).all(used) {
        return Err(invalid("it names an account that no instruction uses"));
    }
    if read_u64(&transfer.data[1..9]) != units {
        return Err(Error::usage(
            "The payment moves another amount than the requirement.",
        ));
    }
    // A multisig lists at most its maximum of signers.
    let signers = &transfer.accounts[4..];
    if signers.len() > MAX_MULTISIG_SIGNERS {
        return Err(invalid(
            "the transfer lists more signers than a multisig has",
        ));
    }
    // The signers are exactly the fee payer and the transfer's authority, or the fee payer and
    // the multisig's listed signers: no signature authorizes nothing, which the facilitator
    // would pay for.
    let mut expected: Vec<usize> = if signers.is_empty() {
        vec![transfer.accounts[3]]
    } else {
        signers.to_vec()
    };
    expected.push(0);
    expected.sort_unstable();
    if expected != (0..tx.required).collect::<Vec<_>>() {
        return Err(invalid(
            "its signers are not exactly the fee payer and the transfer's authority",
        ));
    }
    let compute_units = u32::from_le_bytes(limit.data[1..5].try_into().expect("4 bytes"));
    let micro_lamports_per_unit = read_u64(&price.data[1..9]);
    if compute_units < MIN_COMPUTE_UNITS {
        return Err(invalid("its compute-unit limit cannot run the transfer"));
    }
    let fee = crate::native::fee(
        u8::try_from(tx.required).expect("at most three signatures"),
        Budget {
            units: compute_units,
            micro_lamports_per_unit,
        },
    );
    if fee > max_fee {
        return Err(Error::usage(format!(
            "The payment's network fee of {fee} lamports is above the bound of {max_fee}."
        )));
    }
    if tx.signatures[0] != [0u8; 64] {
        return Err(invalid("the fee payer's place is already signed"));
    }
    for i in 1..tx.required {
        let key = tx.keys[i].to_bytes();
        signer_identity(&key)?;
        let point =
            VerifyingKey::from_bytes(&key).map_err(|_| invalid("a signer is no Ed25519 key"))?;
        point
            .verify_strict(tx.message, &EdSignature::from_bytes(&tx.signatures[i]))
            .map_err(|_| invalid("a signature does not verify"))?;
    }
    Ok(PaymentCheck {
        id: Sha256::digest(tx.message).into(),
        fee_payer: named_fee_payer,
        source: account(0),
        destination: account(2),
        units,
        signatures: tx.required,
        compute_units,
        micro_lamports_per_unit,
        fee,
        memo,
        blockhash: tx.blockhash,
    })
}

/// The proof of `challenge`: the signed payment that the operation recorded, for the seller's
/// facilitator to sign as fee payer and submit. The recorded transaction is checked to pay this
/// challenge within [`MAX_FEE`], with the purchase memo of the receipt's request ID, valid client
/// signatures and a blockhash whose recorded block heights expire within the seller's settlement
/// time.
pub fn proof(challenge: &Challenge, receipt: &Value) -> Result<Proof> {
    if challenge.settled_by == SettledBy::Payer {
        return settled_proof(challenge, receipt);
    }
    let t = terms(challenge)?;
    if !matches!(receipt["status"].as_str(), Some("submitted" | "confirmed")) {
        return Err(Error::uncertain(
            "The payment is not signed. Read its status with the same request ID.",
        ));
    }
    recorded(challenge, receipt)?;
    let request_id = receipt["requestId"]
        .as_str()
        .filter(|id| request_id_valid(id))
        .ok_or_else(|| Error::config("The payment receipt names no valid request ID."))?;
    let transaction = receipt[AUTHORIZATION_KEY]["transaction"]
        .as_str()
        .unwrap_or_default();
    let bytes = (transaction.len() <= 2048)
        .then(|| STANDARD.decode(transaction).ok())
        .flatten()
        .ok_or_else(|| Error::config("The payment receipt holds no signed payment."))?;
    let checked =
        check_payment_wire(&bytes, &challenge.terms["accepted"], MAX_FEE, true).map_err(|e| {
            Error::config(format!(
                "The payment receipt holds no signed payment of this challenge: {}",
                e.message
            ))
        })?;
    if checked.memo != Some(purchase_memo(challenge, request_id)?) {
        return Err(Error::config(
            "The payment receipt holds a payment of another purchase.",
        ));
    }
    // The operation recorded the block heights that the ledger reported for the signed blockhash.
    let record = &receipt[AUTHORIZATION_KEY];
    let height = |key: &str| {
        record[key].as_u64().ok_or_else(|| {
            Error::config("The payment receipt holds no block heights of the payment's blockhash.")
        })
    };
    let recent = Recent {
        blockhash: checked.blockhash,
        last_valid_block_height: height("lastValidBlockHeight")?,
        block_height: height("blockHeight")?,
    };
    check_expiry(t.settle_within, &recent).map_err(|e| {
        Error::config(format!(
            "The recorded payment does not expire within the seller's settlement time: {}",
            e.message
        ))
    })?;
    let mut document = json!({
        "x402Version": 2,
        "accepted": challenge.terms["accepted"],
        "payload": {"transaction": transaction},
    });
    if challenge.terms["resource"].is_object() {
        document["resource"] = challenge.terms["resource"].clone();
    }
    let encoded = serde_json::to_vec(&document)
        .map_err(|_| Error::config("The payment proof cannot be encoded."))?;
    Ok(Proof {
        header: PROOF_HEADER.to_owned(),
        value: STANDARD.encode(encoded),
    })
}

/// Refuse a receipt of another network or of another purchase than `challenge`: the server
/// records what the operation paid for, and the record must be this challenge.
fn recorded(challenge: &Challenge, receipt: &Value) -> Result<()> {
    if receipt["network"] != challenge.network.as_str() {
        return Err(Error::config(
            "The payment receipt is of another network than the challenge.",
        ));
    }
    let expected = serde_json::to_value(challenge.context())
        .map_err(|_| Error::config("The payment challenge cannot be encoded."))?;
    if receipt["paidService"].is_null() {
        return Err(Error::config(
            "The payment receipt does not record what the payment bought.",
        ));
    }
    if receipt["paidService"] != expected {
        return Err(Error::config(
            "The payment receipt records another purchase.",
        ));
    }
    Ok(())
}

/// The proof of a challenge that takes a settled transfer: the signature of the transaction
/// that the operation settled, with the seller's challenge id. The receipt must be confirmed,
/// of this challenge, and state a settlement of exactly the challenge's amount: the client
/// verified that settlement against the ledger's receipt before it stated it.
fn settled_proof(challenge: &Challenge, receipt: &Value) -> Result<Proof> {
    reread(challenge)?;
    if challenge.terms["x402Version"] != 1 {
        return Err(Error::usage(
            "The payment challenge takes no proof of a settled transfer.",
        ));
    }
    if receipt["status"] != "confirmed" {
        return Err(Error::uncertain(
            "The payment is not settled. Read its status with the same request ID.",
        ));
    }
    recorded(challenge, receipt)?;
    let signature = receipt["signature"]
        .as_str()
        .filter(|text| {
            text.len() <= 88
                && bs58::decode(text)
                    .into_vec()
                    .is_ok_and(|bytes| bytes.len() == 64)
        })
        .ok_or_else(|| Error::config("The payment receipt names no settled transaction."))?;
    if receipt["settlement"]["amount"]["units"] != challenge.amount.units.as_str() {
        return Err(Error::config(
            "The payment receipt states another settled amount than the challenge asks.",
        ));
    }
    let mut payload = json!({"transaction": signature, "settled": true});
    if let Some(id) = named_id(&challenge.terms["accepted"]["extra"])? {
        payload["challengeId"] = json!(id);
    }
    let document = json!({
        "x402Version": 1,
        "scheme": SCHEME,
        "network": challenge.network,
        "payload": payload,
    });
    let encoded = serde_json::to_vec(&document)
        .map_err(|_| Error::config("The payment proof cannot be encoded."))?;
    Ok(Proof {
        header: SETTLED_PROOF_HEADER.to_owned(),
        value: STANDARD.encode(encoded),
    })
}

/// The rail's paid-service hook.
pub struct PaidService;

impl PaidServiceProvider for PaidService {
    /// The challenge of the reply. The hook keeps it for the operation that pays it
    /// ([`remembered`]).
    fn challenge(
        &self,
        network: &str,
        resource: &str,
        reply: &SellerReply<'_>,
    ) -> Result<Challenge> {
        challenge(network, resource, reply)
    }
    fn proof(&self, challenge: &Challenge, receipt: &Value) -> Result<Proof> {
        proof(challenge, receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{KeySigner, networks::USDC_DEVNET};
    use allowit_core::vendor::{KeyProvider, runtime::Signer};

    const RESOURCE: &str = "https://seller.example/report?id=7";
    /// The tests that read the process's memory of challenges, one at a time: one of them
    /// fills it until the others' challenges give way.
    static MEMORY_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn signer(seed: u8) -> KeySigner {
        KeySigner(crate::KEYS.derive(&[seed; 32]).unwrap())
    }
    fn key(seed: u8) -> String {
        signer(seed).identity().to_owned()
    }
    fn accepted() -> Value {
        json!({
            "scheme": "exact",
            "network": DEVNET,
            "amount": "2500000",
            "asset": USDC_DEVNET,
            "payTo": key(20),
            "maxTimeoutSeconds": 75,
            "extra": {"feePayer": key(21)},
        })
    }
    fn reply_of(document: &Value) -> (Vec<(String, String)>, Vec<u8>) {
        let header = STANDARD.encode(serde_json::to_vec(document).unwrap());
        (
            vec![("payment-required".to_owned(), header)],
            b"{}".to_vec(),
        )
    }
    fn parse_challenge(document: &Value) -> Result<Challenge> {
        let (headers, body) = reply_of(document);
        select_challenge(
            DEVNET,
            RESOURCE,
            &SellerReply {
                status: 402,
                headers: &headers,
                body: &body,
            },
            unix_now()?,
        )
    }
    fn document(accepts: Vec<Value>) -> Value {
        json!({"x402Version": 2, "resource": {"url": RESOURCE}, "accepts": accepts})
    }
    fn wallet() -> Wallet {
        let a = |s: u8| key(s).parse().unwrap();
        Wallet {
            owner: a(1),
            mint: USDC_DEVNET.parse().unwrap(),
            agent: a(2),
            server: a(3),
        }
    }
    const REQUEST: &str = "pay-0001";
    type Restore = fn(&mut Challenge);
    /// A blockhash with 120 blocks to go.
    fn recent() -> Recent {
        Recent {
            blockhash: Hash::default(),
            last_valid_block_height: 1_120,
            block_height: 1_000,
        }
    }
    /// The client's signed payment of `c` for `request`, as the operation records it.
    fn signed_for(c: &Challenge, request: &str) -> Vec<u8> {
        let p = payment(&wallet(), c, request, Budget::PAYMENT, recent())
            .unwrap()
            .prepared;
        p.wire(&[p.sign(&signer(2)).unwrap(), p.sign(&signer(3)).unwrap()])
            .unwrap()
    }
    fn signed(c: &Challenge) -> Vec<u8> {
        signed_for(c, REQUEST)
    }
    fn receipt(c: &Challenge, wire: &[u8]) -> Value {
        json!({
            "requestId": REQUEST,
            "status": "submitted",
            "network": DEVNET,
            "paidService": serde_json::to_value(c.context()).unwrap(),
            AUTHORIZATION_KEY: {
                "transaction": STANDARD.encode(wire),
                "lastValidBlockHeight": 1_120,
                "blockHeight": 1_000,
            },
        })
    }

    #[test]
    fn a_devnet_exact_requirement_becomes_a_seller_settled_challenge() {
        let c = parse_challenge(&document(vec![accepted()])).unwrap();
        assert_eq!(
            (c.network.as_str(), c.scheme.as_str(), c.asset.as_str()),
            (DEVNET, "exact", USDC_DEVNET)
        );
        assert_eq!(c.amount.units, "2500000");
        assert_eq!(c.amount.asset.decimals, 6);
        assert_eq!(c.settled_by, SettledBy::Seller);
        assert_eq!(c.settle_within, Some(75));
        assert_eq!(c.terms["accepted"], accepted());
        // A null challenge id is absent: the seller's nonce names the challenge.
        let mut a = accepted();
        a["extra"]["challengeId"] = json!(null);
        a["extra"]["nonce"] = json!("n-7");
        let with_nonce = parse_challenge(&document(vec![a])).unwrap();
        assert_eq!(with_nonce.terms["accepted"]["extra"]["nonce"], "n-7");
        assert_ne!(with_nonce.context(), c.context());
        let mut a = accepted();
        a["maxTimeoutSeconds"] = json!(null);
        assert_eq!(settle_within(&a).unwrap(), DEFAULT_SETTLE_WITHIN);
        assert!(parse_challenge(&document(vec![a])).is_err());
    }

    #[test]
    fn exact_selection_skips_a_requirement_below_seventy_five_seconds() {
        let mut short = accepted();
        short["maxTimeoutSeconds"] = json!(74);
        let mut payable = accepted();
        payable["maxTimeoutSeconds"] = json!(75);
        let offer = parse_challenge(&document(vec![short, payable.clone()])).unwrap();
        assert_eq!(offer.terms["accepted"], payable);
    }

    #[test]
    fn a_dated_exact_offer_requires_a_clock_assertion() {
        let mut dated = accepted();
        dated["maxTimeoutSeconds"] = json!(75);
        dated["extra"]["expiresAt"] = json!(4_000_000_000u64);
        let c = parse_challenge(&document(vec![dated])).unwrap();
        let memo = purchase_memo(&c, REQUEST).unwrap();
        let t = terms(&c).unwrap();
        let p = transfer(
            &wallet(),
            &t.pay_to,
            t.units,
            t.decimals,
            &Facilitated {
                fee_payer: t.fee_payer,
                memo: &memo,
                budget: Budget::PAYMENT,
            },
            recent().blockhash,
        )
        .unwrap();
        let unguarded = p
            .wire(&[p.sign(&signer(2)).unwrap(), p.sign(&signer(3)).unwrap()])
            .unwrap();
        assert!(
            proof(&c, &receipt(&c, &unguarded))
                .unwrap_err()
                .message
                .contains("deadline")
        );
        assert!(proof(&c, &receipt(&c, &signed(&c))).is_ok());
    }

    #[test]
    fn exact_proof_requires_a_seller_ownership_check() {
        let challenge = parse_challenge(&document(vec![accepted()])).unwrap();
        let t = terms(&challenge).unwrap();
        let wallet = wallet();
        let destination = associated_token_account(&t.pay_to, &wallet.mint);
        let memo = purchase_memo(&challenge, REQUEST).unwrap();
        let payment = wallet
            .payment(
                &destination,
                t.units,
                t.decimals,
                Budget::PAYMENT,
                Some(&memo),
                &t.fee_payer,
                recent().blockhash,
            )
            .unwrap();
        let wire = payment
            .wire(&[
                payment.sign(&signer(2)).unwrap(),
                payment.sign(&signer(3)).unwrap(),
            ])
            .unwrap();
        assert!(check_payment(&wire, &challenge.terms["accepted"], MAX_FEE).is_ok());
        let refused = proof(&challenge, &receipt(&challenge, &wire)).unwrap_err();
        assert!(refused.message.contains("owner"), "{}", refused.message);
        let guarded = signed(&challenge);
        assert!(proof(&challenge, &receipt(&challenge, &guarded)).is_ok());
    }

    #[test]
    fn an_evicted_exact_offer_cannot_bind_a_replacement_facilitator() {
        let first = accepted();
        let mut second = first.clone();
        second["extra"]["feePayer"] = json!(key(22));
        let read = |offer| parse_challenge(&document(vec![offer])).unwrap();
        let original = read(first.clone());
        let mut memory = Vec::new();
        keep(&mut memory, &original);
        for n in 0..MAX_REMEMBERED {
            let mut other = first.clone();
            other["extra"]["challengeId"] = json!(format!("offer-{n}"));
            keep(&mut memory, &read(other));
        }
        let replacement = read(second);
        keep(&mut memory, &replacement);
        assert!(
            !memory.iter().any(|seen| seen.context == original.context()),
            "the lookup used before signing must refuse the evicted offer"
        );
        assert!(
            memory
                .iter()
                .any(|seen| seen.context == replacement.context())
        );
    }

    #[test]
    fn a_restored_exact_challenge_can_still_present_a_legacy_receipt() {
        let mut a = accepted();
        a["extra"]["challengeId"] = json!("order-9");
        let mut old = parse_challenge(&document(vec![a])).unwrap();
        old.id = Some("order-9".into());
        let wire = signed(&old);
        assert!(proof(&old, &receipt(&old, &wire)).is_ok());
    }

    #[test]
    fn a_challenge_survives_a_round_trip_through_cores_record() {
        let nested = |levels: usize| {
            let mut v = json!(1);
            for _ in 0..levels {
                v = json!([v]);
            }
            v
        };
        let with = |levels: usize| {
            let mut doc = document(vec![accepted()]);
            doc["resource"]["extra"] = nested(levels);
            parse_challenge(&doc)
        };
        // The terms and the resource are two levels above the nested arrays and their scalar.
        let c = with(MAX_TERMS_DEPTH - 3).unwrap();
        let record = serde_json::to_vec(&json!({"operation": {"challenge": c}})).unwrap();
        let read: Value = serde_json::from_slice(&record).unwrap();
        let back: Challenge =
            serde_json::from_value(read["operation"]["challenge"].clone()).unwrap();
        assert_eq!(back, c);
        assert!(with(MAX_TERMS_DEPTH - 2).is_err());
        assert!(with(125).is_err());
    }

    #[test]
    fn the_memo_hashes_terms_with_sorted_keys() {
        let value: Value =
            serde_json::from_str(r#"{"b":1,"a":{"d":[3,{"f":1,"e":"x"}],"c":null}}"#).unwrap();
        let mut out = Vec::new();
        canonical(&value, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"{"a":{"c":null,"d":[3,{"e":"x","f":1}]},"b":1}"#
        );
    }

    #[test]
    fn an_expired_offer_gives_way_to_a_live_one() {
        let at = |accepts: Vec<Value>, now: u64| {
            let (headers, body) = reply_of(&document(accepts));
            select_challenge(
                DEVNET,
                RESOURCE,
                &SellerReply {
                    status: 402,
                    headers: &headers,
                    body: &body,
                },
                now,
            )
        };
        let mut expired = accepted();
        expired["extra"]["expiresAt"] = json!(1_000);
        expired["payTo"] = json!(key(22));
        assert!(at(vec![expired.clone()], 1_000).is_err());
        assert_eq!(at(vec![expired.clone()], 999).unwrap().pay_to, key(22));
        assert_eq!(
            at(vec![expired.clone(), accepted()], 1_000).unwrap().pay_to,
            key(20)
        );
        // An offer read while live is not signed once it has expired.
        let c = at(vec![expired], 999).unwrap();
        let pay = |now| payment_at(&wallet(), &c, REQUEST, Budget::PAYMENT, recent(), now);
        assert!(pay(999).is_ok());
        assert!(pay(1_000).is_err());
    }

    #[test]
    fn exact_selection_skips_an_offer_with_an_unsupported_seller_memo() {
        // Two live offers of 20,000 units within 75 seconds: the first requires the seller's
        // memo, which the reference facilitator compares with the payment's one memo.
        let offer = |pay_to: u8| {
            let mut offer = accepted();
            offer["amount"] = json!("20000");
            offer["payTo"] = json!(key(pay_to));
            offer
        };
        let mut invoiced = offer(22);
        invoiced["extra"]["memo"] = json!("invoice-42");
        let selected = parse_challenge(&document(vec![invoiced.clone(), offer(23)])).unwrap();
        assert_eq!(selected.pay_to, key(23));
        assert!(selected.terms["accepted"]["extra"].get("memo").is_none());
        assert!(parse_challenge(&document(vec![invoiced])).is_err());
        // A memo that the reference facilitator reads as absent asks for nothing.
        for absent in [json!(null), json!(""), json!(false), json!(0)] {
            let mut offer = offer(22);
            offer["extra"]["memo"] = absent;
            assert_eq!(
                parse_challenge(&document(vec![offer])).unwrap().pay_to,
                key(22)
            );
        }
        for required in [json!(true), json!(1), json!({}), json!([])] {
            let mut offer = offer(22);
            offer["extra"]["memo"] = required;
            assert!(parse_challenge(&document(vec![offer])).is_err());
        }
    }

    #[test]
    fn the_facilitator_of_an_offer_is_read_at_the_callers_time() {
        let mut dated = accepted();
        dated["extra"]["expiresAt"] = json!(1_000);
        let (headers, body) = reply_of(&document(vec![dated]));
        let reply = SellerReply {
            status: 402,
            headers: &headers,
            body: &body,
        };
        let c = select_challenge(DEVNET, RESOURCE, &reply, 999).unwrap();
        // The host clock is long past the offer's deadline; the caller's time is not.
        assert!(facilitated(&c, REQUEST).is_err());
        let (fee_payer, memo, within) = facilitated_at(&c, REQUEST, 999).unwrap();
        assert_eq!(fee_payer.to_string(), key(21));
        assert_eq!(memo, purchase_memo(&c, REQUEST).unwrap());
        assert_eq!(within, MIN_SETTLE_WITHIN);
        assert!(facilitated_at(&c, REQUEST, 1_000).is_err());
    }

    #[test]
    fn the_reserved_accounts_are_agaves() {
        use agave_reserved_account_keys::ReservedAccountKeys;
        let mut ours: Vec<[u8; 32]> = RESERVED.iter().map(|k| k.to_bytes()).collect();
        let mut agave: Vec<[u8; 32]> = ReservedAccountKeys::all_keys_iter()
            .map(|k| k.to_bytes())
            .collect();
        ours.sort_unstable();
        agave.sort_unstable();
        assert_eq!(ours, agave);
        // A reserved fee payer gives way to the next offer.
        let mut reserved = accepted();
        reserved["extra"]["feePayer"] = json!("Feature111111111111111111111111111111111111");
        reserved["payTo"] = json!(key(22));
        assert!(parse_challenge(&document(vec![reserved.clone()])).is_err());
        let c = parse_challenge(&document(vec![reserved, accepted()])).unwrap();
        assert_eq!(c.pay_to, key(20));
    }

    #[test]
    fn seller_json_with_a_key_twice_is_refused() {
        let text = serde_json::to_string(&document(vec![accepted()])).unwrap();
        for twice in [
            text.replacen(
                r#""amount":"2500000""#,
                r#""amount":"1","amount":"2500000""#,
                1,
            ),
            text.replacen(r#""extra":{"#, r#""extra":{"a":1,"a":2,"#, 1),
        ] {
            assert_ne!(twice, text);
            let headers = vec![("PAYMENT-REQUIRED".to_owned(), STANDARD.encode(&twice))];
            let reply = SellerReply {
                status: 402,
                headers: &headers,
                body: b"",
            };
            assert!(challenge(DEVNET, RESOURCE, &reply).is_err(), "{twice}");
        }
    }

    #[test]
    fn seller_json_keeps_its_literal_types() {
        // serde_json reads these reserved keys as a raw value or a number, not as an object.
        for amount in [
            r#"{"$serde_json::private::RawValue": "\"2500000\""}"#,
            r#"{"\u0024serde_json::private::RawValue": "\"2500000\""}"#,
            r#"{"$serde_json::private::Number": "2500000"}"#,
        ] {
            let text = serde_json::to_string(&document(vec![accepted()]))
                .unwrap()
                .replace(r#""2500000""#, amount);
            let headers = vec![("PAYMENT-REQUIRED".to_owned(), STANDARD.encode(&text))];
            let reply = SellerReply {
                status: 402,
                headers: &headers,
                body: b"",
            };
            assert!(challenge(DEVNET, RESOURCE, &reply).is_err(), "{amount}");
        }
        // Short escapes decode as JSON decodes them: a carriage return is no letter r.
        assert!(free_of_reserved_keys(br#"{"$se\rde_json::private::x": 1}"#));
        assert!(!free_of_reserved_keys(
            br#"{"$serde_json::private::x\r": 1}"#
        ));
        // A string value may start with the prefix; a key may not, whatever the spacing.
        assert!(free_of_reserved_keys(
            br#"{"a": "$serde_json::private::RawValue"}"#
        ));
        assert!(!free_of_reserved_keys(
            br#"{"$serde_json::private::Number" : 1}"#
        ));
        let mut doc = document(vec![accepted()]);
        doc["resource"]["description"] = json!("$serde_json::private::RawValue");
        assert!(parse_challenge(&doc).is_ok());
    }

    #[test]
    fn an_offer_whose_fee_payer_is_an_account_of_the_payment_gives_way_to_the_next() {
        let mut mint_payer = accepted();
        mint_payer["extra"]["feePayer"] = json!(USDC_DEVNET);
        mint_payer["payTo"] = json!(key(22));
        if signer_identity(&parse_address(USDC_DEVNET).unwrap().to_bytes()).is_ok() {
            assert!(parse_challenge(&document(vec![mint_payer.clone()])).is_err());
        }
        let seller: Address = key(22).parse().unwrap();
        for fee_payer in [
            TOKEN_PROGRAM,
            MEMO_PROGRAM,
            associated_token_account(&seller, &USDC_DEVNET.parse().unwrap()),
        ] {
            let mut a = mint_payer.clone();
            a["extra"]["feePayer"] = json!(fee_payer.to_string());
            if signer_identity(&fee_payer.to_bytes()).is_ok() {
                assert!(parse_challenge(&document(vec![a])).is_err(), "{fee_payer}");
            }
        }
        let c = parse_challenge(&document(vec![mint_payer, accepted()])).unwrap();
        assert_eq!(c.pay_to, key(20));
    }

    #[test]
    fn other_networks_are_skipped_and_wrong_requirements_refused() {
        let mut other = accepted();
        other["network"] = json!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
        assert_eq!(
            parse_challenge(&document(vec![other.clone(), accepted()]))
                .unwrap()
                .pay_to,
            key(20)
        );
        assert!(parse_challenge(&document(vec![other])).is_err());
        let cases: Vec<(&str, Value)> = vec![
            ("scheme", json!("upto")),
            ("asset", json!(key(22))),
            ("amount", json!("0")),
            ("amount", json!("01")),
            ("amount", json!(2500000)),
            ("amount", json!("18446744073709551616")),
            ("payTo", json!("not base58 0OIl")),
            ("maxTimeoutSeconds", json!(0)),
            ("maxTimeoutSeconds", json!(MAX_SETTLE_WITHIN + 1)),
        ];
        for (field, value) in cases {
            let mut bad = accepted();
            bad[field] = value;
            assert!(parse_challenge(&document(vec![bad])).is_err(), "{field}");
        }
        for fee_payer in [
            json!(null),
            json!("11111111111111111111111111111111"),
            json!("x"),
        ] {
            let mut bad = accepted();
            bad["extra"]["feePayer"] = fee_payer.clone();
            assert!(
                parse_challenge(&document(vec![bad])).is_err(),
                "{fee_payer}"
            );
        }
        for resource in [
            json!({"url": "https://seller.example/other"}),
            json!({"url": 7}),
            json!("x"),
        ] {
            let mut doc = document(vec![accepted()]);
            doc["resource"] = resource.clone();
            assert!(parse_challenge(&doc).is_err(), "{resource}");
        }
        let mut doc = document(vec![accepted()]);
        doc["x402Version"] = json!(1);
        assert!(parse_challenge(&doc).is_err());
        let (headers, body) = reply_of(&document(vec![accepted()]));
        assert!(
            challenge(
                DEVNET,
                RESOURCE,
                &SellerReply {
                    status: 200,
                    headers: &headers,
                    body: &body
                }
            )
            .is_err()
        );
        assert!(
            challenge(
                DEVNET,
                RESOURCE,
                &SellerReply {
                    status: 402,
                    headers: &[],
                    body: &body
                }
            )
            .is_err()
        );
    }

    #[test]
    fn a_payment_never_names_a_wallet_key_as_facilitator_and_follows_its_terms() {
        let w = wallet();
        let pay = |c: &Challenge| payment(&w, c, REQUEST, Budget::PAYMENT, recent());
        // Neither a wallet key nor any other account or program of the payment is the facilitator.
        let accounts = [
            w.owner,
            w.agent,
            w.server,
            w.mint,
            w.token_account(),
            w.delegate(),
            TOKEN_PROGRAM,
            MEMO_PROGRAM,
            COMPUTE_BUDGET_PROGRAM,
        ];
        for own in &accounts {
            if signer_identity(&own.to_bytes()).is_err() {
                continue;
            }
            let mut a = accepted();
            a["extra"]["feePayer"] = json!(own.to_string());
            // The challenge refuses the accounts that it knows; the payment refuses the rest.
            let refused = parse_challenge(&document(vec![a])).map_or(true, |c| pay(&c).is_err());
            assert!(refused, "{own}");
        }
        let c = parse_challenge(&document(vec![accepted()])).unwrap();
        let restorations: [(&str, Restore); 9] = [
            ("amount", |c| c.amount.units = "1".into()),
            ("network", |c| {
                c.terms["accepted"]["network"] = json!("solana:other")
            }),
            ("resource", |c| {
                c.terms["resource"]["url"] = json!("https://seller.example/other")
            }),
            ("version", |c| c.terms["x402Version"] = json!(1)),
            ("size", |c| {
                c.terms["accepted"]["extra"]["pad"] = json!("x".repeat(MAX_TERMS_BYTES))
            }),
            ("settle_within", |c| c.settle_within = None),
            ("shorter terms", |c| {
                c.terms["accepted"]["maxTimeoutSeconds"] = json!(10)
            }),
            ("id", |c| c.id = Some("order-9".into())),
            ("display", |c| c.amount.asset.decimals = 2),
        ];
        for (what, restore) in restorations {
            let mut restored = c.clone();
            restore(&mut restored);
            assert!(pay(&restored).is_err(), "{what}");
        }
        for id in ["", "x", "pay 0001", &"x".repeat(101)] {
            assert!(
                payment(&w, &c, id, Budget::PAYMENT, recent()).is_err(),
                "{id:?}"
            );
        }
    }

    #[test]
    fn a_payment_expires_within_the_sellers_settlement_time() {
        let w = wallet();
        let c = parse_challenge(&document(vec![accepted()])).unwrap();
        let at = |remaining: u64, block_height: u64| Recent {
            blockhash: Hash::default(),
            last_valid_block_height: block_height + remaining,
            block_height,
        };
        // 75 seconds cover the 150 blocks of a fresh blockhash.
        let p = payment(&w, &c, REQUEST, Budget::PAYMENT, at(120, 1_000)).unwrap();
        assert_eq!(p.expires_height, 1_120);
        assert!(payment(&w, &c, REQUEST, Budget::PAYMENT, at(150, 1_000)).is_ok());
        // Older offers may have allowed less, since the proof checker also handles payments
        // authorized with an older blockhash.
        let mut a = accepted();
        a["maxTimeoutSeconds"] = json!(60);
        let short = requirement(RESOURCE, &document(vec![a.clone()]), &a)
            .unwrap()
            .unwrap();
        let refused = payment(&w, &short, REQUEST, Budget::PAYMENT, at(150, 1_000)).unwrap_err();
        assert!(
            refused.message.contains("older blockhash"),
            "{}",
            refused.message
        );
        // The last valid height is still valid; the next one is not.
        assert!(payment(&w, &c, REQUEST, Budget::PAYMENT, at(0, 1_000)).is_ok());
        let expired = Recent {
            blockhash: Hash::default(),
            last_valid_block_height: 999,
            block_height: 1_000,
        };
        assert!(payment(&w, &c, REQUEST, Budget::PAYMENT, expired).is_err());
        let mut a = accepted();
        a["maxTimeoutSeconds"] = json!(10);
        let short = requirement(RESOURCE, &document(vec![a.clone()]), &a)
            .unwrap()
            .unwrap();
        assert!(payment(&w, &short, REQUEST, Budget::PAYMENT, at(20, 1_000)).is_ok());
        assert!(payment(&w, &short, REQUEST, Budget::PAYMENT, at(21, 1_000)).is_err());
        // A budget whose fee a proof would refuse is never signed.
        let pricey = Budget {
            units: 200_000,
            micro_lamports_per_unit: 2_000_000,
        };
        assert!(payment(&w, &c, REQUEST, pricey, at(120, 1_000)).is_err());
        // Nor is a compute-unit limit that cannot run the transfer.
        let starved = Budget {
            units: MIN_COMPUTE_UNITS - 1,
            micro_lamports_per_unit: 1,
        };
        assert!(payment(&w, &c, REQUEST, starved, at(120, 1_000)).is_err());
    }

    #[test]
    fn distinct_purchases_sign_distinct_payments_and_a_retry_the_same() {
        let first = parse_challenge(&document(vec![accepted()])).unwrap();
        // The same terms without a seller id: two operations, two transactions.
        assert_ne!(
            signed_for(&first, "pay-0001"),
            signed_for(&first, "pay-0002")
        );
        assert_ne!(
            purchase_memo(&first, "pay-0001").unwrap(),
            purchase_memo(&first, "pay-0002").unwrap()
        );
        // A retry of one operation signs the same transaction.
        assert_eq!(signed(&first), signed(&first));
        let mut a = accepted();
        a["extra"]["challengeId"] = json!("order-2");
        let second = parse_challenge(&document(vec![a])).unwrap();
        assert_ne!(signed(&first), signed(&second));
        let longest = "x".repeat(100);
        assert!(purchase_memo(&first, &longest).unwrap().len() <= MAX_MEMO_BYTES);
    }

    #[test]
    fn a_signed_payment_is_checked_against_its_requirement() {
        let c = parse_challenge(&document(vec![accepted()])).unwrap();
        // Keep exercising the older ATA assertion accepted by the rail's facilitator.
        let payment = transfer(
            &wallet(),
            &key(20).parse().unwrap(),
            2_500_000,
            6,
            &Facilitated {
                fee_payer: key(21).parse().unwrap(),
                memo: &purchase_memo(&c, REQUEST).unwrap(),
                budget: Budget::PAYMENT,
            },
            recent().blockhash,
        )
        .unwrap();
        let wire = payment
            .wire(&[
                payment.sign(&signer(2)).unwrap(),
                payment.sign(&signer(3)).unwrap(),
            ])
            .unwrap();
        let checked = check_payment(&wire, &accepted(), MAX_FEE).unwrap();
        assert_eq!(
            (checked.units, checked.signatures, checked.fee),
            (2_500_000, 3, 15_001)
        );
        assert_eq!(checked.memo, Some(purchase_memo(&c, REQUEST).unwrap()));
        // The facilitator's fee bound counts the signatures and the priority fee.
        assert!(check_payment(&wire, &accepted(), 15_000).is_err());
        for (field, value) in [
            ("amount", json!("2500001")),
            ("payTo", json!(key(22))),
            ("asset", json!(key(22))),
            ("network", json!("solana:other")),
        ] {
            let mut bad = accepted();
            bad[field] = value;
            assert!(check_payment(&wire, &bad, MAX_FEE).is_err(), "{field}");
        }
        let mut other_fee_payer = accepted();
        other_fee_payer["extra"]["feePayer"] = json!(key(22));
        assert!(check_payment(&wire, &other_fee_payer, MAX_FEE).is_err());
        for at in [wire.len() - 1, wire.len() - 60, 200] {
            let mut bad = wire.clone();
            bad[at] ^= 1;
            assert!(check_payment(&bad, &accepted(), MAX_FEE).is_err(), "{at}");
        }
        let mut signed_place = wire.clone();
        signed_place[1] = 1;
        assert!(check_payment(&signed_place, &accepted(), MAX_FEE).is_err());
        let mut longer = wire.clone();
        longer.push(0);
        assert!(check_payment(&longer, &accepted(), MAX_FEE).is_err());
        assert!(check_payment(&wire[..wire.len() - 1], &accepted(), MAX_FEE).is_err());
        assert!(check_payment(&[], &accepted(), MAX_FEE).is_err());

        // A transfer from the recipient's account to itself credits nothing.
        let accounts = parse(&wire).unwrap().instructions[2].accounts.clone();
        let pattern: Vec<u8> = std::iter::once(accounts.len() as u8)
            .chain(accounts.iter().map(|i| *i as u8))
            .collect();
        let at = wire
            .windows(pattern.len())
            .position(|w| w == pattern.as_slice())
            .unwrap()
            + 1;
        let mut to_itself = wire.clone();
        to_itself[at] = to_itself[at + 2];
        let refused = check_payment(&to_itself, &accepted(), MAX_FEE).unwrap_err();
        assert!(refused.message.contains("itself"), "{}", refused.message);
        // A message that makes the transfer's accounts read-only moves nothing.
        let header = 1 + 64 * 3;
        let mut readonly = wire.clone();
        readonly[header + 2] += 2;
        let refused = check_payment(&readonly, &accepted(), MAX_FEE).unwrap_err();
        assert!(refused.message.contains("writable"), "{}", refused.message);
        // A message that makes another account writable, a signer or the mint, is refused.
        for (at_header, what) in [(1, "a client signer"), (2, "an unsigned account")] {
            let mut wider = wire.clone();
            wider[header + at_header] -= 1;
            let refused = check_payment(&wider, &accepted(), MAX_FEE).unwrap_err();
            assert!(
                refused.message.contains("writes other"),
                "{what}: {}",
                refused.message
            );
        }
        // A multisig signer listed twice is refused.
        let mut twice = wire.clone();
        twice[at + 5] = twice[at + 4];
        let refused = check_payment(&twice, &accepted(), MAX_FEE).unwrap_err();
        assert!(refused.message.contains("twice"), "{}", refused.message);
        // A key that no instruction uses is refused: an extra read-only account, or a signer that
        // the multisig does not list.
        let mut unused = wire.clone();
        let keys_at = header + 3;
        unused[keys_at] += 1;
        let end = keys_at + 1 + 32 * usize::from(wire[keys_at]);
        unused.splice(end..end, [9u8; 32]);
        unused[header + 2] += 1;
        let refused = check_payment(&unused, &accepted(), MAX_FEE).unwrap_err();
        assert!(
            refused.message.contains("no instruction"),
            "{}",
            refused.message
        );
        // The check of the recipient's account names the server as its funder: a server that
        // the multisig does not list signs for nothing else.
        let mut unlisted = wire.clone();
        unlisted[at - 1] -= 1;
        unlisted.remove(at + 5);
        let refused = check_payment(&unlisted, &accepted(), MAX_FEE).unwrap_err();
        assert!(
            refused.message.contains("signers are not exactly"),
            "{}",
            refused.message
        );
        // The check of the recipient's account follows the transfer. It is exactly the
        // idempotent creation of the credited account for the recipient and the mint, funded by
        // a client signer: another instruction there, another owner or an unsigned funder is
        // refused.
        let guard = parse(&wire).unwrap().instructions[3].accounts.clone();
        assert_eq!(
            parse(&wire).unwrap().instructions[3].program,
            ASSOCIATED_TOKEN_PROGRAM
        );
        let pattern: Vec<u8> = std::iter::once(6u8)
            .chain(guard.iter().map(|i| *i as u8))
            .chain([1u8, crate::native::OWNER_GUARD_TAG])
            .collect();
        let g = wire
            .windows(pattern.len())
            .position(|w| w == pattern.as_slice())
            .unwrap()
            + 1;
        for (offset, value, what) in [
            (7, 0u8, "Create in place of CreateIdempotent"),
            (2, guard[3] as u8, "another owner"),
            (0, guard[2] as u8, "an unsigned funder"),
            (1, accounts[0] as u8, "another account"),
        ] {
            let mut bad = wire.clone();
            bad[g + offset] = value;
            let refused = check_payment(&bad, &accepted(), MAX_FEE).unwrap_err();
            assert!(
                refused.message.contains("check of the recipient's account"),
                "{what}: {}",
                refused.message
            );
        }
        // A source that the runtime reserves, here the Rent sysvar, is never write-locked. (The
        // System Program is an account of the check of the recipient's account already.)
        let source = usize::from(wire[at]);
        let key_at = header + 3 + 1 + 32 * source;
        let mut system = wire.clone();
        system[key_at..key_at + 32]
            .copy_from_slice(address!("SysvarRent111111111111111111111111111111111").as_ref());
        let refused = check_payment(&system, &accepted(), MAX_FEE).unwrap_err();
        assert!(refused.message.contains("reserves"), "{}", refused.message);
        // A source that is the mint, or a program, is refused before anything else about it.
        let token = parse(&wire)
            .unwrap()
            .keys
            .iter()
            .position(|k| *k == TOKEN_PROGRAM)
            .unwrap() as u8;
        for (source, what) in [(wire[at + 1], "twice"), (token, "program")] {
            let mut alias = wire.clone();
            alias[at] = source;
            let refused = check_payment(&alias, &accepted(), MAX_FEE).unwrap_err();
            assert!(
                refused.message.contains(what),
                "{what}: {}",
                refused.message
            );
        }
        // A compute-unit limit below the floor cannot run the transfer.
        let starved = wallet()
            .payment(
                &associated_token_account(&key(20).parse().unwrap(), &wallet().mint),
                2_500_000,
                6,
                Budget {
                    units: MIN_COMPUTE_UNITS - 1,
                    micro_lamports_per_unit: 1,
                },
                Some(&purchase_memo(&c, REQUEST).unwrap()),
                &key(21).parse().unwrap(),
                Hash::default(),
            )
            .unwrap();
        let starved = starved
            .wire(&[
                starved.sign(&signer(2)).unwrap(),
                starved.sign(&signer(3)).unwrap(),
            ])
            .unwrap();
        let refused = check_payment(&starved, &accepted(), MAX_FEE).unwrap_err();
        assert!(
            refused.message.contains("compute-unit"),
            "{}",
            refused.message
        );
    }

    #[test]
    fn a_signature_with_a_small_order_commitment_is_refused() {
        use curve25519_dalek::{Scalar, edwards::CompressedEdwardsY, traits::Identity};
        use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};
        use sha2::Sha512;
        use solana_signature::Signature;
        let (agent, server) = (
            SigningKey::from_bytes(&[9; 32]),
            SigningKey::from_bytes(&[10; 32]),
        );
        let at = |k: &SigningKey| Address::new_from_array(k.verifying_key().to_bytes());
        let w = Wallet {
            agent: at(&agent),
            server: at(&server),
            ..wallet()
        };
        let c = parse_challenge(&document(vec![accepted()])).unwrap();
        let p = payment(&w, &c, REQUEST, Budget::PAYMENT, recent())
            .unwrap()
            .prepared;
        let message = p.message_bytes();
        // R is the identity and s = H(R, A, M) * a: s*B = R + H*A holds, so a check that accepts a
        // small-order R accepts this signature; the ledger's strict check refuses it.
        let r = CompressedEdwardsY::identity().to_bytes();
        let h = Scalar::from_bytes_mod_order_wide(
            &Sha512::new()
                .chain_update(r)
                .chain_update(agent.verifying_key().as_bytes())
                .chain_update(message)
                .finalize()
                .into(),
        );
        let mut weak = [0u8; 64];
        weak[..32].copy_from_slice(&r);
        weak[32..].copy_from_slice((h * agent.to_scalar()).as_bytes());
        let lax = agent
            .verifying_key()
            .verify(message, &EdSignature::from_bytes(&weak));
        assert!(lax.is_ok(), "the condition reproduces");
        let good = [
            (at(&agent), Signature::from(agent.sign(message).to_bytes())),
            (
                at(&server),
                Signature::from(server.sign(message).to_bytes()),
            ),
        ];
        assert!(check_payment(&p.wire(&good).unwrap(), &accepted(), MAX_FEE).is_ok());
        let bad = [(at(&agent), Signature::from(weak)), good[1]];
        assert!(check_payment(&p.wire(&bad).unwrap(), &accepted(), MAX_FEE).is_err());
    }

    #[test]
    fn a_single_authority_payment_has_no_signature_beyond_its_authority() {
        use solana_instruction::{AccountMeta, Instruction};
        use solana_message::Message;
        let (fee_payer, mint) = (key(21).parse::<Address>().unwrap(), wallet().mint);
        let (source, authority) = (signer(7), signer(8));
        let at = |s: &KeySigner| s.identity().parse::<Address>().unwrap();
        let destination = associated_token_account(&key(20).parse().unwrap(), &mint);
        let wire_of = |source_signs: bool| {
            let mut limit = vec![2u8];
            limit.extend_from_slice(&MIN_COMPUTE_UNITS.to_le_bytes());
            let mut price = vec![3u8];
            price.extend_from_slice(&1u64.to_le_bytes());
            let mut transfer = vec![12u8];
            transfer.extend_from_slice(&2_500_000u64.to_le_bytes());
            transfer.push(6);
            let ixs = [
                Instruction::new_with_bytes(COMPUTE_BUDGET_PROGRAM, &limit, vec![]),
                Instruction::new_with_bytes(COMPUTE_BUDGET_PROGRAM, &price, vec![]),
                Instruction::new_with_bytes(
                    TOKEN_PROGRAM,
                    &transfer,
                    vec![
                        AccountMeta::new(at(&source), source_signs),
                        AccountMeta::new_readonly(mint, false),
                        AccountMeta::new(destination, false),
                        AccountMeta::new_readonly(at(&authority), true),
                    ],
                ),
            ];
            let message = Message::new_with_blockhash(&ixs, Some(&fee_payer), &Hash::default());
            let bytes = message.serialize();
            let count = usize::from(message.header.num_required_signatures);
            let mut wire = vec![count as u8];
            wire.extend_from_slice(&[0u8; 64]);
            for key in &message.account_keys[1..count] {
                let s = [&source, &authority]
                    .into_iter()
                    .find(|s| at(s) == *key)
                    .unwrap();
                wire.extend_from_slice(&s.sign_bytes(&bytes).unwrap());
            }
            wire.extend_from_slice(&bytes);
            wire
        };
        assert!(check_payment(&wire_of(false), &accepted(), MAX_FEE).is_ok());
        let refused = check_payment(&wire_of(true), &accepted(), MAX_FEE).unwrap_err();
        assert!(refused.message.contains("signers"), "{}", refused.message);
    }

    #[test]
    fn a_proof_carries_only_a_checked_payment_of_this_purchase() {
        let c = parse_challenge(&document(vec![accepted()])).unwrap();
        let wire = signed(&c);
        let p = proof(&c, &receipt(&c, &wire)).unwrap();
        assert_eq!(p.header, PROOF_HEADER);
        let decoded: Value = serde_json::from_slice(&STANDARD.decode(&p.value).unwrap()).unwrap();
        assert_eq!(decoded["x402Version"], 2);
        assert_eq!(decoded["accepted"], accepted());
        assert_eq!(decoded["resource"]["url"], RESOURCE);
        assert_eq!(
            STANDARD
                .decode(decoded["payload"]["transaction"].as_str().unwrap())
                .unwrap(),
            wire
        );
        let good = receipt(&c, &wire);
        for (field, value) in [
            ("status", json!("prepared")),
            ("network", json!("solana:other")),
            ("paidService", json!(null)),
            ("requestId", json!(null)),
            ("requestId", json!("pay-0002")),
        ] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(proof(&c, &bad).is_err(), "{field}");
        }
        // The recorded block heights must bound the blockhash within the seller's time.
        for (key, value) in [
            ("lastValidBlockHeight", json!(1_151)),
            ("lastValidBlockHeight", json!(null)),
            ("blockHeight", json!(1_121)),
        ] {
            let mut bad = good.clone();
            bad[AUTHORIZATION_KEY][key] = value;
            assert!(proof(&c, &bad).is_err(), "{key}");
        }
        // Arbitrary bytes, or the payment of another purchase, are no proof of this one.
        assert!(proof(&c, &receipt(&c, &[7u8; 600])).is_err());
        let mut a = accepted();
        a["extra"]["challengeId"] = json!("order-2");
        let other = parse_challenge(&document(vec![a])).unwrap();
        assert!(proof(&c, &receipt(&c, &signed(&other))).is_err());
        // A challenge of the same URL and requirement with another resource descriptor is another
        // purchase: its memo differs, and this payment is no proof of it.
        let mut doc = document(vec![accepted()]);
        doc["resource"]["description"] = json!("another report");
        let described = parse_challenge(&doc).unwrap();
        assert_ne!(
            purchase_memo(&c, REQUEST).unwrap(),
            purchase_memo(&described, REQUEST).unwrap()
        );
        assert!(proof(&described, &receipt(&described, &wire)).is_err());
        // A restored challenge whose echoed resource differs presents no proof.
        let mut restored = c.clone();
        restored.terms["resource"]["url"] = json!("https://seller.example/other");
        assert!(proof(&restored, &receipt(&c, &wire)).is_err());
    }

    const SETTLED_ID: &str = "northwind.0.1800000000.a1b2c3";
    /// A requirement that takes the proof of a settled transfer, as a seller states it.
    fn settled_accepted() -> Value {
        json!({
            "scheme": "exact",
            "network": DEVNET,
            "maxAmountRequired": "20000",
            "resource": RESOURCE,
            "description": "report",
            "mimeType": "text/plain",
            "payTo": key(20),
            "asset": USDC_DEVNET,
            "maxTimeoutSeconds": 600,
            "extra": {"proof": SETTLED_PROOF, "challengeId": SETTLED_ID, "expiresAt": 4_000_000_000u64},
        })
    }
    /// The challenge of a 402 with the settled-transfer requirements `settled` in their header
    /// and, when given, a version 2 document in its own.
    fn parse_offers(settled: Vec<Value>, exact: Option<Value>) -> Result<Challenge> {
        let encode = |document: &Value| STANDARD.encode(serde_json::to_vec(document).unwrap());
        let mut headers = vec![(
            "X-Payment-Required".to_owned(),
            encode(&json!({"x402Version": 1, "error": "", "accepts": settled})),
        )];
        if let Some(document) = &exact {
            headers.push(("payment-required".to_owned(), encode(document)));
        }
        challenge(
            DEVNET,
            RESOURCE,
            &SellerReply {
                status: 402,
                headers: &headers,
                body: b"",
            },
        )
    }

    #[test]
    fn a_settled_transfer_requirement_becomes_a_challenge_that_the_payer_settles() {
        let c = parse_offers(vec![settled_accepted()], None).unwrap();
        assert_eq!(c.settled_by, SettledBy::Payer);
        assert_eq!(c.settle_within, None);
        assert_eq!(
            (c.network.as_str(), c.scheme.as_str(), c.asset.as_str()),
            (DEVNET, "exact", USDC_DEVNET)
        );
        assert_eq!(c.amount.units, "20000");
        assert_eq!(c.pay_to, key(20));
        assert!(c.id.as_deref().unwrap().starts_with(SETTLED_CONTEXT_PREFIX));
        assert_eq!(
            server_context(&c).unwrap().challenge_id.as_deref(),
            Some(SETTLED_ID)
        );
        assert_eq!(c.expires_at, Some(4_000_000_000));
        assert_eq!(
            c.terms,
            json!({"x402Version": 1, "accepted": settled_accepted()})
        );
        c.context().validate().unwrap();
        reread(&c).unwrap();
        // Core's record of the challenge reads back as the same challenge.
        let restored: Challenge =
            serde_json::from_value(serde_json::to_value(&c).unwrap()).unwrap();
        assert_eq!(restored, c);
        reread(&restored).unwrap();
        // Beside a version 2 offer it comes first: a wallet of every kind pays it.
        let both = parse_offers(vec![settled_accepted()], Some(document(vec![accepted()])));
        assert_eq!(both.unwrap(), c);
        // A settled-transfer header without a usable offer leaves the version 2 offer.
        let mut expired = settled_accepted();
        expired["extra"]["expiresAt"] = json!(1);
        let mut plain = settled_accepted();
        plain["extra"]["proof"] = json!(null);
        let mut elsewhere = settled_accepted();
        elsewhere["network"] = json!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
        let mut other_resource = settled_accepted();
        other_resource["resource"] = json!("https://seller.example/other");
        let mut unlisted = settled_accepted();
        unlisted["asset"] = json!(key(22));
        let mut free = settled_accepted();
        free["maxAmountRequired"] = json!("0");
        let mut padded = settled_accepted();
        padded["maxAmountRequired"] = json!("020000");
        let mut nowhere = settled_accepted();
        nowhere["payTo"] = json!("seller");
        for unusable in [
            expired,
            plain,
            elsewhere,
            other_resource,
            unlisted,
            free,
            padded,
            nowhere,
        ] {
            let exact = parse_offers(vec![unusable.clone()], Some(document(vec![accepted()])));
            assert_eq!(exact.unwrap().settled_by, SettledBy::Seller, "{unusable}");
            // Alone it is no challenge.
            assert!(parse_offers(vec![unusable], None).is_err());
        }
        // The second requirement is read when the first is for another network.
        let mut mainnet = settled_accepted();
        mainnet["network"] = json!(crate::paysh::MAINNET);
        // The only offer in a catalog listing on that network cannot pay on Devnet.
        assert!(parse_offers(vec![mainnet.clone()], None).is_err());
        assert_eq!(
            parse_offers(vec![mainnet, settled_accepted()], None).unwrap(),
            c
        );
        // An omitted resource is the requested one, and the server gets no seller ID.
        let mut bare = settled_accepted();
        bare.as_object_mut().unwrap().remove("resource");
        bare["extra"].as_object_mut().unwrap().remove("challengeId");
        let bare = parse_offers(vec![bare], None).unwrap();
        assert_eq!(
            (
                server_context(&bare).unwrap().challenge_id.as_deref(),
                bare.resource.as_str()
            ),
            (None, RESOURCE)
        );
        // A version 2 document in the settled-transfer header is not such an offer.
        let headers = vec![(
            "x-payment-required".to_owned(),
            STANDARD.encode(serde_json::to_vec(&document(vec![accepted()])).unwrap()),
        )];
        let reply = SellerReply {
            status: 402,
            headers: &headers,
            body: b"",
        };
        assert!(challenge(DEVNET, RESOURCE, &reply).is_err());
        // A reply that is no 402 is no challenge, whatever its headers say.
        let delivered = SellerReply {
            status: 200,
            ..reply
        };
        assert!(challenge(DEVNET, RESOURCE, &delivered).is_err());
    }

    /// The outcome of the operation that settled the transfer of `c`, as the client states it.
    fn settled_receipt(c: &Challenge) -> Value {
        json!({
            "requestId": REQUEST,
            "status": "confirmed",
            "network": DEVNET,
            "transactionHash": "00",
            "signature": bs58::encode([7u8; 64]).into_string(),
            "paidService": serde_json::to_value(c.context()).unwrap(),
            "settlement": {
                "height": 42,
                "fee": {"units": "10001", "text": "0.000010001 SOL"},
                "amount": {"units": c.amount.units, "text": c.amount.text},
            },
        })
    }

    #[test]
    fn the_proof_of_a_settled_transfer_names_its_transaction_and_its_challenge() {
        let c = parse_offers(vec![settled_accepted()], None).unwrap();
        let receipt = settled_receipt(&c);
        let presented = proof(&c, &receipt).unwrap();
        assert_eq!(presented.header, "X-PAYMENT");
        let document: Value =
            serde_json::from_slice(&STANDARD.decode(&presented.value).unwrap()).unwrap();
        assert_eq!(
            document,
            json!({"x402Version": 1, "scheme": "exact", "network": DEVNET, "payload": {
                "transaction": bs58::encode([7u8; 64]).into_string(),
                "settled": true,
                "challengeId": SETTLED_ID,
            }})
        );
        // A challenge without an id presents none.
        let mut bare = settled_accepted();
        bare["extra"].as_object_mut().unwrap().remove("challengeId");
        let bare = parse_offers(vec![bare], None).unwrap();
        let document: Value = serde_json::from_slice(
            &STANDARD
                .decode(proof(&bare, &settled_receipt(&bare)).unwrap().value)
                .unwrap(),
        )
        .unwrap();
        assert!(document["payload"].get("challengeId").is_none());
        // A payment that is not settled yet has no proof: its status is read again.
        for status in ["submitted", "prepared", "failed", "submission_unknown"] {
            let mut open = receipt.clone();
            open["status"] = json!(status);
            let refused = proof(&c, &open).unwrap_err();
            assert_eq!(refused.code, 5, "{status}");
        }
        // The receipt is of this network, of this purchase and of this amount, and names its
        // transaction by a 64-byte signature.
        let changed = |key: &str, value: Value| {
            let mut receipt = receipt.clone();
            receipt[key] = value;
            receipt
        };
        let mut other = c.context();
        other.challenge_id = Some("northwind.0.1800000000.ffffff".into());
        let mut less = receipt.clone();
        less["settlement"]["amount"]["units"] = json!("19999");
        for refused in [
            changed("network", json!("solana:other")),
            changed("paidService", Value::Null),
            changed("paidService", serde_json::to_value(&other).unwrap()),
            changed("signature", Value::Null),
            changed("signature", json!(bs58::encode([7u8; 63]).into_string())),
            changed("signature", json!("0OIl")),
            changed("settlement", Value::Null),
            less,
        ] {
            assert!(proof(&c, &refused).unwrap_err().config, "{refused}");
        }
        // A restored challenge that is not what its terms say presents nothing.
        let restores: [Restore; 4] = [
            |c| c.pay_to = key(22),
            |c| c.amount.units = "1".into(),
            |c| c.terms["accepted"]["maxAmountRequired"] = json!("1"),
            |c| c.settled_by = SettledBy::Seller,
        ];
        for restore in restores {
            let mut restored = c.clone();
            restore(&mut restored);
            assert!(proof(&restored, &settled_receipt(&restored)).is_err());
        }
        // It is no `exact` offer: no payment authorization is built for it.
        assert!(payment(&wallet(), &c, REQUEST, Budget::PAYMENT, recent()).is_err());
        assert!(facilitated(&c, REQUEST).is_err());
    }

    #[test]
    fn the_hook_keeps_what_it_read_for_the_operation_that_pays_it() {
        let _memory = MEMORY_TEST.lock().unwrap_or_else(|p| p.into_inner());
        let (headers, body) = reply_of(&document(vec![accepted()]));
        let reply = SellerReply {
            status: 402,
            headers: &headers,
            body: &body,
        };
        let c = PaidService.challenge(DEVNET, RESOURCE, &reply).unwrap();
        assert_eq!(remembered(&c.context()).unwrap(), Some(c.clone()));
        let mut unread = c.context();
        unread.resource = "https://seller.example/never-read".into();
        assert_eq!(remembered(&unread).unwrap(), None);
        // What the request of the payment names beside its transfer, and the message that a
        // server builds from the request alone: the bytes of the challenge's own payment.
        let (fee_payer, memo, within) = facilitated(&c, REQUEST).unwrap();
        assert_eq!(fee_payer.to_string(), key(21));
        assert_eq!(memo, purchase_memo(&c, REQUEST).unwrap());
        assert_eq!(within, MIN_SETTLE_WITHIN);
        let from_challenge = payment(&wallet(), &c, REQUEST, Budget::PAYMENT, recent())
            .unwrap()
            .prepared;
        let from_request = transfer_with_guard(
            &wallet(),
            &key(20).parse().unwrap(),
            2_500_000,
            6,
            &Facilitated {
                fee_payer,
                memo: &memo,
                budget: Budget::PAYMENT,
            },
            recent().blockhash,
            Some(crate::packets::PurchaseGuard {
                expires_at: c.expires_at,
            }),
        )
        .unwrap();
        assert_eq!(from_request.message_bytes(), from_challenge.message_bytes());
        // The facilitator and terms must bind to one challenge.
        let mut renewed = accepted();
        renewed["extra"]["note"] = json!("second reply");
        let (headers, body) = reply_of(&document(vec![renewed]));
        let again = PaidService
            .challenge(
                DEVNET,
                RESOURCE,
                &SellerReply {
                    status: 402,
                    headers: &headers,
                    body: &body,
                },
            )
            .unwrap();
        // Each context still selects the terms that were read, and the server treats both
        // offers as id-less purchases.
        assert_ne!(again.context(), c.context());
        assert_eq!(remembered(&c.context()).unwrap(), Some(c.clone()));
        assert_eq!(remembered(&again.context()).unwrap(), Some(again.clone()));
        for offer in [c, again] {
            assert_eq!(server_context(&offer).unwrap().challenge_id, None);
        }
    }

    #[test]
    fn evicted_settled_offer_cannot_acquire_a_later_deadline() {
        let read = |id: &str, expires_at| {
            let mut accepted = settled_accepted();
            accepted["extra"]["challengeId"] = json!(id);
            accepted["extra"]["expiresAt"] = json!(expires_at);
            settled_requirement(RESOURCE, &accepted).unwrap().unwrap()
        };
        let original = read(SETTLED_ID, 1_010);
        let replacement = read(SETTLED_ID, 1_120);
        let mut memory = Vec::new();
        keep(&mut memory, &original);
        for n in 0..MAX_REMEMBERED {
            keep(&mut memory, &read(&format!("offer-{n}"), 1_120));
        }
        keep(&mut memory, &replacement);
        assert!(
            !memory.iter().any(|seen| seen.context == original.context()),
            "an evicted offer must miss the lookup before signing, even after a replacement"
        );
        let kept = memory
            .iter()
            .find(|seen| seen.context == replacement.context())
            .unwrap();
        assert!(live(&kept.challenge, 1_020).is_ok());
    }

    #[test]
    fn exact_selection_skips_an_unencodable_deadline() {
        let mut first = accepted();
        first["extra"]["expiresAt"] = json!(u64::MAX);
        let mut second = accepted();
        second["extra"]["expiresAt"] = json!(4_000_000_000u64);
        let read = parse_challenge(&document(vec![first, second.clone()])).unwrap();
        assert_eq!(read.terms["accepted"], second);
    }

    #[test]
    fn exact_offers_keep_their_own_deadlines() {
        let _memory = MEMORY_TEST.lock().unwrap_or_else(|p| p.into_inner());
        // The two exact contexts keep their own terms and deadlines.
        let exact = |resource: &str, seed: u8, expires_at: u64| {
            let mut accepted = accepted();
            accepted["extra"]["feePayer"] = json!(key(seed));
            accepted["extra"]["expiresAt"] = json!(expires_at);
            let c = requirement(
                resource,
                &json!({"x402Version": 2, "resource": {"url": resource}}),
                &accepted,
            )
            .unwrap()
            .unwrap();
            remember(&c);
            c
        };
        let rotating = "https://seller.example/rotating-memory";
        let first = exact(rotating, 21, 1_500);
        let second = exact(rotating, 22, 3_000);
        assert_ne!(first.context(), second.context());
        assert_eq!(
            remembered_at(&first.context(), 1_000).unwrap(),
            Some(first.clone())
        );
        assert!(
            remembered_at(&first.context(), 2_000)
                .unwrap_err()
                .message
                .contains("expired")
        );
        assert_eq!(
            remembered_at(&second.context(), 2_000).unwrap(),
            Some(second)
        );
    }

    #[test]
    fn rotating_seller_contexts_keep_at_most_sixty_four_entries() {
        let mut memory = Vec::new();
        let url = "https://seller.example/rotating";
        let mut offer = requirement(url, &json!({"x402Version": 2}), &accepted())
            .unwrap()
            .unwrap();
        for n in 0..(MAX_REMEMBERED * 100) {
            offer.id = Some(format!("offer-{n}"));
            keep(&mut memory, &offer);
            assert!(memory.len() <= MAX_REMEMBERED);
        }
        assert_eq!(memory.len(), MAX_REMEMBERED);
        assert_eq!(memory[0].challenge.id.as_deref(), Some("offer-6336"));
    }

    #[test]
    fn a_purchase_memo_is_told_by_its_form_and_fits_a_payments_budget() {
        let c = parse_challenge(&document(vec![accepted()])).unwrap();
        let memo = purchase_memo(&c, REQUEST).unwrap();
        assert!(is_purchase_memo(&memo), "{memo}");
        // The budget of a payment that the server builds covers the transfer and this memo at
        // the cost of the deployed Memo program.
        assert_eq!(memo.len(), 78);
        assert!(crate::payment::min_units(memo.len()) <= crate::packets::PAYMENT_BUDGET.units);
        const { assert!(crate::packets::PAYMENT_BUDGET.units >= MIN_COMPUTE_UNITS) };
        let digest = "0123456789abcdef0123456789abcdef";
        assert!(is_purchase_memo(&format!("allowit:x402:{digest}:{digest}")));
        for other in [
            format!("allowit:{digest}{digest}"),
            format!("allowit:x402:{digest}"),
            format!("allowit:x402:{digest}:{digest}:{digest}"),
            format!("allowit:x402:{digest}:{}", &digest[1..]),
            format!("allowit:x402:{digest}:{}", digest.to_uppercase()),
            format!("allowit:x402:{digest}:{digest} "),
            String::new(),
        ] {
            assert!(!is_purchase_memo(&other), "{other}");
        }
    }
}
