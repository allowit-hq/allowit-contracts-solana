//! The Allowit facilitator's settlement service for x402 `exact` payments on Solana Devnet: the
//! rail's [`SettlementProvider`].
//!
//! A seller that names the Allowit facilitator forwards the client's partly signed payment and
//! its payment requirements. The host serves the routes and keeps the facilitator's fee-payer key
//! (from its configuration, never from a repository); this module checks the request, signs the
//! client's own transaction as fee payer and reads its settlement from the ledger.
//!
//! Before it signs, the service applies the minimal safety baseline of the x402 `exact` SVM
//! specification (section 2.1) through [`facilitator::check`]: the fee payer is in no
//! instruction and pays only the network fee, the transaction has no address lookup table, every
//! signature but the fee payer's is present and valid, and the transaction makes exactly the
//! required `TransferChecked` to the payee's associated token account. Then its own bounds: at
//! most three required signatures (a Native payment has the agent's, the server's and the
//! facilitator's), the compute budget of [`Policy::allowit`], the host's fee ceiling
//! ([`Limits::max_fee`]). The ledger must still accept the blockhash and simulate the
//! transaction. What all settlements of a period may cost is the host's bound, not this
//! module's.
//!
//! The seller's settlement time holds as in the baseline facilitator: the payment's blockhash
//! must lapse within `maxTimeoutSeconds` of blocks ([`x402::check_expiry`]), read from the
//! ledger's own list of recent blockhashes, and the offer's `expiresAt` is checked again right
//! before the key signs.
//!
//! The service keeps nothing. The lasting record of what was admitted, signed and settled is the
//! host's (`allowit_core::vendor::settlement_service`): before the fee payer's signature leaves
//! its key, the host records the authorization that [`SettlementProvider::verify`] answered, the
//! identity of the signed message and the signature. One payment settles once by that record: a
//! host that holds a payment already asks [`SettlementProvider::observe`] for it and not for a
//! second settlement. A second settlement of the same payment would sign the identical bytes,
//! since a Solana message carries a blockhash and no account sequence, and the ledger takes one
//! transaction once.
//!
//! A submission whose answer is lost is not a failure. The read rebuilds the payment from the
//! request, the kept authorization and the kept signature, checks that the signature is the fee
//! payer's signature of the request's message, and reads the ledger by it. It sends only the
//! identical bytes again while the ledger can take them; it never builds a new transaction for
//! the payment. After the submission no read failure is an error: the answer is pending and
//! names the transaction, until the ledger shows the outcome or the lapse.
//!
//! The payment lapses only on the ledger's own evidence. The kept bound of the block heights at
//! which the payment can land is the host's word, so a finalized height past it proves nothing by
//! itself. The service states a lapse when a finalized height is past the kept bound, neither
//! the finalized bank nor the newest one accepts the payment's blockhash, the signature has no
//! status in a read after that, and the finalized history of the payer's token account proves
//! that the transaction never ran ([`owner::Ledger::never_ran`]): no later block can take the
//! transaction then, and none took it. The history is part of the proof because a node that
//! keeps a short history answers no status for a payment that landed. A history that proves
//! nothing, or that the node refuses, is no lapse: the answer stays pending. So a payment that
//! lapsed stays pending for as long as no node gives that proof, as when the payer's account
//! has a long later history. A pending answer is not a wrong one. The payer can pay again with
//! a new blockhash, and when the host gives up its own record of such a payment is the host's
//! rule.
//! The history must reach back to the block of the payment's blockhash, which the proof takes
//! from the kept bound: a kept bound that is too high would ask for too short a history, so
//! the proof trusts the host's record not to raise the bound. The reply carries
//! the heights of the proof. A kept bound that is too low states nothing: a blockhash that is
//! newer than the finalized bank is refused there and listed in the newest one. Every read
//! first checks that the endpoint serves Solana Devnet: another network holds none of the
//! payment, and its answers would read as a lapse.
//!
//! What stays: the rail's fork reasoning ([`FORK_MARGIN_BLOCKS`]), since a blockhash of a fork
//! that the node left, and that the ledger later takes up again, is not seen; and the reads of
//! one proof can be answered by different nodes of a balanced endpoint. The history read is
//! tied to the finalized bank that it follows; the others are not.
use crate::{
    facilitator::{self, Policy},
    native::{Address, MAX_TRANSACTION_BYTES},
    networks::DEVNET,
    owner::{self, Observation, Status},
    payment::{self, Finalized, Receipts},
    plugin::PLUGIN,
    rpc::Rpc,
    x402::{self, PaymentCheck},
};
use allowit_core::vendor::{
    error::{Error, Result},
    plugin::RailPlugin as _,
    runtime::Signer,
    settlement_service::{
        Authorization, Limits, Outcome, Settled, SettlementProvider, Supported, Verified,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use solana_hash::Hash;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The x402 protocol version that this service reads.
pub const VERSION: u64 = 2;
/// How often a settlement reads the ledger while it waits.
const POLL: Duration = Duration::from_secs(2);

/// The reason of a request that is not a well-formed `exact` request for Solana Devnet.
pub const INVALID_REQUEST: &str = "invalid_exact_svm_payload_request";
/// The reason of a transaction that fails the checks before signing.
pub const INVALID_TRANSACTION: &str = "invalid_exact_svm_payload_transaction";
/// The reason of an offer whose `expiresAt` has passed.
pub const OFFER_EXPIRED: &str = "invalid_exact_svm_payload_offer_expired";
/// The reason of a transaction whose blockhash the ledger no longer accepts.
pub const BLOCKHASH_EXPIRED: &str = "invalid_exact_svm_payload_blockhash_expired";
/// The reason of a payment whose blockhash is valid for longer than the seller's settlement
/// time.
pub const SETTLEMENT_TIME: &str = "invalid_exact_svm_payload_settlement_time";
/// The reason of a transaction whose simulation fails.
pub const SIMULATION_FAILED: &str = "transaction_simulation_failed";
/// The reason of a payment that a host already holds (x402 duplicate settlement mitigation).
/// The host's record decides it: this service keeps none and never answers this reason.
pub const DUPLICATE: &str = "duplicate_settlement";
/// The reason of a transaction that the ledger finalized as failed.
pub const FAILED: &str = "settle_exact_svm_transaction_failed";
/// The reason of a transaction that landed without the required transfer.
pub const NOT_PAID: &str = "settle_exact_svm_transfer_not_found";
/// The reason of a transaction that lapsed without landing.
pub const LAPSED: &str = "settle_exact_svm_transaction_lapsed";
/// The reason of a settlement whose outcome the ledger has not shown yet.
pub const PENDING: &str = "settlement_pending";

/// The ledger that the service reads and writes, beside the rail's owner ledger: `submit` there
/// answers an error for an unknown outcome, and `observe` reads a signature's status with a
/// finalized block height.
pub trait SettlementLedger: owner::Ledger + Receipts {
    /// The genesis hash of the ledger's network, base58.
    fn genesis_hash(&self) -> Result<String>;
    /// `None` when the ledger no longer accepts `blockhash`. Otherwise the ledger's block height
    /// and the last block height at which a transaction with `blockhash` is valid, or an upper
    /// bound of it that is at most a few blocks above.
    fn blockhash_heights(&self, blockhash: &Hash) -> Result<Option<x402::Recent>>;
    /// Simulate `wire` without signature checks (the fee payer's place is empty). `Some` holds
    /// the reason when the simulation fails.
    fn simulate(&self, wire: &[u8]) -> Result<Option<String>>;
    /// Whether the finalized bank does not accept `blockhash`: it expired there, or it is
    /// newer than that bank. Only with [`Self::blockhash_heights`] of the newest bank, which
    /// lists a newer one, does it say that the blockhash expired. A read that cannot tell is an
    /// error.
    fn blockhash_expired(&self, blockhash: &Hash) -> Result<bool>;
}

impl SettlementLedger for Rpc {
    fn genesis_hash(&self) -> Result<String> {
        self.0
            .call("getGenesisHash", json!([]))?
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| malformed("getGenesisHash"))
    }

    /// The ledger lists its recent blockhashes, newest first, in the recent-blockhashes sysvar:
    /// the entry at index `i` is valid for `MAX_VALID_BLOCKS - i` more blocks, which is what the
    /// seller's settlement time is held to. The block height comes from a second read of a
    /// processed bank, which can be of another fork with a lower height, so the last valid
    /// height adds [`FORK_MARGIN_BLOCKS`]: it bounds the lapse proof from above, and the reported
    /// block height is that bound less the blocks to go. A blockhash that the list lacks is no
    /// longer accepted: that includes one in its last valid block, which is refused one block
    /// early.
    fn blockhash_heights(&self, blockhash: &Hash) -> Result<Option<x402::Recent>> {
        let listed = self.0.call(
            "getAccountInfo",
            json!([RECENT_BLOCKHASHES, {"encoding":"jsonParsed","commitment":"processed"}]),
        )?;
        let bad = || malformed("getAccountInfo of the recent blockhashes");
        let slot = listed["context"]["slot"].as_u64().ok_or_else(bad)?;
        let entries = listed["value"]["data"]["parsed"]["info"]
            .as_array()
            .ok_or_else(bad)?;
        let wanted = blockhash.to_string();
        let Some(age) = entries
            .iter()
            .position(|entry| entry["blockhash"].as_str() == Some(wanted.as_str()))
        else {
            return Ok(None);
        };
        let Some(left) = x402::MAX_VALID_BLOCKS.checked_sub(age as u64) else {
            return Ok(None);
        };
        let block_height = self
            .0
            .call(
                "getBlockHeight",
                json!([{"commitment":"processed","minContextSlot":slot}]),
            )?
            .as_u64()
            .ok_or_else(|| malformed("getBlockHeight"))?;
        let last_valid_block_height = block_height + left + FORK_MARGIN_BLOCKS;
        Ok(Some(x402::Recent {
            blockhash: *blockhash,
            last_valid_block_height,
            block_height: last_valid_block_height - left,
        }))
    }

    fn simulate(&self, wire: &[u8]) -> Result<Option<String>> {
        let reply = self.0.call(
            "simulateTransaction",
            json!([STANDARD.encode(wire), {"encoding":"base64","sigVerify":false,
                "replaceRecentBlockhash":false,"commitment":"processed"}]),
        )?;
        let err = reply["value"]
            .get("err")
            .ok_or_else(|| malformed("simulateTransaction"))?;
        // The ledger's own error body stays out of the reply: it names the cause in its terms.
        Ok((!err.is_null()).then(|| {
            "The Solana ledger's simulation of the payment failed: as signed it would not \
             settle. Check the payer's balance and its delegate's allowance, then pay again."
                .to_owned()
        }))
    }
    /// `isBlockhashValid` of the finalized bank: it accepts neither an expired blockhash nor
    /// one that is newer than itself.
    fn blockhash_expired(&self, blockhash: &Hash) -> Result<bool> {
        let reply = self.0.call(
            "isBlockhashValid",
            json!([blockhash.to_string(), {"commitment":"finalized"}]),
        )?;
        reply["value"]
            .as_bool()
            .map(|valid| !valid)
            .ok_or_else(|| malformed("isBlockhashValid"))
    }
}

/// Blocks added to a last valid height that was computed from a processed bank: more than the
/// processed banks of two forks differ by before one of them is finalized. A lapse is then
/// proven a few seconds later, and never while the payment can land.
pub const FORK_MARGIN_BLOCKS: u64 = 32;
/// The blocks that the history of a lapse proof reaches back beyond the fork margin: the bound
/// of a payment can also be above its exact last valid height by the blocks between the two
/// reads that made it, which different nodes of a balanced endpoint can answer. It is the life
/// of a blockhash: a larger slack only asks for an older history, so a lapse takes longer to
/// prove and is never stated sooner.
pub const HISTORY_SLACK_BLOCKS: u64 = owner::BLOCKHASH_LIFE_BLOCKS;
/// The sysvar account that lists the ledger's recent blockhashes, newest first.
const RECENT_BLOCKHASHES: &str = "SysvarRecentB1ockHashes11111111111111111111";

fn malformed(method: &str) -> Error {
    Error::config(format!(
        "The Solana RPC answered {method} in a form that the rail does not read"
    ))
}

/// A payment with the fee payer's signature: what a settlement signed, or what a read rebuilt
/// from the request and the host's record.
#[derive(Clone, Debug)]
struct Signed {
    /// The signed transaction.
    wire: Vec<u8>,
    signature: [u8; 64],
    blockhash: Hash,
    /// The upper bound of the last valid block height of its blockhash: the settlement's own
    /// read of the ledger, or the host's kept one.
    bound: u64,
    authorization: Authorization,
    /// The payer's token account, which the payment debits: its history lists the payment.
    source: Address,
    destination: Address,
    mint: Address,
}

/// The settlement service. [`SERVICE`] is the plugin's. It holds no state.
pub struct Service;

/// The rail's settlement service.
pub static SERVICE: Service = Service::new();

/// A refusal: its reason, a message that names the cause and the next step, and the payer when
/// the request names one.
struct Refusal(&'static str, String, Option<String>);

/// A request that passed every check before signing.
struct Admitted {
    wire: Vec<u8>,
    requirements: Value,
    check: PaymentCheck,
    bound: u64,
    authorization: Authorization,
    mint: Address,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The payment of `request`: its requirements and its decoded transaction.
fn read(network: &str, request: &Value) -> std::result::Result<(Value, Vec<u8>), Refusal> {
    let refuse = |what: &str| {
        Err(Refusal(
            INVALID_REQUEST,
            format!(
                "The settlement request is invalid: {what}. Send the x402 V2 payment payload and the requirements that it accepted."
            ),
            None,
        ))
    };
    if network != DEVNET {
        return refuse("this service settles Solana Devnet only");
    }
    let payload = &request["paymentPayload"];
    if !matches!(&request["x402Version"], Value::Null)
        && request["x402Version"].as_u64() != Some(VERSION)
        || payload["x402Version"].as_u64() != Some(VERSION)
    {
        return refuse("the x402 version is not 2");
    }
    let requirements = &request["paymentRequirements"];
    if !requirements.is_object() || payload["accepted"] != *requirements {
        return refuse("the payload accepted other requirements than the request names");
    }
    if requirements["network"] != DEVNET {
        return refuse("the requirements name another network");
    }
    let Some(encoded) = payload["payload"]["transaction"]
        .as_str()
        .filter(|text| text.len() <= MAX_TRANSACTION_BYTES.div_ceil(3) * 4)
    else {
        return refuse("the payload holds no transaction of at most 1,232 bytes");
    };
    let Ok(wire) = STANDARD.decode(encoded) else {
        return refuse("the transaction is not base64");
    };
    Ok((requirements.clone(), wire))
}

/// Check `request` for the fee payer `signer` at the Unix time `now`, against the ledger.
fn admit(
    ledger: &dyn SettlementLedger,
    network: &str,
    signer: &str,
    request: &Value,
    limits: &Limits,
    now: u64,
) -> Result<std::result::Result<Admitted, Refusal>> {
    let fee_payer: Address = signer
        .parse()
        .map_err(|_| Error::config("The facilitator's key is not a Solana address"))?;
    let (requirements, wire) = match read(network, request) {
        Ok(read) => read,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let max_fee = u64::try_from(limits.max_fee).unwrap_or(u64::MAX);
    let check = match facilitator::check(&wire, &requirements, &Policy::allowit(fee_payer), max_fee)
    {
        Ok(check) => check,
        Err(error) => return Ok(Err(Refusal(INVALID_TRANSACTION, error.message, None))),
    };
    let payer = check.source.to_string();
    let refused = |reason, message: &str| {
        Ok(Err(Refusal(
            reason,
            message.to_owned(),
            Some(payer.clone()),
        )))
    };
    match offer_open(&requirements, now) {
        Ok(()) => {}
        Err((reason, message)) => return refused(reason, message),
    }
    let within = match x402::settle_within(&requirements) {
        Ok(seconds) => seconds,
        Err(error) => return refused(INVALID_REQUEST, &error.message),
    };
    devnet(ledger)?;
    let Some(recent) = ledger.blockhash_heights(&check.blockhash)? else {
        return refused(
            BLOCKHASH_EXPIRED,
            "The Solana ledger no longer accepts the payment's blockhash; sign the payment again with a recent one.",
        );
    };
    // The seller's settlement time: the payment cannot land later than `maxTimeoutSeconds` of
    // blocks from now, as the baseline facilitator requires.
    let bound = match x402::check_expiry(within, &recent) {
        Ok(bound) => bound,
        Err(error) => return refused(SETTLEMENT_TIME, &error.message),
    };
    if let Some(reason) = ledger.simulate(&wire)? {
        return refused(SIMULATION_FAILED, &reason);
    }
    let mint = requirements["asset"]
        .as_str()
        .and_then(|asset| asset.parse().ok())
        .ok_or_else(|| Error::config("A checked requirement has no mint"))?;
    let authorization = Authorization {
        id: check.id,
        payer,
        pay_to: requirements["payTo"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        asset: requirements["asset"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
        units: i128::from(check.units),
        expires_height: bound,
    };
    Ok(Ok(Admitted {
        wire,
        requirements,
        check,
        bound,
        authorization,
        mint,
    }))
}

/// Whether the seller's offer of `requirements` is open at the Unix time `now`: an offer with
/// an `expiresAt` is open before it.
fn offer_open(
    requirements: &Value,
    now: u64,
) -> std::result::Result<(), (&'static str, &'static str)> {
    match &requirements["extra"]["expiresAt"] {
        Value::Null => Ok(()),
        at => match at.as_u64() {
            Some(at) if at > now => Ok(()),
            Some(_) => Err((
                OFFER_EXPIRED,
                "The seller's payment offer has expired; ask the seller for a new one.",
            )),
            None => Err((INVALID_REQUEST, "The seller's offer has an invalid expiry.")),
        },
    }
}

fn verify_reply(refusal: Option<&Refusal>, payer: Option<&str>) -> Value {
    let mut reply = json!({"isValid": refusal.is_none()});
    if let Some(Refusal(reason, message, _)) = refusal {
        reply["invalidReason"] = json!(reason);
        reply["invalidMessage"] = json!(message);
    }
    if let Some(payer) = payer {
        reply["payer"] = json!(payer);
    }
    reply
}

fn settle_reply(
    success: bool,
    reason: Option<(&str, &str)>,
    payer: Option<&str>,
    signature: Option<&[u8; 64]>,
) -> Value {
    let mut reply = json!({
        "success": success,
        "transaction": signature.map(|s| bs58::encode(s).into_string()).unwrap_or_default(),
        "network": DEVNET,
    });
    if let Some((reason, message)) = reason {
        reply["errorReason"] = json!(reason);
        reply["errorMessage"] = json!(message);
    }
    if let Some(payer) = payer {
        reply["payer"] = json!(payer);
    }
    reply
}

fn refused(refusal: Refusal) -> Settled {
    let Refusal(reason, message, payer) = refusal;
    Settled {
        reply: settle_reply(false, Some((reason, &message)), payer.as_deref(), None),
        outcome: Outcome::Refused,
        authorization: None,
        transaction: None,
        fee_paid: None,
    }
}

impl Service {
    /// The service.
    #[allow(clippy::new_without_default)]
    pub const fn new() -> Self {
        Self
    }

    /// [`SettlementProvider::verify`] on `ledger` at the Unix time `now`.
    pub fn verify_on(
        &self,
        ledger: &dyn SettlementLedger,
        network: &str,
        signer: &str,
        request: &Value,
        limits: &Limits,
        now: u64,
    ) -> Result<Verified> {
        Ok(
            match admit(ledger, network, signer, request, limits, now)? {
                Ok(admitted) => Verified {
                    reply: verify_reply(None, Some(&admitted.authorization.payer)),
                    fee: u128::from(admitted.check.fee),
                    authorization: Some(admitted.authorization),
                },
                Err(refusal) => Verified {
                    reply: verify_reply(Some(&refusal), refusal.2.as_deref()),
                    authorization: None,
                    fee: 0,
                },
            },
        )
    }

    /// [`SettlementProvider::settle`] on `ledger` at the Unix time `now`, reading the ledger every
    /// `poll` until `limits.wait` has passed.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_on(
        &self,
        ledger: &dyn SettlementLedger,
        network: &str,
        signer: &dyn Signer,
        request: &Value,
        limits: &Limits,
        now: u64,
        poll: Duration,
    ) -> Result<Settled> {
        let started = Instant::now();
        let admitted = match admit(ledger, network, signer.identity(), request, limits, now)? {
            Ok(admitted) => admitted,
            Err(refusal) => return Ok(refused(refusal)),
        };
        // The ledger reads of the admission took time: the offer is checked again at the time
        // of the signature, so the key signs no payment of an offer that expired meanwhile.
        // `now` is a whole second and so is the time that passed: one second is added, so a
        // fraction never hides the second in which the offer expires.
        if let Err((reason, message)) = offer_open(
            &admitted.requirements,
            now.saturating_add(started.elapsed().as_secs() + 1),
        ) {
            return Ok(refused(Refusal(
                reason,
                message.to_owned(),
                Some(admitted.authorization.payer.clone()),
            )));
        }
        // The host's signer records what it signs before the signature leaves it.
        let (wire, signature) = sign(&admitted, signer)?;
        let kept = Signed {
            wire,
            signature,
            blockhash: admitted.check.blockhash,
            bound: admitted.bound,
            authorization: admitted.authorization,
            source: admitted.check.source,
            destination: admitted.check.destination,
            mint: admitted.mint,
        };
        // An error answer leaves the outcome unknown: the ledger is read by the signature. From
        // here on nothing is an error: the payment can land, so the answer names it.
        let _ = ledger.submit(&kept.wire);
        let deadline = Instant::now() + limits.wait;
        loop {
            if let Some(settled) = reconcile(ledger, &kept) {
                return Ok(settled);
            }
            if Instant::now() >= deadline {
                return Ok(pending(&kept));
            }
            std::thread::sleep(poll);
        }
    }

    /// [`SettlementProvider::observe`] on `ledger`: the outcome of the payment of `request` that
    /// the host's key signed, from the request and the host's record alone.
    ///
    /// The record is the host's claim until it is checked: `transaction` must be the SHA-256 of
    /// the request's message, `signature` the fee payer's signature of that message, and
    /// `authorization` the one of this payment. A record that fails a check is an error, and
    /// nothing is read or sent for it. The read takes no key, so it cannot check that the fee
    /// payer is this host's own: a true record of a payment that another key signed is read
    /// too, and its answer is the ledger's.
    pub fn observe_on(
        &self,
        ledger: &dyn SettlementLedger,
        network: &str,
        request: &Value,
        authorization: &Authorization,
        transaction: &[u8; 32],
        signature: &[u8],
    ) -> Result<Settled> {
        let kept = rebuilt(network, request, authorization, transaction, signature)?;
        // Another network holds none of this payment: its answers would read as a lapse.
        devnet(ledger)?;
        Ok(reconcile(ledger, &kept).unwrap_or_else(|| pending(&kept)))
    }
}

/// The signed payment of `request` as the host's record names it. See [`Service::observe_on`].
fn rebuilt(
    network: &str,
    request: &Value,
    authorization: &Authorization,
    transaction: &[u8; 32],
    signature: &[u8],
) -> Result<Signed> {
    let (requirements, wire) =
        read(network, request).map_err(|Refusal(_, message, _)| Error::usage(message))?;
    let message = message_of(&wire)?;
    if crate::packets::message_hash(message) != *transaction {
        return Err(Error::usage(
            "The transaction is not the settlement of this request",
        ));
    }
    let fee_payer = payment::account_keys(message)
        .ok()
        .and_then(|keys| keys.first().copied())
        .ok_or_else(|| Error::usage("The payment names no fee payer"))?;
    let signature: [u8; 64] = signature
        .try_into()
        .map_err(|_| Error::usage("The kept signature is not a Solana signature"))?;
    payment::verify(&fee_payer, message, &signature).map_err(|_| {
        Error::usage("The kept signature is not the fee payer's signature of this payment")
    })?;
    // The checks of the admission that need no ledger and no limit: the payment is the one
    // that the requirements ask for, for this fee payer.
    let check = facilitator::check(&wire, &requirements, &Policy::allowit(fee_payer), u64::MAX)?;
    let mint: Address = requirements["asset"]
        .as_str()
        .and_then(|asset| asset.parse().ok())
        .ok_or_else(|| Error::usage("The requirements name no mint"))?;
    if authorization.id != check.id
        || authorization.payer != check.source.to_string()
        || requirements["payTo"] != authorization.pay_to.as_str()
        || requirements["asset"] != authorization.asset.as_str()
        || authorization.units != i128::from(check.units)
    {
        return Err(Error::usage(
            "The kept authorization is not the one of this payment",
        ));
    }
    let mut signed = wire;
    signed[1..65].copy_from_slice(&signature);
    Ok(Signed {
        wire: signed,
        signature,
        blockhash: check.blockhash,
        bound: authorization.expires_height,
        authorization: authorization.clone(),
        source: check.source,
        destination: check.destination,
        mint,
    })
}

/// An error unless the ledger at the endpoint is Solana Devnet's.
fn devnet(ledger: &dyn SettlementLedger) -> Result<()> {
    if ledger
        .genesis_hash()?
        .starts_with(&DEVNET["solana:".len()..])
    {
        Ok(())
    } else {
        Err(Error::config(
            "The facilitator's Solana RPC endpoint serves another network than Solana Devnet",
        ))
    }
}

/// The outcome of `kept` as the ledger shows it now; `None` while it can still land, and while
/// a read fails: a failed read leaves the outcome unknown.
fn reconcile(ledger: &dyn SettlementLedger, kept: &Signed) -> Option<Settled> {
    let Observation {
        status,
        finalized_height,
    } = ledger.observe(&kept.signature).ok()?;
    let payer = Some(kept.authorization.payer.as_str());
    match status {
        Status::Pending => None,
        Status::Unknown if finalized_height <= kept.bound => {
            // The identical bytes again while their blockhash can be valid; never a new
            // transaction. An error answer leaves the outcome unknown.
            let _ = ledger.submit(&kept.wire);
            None
        }
        Status::Unknown => {
            // Past the kept bound, which is the host's word. The ledger's own evidence: neither
            // the finalized bank nor the newest one accepts the blockhash, so no later block
            // takes the transaction, and a read after that still finds no status, so none took
            // it. The finalized bank alone does not say it: it also refuses a blockhash that is
            // newer than itself, which a payment signed a moment ago carries.
            let expired = ledger.blockhash_expired(&kept.blockhash).ok()?
                && ledger.blockhash_heights(&kept.blockhash).ok()?.is_none();
            if !expired {
                // The kept bound was too low: the payment can still land.
                let _ = ledger.submit(&kept.wire);
                return None;
            }
            match ledger.observe(&kept.signature).ok()? {
                Observation {
                    status: Status::Unknown,
                    finalized_height,
                } => {
                    // No status is no proof: a node that keeps a short history answers none
                    // for a payment that landed. The payer's token account is in the payment,
                    // so its finalized history lists a payment that ran. A history that proves
                    // nothing, or a read that fails, leaves the outcome unknown. The history
                    // must reach back to the block of the payment's blockhash. The bound is
                    // above the exact last valid height by the fork margin and the blocks
                    // between the reads that made it, so the history is asked for a height
                    // below it: a lower one only asks for an older history.
                    ledger
                        .never_ran(
                            &kept.signature,
                            &kept.source,
                            kept.bound
                                .saturating_sub(FORK_MARGIN_BLOCKS + HISTORY_SLACK_BLOCKS),
                        )
                        .unwrap_or(false)
                        .then(|| lapsed(kept, finalized_height))
                }
                // It landed meanwhile: the next read gives its outcome.
                _ => None,
            }
        }
        Status::Finalized { failed } => {
            // A receipt that the node cannot give now is read again later: the transaction
            // is on the ledger, and an error here would read as "nothing settled".
            let receipt = ledger.transaction(&kept.signature).ok()??;
            // Settlement success reflects the ledger's effects, not the simulation.
            let reason = if failed || receipt.failed {
                Some((
                    FAILED,
                    "The Solana ledger finalized the payment as failed; nothing was paid, the network fee was.",
                ))
            } else if !paid(&receipt, kept) {
                Some((
                    NOT_PAID,
                    "The finalized transaction did not pay the payee the required amount.",
                ))
            } else {
                None
            };
            Some(Settled {
                reply: settle_reply(reason.is_none(), reason, payer, Some(&kept.signature)),
                outcome: if reason.is_none() {
                    Outcome::Settled
                } else {
                    Outcome::Refused
                },
                authorization: Some(kept.authorization.clone()),
                transaction: Some(kept.authorization.id),
                fee_paid: Some(u128::from(receipt.fee)),
            })
        }
    }
}

/// The answer for a payment that lapsed, with its proof: no bank accepts its blockhash any more,
/// and at a finalized height past the kept bound its signature has no status.
fn lapsed(kept: &Signed, finalized_height: u64) -> Settled {
    let mut reply = settle_reply(
        false,
        Some((
            LAPSED,
            "The payment's blockhash expired before the Solana ledger took it; nothing was paid. Sign the payment again with a recent blockhash.",
        )),
        Some(kept.authorization.payer.as_str()),
        Some(&kept.signature),
    );
    reply["lapse"] = json!({
        "signature": bs58::encode(kept.signature).into_string(),
        "lastValidBlockHeight": kept.bound,
        "finalizedBlockHeight": finalized_height,
    });
    Settled {
        reply,
        outcome: Outcome::Refused,
        authorization: Some(kept.authorization.clone()),
        transaction: None,
        fee_paid: None,
    }
}

/// Whether `receipt` credited the payee's token account with exactly the payment.
fn paid(receipt: &Finalized, kept: &Signed) -> bool {
    let keys = message_of(&receipt.wire)
        .and_then(payment::account_keys)
        .unwrap_or_default();
    let units = u64::try_from(kept.authorization.units).unwrap_or(0);
    receipt.balances.iter().any(|balance| {
        keys.get(balance.index) == Some(&kept.destination)
            && balance.mint == kept.mint
            && balance.after.checked_sub(balance.before) == Some(units)
    })
}

/// The message of a signed transaction: a one-byte signature count, then the signatures.
fn message_of(wire: &[u8]) -> Result<&[u8]> {
    let count = usize::from(*wire.first().unwrap_or(&128));
    wire.get(1 + 64 * count..)
        .filter(|_| count < 128)
        .ok_or_else(|| Error::usage("The transaction is not a signed Solana transaction"))
}

fn pending(kept: &Signed) -> Settled {
    Settled {
        reply: settle_reply(
            false,
            Some((
                PENDING,
                "The Solana ledger has not shown the payment's outcome yet; read it again by its transaction.",
            )),
            Some(&kept.authorization.payer),
            Some(&kept.signature),
        ),
        outcome: Outcome::Pending,
        authorization: Some(kept.authorization.clone()),
        transaction: Some(kept.authorization.id),
        fee_paid: None,
    }
}

/// The client's transaction with the facilitator's signature in the fee payer's place.
fn sign(admitted: &Admitted, signer: &dyn Signer) -> Result<(Vec<u8>, [u8; 64])> {
    let wire = &admitted.wire;
    // A checked payment has one to three signatures: a one-byte count, then the fee payer's place.
    let message = &wire[1 + 64 * admitted.check.signatures..];
    let signature: [u8; 64] = signer
        .sign_bytes(message)?
        .try_into()
        .map_err(|_| Error::config("The facilitator's signature is not 64 bytes"))?;
    payment::verify(&admitted.check.fee_payer, message, &signature)
        .map_err(|_| Error::config("The facilitator's key did not sign as its fee payer"))?;
    let mut signed = wire.clone();
    signed[1..65].copy_from_slice(&signature);
    Ok((signed, signature))
}

fn connect(network: &str, endpoint: &str) -> Result<Rpc> {
    Ok(Rpc(PLUGIN.connect(network, endpoint)?))
}

impl SettlementProvider for Service {
    /// A seller copies `extra.feePayer` into its payment requirements: the client builds the
    /// transaction for that fee payer, and `verify` refuses another one.
    fn supported(&self, network: &str, signer: &str) -> Result<Supported> {
        if network != DEVNET {
            return Err(Error::unsupported(
                "The Solana settlement service settles Solana Devnet only",
            ));
        }
        Ok(Supported {
            kinds: vec![json!({
                "x402Version": VERSION,
                "scheme": x402::SCHEME,
                "network": DEVNET,
                "extra": {"feePayer": signer},
            })],
            signers_key: "solana:*".into(),
        })
    }

    /// A transaction names a recent blockhash and no sequence number of the fee payer.
    fn sequenced(&self) -> bool {
        false
    }

    fn verify(
        &self,
        network: &str,
        endpoint: &str,
        signer: &str,
        request: &Value,
        limits: &Limits,
    ) -> Result<Verified> {
        self.verify_on(
            &connect(network, endpoint)?,
            network,
            signer,
            request,
            limits,
            now(),
        )
    }

    fn settle(
        &self,
        network: &str,
        endpoint: &str,
        signer: &dyn Signer,
        request: &Value,
        limits: &Limits,
    ) -> Result<Settled> {
        let ledger = connect(network, endpoint)?;
        self.settle_on(&ledger, network, signer, request, limits, now(), POLL)
    }

    fn observe(
        &self,
        network: &str,
        endpoint: &str,
        request: &Value,
        authorization: &Authorization,
        transaction: &[u8; 32],
        signature: &[u8],
    ) -> Result<Settled> {
        self.observe_on(
            &connect(network, endpoint)?,
            network,
            request,
            authorization,
            transaction,
            signature,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_core::vendor::runtime::Transport;
    use std::sync::{Arc, Mutex};

    /// A transport that answers each method with a fixed reply and records the calls.
    struct Node(Vec<(&'static str, Value)>, Mutex<Vec<(String, Value)>>);
    impl Transport for Node {
        fn call(&self, method: &str, params: Value) -> Result<Value> {
            self.1.lock().unwrap().push((method.into(), params));
            self.0
                .iter()
                .find(|(m, _)| *m == method)
                .map(|(_, reply)| reply.clone())
                .ok_or_else(|| Error::uncertain("no answer"))
        }
    }
    fn rpc(answers: Vec<(&'static str, Value)>) -> (Rpc, Arc<Node>) {
        let node = Arc::new(Node(answers, Mutex::new(Vec::new())));
        (Rpc(node.clone()), node)
    }

    #[test]
    fn a_settlement_takes_no_sequence_number_of_the_service() {
        assert!(!Service.sequenced());
    }

    #[test]
    fn the_rpc_reads_a_blockhash_and_its_last_valid_height_from_the_ledgers_recent_list() {
        let wanted = Hash::new_from_array([7; 32]);
        let listed = |hashes: &[String]| {
            let entries: Vec<Value> = hashes.iter().map(|h| json!({"blockhash": h})).collect();
            json!({"context": {"slot": 77}, "value": {"data": {"parsed": {"info": entries}}}})
        };
        // The third newest of the list: valid for 148 more blocks from the height that is read
        // at or after the list's bank.
        let (ledger, node) = rpc(vec![
            (
                "getAccountInfo",
                listed(&["a".into(), "b".into(), wanted.to_string()]),
            ),
            ("getBlockHeight", json!(1_000)),
        ]);
        let recent = ledger.blockhash_heights(&wanted).unwrap().unwrap();
        // 148 blocks to go, and a bound that allows for a height of another fork.
        assert_eq!(
            (recent.block_height, recent.last_valid_block_height),
            (1_032, 1_180)
        );
        assert_eq!(x402::check_expiry(74, &recent).unwrap(), 1_180);
        assert!(x402::check_expiry(73, &recent).is_err());
        assert_eq!(recent.blockhash, wanted);
        let calls = node.1.lock().unwrap();
        assert_eq!(calls[0].1[0], RECENT_BLOCKHASHES);
        assert_eq!(calls[1].1[0]["minContextSlot"], 77);
        // A blockhash that the list lacks is no longer accepted: the height is not read.
        let (lapsed, node) = rpc(vec![("getAccountInfo", listed(&["a".into()]))]);
        assert_eq!(lapsed.blockhash_heights(&wanted).unwrap(), None);
        assert_eq!(node.1.lock().unwrap().len(), 1);
        // An answer without the list is an error, never an acceptance.
        let (odd, _) = rpc(vec![(
            "getAccountInfo",
            json!({"context": {"slot": 77}, "value": null}),
        )]);
        assert!(odd.blockhash_heights(&wanted).is_err());
    }

    #[test]
    fn the_rpc_reads_from_the_finalized_bank_whether_a_blockhash_is_expired() {
        let blockhash = Hash::new_from_array([7; 32]);
        for (value, expired) in [(json!(true), Some(false)), (json!(false), Some(true))] {
            let (rpc, node) = rpc(vec![(
                "isBlockhashValid",
                json!({"context":{"slot":9},"value":value}),
            )]);
            assert_eq!(rpc.blockhash_expired(&blockhash).ok(), expired);
            let calls = node.1.lock().unwrap();
            assert_eq!(calls[0].1[0], blockhash.to_string());
            assert_eq!(calls[0].1[1]["commitment"], "finalized");
        }
        // An answer that states no validity proves nothing.
        let (rpc, _) = rpc(vec![("isBlockhashValid", json!({"context":{"slot":9}}))]);
        assert!(rpc.blockhash_expired(&blockhash).is_err());
    }

    #[test]
    fn a_failed_simulation_keeps_the_ledgers_body_out_of_the_reason() {
        let (ledger, node) = rpc(vec![(
            "simulateTransaction",
            json!({"value": {"err": {"InstructionError": [2, {"Custom": 1}]}, "logs": ["secret"]}}),
        )]);
        let reason = ledger.simulate(&[1, 2, 3]).unwrap().unwrap();
        assert!(!reason.contains("Custom") && !reason.contains("secret"));
        assert_eq!(node.1.lock().unwrap()[0].1[1]["sigVerify"], false);
        let (fine, _) = rpc(vec![(
            "simulateTransaction",
            json!({"value": {"err": null}}),
        )]);
        assert_eq!(fine.simulate(&[1]).unwrap(), None);
        let (odd, _) = rpc(vec![("simulateTransaction", json!({"value": {}}))]);
        assert!(odd.simulate(&[1]).is_err());
    }
}
