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
//! ([`Limits::max_fee`]) and an hourly fee budget. The ledger must still accept the blockhash
//! and simulate the transaction.
//!
//! The seller's settlement time holds as in the baseline facilitator: the payment's blockhash
//! must lapse within `maxTimeoutSeconds` of blocks ([`x402::check_expiry`]), read from the
//! ledger's own list of recent blockhashes, and the offer's `expiresAt` is checked again right
//! before the key signs.
//!
//! One payment settles once. The service keeps each payment that it signed, by the SHA-256 of
//! its message, with the signed bytes and their signature, before it sends them. A second
//! request for the same payment signs nothing: it answers the outcome of the first one as the
//! ledger shows it now, with the same transaction. There is no one-at-a-time rule: a
//! Solana message carries a blockhash, not an account sequence, so settlements of different
//! payments run side by side.
//!
//! A submission whose answer is lost is not a failure. The service reads the outcome by the
//! signature and sends only the identical bytes again while their blockhash is valid; it never
//! builds a new transaction for the payment. The fee payer's signature is deterministic for its
//! message, so identical bytes are the only form the payment can take. The payment lapses when
//! a finalized block height is above the last valid block height of its blockhash and the
//! signature has no status: the reply then carries that lapse proof and the budget gets the
//! reserved fee back. After the submission no read failure is an error: the answer is pending
//! and names the transaction, until the ledger shows the outcome or the lapse.
//!
//! What this module keeps, it keeps in the process: the payments that it signed and the hour's
//! fee count are lost when the host restarts, and two hosts with one key do not share them. The
//! lasting record of what was admitted, reserved and settled is the host's
//! (`allowit_core::vendor::settlement_service`): it holds the answer of [`Service::settle_on`]
//! with its transaction, and bounds what its callers ask. This module is the rail's adapter
//! under that record.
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
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// The x402 protocol version that this service reads.
pub const VERSION: u64 = 2;
/// The network fee that all settlements of one hour pay at most, in lamports: the default of
/// the host facilitator's hourly budget, 5,000,000, about 330 Native payments.
pub const HOURLY_FEE_LAMPORTS: u128 = 5_000_000;
/// How long the service keeps a payment that it signed. A blockhash lapses after 150 blocks,
/// about 90 seconds, so a duplicate after this time can no longer land either.
pub const KEEP_SECONDS: u64 = 3_600;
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
/// The reason of a payment that this service already signed (x402 duplicate settlement
/// mitigation).
pub const DUPLICATE: &str = "duplicate_settlement";
/// The reason of a settlement that the hourly fee budget cannot hold; the host's name for it.
pub const BUDGET_EXHAUSTED: &str = "facilitator_fee_budget_exhausted";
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
}

/// Blocks added to a last valid height that was computed from a processed bank: more than the
/// processed banks of two forks differ by before one of them is finalized. A lapse is then
/// proven a few seconds later, and never while the payment can land.
pub const FORK_MARGIN_BLOCKS: u64 = 32;
/// The sysvar account that lists the ledger's recent blockhashes, newest first.
const RECENT_BLOCKHASHES: &str = "SysvarRecentB1ockHashes11111111111111111111";

fn malformed(method: &str) -> Error {
    Error::config(format!(
        "The Solana RPC answered {method} in a form that the rail does not read"
    ))
}

/// A payment that the service signed.
#[derive(Clone, Debug)]
struct Kept {
    wire: Vec<u8>,
    signature: [u8; 64],
    /// The upper bound of the last valid block height of its blockhash.
    bound: u64,
    fee: u64,
    /// The hour whose budget holds its fee.
    hour: u64,
    signed_at: u64,
    authorization: Authorization,
    destination: Address,
    mint: Address,
    /// The requirements that the payment was admitted for: a retry answers these alone.
    requirements: Value,
    /// How the payment ended, once the ledger showed it. An open payment is never forgotten.
    closed: Option<Closed>,
}

/// The end of a kept payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Closed {
    /// The ledger finalized it, paid or failed: every read gives the same answer again.
    Finalized,
    /// It lapsed, proven at this finalized block height; its fee went back to the budget once.
    Lapsed(u64),
}

#[derive(Default)]
struct Book {
    kept: HashMap<[u8; 32], Kept>,
    hour: u64,
    spent: u128,
}

/// The settlement service. [`SERVICE`] is the plugin's.
pub struct Service {
    hourly_fee: u128,
    book: Mutex<Option<Book>>,
}

/// The rail's settlement service, with the default hourly budget.
pub static SERVICE: Service = Service::new(HOURLY_FEE_LAMPORTS);

/// A refusal: its reason, a message that names the cause and the next step, and the payer when
/// the request names one.
struct Refusal(&'static str, String, Option<String>);

/// Why a payment got no reservation: the service keeps it already, or it is refused.
enum Reserved {
    Kept(Box<Kept>),
    Refused(Refusal),
}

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
    if !ledger
        .genesis_hash()?
        .starts_with(&DEVNET["solana:".len()..])
    {
        return Err(Error::config(
            "The facilitator's Solana RPC endpoint serves another network than Solana Devnet",
        ));
    }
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
    /// A service whose settlements of one hour pay at most `hourly_fee` lamports.
    pub const fn new(hourly_fee: u128) -> Self {
        Self {
            hourly_fee,
            book: Mutex::new(None),
        }
    }

    fn book<T>(&self, f: impl FnOnce(&mut Book) -> T) -> Result<T> {
        let mut guard = self
            .book
            .lock()
            .map_err(|_| Error::config("The settlement book is unavailable"))?;
        Ok(f(guard.get_or_insert_with(Book::default)))
    }

    /// Keep `admitted` and reserve its fee in the budget of the hour of `now`, before anything is
    /// signed. A refusal when the payment is already kept or the budget cannot hold the fee.
    fn reserve(&self, admitted: &Admitted, now: u64) -> Result<std::result::Result<(), Reserved>> {
        let hourly_fee = self.hourly_fee;
        self.book(|book| {
            // Only a payment that ended is forgotten, an hour after it was signed. One that is
            // being signed, or whose outcome the ledger has not shown, stays: forgetting it
            // would let a retry sign it again.
            book.kept.retain(|_, kept| {
                kept.closed.is_none() || now.saturating_sub(kept.signed_at) < KEEP_SECONDS
            });
            let payer = Some(admitted.authorization.payer.clone());
            if let Some(kept) = book.kept.get(&admitted.check.id) {
                return Err(Reserved::Kept(Box::new(kept.clone())));
            }
            // The hour of the budget never goes back: a request that carries an earlier time than
            // one before it counts in the later hour, and does not empty that hour's count.
            let hour = (now / 3_600).max(book.hour);
            if hour > book.hour {
                (book.hour, book.spent) = (hour, 0);
            }
            let fee = u128::from(admitted.check.fee);
            if book.spent.saturating_add(fee) > hourly_fee {
                return Err(Reserved::Refused(Refusal(
                    BUDGET_EXHAUSTED,
                    "The Allowit facilitator's network-fee budget of this hour is spent; settle again in the next hour.".into(),
                    payer,
                )));
            }
            book.spent += fee;
            book.kept.insert(
                admitted.check.id,
                Kept {
                    wire: Vec::new(),
                    signature: [0; 64],
                    bound: admitted.bound,
                    fee: admitted.check.fee,
                    hour,
                    signed_at: now,
                    authorization: admitted.authorization.clone(),
                    destination: admitted.check.destination,
                    mint: admitted.mint,
                    requirements: admitted.requirements.clone(),
                    closed: None,
                },
            );
            Ok(())
        })
    }

    /// The answer for a payment that the service keeps already. One that is signed answers its
    /// outcome on the ledger now, or pending with its transaction; one that another request is
    /// signing at this moment is a duplicate.
    fn known(&self, ledger: &dyn SettlementLedger, kept: &Kept) -> Settled {
        if kept.wire.is_empty() {
            return refused(duplicate(kept));
        }
        match self.reconcile(ledger, &kept.authorization.id, kept) {
            Ok(Some(settled)) => settled,
            Ok(None) | Err(_) => pending(kept),
        }
    }

    /// Record the end of `id`. A lapse gives its fee back to the hour's budget, once.
    fn close(&self, id: &[u8; 32], end: Closed) -> Result<()> {
        self.book(|book| {
            let hour = book.hour;
            let Some(kept) = book.kept.get_mut(id).filter(|kept| kept.closed.is_none()) else {
                return;
            };
            kept.closed = Some(end);
            if matches!(end, Closed::Lapsed(_)) && kept.hour == hour {
                book.spent = book.spent.saturating_sub(u128::from(kept.fee));
            }
        })
    }

    /// Give back the fee of `id` and forget it: nothing of it was signed.
    fn release(&self, id: &[u8; 32]) -> Result<()> {
        self.book(|book| {
            if let Some(kept) = book.kept.remove(id)
                && kept.hour == book.hour
            {
                book.spent = book.spent.saturating_sub(u128::from(kept.fee));
            }
        })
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
        // A payment that this service already signed is never signed or built again. A second
        // request for it answers what the ledger shows of the first one, with its transaction;
        // one that arrives while the first is being signed is refused as a duplicate.
        // Only for the requirements of the first request: the same payment under another
        // seller's requirements is checked as any request, and that check refuses it.
        if let Ok((requirements, wire)) = read(network, request)
            && let Ok(message) = message_of(&wire)
            && let Some(kept) = self.book(|book| {
                book.kept
                    .get(&crate::packets::message_hash(message))
                    .cloned()
            })?
            && kept.requirements == requirements
        {
            return Ok(self.known(ledger, &kept));
        }
        let admitted = match admit(ledger, network, signer.identity(), request, limits, now)? {
            Ok(admitted) => admitted,
            Err(refusal) => return Ok(refused(refusal)),
        };
        if let Err(refusal) = self.reserve(&admitted, now)? {
            return Ok(match refusal {
                Reserved::Kept(kept) if kept.requirements == admitted.requirements => {
                    self.known(ledger, &kept)
                }
                Reserved::Kept(kept) => refused(duplicate(&kept)),
                Reserved::Refused(refusal) => refused(refusal),
            });
        }
        let id = admitted.check.id;
        // The ledger reads of the admission took time: the offer is checked again at the time
        // of the signature, so the key signs no payment of an offer that expired meanwhile.
        // `now` is a whole second and so is the time that passed: one second is added, so a
        // fraction never hides the second in which the offer expires.
        if let Err((reason, message)) = offer_open(
            &admitted.requirements,
            now.saturating_add(started.elapsed().as_secs() + 1),
        ) {
            self.release(&id)?;
            return Ok(refused(Refusal(
                reason,
                message.to_owned(),
                Some(admitted.authorization.payer.clone()),
            )));
        }
        let signed = match sign(&admitted, signer) {
            Ok(signed) => signed,
            Err(error) => {
                // Nothing was signed, so nothing can land: the payment may settle again.
                self.release(&id)?;
                return Err(error);
            }
        };
        // Retained before it is sent: the signed bytes and their signature.
        let kept = self.book(|book| {
            book.kept.get_mut(&id).map(|kept| {
                kept.signature = signed.1;
                kept.wire = signed.0.clone();
                kept.clone()
            })
        })?;
        let Some(kept) = kept else {
            return Err(Error::config("The settlement book lost a kept payment"));
        };
        // An error answer leaves the outcome unknown: the ledger is read by the signature. From
        // here on nothing is an error: the payment can land, so the answer names it.
        let _ = ledger.submit(&kept.wire);
        let deadline = Instant::now() + limits.wait;
        loop {
            if let Ok(Some(settled)) = self.reconcile(ledger, &id, &kept) {
                return Ok(settled);
            }
            if Instant::now() >= deadline {
                return Ok(pending(&kept));
            }
            std::thread::sleep(poll);
        }
    }

    /// [`SettlementProvider::observe`] on `ledger`.
    pub fn observe_on(
        &self,
        ledger: &dyn SettlementLedger,
        network: &str,
        request: &Value,
        transaction: &[u8; 32],
    ) -> Result<Settled> {
        let (_, wire) =
            read(network, request).map_err(|Refusal(_, message, _)| Error::usage(message))?;
        if message_of(&wire).map(crate::packets::message_hash).ok() != Some(*transaction) {
            return Err(Error::usage(
                "The transaction is not the settlement of this request",
            ));
        }
        let kept = self.book(|book| book.kept.get(transaction).cloned())?;
        let Some(kept) = kept else {
            // Without the signature the ledger cannot be read for this payment.
            return Ok(Settled {
                reply: settle_reply(
                    false,
                    Some((
                        PENDING,
                        "This facilitator holds no signature for this payment any more; read the outcome by the transaction signature of the earlier reply.",
                    )),
                    None,
                    None,
                ),
                outcome: Outcome::Pending,
                authorization: None,
                transaction: Some(*transaction),
                fee_paid: None,
            });
        };
        Ok(match self.reconcile(ledger, transaction, &kept)? {
            Some(settled) => settled,
            None => pending(&kept),
        })
    }

    /// The outcome of `kept` as the ledger shows it now; `None` while it can still land.
    fn reconcile(
        &self,
        ledger: &dyn SettlementLedger,
        id: &[u8; 32],
        kept: &Kept,
    ) -> Result<Option<Settled>> {
        if let Some(Closed::Lapsed(finalized_height)) = kept.closed {
            return Ok(Some(lapsed(kept, finalized_height)));
        }
        // A failed read leaves the outcome unknown.
        let Ok(Observation {
            status,
            finalized_height,
        }) = ledger.observe(&kept.signature)
        else {
            return Ok(None);
        };
        let payer = Some(kept.authorization.payer.as_str());
        let settled = |outcome, reply, fee_paid: Option<u64>| Settled {
            reply,
            outcome,
            authorization: Some(kept.authorization.clone()),
            transaction: Some(*id),
            fee_paid: fee_paid.map(u128::from),
        };
        Ok(match status {
            Status::Pending => None,
            Status::Unknown if finalized_height <= kept.bound => {
                // The identical bytes again while their blockhash is valid; never a new
                // transaction. An error answer leaves the outcome unknown.
                let _ = ledger.submit(&kept.wire);
                None
            }
            Status::Unknown => {
                // The lapse proof: a finalized height past the bound and no status. It is kept:
                // a retry reads the same proof, and the fee goes back once.
                self.close(id, Closed::Lapsed(finalized_height))?;
                Some(lapsed(kept, finalized_height))
            }
            Status::Finalized { failed } => {
                // A receipt that the node cannot give now is read again later: the transaction
                // is on the ledger, and an error here would read as "nothing settled".
                let Ok(Some(receipt)) = ledger.transaction(&kept.signature) else {
                    return Ok(None);
                };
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
                self.close(id, Closed::Finalized)?;
                Some(settled(
                    if reason.is_none() {
                        Outcome::Settled
                    } else {
                        Outcome::Refused
                    },
                    settle_reply(reason.is_none(), reason, payer, Some(&kept.signature)),
                    Some(receipt.fee),
                ))
            }
        })
    }
}

/// The answer for a payment that lapsed, with its proof: a finalized height past the last valid
/// height of its blockhash and no status of its signature.
fn lapsed(kept: &Kept, finalized_height: u64) -> Settled {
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
fn paid(receipt: &Finalized, kept: &Kept) -> bool {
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

/// The refusal of a payment that this service keeps.
fn duplicate(kept: &Kept) -> Refusal {
    Refusal(
        DUPLICATE,
        "This facilitator keeps this payment from another request; send that request again for its outcome.".to_owned(),
        Some(kept.authorization.payer.clone()),
    )
}

/// The message of a signed transaction: a one-byte signature count, then the signatures.
fn message_of(wire: &[u8]) -> Result<&[u8]> {
    let count = usize::from(*wire.first().unwrap_or(&128));
    wire.get(1 + 64 * count..)
        .filter(|_| count < 128)
        .ok_or_else(|| Error::usage("The transaction is not a signed Solana transaction"))
}

fn pending(kept: &Kept) -> Settled {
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
    fn supported(&self, network: &str) -> Result<Supported> {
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
            })],
            signers_key: "solana:*".into(),
        })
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
        transaction: &[u8; 32],
    ) -> Result<Settled> {
        self.observe_on(&connect(network, endpoint)?, network, request, transaction)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_core::vendor::runtime::Transport;
    use std::sync::Arc;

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
