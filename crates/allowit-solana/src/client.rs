//! The agent's client: one payment from the agent's request to its outcome, through the
//! backend's execute and status routes.
//!
//! The backend is not trusted for what it answers. The client keeps its own request, checks the
//! prepared payment against it byte for byte before the agent's key signs
//! ([`crate::agent`]), and reads every later answer against what it retained: the prepared
//! payment cannot change after the signature, a signed payment must carry the agent's own
//! signature, and a receipt must be the receipt of those signed bytes and of the amount that
//! moved. With the agent's own RPC ([`Client::chain`]) the ledger decides, not the backend.
//! A deposit or redeem needs that ledger read to establish what the wallet received.
//!
//! The record of a request is written before each step that leaves the machine: the intent
//! before the prepare call, the agent's signature before the submit call. A repeat of a request
//! id continues that record and never signs a second payment. An unanswered call is unknown, not
//! failed: the same request id reads its status.
//!
//! A payment of a seller's challenge ([`Client::pay_seller`]) carries what it buys to the
//! server with its preparation and states it in its outcome, where the proof for the seller
//! reads it. When the seller's facilitator settles (x402 `exact`), the outcome holds the
//! payment authorization once the agent and the server signed it, and its status is
//! `submitted`: the client presents it to the seller and does not wait. The status of the same
//! request id later reads the settlement.
use crate::agent;
use crate::config::{Route, hex32};
use crate::networks;
use crate::packets::{self, Facilitator, PACKETS, PreparedDoc, ReceiptDoc, Request, SignedDoc};
use crate::runtime::{PublicProfile, Runtime};
use allowit_core::{
    PAYMENT_LIMIT,
    client::store::Store,
    transport::{
        http::{HttpClient, Method, Request as HttpRequest},
        rpc::Options,
    },
    vendor::{
        RuntimeProvider as _,
        error::{Error, Result},
        execution::{EXPLORER_KEY, FEE_CHARGED_KEY, LimitReport, Outcome, Quantity, Settlement},
        input::asset::AssetDisplay,
        paid_service::{PaidService, SettledBy},
        plugin::LinkKind,
        request_proof,
        runtime::{PacketProvider as _, Signer, Status},
        typed_request::operation_nonce,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use std::time::{Duration, Instant};

/// The backend route that prepares and submits an operation.
pub const EXECUTE_PATH: &str = "/api/native/execute";
/// The backend route that reads an operation.
pub const STATUS_PATH: &str = "/api/native/execute/status";
/// The backend route that reads the policy's spending limits without an operation.
const LIMITS_PATH: &str = "/api/native/limits";
/// The key of what a payment buys, in the preparation that the client sends and in an outcome
/// document.
pub const PAID_SERVICE_KEY: &str = "paidService";
/// How long the client waits between two reads of a pending operation.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
/// The longest wait that a caller may ask for.
pub const MAX_WAIT: Duration = Duration::from_secs(600);

/// What came back from one call to the backend.
pub enum Sent {
    /// An HTTP status and a body.
    Reply(u16, Vec<u8>),
    /// No whole answer: the request may or may not have arrived.
    Unanswered,
}

/// The backend, as the client reaches it: one authenticated POST of a JSON body to a path.
pub trait Backend {
    /// The origin that the calls go to. A retained request belongs to one origin.
    fn origin(&self) -> &str;
    fn post(&self, path: &str, body: &Value) -> Result<Sent>;
}

/// The caller's journal of requests, by record name.
pub trait Records {
    fn load(&self, name: &str) -> Result<Option<Value>>;
    /// Retain `record` durably before this returns.
    fn save(&self, name: &str, record: &Value) -> Result<()>;
}

impl Records for Store {
    fn load(&self, name: &str) -> Result<Option<Value>> {
        Store::load::<Value>(self, name)
    }
    fn save(&self, name: &str, record: &Value) -> Result<()> {
        Store::save(self, name, record)
    }
}

/// What the client retains of one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Record {
    pub version: u8,
    pub origin: String,
    pub request_id: String,
    pub profile: PublicProfile,
    pub request: Request,
    /// The prepared payment that the agent signed, once it signed.
    pub prepared: Option<PreparedDoc>,
    /// The agent's signature of that payment's message, base58.
    pub agent_signature: Option<String>,
    /// What the payment buys, when it pays a seller's challenge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_service: Option<PaidService>,
    /// The purchase context sent to the server, when its challenge id differs from the local
    /// context that binds the offer's terms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_paid_service: Option<PaidService>,
    /// The Unix time at which the seller's offer ends, when the challenge states one: no
    /// payment that could settle at it or later is signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offer_expires_at: Option<u64>,
    /// The signature of the transaction that settled a payment authorization, base58, once the
    /// agent's own ledger read showed it: a later read asks the ledger for that transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement: Option<String>,
    /// The slot of a finalized bank at which the agent's own ledger read found the blockhash of
    /// a payment authorization valid: only a later bank that no longer takes it proves a lapse
    /// ([`Runtime::read_authorization`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_at: Option<u64>,
    /// The Unix time at which the agent signed the payment, by the agent's clock: its own read
    /// of a payment authorization searches the history from it and dates a lapse after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<u64>,
    /// The first status read of an older authorization whose signing time was not recorded.
    /// This bounds the signing time from above, so it can date a lapse but cannot cut off history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_read_at: Option<u64>,
}

/// The backend's answer to an execute or status call. Fields that the client does not read are
/// ignored: nothing here is believed before it is checked.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Reply {
    prepared: Box<RawValue>,
    operation: Operation,
    #[serde(default)]
    signed_operation: Option<SignedDoc>,
    #[serde(default)]
    receipt: Option<ReceiptDoc>,
    /// What the server recorded that the operation pays for.
    #[serde(default)]
    paid_service: Option<Value>,
}
#[derive(Deserialize)]
struct Operation {
    status: Status,
}

/// The server's accounting display fields. They do not determine transaction status.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Accounting {
    fee_charged: Option<Value>,
    limits: Option<Value>,
    payment_limits: Option<Value>,
}

fn wallet_asset(config: &crate::config::WalletConfig) -> AssetDisplay {
    AssetDisplay {
        symbol: config.asset_symbol.clone(),
        decimals: config.decimals,
        name: config.asset_symbol.clone(),
        native: false,
    }
}

fn reported_units(value: &Value, asset: &AssetDisplay) -> Option<i128> {
    let stated: Quantity = serde_json::from_value(value.clone()).ok()?;
    if stated.asset.symbol != asset.symbol
        || stated.asset.decimals != asset.decimals
        || stated.asset.native != asset.native
    {
        return None;
    }
    stated
        .units
        .parse::<i128>()
        .ok()
        .filter(|units| *units >= 0)
}

fn reported_quantity(value: &Value, asset: &AssetDisplay) -> Option<Quantity> {
    // Keep display text under the rail's control.
    Some(Quantity::new(reported_units(value, asset)?, asset.clone()))
}

impl Accounting {
    fn payment_limit(&self, asset: &AssetDisplay) -> Option<Quantity> {
        let mut caps = self
            .payment_limits
            .as_ref()?
            .as_array()?
            .iter()
            .filter(|entry| entry["param"].as_str() == Some(PAYMENT_LIMIT));
        let cap = caps.next()?;
        if caps.next().is_some() {
            return None;
        }
        reported_quantity(&cap["limit"], asset)
    }

    fn limits(&self, asset: &AssetDisplay) -> Option<Vec<LimitReport>> {
        // The server owns the policy's cumulative counters. A legacy reply that
        // charges this operation to the wallet cannot prove debit-only totals.
        if self
            .fee_charged
            .as_ref()
            .is_some_and(|fee| reported_units(fee, asset) != Some(0))
        {
            return None;
        }
        self.limits
            .as_ref()?
            .as_array()?
            .iter()
            .map(|entry| {
                let param = entry["param"].as_str()?;
                if param.is_empty()
                    || param.len() > 128
                    || !param
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                {
                    return None;
                }
                Some(LimitReport {
                    param: param.to_owned(),
                    limit: reported_quantity(&entry["limit"], asset)?,
                    spent: reported_quantity(&entry["spent"], asset)?,
                    remaining: reported_quantity(&entry["remaining"], asset)?,
                })
            })
            .collect()
    }
}

/// The authenticated limits report for a Native wallet.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WalletLimits {
    /// The server's counted spending limits, when it could read the counters.
    pub limits: Option<Vec<LimitReport>>,
    /// The current `payment_limit` for one operation, which has no counter.
    pub payment_limit: Option<Quantity>,
}

pub(crate) fn wallet_limits(
    backend: &dyn Backend,
    profile: &PublicProfile,
) -> Result<WalletLimits> {
    // Vault figures come from installed on-chain state. This route reads server accounting.
    if profile.config().route == Route::Vault {
        return Ok(WalletLimits::default());
    }
    let (status, body) =
        match backend.post(LIMITS_PATH, &json!({"policyId": profile.policy_id()}))? {
            Sent::Reply(status, body) => (status, body),
            Sent::Unanswered => {
                return Err(uncertain(
                    "The Allowit server did not answer the limits read.",
                ));
            }
        };
    match status {
        404 => Ok(WalletLimits::default()),
        200..=299 => {
            let accounting: Accounting = serde_json::from_slice(&body)
                .map_err(|_| uncertain("The Allowit server's answer is not a limits report."))?;
            let asset = wallet_asset(profile.config());
            Ok(WalletLimits {
                limits: accounting.limits(&asset),
                payment_limit: accounting.payment_limit(&asset),
            })
        }
        _ => Err(refusal(status, &body)),
    }
}

/// The agent's client for one wallet profile.
pub struct Client<'a> {
    pub backend: &'a dyn Backend,
    pub records: &'a dyn Records,
    pub profile: &'a PublicProfile,
    pub agent: &'a dyn Signer,
    pub clock: &'a dyn Fn() -> Result<u64>,
    /// The agent's own view of the ledger, when it has an RPC endpoint. With it the client reads
    /// receipts and lapses itself and does not take the backend's word for them.
    pub chain: Option<&'a Runtime>,
    pub sleep: &'a dyn Fn(Duration),
}

fn uncertain(what: &str) -> Error {
    Error::uncertain(format!(
        "{what} Read the original request ID with status; do not start a replacement payment."
    ))
}

/// A refusal of the backend: its status, its stable code and its text, where it gives them.
/// A 503 or 504 `network_unavailable` says that the server sent nothing to the network: it
/// keeps the exit code of a network that did not answer, and the caller sends the same request
/// ID again. A 409 `policy_denied` takes the exit code of a policy denial, with the rule and the
/// error that denied.
fn refusal(status: u16, body: &[u8]) -> Error {
    let reply: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let text = |key: &str| reply.get(key).and_then(Value::as_str).map(str::to_owned);
    let message = text("error")
        .or_else(|| text("message"))
        .unwrap_or_else(|| "the server gave no reason".to_owned());
    match text("code") {
        Some(code) => {
            let unavailable = matches!(status, 503 | 504)
                && code == allowit_core::vendor::owner_session::NETWORK_UNAVAILABLE;
            let denied = status == 409 && code == POLICY_DENIED_CODE;
            let mut refused = Error::refused(status, code, message);
            if unavailable {
                refused.code = crate::plugin::NETWORK_UNAVAILABLE;
            }
            if denied {
                refused.code = POLICY_DENIED;
                // The rule that denied and its error, where each is a plain identifier: a host
                // names them, and nothing else of the server's details.
                let identifier = |key: &str| {
                    reply["details"][key]
                        .as_str()
                        .filter(|value| {
                            !value.is_empty()
                                && value.len() <= 64
                                && value
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        })
                        .map(|value| (key.to_owned(), Value::from(value)))
                };
                let details: serde_json::Map<String, Value> = ["rule", "error"]
                    .into_iter()
                    .filter_map(identifier)
                    .collect();
                if !details.is_empty() {
                    refused = refused.with_details(Value::Object(details));
                }
            }
            refused
        }
        None => Error::api(status, message),
    }
}

/// The server's code of an operation that the policy denied.
const POLICY_DENIED_CODE: &str = "policy_denied";

/// The exit code of a policy denial in the shared CLI exit table.
const POLICY_DENIED: i32 = 20;

fn record_name(request: &Request) -> String {
    hex32::encode(&request.nonce)
}

/// The longest wait for one answer of the backend: an evaluation can take minutes.
const BACKEND_TIMEOUT: Duration = Duration::from_secs(180);

/// The backend over HTTPS. Each call carries the agent's request proof of exactly its path and
/// the canonical form of its body.
pub struct HttpBackend<'a> {
    http: HttpClient,
    origin: String,
    agent: &'a dyn Signer,
    clock: &'a dyn Fn() -> Result<u64>,
}

impl<'a> HttpBackend<'a> {
    pub fn new(
        origin: &str,
        agent: &'a dyn Signer,
        clock: &'a dyn Fn() -> Result<u64>,
    ) -> Result<Self> {
        Ok(Self {
            http: HttpClient::new(Options {
                timeout: BACKEND_TIMEOUT,
                max_response_bytes: 1_048_576,
                no_proxy: false,
                connect_timeout: None,
            })
            .map_err(|_| Error::config("Cannot initialize the transport to the Allowit server"))?,
            origin: allowit_core::vendor::config::parse_origin(origin)?,
            agent,
            clock,
        })
    }
}

impl Backend for HttpBackend<'_> {
    fn origin(&self) -> &str {
        &self.origin
    }
    fn post(&self, path: &str, body: &Value) -> Result<Sent> {
        let encode = || Error::config("Cannot encode the request to the Allowit server");
        let canonical = serde_json_canonicalizer::to_vec(body).map_err(|_| encode())?;
        let proof = request_proof::authorize(
            crate::proof::request_proof_protocol(),
            self.agent.identity(),
            (self.clock)()?,
            path,
            &canonical,
            |digest| self.agent.sign_hash(digest),
        )?;
        let bytes = serde_json::to_vec(body).map_err(|_| encode())?;
        let headers = [
            ("Authorization".to_owned(), proof),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ];
        // This query requests display fields only. The proof binds the route and its body.
        let query = if matches!(path, EXECUTE_PATH | STATUS_PATH) {
            "?include=limits"
        } else {
            ""
        };
        let answer = self.http.send(
            HttpRequest {
                method: Method::Post,
                url: &format!("{}{path}{query}", self.origin),
                headers: &headers,
                body: Some(&bytes),
            },
            None,
        );
        Ok(match answer {
            Ok(response) => Sent::Reply(response.status, response.body),
            Err(_) => Sent::Unanswered,
        })
    }
}

impl Client<'_> {
    fn check(&self) -> Result<()> {
        self.profile.validate()?;
        if self.agent.identity() != self.profile.config().agent {
            return Err(Error::config(
                "The agent key differs from the wallet profile's agent",
            ));
        }
        Ok(())
    }

    fn call(&self, path: &str, body: Value) -> Result<Reply> {
        let (status, bytes) = match self.backend.post(path, &body)? {
            Sent::Reply(status, bytes) => (status, bytes),
            Sent::Unanswered => {
                return Err(uncertain("The Allowit server did not answer."));
            }
        };
        if !(200..300).contains(&status) {
            return Err(refusal(status, &bytes));
        }
        serde_json::from_slice(&bytes)
            .map_err(|_| uncertain("The Allowit server's answer is not an operation."))
    }

    fn load(&self, name: &str) -> Result<Option<Record>> {
        self.records
            .load(name)?
            .map(|value| {
                serde_json::from_value::<Record>(value).map_err(|_| {
                    Error::config("The request journal holds a record that this rail did not write")
                })
            })
            .transpose()
    }

    fn save(&self, record: &Record) -> Result<()> {
        self.records.save(
            &record_name(&record.request),
            &serde_json::to_value(record)
                .map_err(|_| Error::config("Cannot encode the request record"))?,
        )
    }

    /// The record of `request_id`, checked against this client: the same backend and profile,
    /// and the same request and purchase when the caller states them, or a refusal.
    fn retained(
        &self,
        request: Option<(&Request, Option<&PaidService>)>,
        request_id: &str,
    ) -> Result<Option<Record>> {
        let name = hex32::encode(&operation_nonce(self.profile.policy_id(), request_id));
        let Some(record) = self.load(&name)? else {
            return Ok(None);
        };
        if record.version != 1
            || record.origin != self.backend.origin()
            || record.request_id != request_id
            || record.profile != *self.profile
            || record_name(&record.request) != name
            || request.is_some_and(|(request, paid)| {
                record.request != *request || record.paid_service.as_ref() != paid
            })
        {
            return Err(Error::config(
                "The original request ID already binds different input",
            ));
        }
        Ok(Some(record))
    }

    /// Read the backend's `reply` against `record` and say where the payment stands. `search`
    /// lets the agent's own read of a payment authorization search the wallet's history; a
    /// read that hands the authorization over does not.
    fn outcome(&self, record: &Record, reply: &Reply, search: bool) -> Result<Outcome> {
        // The prepared payment is the agent's request, whatever the backend says about it.
        let (prepared, _) = agent::check_retained_prepared(
            self.profile,
            &record.request,
            reply.prepared.get().as_bytes(),
        )?;
        if record
            .prepared
            .as_ref()
            .is_some_and(|kept| *kept != prepared)
        {
            return Err(uncertain(
                "The Allowit server returned another prepared payment than the agent signed.",
            ));
        }
        // What the payment buys is the agent's own record of it. A server that states its
        // record, which the owner reads, must state the same purchase; an answer without it
        // states nothing.
        if let Some(stated) = reply
            .paid_service
            .as_ref()
            .filter(|stated| !stated.is_null())
            && serde_json::from_value::<PaidService>(stated.clone())
                .ok()
                .as_ref()
                != record
                    .server_paid_service
                    .as_ref()
                    .or(record.paid_service.as_ref())
        {
            return Err(uncertain(
                "The Allowit server recorded another purchase than the agent's payment buys.",
            ));
        }
        // The seller's facilitator settles the payment: the signed payment is an authorization.
        let seller_settles = prepared.request.facilitator().is_some();
        let mut signature = None;
        let mut authorization = None;
        let mut receipt = None;
        let mut lapsed = false;
        // Whether the agent's own ledger proves that a payment the server released cannot land.
        let mut ended = false;
        if let Some(signed) = &reply.signed_operation {
            let transaction = signed.validate()?;
            let ours = record
                .agent_signature
                .as_deref()
                .and_then(|text| bs58::decode(text).into_vec().ok());
            if signed.prepared != prepared
                || ours.as_deref() != Some(&signed.agent_signature()?[..])
            {
                return Err(uncertain(
                    "The Allowit server returned a signed payment that the agent did not sign.",
                ));
            }
            signature = transaction.map(|signature| bs58::encode(signature).into_string());
            if transaction.is_none() {
                authorization = Some(signed.wire.as_str());
            }
            let packet = packets::signed(signed)?;
            if let Some(chain) = self.chain {
                // The agent's own ledger read decides.
                if seller_settles {
                    (receipt, lapsed) =
                        self.read_authorization(chain, record, reply, &packet, search)?;
                } else {
                    receipt = chain
                        .observe(&packet)?
                        .map(|receipt| packets::decode::<ReceiptDoc>(&receipt.0))
                        .transpose()?;
                    if receipt.is_none() {
                        if reply.operation.status == Status::Failed {
                            // A new payment may follow a released one, so its lapse needs a
                            // proof that rests neither on the server's height nor on the node's
                            // memory of the signature.
                            ended = chain.payment_ended(signed, &packet).unwrap_or(false);
                            lapsed = ended;
                        } else {
                            // The lapse: a payment that the server sends is `prepared` again.
                            lapsed = chain.status(&packet)? == Status::Prepared;
                        }
                    }
                }
            } else if let Some(claimed) = &reply.receipt {
                PACKETS.verify_receipt(&packets::receipt(claimed)?.0, &packet.0)?;
                // The journal keeps the carrier that the verified receipt names: a later read
                // with the agent's own RPC recovers the payment from it while the backend is
                // unavailable.
                if seller_settles {
                    self.keep(record, Some(claimed.signature.clone()), None)?;
                }
                // Signed vault operations bind the minimum output. The actual credit and
                // finality need the agent's own observation of the ledger. So does a failure: the
                // server's word for it does not show that the signed bytes can no longer land.
                if prepared.request.operation.is_none() && !claimed.failed {
                    receipt = Some(claimed.clone());
                }
            }
        } else if reply.receipt.is_some() {
            return Err(uncertain(
                "The Allowit server returned a receipt without the signed payment.",
            ));
        }
        // Execute and status can include the wallet's live counters alongside a receipt.
        // Only the ledger receipt is bound to this operation's settlement.
        let status = match &reply.operation.status {
            Status::Failed if !seller_settles && !ended => Status::SubmissionUnknown,
            status => status.clone(),
        };
        Self::payment_outcome(
            record,
            &prepared,
            status,
            signature,
            authorization,
            receipt,
            lapsed,
        )
    }

    /// Format the payment and its ledger evidence for both online and offline status reads.
    fn payment_outcome(
        record: &Record,
        prepared: &PreparedDoc,
        backend_status: Status,
        mut signature: Option<String>,
        authorization: Option<&str>,
        receipt: Option<ReceiptDoc>,
        lapsed: bool,
    ) -> Result<Outcome> {
        let network = &prepared.config.network;
        let seller_settles = prepared.request.facilitator().is_some();
        // The transaction of a settled authorization is the facilitator's: its receipt names it.
        if let Some(receipt) = receipt.as_ref().filter(|_| signature.is_none()) {
            signature = Some(receipt.signature.clone());
        }
        let status = match (&receipt, backend_status) {
            (Some(receipt), _) if receipt.failed => Status::Failed,
            (Some(_), _) => Status::Confirmed,
            // The lapse that the agent's own RPC proved: the bytes never ran and cannot run.
            (None, _) if lapsed && seller_settles => Status::Failed,
            // The server released the payment, and the agent's own ledger proves its end: it
            // paid nothing, and its request ID never pays.
            (None, Status::Failed) if lapsed => Status::Failed,
            (None, _) if lapsed => Status::Prepared,
            // A final status needs its receipt. Without one the outcome is still open.
            (None, Status::Confirmed | Status::Failed) => Status::SubmissionUnknown,
            // A signature of the agent is out: "prepared" is the backend's word, not a proof.
            (None, Status::Prepared) if record.agent_signature.is_some() => {
                Status::SubmissionUnknown
            }
            (None, status) => status,
        };
        let mut document = json!({
            "requestId": record.request_id,
            "status": status,
            "network": network,
            "transactionHash": hex32::encode(&prepared.transaction_hash),
        });
        if let Some(text) = signature {
            if let Some(link) = networks::explorer(network, LinkKind::Transaction, &text) {
                document[EXPLORER_KEY] = link.into();
            }
            document["signature"] = text.into();
        }
        if lapsed {
            document["lapsed"] = true.into();
        }
        if let Some(context) = &record.paid_service {
            document[PAID_SERVICE_KEY] = serde_json::to_value(context)
                .map_err(|_| Error::config("Cannot encode the purchase"))?;
        }
        if let Some(transaction) = authorization {
            document[crate::x402::AUTHORIZATION_KEY] = json!({
                "transaction": transaction,
                "lastValidBlockHeight": prepared.last_valid_block_height,
                "blockHeight": prepared.observed_height,
            });
        }
        if let Some(receipt) = &receipt {
            let asset = wallet_asset(&prepared.config);
            // The server or the seller's facilitator pays the network fee in SOL.
            document[FEE_CHARGED_KEY] = json!(Quantity::new(0, asset.clone()));
            let settlement = Settlement {
                height: receipt.slot,
                fee: Quantity::new(i128::from(receipt.fee_lamports), networks::native_display()),
                // What the operation moved in the wallet's token: a transfer's or a deposit's
                // amount, the assets that a redeem gave back.
                amount: match (&receipt.received, prepared.request.operation) {
                    (Some(received), Some(op)) if op.kind == crate::packets::OpKind::Redeem => {
                        Some(Quantity::new(i128::from(received.units), asset))
                    }
                    _ => receipt
                        .transfer
                        .as_ref()
                        .map(|transfer| Quantity::new(i128::from(transfer.units), asset)),
                },
            };
            document[Settlement::KEY] = serde_json::to_value(settlement)
                .map_err(|_| Error::config("Cannot encode the settlement"))?;
        }
        Ok(Outcome { document, status })
    }

    /// Read the carrier already recorded by this client when the backend cannot answer.
    fn read_retained_carrier(&self, record: &Record) -> Result<Option<Outcome>> {
        let (Some(chain), Some(prepared), Some(carrier), Some(agent)) = (
            self.chain,
            record.prepared.as_ref(),
            record.settlement.as_deref(),
            record.agent_signature.as_deref(),
        ) else {
            return Ok(None);
        };
        if prepared.config != *self.profile.config() || prepared.request != record.request {
            return Ok(None);
        }
        let (Some(carrier), Some(agent)) = (decode_signature(carrier), decode_signature(agent))
        else {
            return Ok(None);
        };
        let Some(receipt) = chain.observe_prepared_carrier(prepared, &carrier, &agent)? else {
            return Ok(None);
        };
        let receipt: ReceiptDoc = packets::decode(&receipt.0)?;
        let mut wire = STANDARD
            .decode(&receipt.wire)
            .map_err(|_| Error::config("Invalid transaction of the ledger"))?;
        // The verified carrier adds the fee payer's signature to the seller's authorization.
        wire[1..65].fill(0);
        let authorization = STANDARD.encode(wire);
        Self::payment_outcome(
            record,
            prepared,
            Status::SubmissionUnknown,
            None,
            Some(&authorization),
            Some(receipt),
            false,
        )
        .map(Some)
    }

    /// The agent's own ledger read of the payment authorization `packet` of `record`: the
    /// receipt of the transaction that carried it, or whether it lapsed. A settled
    /// authorization is read by the signature of that transaction when the journal or the
    /// server names one: the ledger shows whether that transaction carried it, and later
    /// activity of the wallet's account does not hide it. Else, with `search`, the wallet's
    /// history is searched for it ([`Runtime::read_authorization`]). The journal keeps what the
    /// read showed: the transaction that carried it, a failed one too, and the bank at which
    /// its blockhash was valid, which a later proof of its lapse needs. The bank observation
    /// can be retained even when neither history read answers. The read is the agent's own
    /// check of the server's word, and no failure of it keeps the authorization from the
    /// caller, since only the seller can settle it. A read without `search` hands over a fresh
    /// authorization after checking its blockhash.
    fn read_authorization(
        &self,
        chain: &Runtime,
        record: &Record,
        reply: &Reply,
        packet: &allowit_core::vendor::runtime::Signed,
        search: bool,
    ) -> Result<(Option<ReceiptDoc>, bool)> {
        let named = record
            .settlement
            .as_deref()
            .or(reply
                .receipt
                .as_ref()
                .map(|claimed| claimed.signature.as_str()))
            .and_then(decode_signature);
        let known = crate::runtime::AuthorizationKnown {
            carrier: named.as_ref(),
            valid_at: record.valid_at,
            signed_at: record.signed_at,
            legacy_read_at: record.legacy_read_at,
        };
        let Ok(read) = chain.read_authorization(packet, known, search) else {
            return Ok((None, false));
        };
        let receipt = read
            .receipt
            .map(|receipt| packets::decode::<ReceiptDoc>(&receipt.0))
            .transpose()?;
        let carrier = read
            .carrier
            .map(|carrier| bs58::encode(carrier).into_string());
        self.keep(record, carrier, read.valid_at)?;
        Ok((receipt, read.lapsed))
    }

    /// Add to the journal of `record` the carrier and the bank observation that a read showed.
    /// A carrier replaces the one kept; a bank observation already kept stays.
    fn keep(&self, record: &Record, carrier: Option<String>, valid_at: Option<u64>) -> Result<()> {
        // The journal as it stands: a read of an earlier round may have added to it.
        let kept = self
            .load(&record_name(&record.request))?
            .filter(|kept| kept.request_id == record.request_id && kept.prepared == record.prepared)
            .unwrap_or_else(|| record.clone());
        let next = Record {
            settlement: carrier.or_else(|| kept.settlement.clone()),
            valid_at: kept.valid_at.or(valid_at),
            ..kept.clone()
        };
        if next != kept {
            self.save(&next)?;
        }
        Ok(())
    }

    fn read(&self, record: &Record, search: bool) -> Result<Outcome> {
        // Save the first status-read time before contacting either endpoint.
        let mut updated;
        let record = if search
            && record.request.facilitator().is_some()
            && record.agent_signature.is_some()
            && record.signed_at.is_none()
            && record.valid_at.is_none()
            && record.legacy_read_at.is_none()
            && let Ok(now) = (self.clock)()
        {
            updated = record.clone();
            updated.legacy_read_at = Some(now);
            self.save(&updated)?;
            &updated
        } else {
            record
        };
        match self.call(
            STATUS_PATH,
            json!({"policyId": self.profile.policy_id(), "requestId": record.request_id}),
        ) {
            // A reply without the signed payment says nothing of a carrier that the journal
            // names: the agent's own read of that carrier decides.
            Ok(reply) if reply.signed_operation.is_none() => {
                match self.read_retained_carrier(record).ok().flatten() {
                    Some(outcome) => Ok(outcome),
                    None => self.outcome(record, &reply, search),
                }
            }
            Ok(reply) => self.outcome(record, &reply, search),
            Err(error) => self
                .read_retained_carrier(record)
                .ok()
                .flatten()
                .ok_or(error),
        }
    }

    /// Read until the payment is final or `wait` is over.
    fn poll(&self, record: &Record, mut outcome: Outcome, wait: Duration) -> Result<Outcome> {
        let end = Instant::now() + wait.min(MAX_WAIT);
        while matches!(
            outcome.status,
            Status::Submitted | Status::SubmissionUnknown
        ) && Instant::now() + POLL_INTERVAL <= end
        {
            (self.sleep)(POLL_INTERVAL);
            // An earlier poll may have recorded a carrier or a blockhash observation.
            let kept = self.retained(None, &record.request_id)?;
            outcome = self.read(kept.as_ref().unwrap_or(record), true)?;
        }
        Ok(outcome)
    }

    /// The request that `request_id` names for a transfer of `units` to `recipient`.
    pub fn request(&self, request_id: &str, recipient: &str, units: u64) -> Result<Request> {
        self.check()?;
        agent::request(self.profile, request_id, recipient, units)
    }

    /// Pay `units` to `recipient` under `request_id`: the payee's wallet address, whose
    /// associated token account of the wallet's mint the payment credits. Wait up to `wait`
    /// for the outcome. A repeat of the id continues the retained request.
    pub fn execute(
        &self,
        request_id: &str,
        recipient: &str,
        units: u64,
        wait: Duration,
    ) -> Result<Outcome> {
        self.execute_operation(request_id, recipient, units, None, wait)
    }

    /// [`Self::execute`] for the operation `op`: a transfer when it is `None`, else a contract
    /// wallet's deposit into, or redeem from, the tokenized vault whose state is `recipient`.
    pub fn execute_operation(
        &self,
        request_id: &str,
        recipient: &str,
        units: u64,
        op: Option<crate::packets::VaultOp>,
        wait: Duration,
    ) -> Result<Outcome> {
        self.check()?;
        let request = agent::operation(self.profile, request_id, recipient, units, op)?;
        self.run(request_id, request, None, None, wait)
    }

    /// Pay the seller's challenge whose operation context is `context`, under `request_id`:
    /// its amount to its recipient, the seller's wallet address. When the payer settles, the
    /// wallet's server sends the payment, and the outcome is the settled transaction that the
    /// proof presents; a wallet of every kind pays so. When the seller settles (x402 `exact`),
    /// a Native wallet signs a payment authorization with `facilitator`, the seller's
    /// facilitator as the challenge names it; the outcome is `submitted` with that
    /// authorization, and this call does not wait for the settlement. A contract wallet is
    /// refused such an offer before anything is signed. A new payment needs the cached offer.
    /// If supplied, `offer_expires_at` must agree with the offer's Unix deadline. A retained
    /// payment uses the offer terms, the facilitator and the deadline in its journal; a
    /// facilitator or a deadline that the caller names must be the journaled one.
    pub fn pay_seller(
        &self,
        request_id: &str,
        context: &PaidService,
        facilitator: Option<Facilitator>,
        offer_expires_at: Option<u64>,
        wait: Duration,
    ) -> Result<Outcome> {
        self.check()?;
        let retained = self.retained_purchase(request_id, context)?;
        let offer = if retained.is_none()
            && (context.settled_by == SettledBy::Payer
                || self.profile.config().route == crate::config::Route::Native)
        {
            let now = (self.clock)()?;
            let remembered = crate::x402::remembered_at(context, now)?;
            Some(remembered.ok_or_else(|| {
                Error::usage(
                    "The seller's offer is no longer at hand. Read the seller's offer again.",
                )
            })?)
        } else {
            None
        };
        let offer_expires_at = if let Some(offer) = &offer {
            if offer_expires_at.is_some() && offer_expires_at != offer.expires_at {
                return Err(Error::usage(
                    "The payment names another deadline than the seller's offer.",
                ));
            }
            offer.expires_at
        } else {
            // A retained payment keeps the deadline that its journal holds: a caller that
            // names another one asks for another payment than the retained one.
            let kept = retained.as_ref().and_then(|record| record.offer_expires_at);
            if retained.is_some() && offer_expires_at.is_some() && offer_expires_at != kept {
                return Err(Error::usage(
                    "The payment names another deadline than its retained request. Nothing was signed.",
                ));
            }
            kept
        };
        let guard = match &retained {
            Some(record) => record
                .request
                .purchase
                .as_ref()
                .and_then(|purchase| purchase.guard),
            None => Some(packets::PurchaseGuard {
                expires_at: offer_expires_at,
            }),
        };
        // A retained purchase continues with its journaled request: its facilitator too, when
        // the caller names none. A facilitator that the caller names must be that one.
        let request = match (&retained, facilitator) {
            (Some(record), None) => record.request.clone(),
            (_, facilitator) => {
                agent::purchase_with_guard(self.profile, request_id, context, facilitator, guard)?
            }
        };
        let server_context = match retained {
            Some(record) => record.server_paid_service,
            None => offer
                .as_ref()
                .map(|offer| {
                    if context.settled_by == SettledBy::Seller {
                        let (fee_payer, memo, settle_within) =
                            crate::x402::facilitated_at(offer, request_id, (self.clock)()?)?;
                        if request.facilitator().is_none_or(|named| {
                            named.fee_payer != fee_payer.to_string()
                                || named.memo != memo
                                || named.settle_within != settle_within
                        }) {
                            return Err(Error::usage(
                                "The payment names different settlement terms than the seller's offer.",
                            ));
                        }
                    }
                    crate::x402::server_context(offer)
                })
                .transpose()?,
        };
        self.run(
            request_id,
            request,
            Some((context, server_context)),
            offer_expires_at,
            wait,
        )
    }

    /// The facilitator that the retained request of `request_id` names, when that request pays
    /// the challenge of `context`: what a later run of the request continues with.
    pub fn retained_facilitator(
        &self,
        request_id: &str,
        context: &PaidService,
    ) -> Result<Option<Facilitator>> {
        Ok(self
            .retained_purchase(request_id, context)?
            .and_then(|record| record.request.facilitator().cloned()))
    }

    /// The retained request of `request_id`, when it pays the challenge of `context`: its
    /// facilitator and the end of its offer are what a later run of the request continues with.
    pub fn retained_purchase(
        &self,
        request_id: &str,
        context: &PaidService,
    ) -> Result<Option<Record>> {
        Ok(self
            .retained(None, request_id)?
            .filter(|record| record.paid_service.as_ref() == Some(context)))
    }

    /// Take `request` from the agent's intent to its outcome. `paid` is what it buys, when it
    /// pays a seller's challenge, and `offer_expires_at` when the seller's offer ends.
    fn run(
        &self,
        request_id: &str,
        request: Request,
        paid: Option<(&PaidService, Option<PaidService>)>,
        offer_expires_at: Option<u64>,
        wait: Duration,
    ) -> Result<Outcome> {
        // A payment authorization waits for the seller, not for this call: its outcome is read
        // once, and waiting would only spend its validity.
        let seller_settles = request.facilitator().is_some();
        let paid_service = paid.as_ref().map(|(context, _)| *context);
        let mut record = match self.retained(Some((&request, paid_service)), request_id)? {
            // The agent signed already: this call reads, and signs nothing more. A payment
            // authorization is handed over again at once; [`Self::status`] searches for it.
            Some(record) if record.agent_signature.is_some() => {
                let outcome = self.read(&record, !seller_settles)?;
                if seller_settles {
                    return Ok(outcome);
                }
                return self.poll(&record, outcome, wait);
            }
            // The end of the offer that the intent was retained under stays its end.
            Some(mut record) => {
                record.offer_expires_at = record.offer_expires_at.or(offer_expires_at);
                record
            }
            None => Record {
                version: 1,
                origin: self.backend.origin().into(),
                request_id: request_id.into(),
                profile: self.profile.clone(),
                request: request.clone(),
                prepared: None,
                agent_signature: None,
                paid_service: paid_service.cloned(),
                server_paid_service: paid.and_then(|(_, server)| server),
                offer_expires_at,
                settlement: None,
                valid_at: None,
                signed_at: None,
                legacy_read_at: None,
            },
        };
        // The intent is retained before the backend hears of it.
        self.save(&record)?;
        let mut body = json!({"policyId": self.profile.policy_id(), "requestId": request_id,
            "phase": "prepare", "request": request});
        // Only the payment of a seller's challenge names what it buys.
        if let Some(context) = record
            .server_paid_service
            .as_ref()
            .or(record.paid_service.as_ref())
        {
            body[PAID_SERVICE_KEY] = serde_json::to_value(context)
                .map_err(|_| Error::config("Cannot encode the purchase"))?;
        }
        let reply = self.call(EXECUTE_PATH, body)?;
        if reply.operation.status != Status::Prepared || reply.signed_operation.is_some() {
            return Err(uncertain(
                "The Allowit server answered a prepare call with another state than prepared.",
            ));
        }
        let prepared = reply.prepared.get().as_bytes();
        let now = (self.clock)()?;
        let (doc, _) = agent::check_prepared(self.profile, &request, prepared, now)?;
        if let Some(expires_at) = record.offer_expires_at {
            within_offer(&doc, expires_at, now)?;
        }
        let signature = agent::sign(self.profile, &request, prepared, self.agent, now)?;
        record.prepared = Some(doc);
        record.agent_signature = Some(bs58::encode(&signature.bytes).into_string());
        record.signed_at = Some(now);
        // The signature is retained before it leaves: from here the id only reads.
        self.save(&record)?;
        let reply = self.call(
            EXECUTE_PATH,
            json!({"policyId": self.profile.policy_id(), "requestId": request_id,
                "phase": "submit", "agentSignature": signature}),
        )?;
        // A fresh authorization goes to the caller at once: its read searches no history.
        let outcome = self.outcome(&record, &reply, !seller_settles)?;
        if seller_settles {
            return Ok(outcome);
        }
        self.poll(&record, outcome, wait)
    }

    /// Where the payment that `request_id` retains stands, waiting up to `wait`.
    pub fn status(&self, request_id: &str, wait: Duration) -> Result<Outcome> {
        self.check()?;
        let record = self
            .retained(None, request_id)?
            .ok_or_else(|| Error::usage("This request ID has no retained payment"))?;
        let outcome = self.read(&record, true)?;
        self.poll(&record, outcome, wait)
    }
}

fn decode_signature(text: &str) -> Option<[u8; 64]> {
    bs58::decode(text).into_vec().ok()?.try_into().ok()
}

/// Check the expiry that the signed instructions enforce against the ledger's clock.
fn within_offer(doc: &PreparedDoc, expires_at: u64, now: u64) -> Result<()> {
    if now >= expires_at {
        return Err(Error::usage(
            "The seller's offer has expired. Request the resource again for a new offer.",
        ));
    }
    let deadline = doc
        .vault
        .as_ref()
        .map(|binding| binding.expires_at)
        .or_else(|| doc.request.purchase_deadline());
    let Some(deadline) = deadline else {
        return Err(Error::usage(
            "The payment does not enforce the seller's offer expiry. Request the resource again for a new offer.",
        ));
    };
    if deadline > expires_at {
        let lands_by = deadline - 1;
        return Err(Error::usage(format!(
            "The seller's offer ends at {expires_at}, and this payment could still settle until {lands_by}: the seller could refuse it after the money moved. Nothing was signed. Request the resource again for a new offer."
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packets::tests::key;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// One HTTP exchange on a local socket: the request as received, and `reply` sent back.
    fn exchange(
        reply: impl AsRef<str> + Send + 'static,
    ) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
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
            stream.write_all(reply.as_ref().as_bytes()).unwrap();
            seen
        });
        (origin, server)
    }

    #[test]
    fn a_call_carries_the_agents_proof_of_its_path_and_body() {
        let agent = key(2);
        let clock = || Ok(1_800_000_000);
        let (origin, server) = exchange(
            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: 44\r\nConnection: close\r\n\r\n{\"error\":\"stopped\",\"code\":\"wallet_paused\"}  ",
        );
        let backend = HttpBackend::new(&origin, &agent, &clock).unwrap();
        assert_eq!(backend.origin(), origin);
        let body = json!({"requestId": "r1", "policyId": "p", "phase": "prepare"});
        let Sent::Reply(status, answer) = backend.post(EXECUTE_PATH, &body).unwrap() else {
            panic!("the server answered");
        };
        assert_eq!(status, 409);
        let refused = refusal(status, &answer);
        assert_eq!(refused.api_code.as_deref(), Some("wallet_paused"));
        assert!(refused.message.ends_with("stopped"), "{}", refused.message);
        let seen = String::from_utf8(server.join().unwrap()).unwrap();
        assert!(seen.starts_with("POST /api/native/execute?include=limits HTTP/1.1"));
        let proof = seen
            .lines()
            .find_map(|line| {
                line.strip_prefix("authorization: ")
                    .or_else(|| line.strip_prefix("Authorization: "))
            })
            .unwrap()
            .trim();
        let proof = proof.strip_prefix("Bearer ").unwrap_or(proof);
        // The proof names the agent for exactly this path and the canonical body.
        let canonical = serde_json_canonicalizer::to_vec(&body).unwrap();
        let verify = |path: &str, body: &[u8]| {
            request_proof::verify(
                crate::proof::request_proof_protocol(),
                proof,
                1_800_000_000,
                path,
                body,
            )
        };
        assert_eq!(verify(EXECUTE_PATH, &canonical).unwrap(), agent.identity());
        assert!(verify(STATUS_PATH, &canonical).is_err());
        assert!(verify(EXECUTE_PATH, b"{}").is_err());
        assert!(seen.ends_with(&String::from_utf8(serde_json::to_vec(&body).unwrap()).unwrap()));
    }

    #[test]
    fn the_limits_read_authenticates_only_the_policy_and_reports_observed_counters() {
        use allowit_core::vendor::plugin::RailPlugin as _;
        let fixtures = (crate::PLUGIN.test_support().fixtures)();
        let profile: PublicProfile = serde_json::from_slice(&fixtures.public_profile).unwrap();
        let agent = key(2);
        let clock = || Ok(1_800_000_000);
        let asset = wallet_asset(profile.config());
        let report = LimitReport {
            param: "daily_spending_limit".into(),
            limit: Quantity::new(10_000_000, asset.clone()),
            spent: Quantity::new(4_000_000, asset.clone()),
            remaining: Quantity::new(6_000_000, asset),
        };
        let body = json!({ "limits": [report] }).to_string();
        let (origin, server) = exchange(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        let backend = HttpBackend::new(&origin, &agent, &clock).unwrap();
        assert_eq!(
            wallet_limits(&backend, &profile).unwrap().limits,
            Some(vec![report])
        );
        let seen = String::from_utf8(server.join().unwrap()).unwrap();
        assert!(seen.starts_with("POST /api/native/limits HTTP/1.1"));
        let (head, body) = seen.split_once("\r\n\r\n").unwrap();
        let proof = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("authorization")
                    .then(|| value.trim())
            })
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(body).unwrap(),
            json!({"policyId": profile.policy_id()})
        );
        assert_eq!(
            request_proof::verify(
                crate::proof::request_proof_protocol(),
                proof.strip_prefix("Bearer ").unwrap_or(proof),
                clock().unwrap(),
                LIMITS_PATH,
                body.as_bytes(),
            )
            .unwrap(),
            agent.identity()
        );

        let (origin, server) = exchange(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"paymentLimits\":[]}",
        );
        let backend = HttpBackend::new(&origin, &agent, &clock).unwrap();
        assert_eq!(
            wallet_limits(&backend, &profile).unwrap(),
            WalletLimits::default()
        );
        server.join().unwrap();
    }

    #[test]
    fn wallet_show_omits_unverified_vault_counters() {
        use allowit_core::vendor::{plugin::RailPlugin as _, runtime::Tier};
        use allowit_core::{AllowitValue, DAILY_SPENDING_LIMIT, policy::PolicyValue};

        struct Reporting(LimitReport);
        impl Backend for Reporting {
            fn origin(&self) -> &str {
                "https://allowit.example"
            }

            fn post(&self, path: &str, _: &Value) -> Result<Sent> {
                assert_eq!(path, LIMITS_PATH);
                let body = json!({"limits": [&self.0]});
                Ok(Sent::Reply(200, serde_json::to_vec(&body).unwrap()))
            }
        }

        let fixtures = (crate::PLUGIN.test_support().fixtures)();
        let mut profile: PublicProfile = serde_json::from_slice(&fixtures.public_profile).unwrap();
        profile.config_mut().route = Route::Vault;
        profile.config_mut().tier = Some(Tier::Standard);
        profile.config_mut().params.insert(
            DAILY_SPENDING_LIMIT.into(),
            PolicyValue(AllowitValue::Int(2_000_000)),
        );
        let asset = wallet_asset(profile.config());
        let backend = Reporting(LimitReport {
            param: DAILY_SPENDING_LIMIT.into(),
            limit: Quantity::new(10_000_000, asset.clone()),
            spent: Quantity::new(1_000_000, asset.clone()),
            remaining: Quantity::new(9_000_000, asset),
        });
        assert_eq!(
            wallet_limits(&backend, &profile).unwrap(),
            WalletLimits::default()
        );
    }

    #[test]
    fn wallet_show_uses_current_native_payment_limit() {
        use allowit_core::vendor::plugin::RailPlugin as _;
        use allowit_core::{AllowitValue, PAYMENT_LIMIT, policy::PolicyValue};

        let fixtures = (crate::PLUGIN.test_support().fixtures)();
        let mut profile: PublicProfile = serde_json::from_slice(&fixtures.public_profile).unwrap();
        profile.config_mut().params.insert(
            PAYMENT_LIMIT.into(),
            PolicyValue(AllowitValue::Int(5_000_000)),
        );
        let body = json!({"paymentLimits": [{
            "param": PAYMENT_LIMIT,
            "limit": Quantity::new(1_000_000, wallet_asset(profile.config())),
        }]})
        .to_string();
        let (origin, server) = exchange(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ));
        let agent = key(2);
        let clock = || Ok(1_800_000_000);
        let backend = HttpBackend::new(&origin, &agent, &clock).unwrap();
        let limits = wallet_limits(&backend, &profile).unwrap();
        assert_eq!(limits.limits, None);
        assert_eq!(
            limits.payment_limit,
            Some(Quantity::new(1_000_000, wallet_asset(profile.config())))
        );
        server.join().unwrap();

        let document = json!(profile);
        let (description, _) = crate::PLUGIN
            .decode_profile(crate::DEVNET, &serde_json::to_vec(&document).unwrap())
            .unwrap();
        assert!(!description.params.contains_key(PAYMENT_LIMIT));
        assert!(
            !crate::PLUGIN
                .draft_params(crate::DEVNET, &document)
                .unwrap()
                .params
                .iter()
                .any(|(key, _)| key == PAYMENT_LIMIT)
        );
    }

    #[test]
    fn a_server_that_gives_no_answer_is_unanswered_not_refused() {
        let agent = key(2);
        let clock = || Ok(1_800_000_000);
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        let backend = HttpBackend::new(&origin, &agent, &clock).unwrap();
        assert!(matches!(
            backend.post(STATUS_PATH, &json!({})).unwrap(),
            Sent::Unanswered
        ));
        // A refusal without a body still says what the server answered.
        let bare = refusal(503, b"");
        assert_eq!(bare.status, Some(503));
        assert!(bare.message.contains("503"));
    }

    /// The server's 503 `network_unavailable` sent nothing to the network: the agent sees the
    /// exit code of a network that did not answer and retries with the same request ID, not a
    /// refusal of its request.
    #[test]
    fn a_network_that_did_not_answer_keeps_its_exit_code() {
        let body = br#"{"error":"The rail network did not answer. Retry with the same request ID.","code":"network_unavailable","details":{"retry":"same_request_id"}}"#;
        for status in [503, 504] {
            let unavailable = refusal(status, body);
            assert_eq!(unavailable.code, crate::plugin::NETWORK_UNAVAILABLE);
            assert_eq!(unavailable.status, Some(status));
            assert_eq!(unavailable.api_code.as_deref(), Some("network_unavailable"));
            assert!(
                unavailable
                    .message
                    .ends_with("Retry with the same request ID."),
                "{}",
                unavailable.message
            );
        }
        // Another status with that code is the server's refusal as it is.
        assert_eq!(refusal(409, body).code, 4);
    }

    /// The server's 409 `policy_denied`, in the form of the Devnet run: the agent sees the exit
    /// code of a policy denial, not of another refusal, with the rule and its error.
    #[test]
    fn a_policy_denial_takes_the_exit_code_of_a_denial() {
        for (rule, error) in [
            ("payment_limit", "PaymentLimitExceeded"),
            ("destinations", "DestinationNotAllowed"),
        ] {
            let body = serde_json::to_vec(&json!({
                "error": format!("The policy denied this operation: `{rule}` ({error})."),
                "code": "policy_denied",
                "details": {"rule": rule, "error": error, "contractError": null},
            }))
            .unwrap();
            let denied = refusal(409, &body);
            assert_eq!(denied.code, 20, "{}", denied.message);
            assert_eq!(denied.api_code.as_deref(), Some("policy_denied"));
            assert_eq!(denied.status, Some(409));
            assert!(denied.message.contains(rule), "{}", denied.message);
            assert_eq!(denied.details, Some(json!({"rule": rule, "error": error})));
        }
        // A detail that is no plain identifier is left out.
        let body =
            br#"{"error":"denied","code":"policy_denied","details":{"rule":"a b","error":"E"}}"#;
        assert_eq!(refusal(409, body).details, Some(json!({"error": "E"})));
        // Another status with that code is the server's refusal as it is.
        assert_eq!(refusal(400, body).code, 4);
    }
}
