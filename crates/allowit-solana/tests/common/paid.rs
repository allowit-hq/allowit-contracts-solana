//! The other parties of a paid call, for the ledger tests: a seller that states its offers in
//! a 402 reply and checks a proof as the project's Devnet test sellers do, the seller's
//! facilitator, and a server that takes the agent's preparation with what it buys, as the
//! Allowit server does, over the rail's own runtime.
use super::*;
use allowit_core::vendor::{
    paid_service::{Challenge, PaidService, Proof, SellerReply, SettledBy},
    runtime::{Prepared, Receipt, Signature as RoleSignature, Signed},
    typed_request::operation_nonce,
};
use allowit_solana::client::{Backend, EXECUTE_PATH, Records, STATUS_PATH, Sent};
use allowit_solana::x402;
use serde_json::{Value, json};
use std::cell::RefCell;

pub const RESOURCE: &str = "https://seller.example/northwind/pricing/acme";
/// A Unix time that no test reaches: the seller accepts its challenges until then.
pub const OFFER_EXPIRY: u64 = 4_000_000_000;

#[derive(Default)]
pub struct Kept(pub RefCell<BTreeMap<String, Value>>);
impl Records for Kept {
    fn load(&self, name: &str) -> Result<Option<Value>> {
        Ok(self.0.borrow().get(name).cloned())
    }
    fn save(&self, name: &str, record: &Value) -> Result<()> {
        self.0.borrow_mut().insert(name.into(), record.clone());
        Ok(())
    }
}

/// A seller that is paid `units` of Devnet USDC at the wallet address `pay_to`.
pub struct Seller {
    pub pay_to: Address,
    pub units: u64,
    pub challenge_id: &'static str,
    /// The seller's Unix time when it issued this challenge.
    pub issued_at: u64,
    pub expires_at: u64,
    /// The key of the seller's facilitator, when the seller offers x402 `exact`.
    pub facilitator: Option<Address>,
    /// Whether the seller also takes the proof of a settled transfer.
    pub settled: bool,
    /// The seller's `maxTimeoutSeconds`.
    pub timeout: u64,
}

impl Seller {
    /// The requirement of the version 2 `exact` offer.
    pub fn accepted(&self) -> Value {
        json!({
            "scheme": "exact", "network": DEVNET, "amount": self.units.to_string(),
            "asset": USDC_DEVNET, "payTo": self.pay_to.to_string(),
            "maxTimeoutSeconds": self.timeout,
            "extra": {
                "feePayer": self.facilitator.map(|key| key.to_string()),
                "challengeId": self.challenge_id, "expiresAt": self.expires_at,
            },
        })
    }
    /// The headers of the seller's HTTP 402: the version 2 challenge when it has a facilitator,
    /// and beside it the version 1 challenge that takes the proof of a settled transfer.
    pub fn headers(&self) -> Vec<(String, String)> {
        let encode = |document: Value| STANDARD.encode(serde_json::to_vec(&document).unwrap());
        let mut headers = Vec::new();
        if self.facilitator.is_some() {
            headers.push((
                "payment-required".to_owned(),
                encode(json!({
                    "x402Version": 2, "error": "",
                    "resource": {"url": RESOURCE, "description": "Acme", "mimeType": "text/plain"},
                    "accepts": [self.accepted()],
                })),
            ));
        }
        if self.settled {
            headers.push((
                "x-payment-required".to_owned(),
                encode(json!({
                    "x402Version": 1, "error": "",
                    "accepts": [{
                        "scheme": "exact", "network": DEVNET,
                        "maxAmountRequired": self.units.to_string(), "resource": RESOURCE,
                        "description": "Acme", "mimeType": "text/plain",
                        "payTo": self.pay_to.to_string(), "asset": USDC_DEVNET,
                        "maxTimeoutSeconds": self.timeout,
                        "extra": {
                            "proof": "settled-transaction", "challengeId": self.challenge_id,
                            "expiresAt": self.expires_at,
                        },
                    }],
                })),
            ));
        }
        headers
    }
    /// The challenge that the rail's hook reads from the seller's 402.
    pub fn challenge(&self) -> Result<Challenge> {
        use allowit_core::vendor::plugin::RailPlugin as _;
        allowit_solana::PLUGIN.paid_service().unwrap().challenge(
            DEVNET,
            RESOURCE,
            &SellerReply {
                status: 402,
                headers: &self.headers(),
                body: b"",
            },
        )
    }
    /// The seller's check of the proof of a settled transfer, as the project's test sellers
    /// make it: the header names a challenge still valid at presentation time `now` and a
    /// finalized transaction of that purchase. The transaction has a block time, succeeded,
    /// and credited at least the asked amount of the mint to the seller's token accounts.
    pub fn takes_settled(
        &self,
        chain: &Svm,
        proof: &Proof,
        now: u64,
    ) -> std::result::Result<(), String> {
        if proof.header != "X-PAYMENT" {
            return Err(format!("header {}", proof.header));
        }
        let document: Value = serde_json::from_slice(&STANDARD.decode(&proof.value).unwrap())
            .map_err(|_| "invalid payment proof")?;
        if document["x402Version"] != 1
            || document["scheme"] != "exact"
            || document["network"] != DEVNET
            || document["payload"]["settled"] != true
        {
            return Err("invalid payment proof".into());
        }
        if document["payload"]["challengeId"] != self.challenge_id {
            return Err("unknown challenge".into());
        }
        if now > self.expires_at {
            return Err("challenge expired".into());
        }
        let signature: [u8; 64] =
            bs58::decode(document["payload"]["transaction"].as_str().unwrap())
                .into_vec()
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or("invalid transaction signature")?;
        let mut state = chain.0.lock().unwrap();
        let Some(finalized) = state.finalized.get(&signature) else {
            return Err("the Solana RPC knows no finalized transaction of this signature".into());
        };
        if finalized.failed {
            return Err("transaction failed".into());
        }
        let block_time = finalized
            .block_time
            .ok_or("transaction has no block time")?;
        if block_time < self.issued_at.saturating_sub(5) {
            return Err("transaction is older than the challenge".into());
        }
        let mint: Address = USDC_DEVNET.parse().unwrap();
        let [before, after] = &state.token_balances[&signature];
        let total = |balances: &[Option<TokenAccountBalance>]| -> i128 {
            balances
                .iter()
                .flatten()
                .filter(|balance| balance.mint == mint && balance.owner == self.pay_to)
                .map(|balance| i128::from(balance.units))
                .sum()
        };
        let credited = total(after) - total(before);
        if credited < i128::from(self.units) {
            return Err(format!("credited {credited} of {}", self.units));
        }
        let challenge = state
            .settled_proofs
            .entry(signature)
            .or_insert(self.challenge_id);
        if *challenge != self.challenge_id {
            return Err("transaction already used".into());
        }
        Ok(())
    }
    /// The seller's facilitator settles the `exact` proof: it checks the payment against the
    /// seller's own requirement, signs it as fee payer and sends it. Returns the signature of
    /// the transaction.
    pub fn settles(&self, chain: &Svm, facilitator: &KeySigner, proof: &Proof) -> [u8; 64] {
        self.try_settles(chain, facilitator, proof).unwrap()
    }
    /// [`Self::settles`], with the ledger's answer to the facilitator's submission.
    pub fn try_settles(
        &self,
        chain: &Svm,
        facilitator: &KeySigner,
        proof: &Proof,
    ) -> Result<[u8; 64]> {
        assert_eq!(proof.header, "PAYMENT-SIGNATURE");
        let document: Value =
            serde_json::from_slice(&STANDARD.decode(&proof.value).unwrap()).unwrap();
        assert_eq!(document["x402Version"], 2);
        assert_eq!(document["accepted"], self.accepted());
        let mut wire = STANDARD
            .decode(document["payload"]["transaction"].as_str().unwrap())
            .unwrap();
        let checked = x402::check_payment(&wire, &self.accepted(), 20_000).unwrap();
        assert_eq!(checked.fee_payer, address(facilitator));
        assert_eq!(checked.units, self.units);
        assert_eq!(checked.signatures, 3);
        let signature: [u8; 64] = facilitator
            .sign_bytes(&wire[193..])
            .unwrap()
            .try_into()
            .unwrap();
        wire[1..65].copy_from_slice(&signature);
        chain.submit(&wire)?;
        Ok(signature)
    }
}

/// The owner of the token account `at` becomes `owner`, as the SPL Token program's
/// `SetAuthority` makes it at the request of its current owner.
pub fn hand_over(chain: &Svm, at: &Address, owner: &Address) {
    let mut state = chain.0.lock().unwrap();
    let mut account = state.svm.get_account(at).unwrap();
    account.data[32..64].copy_from_slice(owner.as_ref());
    state.svm.set_account(*at, account).unwrap();
}

/// The ledger holds the associated token account of `owner` for Devnet USDC. Returns it.
pub fn open_account(chain: &Svm, owner: &Address) -> Address {
    let mint: Address = USDC_DEVNET.parse().unwrap();
    let at = x402::associated_token_account(owner, &mint);
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(owner.as_ref());
    data[108] = 1;
    let mut state = chain.0.lock().unwrap();
    let account = Account {
        lamports: state.svm.minimum_balance_for_rent_exemption(165),
        data,
        owner: TOKEN_PROGRAM,
        executable: false,
        rent_epoch: 0,
    };
    state.svm.set_account(at, account).unwrap();
    at
}

/// The wallet's server behind the two backend routes. It admits what a preparation buys as the
/// Allowit server does: the context describes exactly the transfer that the policy evaluates,
/// and the prepared payment and the context agree on who settles.
pub struct Server<'a> {
    pub runtime: &'a Runtime,
    pub installation: Installation,
    pub key: &'a KeySigner,
    /// The server answers no receipt and says `Failed` for every signed payment.
    pub claims_lapse: std::cell::Cell<bool>,
    /// The block height that the server reports in every prepared payment in place of the one
    /// it read, as a server that lies about how long the payment's blockhash lives.
    pub reports_height: std::cell::Cell<Option<u64>>,
    /// The last valid height of the blockhash, and the block height, that the server states in
    /// the payment that it prepares in place of the ones it read: a server that says the
    /// blockhash has no block left.
    pub reports_last_valid: std::cell::Cell<Option<u64>>,
    /// How many seconds the server's clock is ahead of the ledger's and the agent's.
    pub clock_ahead: std::cell::Cell<u64>,
    pub prepared: RefCell<BTreeMap<String, Prepared>>,
    pub signed: RefCell<BTreeMap<String, Signed>>,
    /// The receipts that the server read, which it keeps as the Allowit server does.
    pub receipts: RefCell<BTreeMap<String, Receipt>>,
    paid: RefCell<BTreeMap<String, Value>>,
    /// The bodies of the calls, in order.
    pub calls: RefCell<Vec<Value>>,
    /// The ledger whose reads the server counts ([`Server::counting`]), and how many reads of
    /// a history and of a transaction it had answered when the server sent its last reply.
    counted: Option<&'a Svm>,
    pub reads_at_reply: std::cell::Cell<(usize, usize)>,
}

impl<'a> Server<'a> {
    pub fn new(runtime: &'a Runtime, installation: Installation, key: &'a KeySigner) -> Self {
        Self {
            runtime,
            installation,
            key,
            claims_lapse: std::cell::Cell::new(false),
            reports_height: std::cell::Cell::new(None),
            reports_last_valid: std::cell::Cell::new(None),
            clock_ahead: std::cell::Cell::new(0),
            prepared: RefCell::default(),
            signed: RefCell::default(),
            receipts: RefCell::default(),
            paid: RefCell::default(),
            calls: RefCell::default(),
            counted: None,
            reads_at_reply: std::cell::Cell::new((0, 0)),
        }
    }
    /// The server notes, at each reply, how many reads of a history and of a transaction
    /// `chain` had answered: what the ledger answered after the reply is the client's.
    pub fn counting(mut self, chain: &'a Svm) -> Self {
        self.counted = Some(chain);
        self
    }
    pub fn phases(&self) -> Vec<String> {
        self.calls
            .borrow()
            .iter()
            .map(|body| body["phase"].as_str().unwrap_or("status").to_owned())
            .collect()
    }
    fn answer(&self, id: &str, status: Status, observe: bool) -> Result<Value> {
        let prepared = self.prepared.borrow().get(id).cloned().unwrap();
        let signed = self.signed.borrow().get(id).cloned();
        let kept = self.receipts.borrow().get(id).cloned();
        let receipt = match (&signed, kept) {
            (Some(_), _) if self.claims_lapse.get() => None,
            (Some(_), Some(kept)) => Some(kept),
            (Some(signed), None) if observe => undecided(self.runtime.observe(signed), None)?,
            _ => None,
        };
        if let Some(receipt) = &receipt {
            self.receipts
                .borrow_mut()
                .insert(id.into(), receipt.clone());
        }
        let mut reply = json!({"prepared": prepared, "operation": {"status": status},
            "signedOperation": signed, "receipt": receipt});
        if let Some(height) = self.reports_height.get() {
            reply["prepared"]["observedHeight"] = json!(height);
        }
        if let Some(context) = self.paid.borrow().get(id) {
            reply["paidService"] = context.clone();
        }
        Ok(reply)
    }
    fn handle(&self, path: &str, body: &Value) -> Result<Value> {
        let (rt, i) = (self.runtime, &self.installation);
        let now = NOW + self.clock_ahead.get();
        let id = body["requestId"].as_str().unwrap().to_owned();
        assert_eq!(body["policyId"], "policy-1");
        if path == STATUS_PATH {
            let kept = self.receipts.borrow().get(&id).cloned();
            let status = match (self.signed.borrow().get(&id), kept) {
                (Some(_), _) if self.claims_lapse.get() => Status::Failed,
                (Some(_), Some(kept)) => kept.info()?.status,
                (Some(signed), None) => undecided(rt.status(signed), Status::SubmissionUnknown)?,
                (None, _) => Status::Prepared,
            };
            return self.answer(&id, status, true);
        }
        assert_eq!(path, EXECUTE_PATH);
        match body["phase"].as_str().unwrap() {
            "prepare" => {
                let request = rt.read_request(i, &serde_json::to_vec(&body["request"]).unwrap())?;
                assert_eq!(request.operation_id()?, operation_nonce("policy-1", &id));
                let context: Option<PaidService> = body
                    .get("paidService")
                    .map(|context| serde_json::from_value(context.clone()).unwrap());
                if let Some(context) = &context {
                    // The context is what the policy evaluates: the challenge's recipient and
                    // amount, as the transfer of the request.
                    context.validate()?;
                    let Action::Transfer { recipient, units } = rt.action(i, &request)? else {
                        panic!("only a transfer pays for a service");
                    };
                    assert_eq!(recipient, context.pay_to);
                    assert_eq!(units.to_string(), context.amount);
                    assert_eq!(context.asset, USDC_DEVNET);
                }
                let mut prepared = rt.prepare(
                    i,
                    &request,
                    &Terms::default(),
                    Some(&Accounting::default()),
                    Validity {
                        now,
                        expires_at: now + 60,
                    },
                )?;
                if let Some(height) = self.reports_last_valid.get() {
                    let mut doc: allowit_solana::packets::PreparedDoc =
                        serde_json::from_value(serde_json::to_value(&prepared).unwrap()).unwrap();
                    doc.last_valid_block_height = height;
                    doc.observed_height = height;
                    prepared = allowit_solana::packets::prepared(&doc)?;
                }
                // The request and its context agree on who settles the payment.
                assert_eq!(
                    prepared.metadata()?.seller_settles,
                    context
                        .as_ref()
                        .is_some_and(|context| context.settled_by == SettledBy::Seller)
                );
                self.prepared.borrow_mut().insert(id.clone(), prepared);
                if let Some(context) = body.get("paidService") {
                    self.paid.borrow_mut().insert(id.clone(), context.clone());
                }
                self.answer(&id, Status::Prepared, false)
            }
            "submit" => {
                let prepared = self.prepared.borrow().get(&id).cloned().unwrap();
                let agent: RoleSignature =
                    serde_json::from_value(body["agentSignature"].clone()).unwrap();
                let prepared = rt.revalidate(i, &prepared, now)?;
                let server = rt.sign(i, &prepared, self.key, now)?;
                let signed = rt.authorize(i, &prepared, &[agent, server], now)?;
                self.signed.borrow_mut().insert(id.clone(), signed.clone());
                let status = rt.broadcast(&signed, now)?;
                // The seller receives a fresh authorization before it can settle it.
                self.answer(&id, status, !prepared.metadata()?.seller_settles)
            }
            other => panic!("unknown phase {other}"),
        }
    }
}

/// A read of the ledger that decides nothing, since the ledger did not answer or its answer
/// proves nothing, gives `unknown`: the server says that it does not know.
fn undecided<T>(read: Result<T>, unknown: T) -> Result<T> {
    match read {
        Err(error)
            if error.code == Error::uncertain("").code
                || error.code == allowit_solana::plugin::NETWORK_UNAVAILABLE =>
        {
            Ok(unknown)
        }
        read => read,
    }
}

impl Backend for Server<'_> {
    fn origin(&self) -> &str {
        "https://allowit.example"
    }
    fn post(&self, path: &str, body: &Value) -> Result<Sent> {
        self.calls.borrow_mut().push(body.clone());
        let handled = self.handle(path, body);
        if let Some(chain) = self.counted {
            let state = chain.0.lock().unwrap();
            self.reads_at_reply
                .set((state.history_reads, state.transaction_reads));
        }
        Ok(match handled {
            Ok(reply) => Sent::Reply(200, serde_json::to_vec(&reply).unwrap()),
            Err(error) => Sent::Reply(
                409,
                serde_json::to_vec(&json!({
                    "error": error.message,
                    "code": error.api_code.unwrap_or_else(|| "operation_refused".into()),
                }))
                .unwrap(),
            ),
        })
    }
}
