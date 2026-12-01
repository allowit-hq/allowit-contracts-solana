//! The Allowit facilitator's settlement service settles a Native wallet's x402 payment to a test
//! seller on a ledger: LiteSVM runs the SPL Token, System, Compute Budget and Memo programs.
mod common;
use allowit_core::vendor::settlement_service::{Limits, Outcome, Settled, SettlementProvider};
use allowit_solana::{
    native::Budget,
    settlement_service::{self as service, SERVICE, Service, SettlementLedger},
    x402,
};
use common::*;
use serde_json::{Value, json};
use solana_hash::Hash;
use std::time::Duration;

const LIMITS: Limits = Limits {
    max_fee: 100_000,
    wait: Duration::ZERO,
};

impl SettlementLedger for Svm {
    fn genesis_hash(&self) -> Result<String> {
        Ok("EtWTRABZaYq6iMfeYKouRu166VU2xqa1xxxxxxxxxxxx".into())
    }
    /// LiteSVM accepts its latest blockhash only; it is valid for 150 blocks from the height.
    fn blockhash_heights(&self, blockhash: &Hash) -> Result<Option<x402::Recent>> {
        let state = self.0.lock().unwrap();
        Ok(
            (state.svm.latest_blockhash() == *blockhash).then_some(x402::Recent {
                blockhash: *blockhash,
                last_valid_block_height: state.height + 150,
                block_height: state.height,
            }),
        )
    }
    fn simulate(&self, wire: &[u8]) -> Result<Option<String>> {
        let tx: Transaction = wincode::deserialize(wire).unwrap();
        let mut state = self.0.lock().unwrap();
        let svm = std::mem::take(&mut state.svm).with_sigverify(false);
        let failed = svm.simulate_transaction(tx).is_err();
        state.svm = svm.with_sigverify(true);
        Ok(failed.then(|| "simulation failed".to_owned()))
    }
}

struct Seller {
    f: Fixture,
    facilitator: KeySigner,
    seller: Address,
    ata: Address,
}

/// A wallet that holds 10 tokens with an allowance of 5, a seller with its associated token
/// account, and a facilitator with lamports for fees.
fn seller() -> Seller {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let facilitator = signer(4);
    let seller = address(&signer(5));
    let ata = x402::associated_token_account(&seller, &f.wallet.mint);
    {
        let mut state = f.chain.0.lock().unwrap();
        state
            .svm
            .airdrop(&address(&facilitator), 1_000_000_000)
            .unwrap();
        let mut data = vec![0u8; 165];
        data[0..32].copy_from_slice(f.wallet.mint.as_ref());
        data[32..64].copy_from_slice(seller.as_ref());
        data[108] = 1;
        let lamports = state.svm.minimum_balance_for_rent_exemption(165);
        state
            .svm
            .set_account(
                ata,
                Account {
                    lamports,
                    data,
                    owner: TOKEN_PROGRAM,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    }
    Seller {
        f,
        facilitator,
        seller,
        ata,
    }
}

impl Seller {
    fn requirements(&self, units: u64) -> Value {
        json!({
            "scheme": "exact", "network": DEVNET, "amount": units.to_string(), "asset": USDC_DEVNET,
            "payTo": self.seller.to_string(), "maxTimeoutSeconds": 75,
            "extra": {"feePayer": address(&self.facilitator).to_string()},
        })
    }
    /// The seller's request: the client's payment, signed by the agent and the server.
    fn request(&self, units: u64, memo: &str) -> Value {
        let requirements = self.requirements(units);
        let blockhash = self.f.chain.0.lock().unwrap().svm.latest_blockhash();
        let p = self
            .f
            .wallet
            .payment(
                &self.ata,
                units,
                DECIMALS,
                Budget::PAYMENT,
                Some(memo),
                &address(&self.facilitator),
                blockhash,
            )
            .unwrap();
        let wire = p
            .wire(&[
                p.sign(&self.f.agent).unwrap(),
                p.sign(&self.f.server).unwrap(),
            ])
            .unwrap();
        json!({
            "x402Version": 2,
            "paymentPayload": {
                "x402Version": 2, "accepted": requirements,
                "payload": {"transaction": STANDARD.encode(wire)},
            },
            "paymentRequirements": requirements,
        })
    }
    fn settle(&self, service: &Service, request: &Value) -> Settled {
        service
            .settle_on(
                &*self.f.chain,
                DEVNET,
                &self.facilitator,
                request,
                &LIMITS,
                NOW,
                Duration::ZERO,
            )
            .unwrap()
    }
    fn paid(&self) -> u64 {
        self.f.balance(&self.ata)
    }
}

fn reason(settled: &Settled) -> &str {
    settled.reply["errorReason"].as_str().unwrap_or_default()
}

#[test]
fn a_native_payment_settles_once_with_three_signatures() {
    let s = seller();
    let request = s.request(2 * TOKEN, "order 1");
    let identity = address(&s.facilitator).to_string();
    let verified = Service::new(service::HOURLY_FEE_LAMPORTS)
        .verify_on(&*s.f.chain, DEVNET, &identity, &request, &LIMITS, NOW)
        .unwrap();
    assert_eq!(verified.reply["isValid"], true, "{}", verified.reply);
    assert_eq!(verified.fee, 15_001);
    assert_eq!(
        verified.authorization.as_ref().unwrap().payer,
        s.f.wallet.token_account().to_string()
    );

    let service = Service::new(service::HOURLY_FEE_LAMPORTS);
    let settled = s.settle(&service, &request);
    assert_eq!(settled.outcome, Outcome::Settled, "{}", settled.reply);
    assert_eq!(settled.reply["success"], true);
    assert_eq!(settled.fee_paid, Some(15_001));
    assert_eq!(s.paid(), 2 * TOKEN);
    let signature = settled.reply["transaction"].as_str().unwrap().to_owned();
    assert!(s.f.chain.0.lock().unwrap().finalized.contains_key(
        &<[u8; 64]>::try_from(bs58::decode(&signature).into_vec().unwrap()).unwrap()
    ));

    // The same payment again: nothing is signed or sent, and the answer is the outcome of the
    // first settlement with its transaction.
    let submissions = s.f.chain.0.lock().unwrap().submissions;
    let again = s.settle(&service, &request);
    assert_eq!(again.outcome, Outcome::Settled, "{}", again.reply);
    assert_eq!(again.reply["transaction"], signature.as_str());
    assert_eq!(again.transaction, settled.transaction);
    assert_eq!(again.fee_paid, Some(15_001));
    assert_eq!(s.f.chain.0.lock().unwrap().submissions, submissions);
    assert_eq!(s.paid(), 2 * TOKEN);
    // Observing the settled transaction reads the same outcome.
    let observed = service
        .observe_on(&*s.f.chain, DEVNET, &request, &settled.transaction.unwrap())
        .unwrap();
    assert_eq!(observed.outcome, Outcome::Settled);
}

#[test]
fn a_lost_answer_is_read_by_its_signature_and_only_the_same_bytes_are_sent_again() {
    let s = seller();
    let request = s.request(TOKEN, "order 2");
    let service = Service::new(service::HOURLY_FEE_LAMPORTS);
    s.f.chain.0.lock().unwrap().lose = true;
    let pending = s.settle(&service, &request);
    assert_eq!(pending.outcome, Outcome::Pending, "{}", pending.reply);
    assert_eq!(reason(&pending), service::PENDING);
    let id = pending.transaction.unwrap();
    // A retry of the seller builds no second transaction: it answers the first one, still
    // pending, by the same signature.
    let retried = s.settle(&service, &request);
    assert_eq!(
        (retried.outcome, reason(&retried)),
        (Outcome::Pending, service::PENDING)
    );
    assert_eq!(retried.reply["transaction"], pending.reply["transaction"]);
    assert_eq!(retried.transaction, pending.transaction);
    s.f.chain.0.lock().unwrap().lose = false;
    // The first read finds no status and sends the identical bytes again; the next reads them.
    let resent = service
        .observe_on(&*s.f.chain, DEVNET, &request, &id)
        .unwrap();
    assert_eq!(resent.outcome, Outcome::Pending);
    let settled = service
        .observe_on(&*s.f.chain, DEVNET, &request, &id)
        .unwrap();
    assert_eq!(settled.outcome, Outcome::Settled, "{}", settled.reply);
    // The transaction that landed is the one that the first answer named.
    assert_eq!(settled.reply["transaction"], pending.reply["transaction"]);
    assert_eq!(s.paid(), TOKEN);
    // Another request's transaction is not this one's.
    assert!(
        service
            .observe_on(&*s.f.chain, DEVNET, &request, &[0; 32])
            .is_err()
    );
    // A retry after the settlement answers it, and pays nothing twice.
    let after = s.settle(&service, &request);
    assert_eq!(after.outcome, Outcome::Settled, "{}", after.reply);
    assert_eq!(after.reply["transaction"], pending.reply["transaction"]);
    assert_eq!(s.paid(), TOKEN);
}

#[test]
fn a_payment_that_outlives_the_sellers_settlement_time_is_refused_before_it_is_signed() {
    let s = seller();
    let service = Service::new(service::HOURLY_FEE_LAMPORTS);
    // The fixture's blockhash is valid for 150 more blocks, 75 seconds of blocks. A seller that
    // allows 60 seconds allows 120 blocks: the payment could land after the seller gave up.
    let mut request = s.request(TOKEN, "order 8");
    for at in ["/paymentRequirements", "/paymentPayload/accepted"] {
        request.pointer_mut(at).unwrap()["maxTimeoutSeconds"] = json!(60);
    }
    let identity = address(&s.facilitator).to_string();
    let verified = service
        .verify_on(&*s.f.chain, DEVNET, &identity, &request, &LIMITS, NOW)
        .unwrap();
    assert_eq!(verified.reply["isValid"], false);
    assert_eq!(verified.reply["invalidReason"], service::SETTLEMENT_TIME);
    let settled = s.settle(&service, &request);
    assert_eq!(
        (settled.outcome, reason(&settled)),
        (Outcome::Refused, service::SETTLEMENT_TIME)
    );
    assert!(
        settled.reply["errorMessage"]
            .as_str()
            .unwrap()
            .contains("the seller allows 120"),
        "{}",
        settled.reply
    );
    // A timeout that is no count of seconds is refused too.
    for at in ["/paymentRequirements", "/paymentPayload/accepted"] {
        request.pointer_mut(at).unwrap()["maxTimeoutSeconds"] = json!(0);
    }
    assert_eq!(
        reason(&s.settle(&service, &request)),
        service::INVALID_REQUEST
    );
    assert_eq!(s.f.chain.0.lock().unwrap().submissions, 0);
    assert_eq!(s.paid(), 0);
}

#[test]
fn the_hours_budget_does_not_empty_when_a_request_carries_an_earlier_time() {
    let s = seller();
    // A budget of one payment's fee.
    let service = Service::new(15_001);
    let settle_at = |request: &Value, now: u64| {
        service
            .settle_on(
                &*s.f.chain,
                DEVNET,
                &s.facilitator,
                request,
                &LIMITS,
                now,
                Duration::ZERO,
            )
            .unwrap()
    };
    let first = settle_at(&s.request(TOKEN, "order 9"), NOW + 3_600);
    assert_eq!(first.outcome, Outcome::Settled, "{}", first.reply);
    // A request whose time was taken in the hour before arrives after it: it counts in the
    // hour that the budget has reached, which is spent.
    let late = settle_at(&s.request(TOKEN, "order 10"), NOW);
    assert_eq!(reason(&late), service::BUDGET_EXHAUSTED);
    // And it did not move the budget back: the later hour is still spent.
    let again = settle_at(&s.request(TOKEN, "order 11"), NOW + 3_600);
    assert_eq!(reason(&again), service::BUDGET_EXHAUSTED);
    // The next hour has its own budget.
    let next = settle_at(&s.request(TOKEN, "order 12"), NOW + 7_200);
    assert_eq!(next.outcome, Outcome::Settled, "{}", next.reply);
    assert_eq!(s.paid(), 2 * TOKEN);
}

#[test]
fn a_lapsed_blockhash_gives_a_lapse_proof_and_returns_the_reserved_fee() {
    let s = seller();
    // A budget of one payment's fee.
    let service = Service::new(15_001);
    let request = s.request(TOKEN, "order 3");
    s.f.chain.0.lock().unwrap().lose = true;
    let pending = s.settle(&service, &request);
    assert_eq!(pending.outcome, Outcome::Pending);
    // The budget holds the reservation while the outcome is unknown.
    let other = s.request(TOKEN, "order 4");
    assert_eq!(
        reason(&s.settle(&service, &other)),
        service::BUDGET_EXHAUSTED
    );
    // Still valid: no lapse yet.
    let still = service
        .observe_on(&*s.f.chain, DEVNET, &request, &pending.transaction.unwrap())
        .unwrap();
    assert_eq!(still.outcome, Outcome::Pending);
    {
        let mut state = s.f.chain.0.lock().unwrap();
        state.height += 151;
        state.lose = false;
    }
    let lapsed = service
        .observe_on(&*s.f.chain, DEVNET, &request, &pending.transaction.unwrap())
        .unwrap();
    assert_eq!(
        (lapsed.outcome, reason(&lapsed)),
        (Outcome::Refused, service::LAPSED)
    );
    assert_eq!(lapsed.reply["lapse"]["lastValidBlockHeight"], 1_150);
    assert_eq!(lapsed.reply["lapse"]["finalizedBlockHeight"], 1_151);
    assert_eq!(s.paid(), 0);
    // A retry of the lapsed payment reads the same proof with the same transaction: it is
    // not signed again, and its fee does not come back twice.
    let retried = s.settle(&service, &request);
    assert_eq!(
        (retried.outcome, reason(&retried)),
        (Outcome::Refused, service::LAPSED)
    );
    assert_eq!(retried.reply["lapse"], lapsed.reply["lapse"]);
    assert_eq!(retried.reply["transaction"], pending.reply["transaction"]);
    // The fee came back, once: one next payment fits the budget, and no second one.
    let next = s.settle(&service, &s.request(TOKEN, "order 5"));
    assert_eq!(next.outcome, Outcome::Settled, "{}", next.reply);
    assert_eq!(
        reason(&s.settle(&service, &s.request(TOKEN, "order 5b"))),
        service::BUDGET_EXHAUSTED
    );
}

#[test]
fn a_retry_under_other_requirements_gets_no_answer_of_the_first_settlement() {
    let s = seller();
    let service = Service::new(service::HOURLY_FEE_LAMPORTS);
    let request = s.request(TOKEN, "order 13");
    let settled = s.settle(&service, &request);
    assert_eq!(settled.outcome, Outcome::Settled, "{}", settled.reply);
    // The same signed payment under requirements that pay another seller: the service checks
    // it as any request and refuses it. It gives that seller no success of this payment.
    let mut other = request.clone();
    for at in ["/paymentRequirements", "/paymentPayload/accepted"] {
        other.pointer_mut(at).unwrap()["payTo"] = json!(address(&signer(9)).to_string());
    }
    let answered = s.settle(&service, &other);
    assert_eq!(answered.outcome, Outcome::Refused, "{}", answered.reply);
    assert_eq!(answered.reply["success"], false);
    assert_ne!(answered.reply["transaction"], settled.reply["transaction"]);
    assert_eq!(s.paid(), TOKEN);
}

#[test]
fn an_open_payment_is_kept_however_long_its_outcome_takes() {
    let s = seller();
    let service = Service::new(service::HOURLY_FEE_LAMPORTS);
    let settle_at = |request: &Value, now: u64| {
        service
            .settle_on(
                &*s.f.chain,
                DEVNET,
                &s.facilitator,
                request,
                &LIMITS,
                now,
                Duration::ZERO,
            )
            .unwrap()
    };
    let request = s.request(TOKEN, "order 14");
    s.f.chain.0.lock().unwrap().lose = true;
    let pending = settle_at(&request, NOW);
    assert_eq!(pending.outcome, Outcome::Pending);
    // Two hours pass on the host's clock while the ledger stands still, and another payment
    // is reserved: the open one is not forgotten, so its retry signs nothing new.
    let other = settle_at(&s.request(TOKEN, "order 15"), NOW + 7_200);
    assert_eq!(other.outcome, Outcome::Pending);
    let retried = settle_at(&request, NOW + 7_200);
    assert_eq!(retried.outcome, Outcome::Pending, "{}", retried.reply);
    assert_eq!(retried.reply["transaction"], pending.reply["transaction"]);
}

#[test]
fn the_service_refuses_before_it_signs() {
    let s = seller();
    let service = Service::new(service::HOURLY_FEE_LAMPORTS);
    let refused = |request: &Value, limits: &Limits| {
        let settled = service
            .settle_on(
                &*s.f.chain,
                DEVNET,
                &s.facilitator,
                request,
                limits,
                NOW,
                Duration::ZERO,
            )
            .unwrap();
        assert_eq!(settled.outcome, Outcome::Refused, "{}", settled.reply);
        settled.reply["errorReason"].as_str().unwrap().to_owned()
    };
    let request = s.request(TOKEN, "order 6");
    // The host's fee ceiling.
    let low = Limits {
        max_fee: 15_000,
        ..LIMITS
    };
    assert_eq!(refused(&request, &low), service::INVALID_TRANSACTION);
    // Requirements other than the ones that the payload accepted.
    let mut other = request.clone();
    other["paymentRequirements"]["amount"] = json!("1");
    assert_eq!(refused(&other, &LIMITS), service::INVALID_REQUEST);
    // An offer past its expiry.
    let mut expired = request.clone();
    for at in ["/paymentRequirements", "/paymentPayload/accepted"] {
        expired.pointer_mut(at).unwrap()["extra"]["expiresAt"] = json!(NOW);
    }
    assert_eq!(refused(&expired, &LIMITS), service::OFFER_EXPIRED);
    // Another facilitator's payment.
    let mut theirs = request.clone();
    for at in ["/paymentRequirements", "/paymentPayload/accepted"] {
        theirs.pointer_mut(at).unwrap()["extra"]["feePayer"] =
            json!(address(&signer(9)).to_string());
    }
    assert_eq!(refused(&theirs, &LIMITS), service::INVALID_TRANSACTION);
    // More than the delegate's allowance: the simulation fails.
    assert_eq!(
        refused(&s.request(6 * TOKEN, "order 7"), &LIMITS),
        service::SIMULATION_FAILED
    );
    // A blockhash that the ledger no longer accepts.
    s.f.chain.0.lock().unwrap().svm.expire_blockhash();
    assert_eq!(refused(&request, &LIMITS), service::BLOCKHASH_EXPIRED);
    assert_eq!(s.f.chain.0.lock().unwrap().submissions, 0);
    assert_eq!(s.paid(), 0);
}

#[test]
fn the_plugin_serves_devnet_only() {
    let supported = SERVICE.supported(DEVNET).unwrap();
    assert_eq!(supported.kinds[0]["scheme"], "exact");
    assert_eq!(supported.kinds[0]["network"], DEVNET);
    assert!(
        SERVICE
            .supported("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp")
            .is_err()
    );
}
