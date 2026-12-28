//! The Allowit facilitator's settlement service settles a Native wallet's x402 payment to a test
//! seller on a ledger: LiteSVM runs the SPL Token, System, Compute Budget and Memo programs.
mod common;
use allowit_core::vendor::settlement_service::{
    Authorization, Limits, Outcome, Settled, SettlementProvider,
};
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
        Ok(if OTHER_NETWORK.get() {
            "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into()
        } else {
            "EtWTRABZaYq6iMfeYKouRu166VU2xqa1xxxxxxxxxxxx".into()
        })
    }
    /// LiteSVM accepts its latest blockhash only. The fixture takes it at height 1,000, and the
    /// newest bank lists it for 150 blocks.
    fn blockhash_heights(&self, blockhash: &Hash) -> Result<Option<x402::Recent>> {
        let state = self.0.lock().unwrap();
        let listed = state.svm.latest_blockhash() == *blockhash && state.height <= 1_150;
        Ok(listed.then_some(x402::Recent {
            blockhash: *blockhash,
            last_valid_block_height: state.height + 150,
            block_height: state.height,
        }))
    }
    fn simulate(&self, wire: &[u8]) -> Result<Option<String>> {
        let tx: Transaction = wincode::deserialize(wire).unwrap();
        let mut state = self.0.lock().unwrap();
        let svm = std::mem::take(&mut state.svm).with_sigverify(false);
        let failed = svm.simulate_transaction(tx).is_err();
        state.svm = svm.with_sigverify(true);
        Ok(failed.then(|| "simulation failed".to_owned()))
    }
    /// The finalized bank accepts the fixture's blockhash for the same 150 blocks, unless the
    /// test says that the blockhash is newer than that bank ([`NEWER_THAN_FINAL`]).
    fn blockhash_expired(&self, blockhash: &Hash) -> Result<bool> {
        let state = self.0.lock().unwrap();
        Ok(NEWER_THAN_FINAL.get()
            || state.svm.latest_blockhash() != *blockhash
            || state.height > 1_150)
    }
}

thread_local! {
    /// The endpoint serves another network than Devnet.
    static OTHER_NETWORK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The payment's blockhash is newer than the finalized bank, which then does not accept
    /// it, as a ledger answers for a blockhash of its newest blocks.
    static NEWER_THAN_FINAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// What a host records of a settlement before the signature leaves its key, and gives to a read:
/// the authorization, the identity of the signed message and the signature.
struct Record {
    authorization: Authorization,
    transaction: [u8; 32],
    signature: Vec<u8>,
}

/// The host's record of the settlement that answered `settled`.
fn record(settled: &Settled) -> Record {
    Record {
        authorization: settled.authorization.clone().unwrap(),
        transaction: settled.transaction.unwrap(),
        signature: bs58::decode(settled.reply["transaction"].as_str().unwrap())
            .into_vec()
            .unwrap(),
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
    /// A read by a service that kept nothing: every read is of a new one.
    fn observe(&self, request: &Value, kept: &Record) -> Result<Settled> {
        Service::new().observe_on(
            &*self.f.chain,
            DEVNET,
            request,
            &kept.authorization,
            &kept.transaction,
            &kept.signature,
        )
    }
}

fn reason(settled: &Settled) -> &str {
    settled.reply["errorReason"].as_str().unwrap_or_default()
}

#[test]
fn a_native_payment_settles_with_three_signatures() {
    let s = seller();
    let request = s.request(2 * TOKEN, "order 1");
    let identity = address(&s.facilitator).to_string();
    let verified = Service::new()
        .verify_on(&*s.f.chain, DEVNET, &identity, &request, &LIMITS, NOW)
        .unwrap();
    assert_eq!(verified.reply["isValid"], true, "{}", verified.reply);
    assert_eq!(verified.fee, 15_001);
    assert_eq!(
        verified.authorization.as_ref().unwrap().payer,
        s.f.wallet.token_account().to_string()
    );

    let service = Service::new();
    let settled = s.settle(&service, &request);
    assert_eq!(settled.outcome, Outcome::Settled, "{}", settled.reply);
    assert_eq!(settled.reply["success"], true);
    assert_eq!(settled.fee_paid, Some(15_001));
    assert_eq!(s.paid(), 2 * TOKEN);
    let signature = settled.reply["transaction"].as_str().unwrap().to_owned();
    assert!(s.f.chain.0.lock().unwrap().finalized.contains_key(
        &<[u8; 64]>::try_from(bs58::decode(&signature).into_vec().unwrap()).unwrap()
    ));

    // The service kept nothing. A read from the host's record alone gives the same outcome,
    // with the same transaction, and sends nothing.
    let kept = record(&settled);
    let submissions = s.f.chain.0.lock().unwrap().submissions;
    let observed = s.observe(&request, &kept).unwrap();
    assert_eq!(observed.outcome, Outcome::Settled, "{}", observed.reply);
    assert_eq!(observed.reply["transaction"], signature.as_str());
    assert_eq!(observed.transaction, settled.transaction);
    assert_eq!(observed.fee_paid, Some(15_001));
    assert_eq!(s.f.chain.0.lock().unwrap().submissions, submissions);
    assert_eq!(s.paid(), 2 * TOKEN);
}

#[test]
fn a_lost_answer_is_read_by_the_kept_signature_and_only_the_same_bytes_are_sent_again() {
    let s = seller();
    let request = s.request(TOKEN, "order 2");
    s.f.chain.0.lock().unwrap().lose = true;
    let pending = s.settle(&Service::new(), &request);
    assert_eq!(pending.outcome, Outcome::Pending, "{}", pending.reply);
    assert_eq!(reason(&pending), service::PENDING);
    let kept = record(&pending);
    s.f.chain.0.lock().unwrap().lose = false;
    // The first read finds no status and sends the identical bytes again; the next reads them.
    let resent = s.observe(&request, &kept).unwrap();
    assert_eq!(resent.outcome, Outcome::Pending);
    assert_eq!(resent.reply["transaction"], pending.reply["transaction"]);
    let settled = s.observe(&request, &kept).unwrap();
    assert_eq!(settled.outcome, Outcome::Settled, "{}", settled.reply);
    // The transaction that landed is the one that the first answer named.
    assert_eq!(settled.reply["transaction"], pending.reply["transaction"]);
    assert_eq!(s.paid(), TOKEN);
}

#[test]
fn a_read_takes_only_the_record_of_its_own_payment() {
    let s = seller();
    let request = s.request(TOKEN, "order 9");
    s.f.chain.0.lock().unwrap().lose = true;
    let pending = s.settle(&Service::new(), &request);
    let kept = record(&pending);
    let submissions = s.f.chain.0.lock().unwrap().submissions;
    let refused = |kept: Record, what: &str| {
        let error = s.observe(&request, &kept).err().unwrap();
        assert!(error.message.contains(what), "{}", error.message);
    };
    // Another transaction than the request's.
    refused(
        Record {
            transaction: [0; 32],
            ..record(&pending)
        },
        "not the settlement of this request",
    );
    // A signature that is not the fee payer's of this message: another key's, and one of
    // another length.
    let message = {
        let wire = STANDARD
            .decode(
                request["paymentPayload"]["payload"]["transaction"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        wire[1 + 64 * usize::from(wire[0])..].to_vec()
    };
    refused(
        Record {
            signature: s.f.agent.sign_bytes(&message).unwrap(),
            ..record(&pending)
        },
        "not the fee payer's signature",
    );
    refused(
        Record {
            signature: kept.signature[..63].to_vec(),
            ..record(&pending)
        },
        "not a Solana signature",
    );
    // An authorization of another payment: another amount, another payee.
    for change in [
        (|a: &mut Authorization| a.units += 1) as fn(&mut Authorization),
        |a| a.pay_to = "11111111111111111111111111111111".into(),
        |a| a.id = [1; 32],
    ] {
        let mut other = record(&pending);
        change(&mut other.authorization);
        refused(other, "not the one of this payment");
    }
    // Nothing was read or sent for a record that failed a check.
    assert_eq!(s.f.chain.0.lock().unwrap().submissions, submissions);
    assert_eq!(s.paid(), 0);
}

#[test]
fn a_payment_that_outlives_the_sellers_settlement_time_is_refused_before_it_is_signed() {
    let s = seller();
    let service = Service::new();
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
fn a_lapse_is_stated_only_on_the_ledgers_own_evidence() {
    let s = seller();
    let request = s.request(TOKEN, "order 3");
    s.f.chain.0.lock().unwrap().lose = true;
    let pending = s.settle(&Service::new(), &request);
    assert_eq!(pending.outcome, Outcome::Pending);
    let kept = record(&pending);
    assert_eq!(kept.authorization.expires_height, 1_150);
    // Still valid: no lapse yet.
    let still = s.observe(&request, &kept).unwrap();
    assert_eq!(still.outcome, Outcome::Pending);
    // A kept bound that is too low states nothing: the ledger still accepts the blockhash, so
    // the payment can land, and the read sends the same bytes again.
    let mut low = record(&pending);
    low.authorization.expires_height = 0;
    let submissions = s.f.chain.0.lock().unwrap().submissions;
    let open = s.observe(&request, &low).unwrap();
    assert_eq!(
        (open.outcome, reason(&open)),
        (Outcome::Pending, service::PENDING)
    );
    assert_eq!(s.f.chain.0.lock().unwrap().submissions, submissions + 1);
    // A payment signed a moment ago carries a blockhash that is newer than the finalized bank,
    // which does not accept it yet. With a kept bound that is too low this is no lapse either:
    // the newest bank lists the blockhash, and the payment can land.
    NEWER_THAN_FINAL.set(true);
    let young = s.observe(&request, &low).unwrap();
    assert_eq!(
        (young.outcome, reason(&young)),
        (Outcome::Pending, service::PENDING)
    );
    assert_eq!(s.f.chain.0.lock().unwrap().submissions, submissions + 2);
    NEWER_THAN_FINAL.set(false);
    // The history of the payer's token account: its oldest row is the wallet's setup.
    let source: allowit_solana::native::Address = kept.authorization.payer.parse().unwrap();
    let oldest = s.f.chain.0.lock().unwrap().named[&source][0];
    {
        let mut state = s.f.chain.0.lock().unwrap();
        state.height += 151;
        state.lose = false;
        // The bound is 1,150 and the life of a blockhash 150 blocks, so the blockhash's block
        // is at 1,000 or below. A history that begins at 830 does not reach back beyond the
        // margin and the slack of the bound (1,150 - 32 - 150 - 150 = 818): a payment in a
        // block below it could have run. That is no lapse.
        state.heights.insert(oldest, 830);
    }
    let short = s.observe(&request, &kept).unwrap();
    assert_eq!(
        (short.outcome, reason(&short)),
        (Outcome::Pending, service::PENDING)
    );
    // A history that reaches back to 818 proves the absence.
    s.f.chain.0.lock().unwrap().heights.insert(oldest, 818);
    // No bank accepts the blockhash any more, a finalized height is past the bound and the
    // signature has no status: the lapse, with its proof. Every read gives it again,
    // from a service that kept nothing.
    for _ in 0..2 {
        let lapsed = s.observe(&request, &kept).unwrap();
        assert_eq!(
            (lapsed.outcome, reason(&lapsed)),
            (Outcome::Refused, service::LAPSED)
        );
        assert_eq!(lapsed.reply["lapse"]["lastValidBlockHeight"], 1_150);
        assert_eq!(lapsed.reply["lapse"]["finalizedBlockHeight"], 1_151);
        assert_eq!(lapsed.reply["transaction"], pending.reply["transaction"]);
        assert_eq!(lapsed.transaction, None);
    }
    assert_eq!(s.paid(), 0);
}

/// A node that keeps a short history answers no status for a payment that landed. Past the
/// bound, with a blockhash that no bank accepts, that is still no lapse: the history of the
/// payer's token account lists the payment. A history that lists nothing proves nothing.
#[test]
fn a_landed_payment_whose_status_the_node_forgot_is_no_lapse() {
    let s = seller();
    let request = s.request(TOKEN, "order 5");
    let settled = s.settle(&Service::new(), &request);
    assert_eq!(settled.outcome, Outcome::Settled);
    assert_eq!(s.paid(), TOKEN);
    let kept = record(&settled);
    let signature: [u8; 64] = kept.signature.clone().try_into().unwrap();
    {
        // The node forgets the status, and the blockhash expires.
        let mut state = s.f.chain.0.lock().unwrap();
        assert!(state.finalized.remove(&signature).is_some());
        state.height += 151;
    }
    for _ in 0..2 {
        let read = s.observe(&request, &kept).unwrap();
        assert_eq!(
            (read.outcome, reason(&read)),
            (Outcome::Pending, service::PENDING)
        );
    }
    // A node whose history of the payer's account is empty proves nothing either.
    let source: allowit_solana::native::Address = kept.authorization.payer.parse().unwrap();
    s.f.chain.0.lock().unwrap().named.remove(&source);
    let read = s.observe(&request, &kept).unwrap();
    assert_eq!(read.outcome, Outcome::Pending);
}

/// A read at an endpoint of another network is an error: that ledger holds none of the
/// payment, and its answers would read as a lapse.
#[test]
fn a_read_at_another_network_is_an_error() {
    let s = seller();
    let request = s.request(TOKEN, "order 6");
    let settled = s.settle(&Service::new(), &request);
    let kept = record(&settled);
    OTHER_NETWORK.set(true);
    let read = s.observe(&request, &kept);
    OTHER_NETWORK.set(false);
    assert!(read.unwrap_err().message.contains("another network"));
    assert_eq!(
        s.observe(&request, &kept).unwrap().outcome,
        Outcome::Settled
    );
}

#[test]
fn the_same_payment_under_other_requirements_is_refused() {
    let s = seller();
    let service = Service::new();
    let request = s.request(TOKEN, "order 13");
    let settled = s.settle(&service, &request);
    assert_eq!(settled.outcome, Outcome::Settled, "{}", settled.reply);
    // The same signed payment under requirements that pay another seller: the service checks
    // it as any request and refuses it. It gives that seller no success of this payment, in a
    // settlement or in a read with the first one's record.
    let mut other = request.clone();
    for at in ["/paymentRequirements", "/paymentPayload/accepted"] {
        other.pointer_mut(at).unwrap()["payTo"] = json!(address(&signer(9)).to_string());
    }
    let answered = s.settle(&service, &other);
    assert_eq!(answered.outcome, Outcome::Refused, "{}", answered.reply);
    assert_eq!(answered.reply["success"], false);
    assert_ne!(answered.reply["transaction"], settled.reply["transaction"]);
    assert!(s.observe(&other, &record(&settled)).is_err());
    assert_eq!(s.paid(), TOKEN);
}

#[test]
fn the_service_refuses_before_it_signs() {
    let s = seller();
    let service = Service::new();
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
    let signer = "8oRQDGEFsfZ1bpC9w247aN1cMfpQrDWUkytTJz9cXkgx";
    let supported = SERVICE.supported(DEVNET, signer).unwrap();
    assert_eq!(supported.kinds[0]["scheme"], "exact");
    assert_eq!(supported.kinds[0]["network"], DEVNET);
    // A seller builds its payment requirements with this fee payer.
    assert_eq!(supported.kinds[0]["extra"]["feePayer"], signer);
    assert!(
        SERVICE
            .supported("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", signer)
            .is_err()
    );
}
