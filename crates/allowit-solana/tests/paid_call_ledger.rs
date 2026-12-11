//! A paid call from a Native wallet on a ledger, from the seller's HTTP 402 to the proof that
//! the seller takes. The seller states its offers as the project's Devnet test sellers do. A
//! seller that takes the proof of a settled transfer is paid by the wallet's server, and the
//! proof names the settled transaction. A seller that offers only x402 `exact` gets a payment
//! authorization, which its facilitator signs as fee payer and sends. The server is the rail's
//! own runtime over LiteSVM behind the two backend routes.
mod common;
use common::paid::{Kept, RESOURCE, Seller, Server, hand_over, open_account};
use common::*;

use allowit_core::vendor::{
    paid_service::{Challenge, SettledBy},
    runtime::ObservedAuthorization,
};
use allowit_solana::client::Client;
use allowit_solana::packets::Facilitator;
use allowit_solana::x402;
use serde_json::json;
use std::time::Duration;

/// 0.02 USDC, the price of the resource.
const PRICE: u64 = 20_000;

struct World {
    f: Fixture,
    profile: Bundle,
    journal: Kept,
    facilitator: KeySigner,
    seller: Address,
    seller_account: Address,
}

fn world() -> World {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let profile = serde_json::from_slice(&f.bundle(&f.owner)).unwrap();
    let facilitator = signer(40);
    let seller = address(&signer(41));
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .airdrop(&address(&facilitator), 1_000_000_000)
        .unwrap();
    let seller_account = open_account(&f.chain, &seller);
    World {
        f,
        profile,
        journal: Kept::default(),
        facilitator,
        seller,
        seller_account,
    }
}

impl World {
    fn server(&self) -> Server<'_> {
        Server::new(&self.f.runtime, self.f.installed(), &self.f.server)
    }
    fn client<'a>(&'a self, server: &'a Server<'a>, chain: bool) -> Client<'a> {
        Client {
            backend: server,
            records: &self.journal,
            profile: &self.profile,
            agent: &self.f.agent,
            clock: &|| Ok(NOW),
            chain: chain.then_some(&self.f.runtime),
            sleep: &|_| {},
        }
    }
    /// The seller of the resource: `exact` through its facilitator, the proof of a settled
    /// transfer, or both.
    fn seller(&self, id: &'static str, exact: bool, settled: bool) -> Seller {
        Seller {
            pay_to: self.seller,
            units: PRICE,
            challenge_id: id,
            facilitator: exact.then(|| address(&self.facilitator)),
            settled,
            timeout: 600,
        }
    }
    fn submissions(&self) -> usize {
        self.f.chain.0.lock().unwrap().submissions
    }
}

/// The sleep of a client that must not wait.
fn no_wait(_: Duration) {
    panic!("the client waited for the seller's settlement");
}

/// The facilitator of `challenge` for the request `id`, as the rail's execution names it.
fn facilitator_of(challenge: &Challenge, id: &str) -> Facilitator {
    let read = x402::remembered(&challenge.context())
        .unwrap()
        .expect("the hook keeps what it read");
    assert_eq!(read, *challenge);
    let (fee_payer, memo, settle_within) = x402::facilitated(&read, id).unwrap();
    Facilitator {
        fee_payer: fee_payer.to_string(),
        memo,
        settle_within,
    }
}

#[test]
fn a_native_wallet_pays_a_seller_that_takes_a_settled_transfer_and_presents_the_proof() {
    let w = world();
    let server = w.server();
    // The seller offers both forms, as the Devnet test sellers do: the rail reads the offer
    // that every wallet kind pays.
    let seller = w.seller("northwind.0.1800000000.a1b2c3", true, true);
    let challenge = seller.challenge().unwrap();
    assert_eq!(challenge.settled_by, SettledBy::Payer);
    assert_eq!(challenge.settle_within, None);
    assert_eq!(challenge.pay_to, w.seller.to_string());
    assert_eq!(challenge.amount.units, PRICE.to_string());
    assert_eq!(challenge.id.as_deref(), Some(seller.challenge_id));
    assert_eq!(challenge.resource, RESOURCE);
    let context = challenge.context();

    let client = w.client(&server, false);
    let outcome = client
        .pay_seller("call-0001", &context, None, None, Duration::ZERO)
        .unwrap();
    assert_eq!(outcome.status, Status::Confirmed);
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    assert_eq!(w.f.balance(&w.f.wallet.token_account()), 10 * TOKEN - PRICE);
    // The preparation names what it buys, and the request names the seller's wallet address:
    // the server's key paid the fee and sent the payment.
    let calls = server.calls.borrow().clone();
    assert_eq!(server.phases(), ["prepare", "submit"]);
    assert_eq!(calls[0]["paidService"], json!(context));
    assert_eq!(calls[0]["request"]["recipient"], w.seller.to_string());
    assert_eq!(calls[0]["request"]["purchase"], json!({}));
    assert!(calls[1].get("paidService").is_none());
    assert_eq!(w.submissions(), 1);
    // The outcome states the purchase and the settled transaction, and the proof presents
    // them: the seller finds the transfer on the ledger.
    assert_eq!(outcome.document["paidService"], json!(context));
    assert_eq!(outcome.document["network"], DEVNET);
    assert_eq!(
        outcome.document["settlement"]["amount"]["units"],
        PRICE.to_string()
    );
    assert_eq!(outcome.document["settlement"]["fee"]["units"], "10001");
    assert!(outcome.document.get("paymentAuthorization").is_none());
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    seller.takes_settled(&w.f.chain, &proof).unwrap();
    let presented: serde_json::Value =
        serde_json::from_slice(&STANDARD.decode(&proof.value).unwrap()).unwrap();
    assert_eq!(
        presented,
        json!({"x402Version": 1, "scheme": "exact", "network": DEVNET, "payload": {
            "transaction": outcome.document["signature"], "settled": true,
            "challengeId": seller.challenge_id,
        }})
    );

    // The same request ID again reads the same payment and pays nothing more; another amount,
    // recipient or challenge under it is refused before the server hears of it.
    let again = w
        .client(&server, true)
        .pay_seller("call-0001", &context, None, None, Duration::ZERO)
        .unwrap();
    assert_eq!(again.status, Status::Confirmed);
    assert_eq!(again.document["signature"], outcome.document["signature"]);
    assert_eq!(server.phases(), ["prepare", "submit", "status"]);
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    let mut dearer = context.clone();
    dearer.amount = (PRICE + 1).to_string();
    let mut other = context.clone();
    other.challenge_id = Some("northwind.0.1800000000.ffffff".into());
    for changed in [&dearer, &other] {
        assert!(
            client
                .pay_seller("call-0001", changed, None, None, Duration::ZERO)
                .is_err()
        );
    }
    assert_eq!(server.calls.borrow().len(), 3, "nothing more was asked");

    // A proof needs the settled transaction of exactly this purchase.
    let mut unsettled = outcome.document.clone();
    unsettled["status"] = json!("submitted");
    assert_eq!(x402::proof(&challenge, &unsettled).unwrap_err().code, 5);
    let mut elsewhere = outcome.document.clone();
    elsewhere["paidService"]["challengeId"] = json!("northwind.0.1800000000.ffffff");
    assert!(x402::proof(&challenge, &elsewhere).unwrap_err().config);
    let mut less = outcome.document.clone();
    less["settlement"]["amount"]["units"] = json!((PRICE - 1).to_string());
    assert!(x402::proof(&challenge, &less).unwrap_err().config);
    // The seller takes no proof of another challenge or of a transfer that paid less.
    let dear = Seller {
        units: PRICE + 1,
        ..w.seller("northwind.0.1800000000.a1b2c3", true, true)
    };
    assert!(dear.takes_settled(&w.f.chain, &proof).is_err());
    let renewed = w.seller("northwind.0.1800000999.d4e5f6", true, true);
    assert!(renewed.takes_settled(&w.f.chain, &proof).is_err());
}

#[test]
fn a_purchase_is_refused_before_signing_when_the_seller_cannot_receive_it() {
    let w = world();
    let server = w.server();
    let client = w.client(&server, false);
    // A seller without a token account of the wallet's mint: its associated token account
    // does not exist, and a payment to it would fail on the ledger and cost the fee.
    let absent = Seller {
        pay_to: address(&signer(42)),
        ..w.seller("northwind.0.1800000000.a1b2c3", false, true)
    };
    let challenge = absent.challenge().unwrap();
    let refused = client
        .pay_seller(
            "call-0002",
            &challenge.context(),
            None,
            None,
            Duration::ZERO,
        )
        .err()
        .unwrap();
    assert!(
        refused.message.contains("associated token account"),
        "{}",
        refused.message
    );
    assert_eq!(server.phases(), ["prepare"], "nothing was signed");
    assert_eq!(w.submissions(), 0);
    // The payment and the challenge must agree on who settles: a challenge that the payer
    // settles takes no facilitator, and an `exact` challenge needs one.
    let seller = w.seller("northwind.0.1800000000.a1b2c3", false, true);
    let settled = seller.challenge().unwrap();
    let exact = w
        .seller("northwind.1.1800000000.a1b2c3", true, false)
        .challenge()
        .unwrap();
    let named = facilitator_of(&exact, "call-0003");
    assert!(
        client
            .pay_seller(
                "call-0003",
                &settled.context(),
                Some(named),
                None,
                Duration::ZERO
            )
            .is_err()
    );
    assert!(
        client
            .pay_seller("call-0003", &exact.context(), None, None, Duration::ZERO)
            .is_err()
    );
    // A challenge of another asset than the wallet holds is never paid.
    let mut foreign = settled.context();
    foreign.asset = "So11111111111111111111111111111111111111112".into();
    assert!(
        client
            .pay_seller("call-0003", &foreign, None, None, Duration::ZERO)
            .is_err()
    );
    assert_eq!(server.phases(), ["prepare"], "nothing more was asked");
}

#[test]
fn a_native_wallet_pays_an_exact_offer_through_the_sellers_facilitator() {
    let w = world();
    let server = w.server();
    let seller = w.seller("quickfx.1.1800000000.0a0b0c", true, false);
    let challenge = seller.challenge().unwrap();
    assert_eq!(challenge.settled_by, SettledBy::Seller);
    assert_eq!(challenge.settle_within, Some(600));
    let context = challenge.context();
    let named = facilitator_of(&challenge, "call-0001");
    assert_eq!(named.fee_payer, address(&w.facilitator).to_string());
    assert_eq!(named.settle_within, 600);

    // The agent and the server sign a payment authorization. The server sends nothing: the
    // outcome is `submitted`, with the authorization for the seller's facilitator. The client
    // does not wait for the settlement, even when the caller allows a wait.
    let client = Client {
        sleep: &no_wait,
        ..w.client(&server, true)
    };
    let outcome = client
        .pay_seller(
            "call-0001",
            &context,
            Some(named.clone()),
            None,
            Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Submitted);
    assert_eq!(server.phases(), ["prepare", "submit"], "no wait");
    assert_eq!(w.submissions(), 0, "the server sent nothing");
    assert_eq!(w.f.balance(&w.seller_account), 0);
    assert_eq!(outcome.document["paidService"], json!(context));
    assert!(outcome.document.get("signature").is_none());
    assert!(outcome.document.get("settlement").is_none());
    let authorization = &outcome.document["paymentAuthorization"];
    assert_eq!(authorization["lastValidBlockHeight"], 1_150);
    assert_eq!(authorization["blockHeight"], 1_000);
    let calls = server.calls.borrow().clone();
    assert_eq!(calls[0]["paidService"], json!(context));
    assert_eq!(
        calls[0]["request"]["purchase"],
        json!({"settledBy": {
            "feePayer": named.fee_payer, "memo": named.memo, "settleWithin": 600,
        }})
    );
    let prepared = server.prepared.borrow()["call-0001"].clone();
    let signed = server.signed.borrow()["call-0001"].clone();
    assert!(prepared.metadata().unwrap().seller_settles);
    assert_eq!(
        prepared.metadata().unwrap().debit.recipient,
        w.seller.to_string()
    );
    // Until the facilitator settles it, the authorization is handed over and has no receipt.
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Submitted);
    assert!(w.f.runtime.observe(&signed).unwrap().is_none());
    assert!(w.f.runtime.observe_transaction(&signed).unwrap().is_none());
    assert!(
        w.f.runtime
            .observe_authorizations(std::slice::from_ref(&prepared))
            .unwrap()
            .is_empty()
    );
    assert!(!w.f.runtime.lapsed(&prepared).unwrap());
    assert_eq!(
        w.f.runtime.broadcast(&signed, NOW).unwrap(),
        Status::Submitted
    );
    assert_eq!(w.submissions(), 0);

    // The proof carries the authorization. The facilitator checks it against the seller's own
    // requirement, signs as fee payer and sends it: the seller is paid, and the facilitator
    // pays the fee of three signatures.
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let before =
        w.f.chain
            .0
            .lock()
            .unwrap()
            .svm
            .get_balance(&address(&w.facilitator))
            .unwrap();
    let settled = seller.settles(&w.f.chain, &w.facilitator, &proof);
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    assert_eq!(w.f.balance(&w.f.wallet.token_account()), 10 * TOKEN - PRICE);
    let after =
        w.f.chain
            .0
            .lock()
            .unwrap()
            .svm
            .get_balance(&address(&w.facilitator))
            .unwrap();
    assert_eq!(before - after, 15_001);

    // The status of the same request ID reads the settlement from the ledger: with the
    // agent's own RPC, and from the server's receipt, which the client verifies.
    for own_rpc in [true, false] {
        let read = w
            .client(&server, own_rpc)
            .status("call-0001", Duration::ZERO)
            .unwrap();
        assert_eq!(read.status, Status::Confirmed);
        assert_eq!(
            read.document["signature"],
            bs58::encode(settled).into_string()
        );
        assert_eq!(
            read.document["settlement"]["amount"]["units"],
            PRICE.to_string()
        );
        assert_eq!(read.document["settlement"]["fee"]["units"], "15001");
        // The same payment for the same challenge is presented again without a new signature.
        assert_eq!(x402::proof(&challenge, &read.document).unwrap(), proof);
    }
    let again = client
        .pay_seller(
            "call-0001",
            &context,
            Some(named),
            None,
            Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(again.status, Status::Confirmed);
    assert_eq!(
        server.phases(),
        ["prepare", "submit", "status", "status", "status"]
    );

    // Later activity of the wallet's token account makes its history longer than the rail
    // reads: a search of it is refused. The agent's own RPC still reads the settlement by the
    // signature of its transaction, which the server names, and the journal keeps it.
    w.f.chain.0.lock().unwrap().history_bound = Some(0);
    assert!(w.f.runtime.status(&signed).is_err());
    assert!(w.f.runtime.observe(&signed).is_err());
    let by_signature = w.f.runtime.observe_carrier(&signed, &settled).unwrap();
    assert_eq!(
        by_signature.unwrap().info().unwrap().status,
        Status::Confirmed
    );
    for value in w.journal.0.borrow_mut().values_mut() {
        value.as_object_mut().unwrap().remove("settlement");
    }
    let read = w
        .client(&server, true)
        .status("call-0001", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(
        read.document["signature"],
        bs58::encode(settled).into_string()
    );
    let kept = w.journal.0.borrow().values().next().unwrap()["settlement"].clone();
    assert_eq!(kept, bs58::encode(settled).into_string());
    // A server that names no settlement any more: the journal's own record of it decides.
    server.claims_lapse.set(true);
    let read = w
        .client(&server, true)
        .status("call-0001", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(
        read.document["signature"],
        bs58::encode(settled).into_string()
    );
    // A transaction of another message is not the settlement: the history decides, and it
    // cannot be read.
    let unrelated =
        *w.f.chain
            .0
            .lock()
            .unwrap()
            .finalized
            .keys()
            .find(|id| **id != settled)
            .unwrap();
    assert!(
        w.f.runtime
            .observe_carrier(&signed, &unrelated)
            .unwrap()
            .is_none()
    );
    server.claims_lapse.set(false);
    w.f.chain.0.lock().unwrap().history_bound = None;

    // The server's runtime: the status, the receipt and the settlement of the authorization.
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Confirmed);
    let receipt = w.f.runtime.observe(&signed).unwrap().unwrap();
    receipt.verify_operation(&signed).unwrap();
    let info = receipt.info().unwrap();
    assert_eq!(info.status, Status::Confirmed);
    assert_eq!(
        info.transaction_hash,
        prepared.info().unwrap().transaction_hash
    );
    assert_eq!(info.fee.native_units, 15_001);
    assert_eq!(info.debits[0].units, i128::from(PRICE));
    assert_eq!(info.debits[0].recipient, w.seller.to_string());
    let unchecked = w.f.runtime.observe_transaction(&signed).unwrap().unwrap();
    assert_eq!(unchecked.0.document().get(), receipt.0.document().get());
    let observed =
        w.f.runtime
            .observe_authorizations(std::slice::from_ref(&prepared))
            .unwrap();
    let [
        ObservedAuthorization {
            signed: carried,
            receipt: seen,
            status,
        },
    ] = &observed[..]
    else {
        panic!("one settlement");
    };
    assert_eq!(*status, Status::Confirmed);
    assert_eq!(carried.bytes(), signed.bytes());
    assert_eq!(seen.0.document().get(), receipt.0.document().get());
    let accounting = Accounting::default();
    let settlement =
        w.f.runtime
            .settle_receipt(&prepared, &signed, &receipt, Some(&accounting), 0)
            .unwrap();
    assert_eq!(settlement.outcome, OperationOutcome::Executed);
    assert_eq!(settlement.transaction, settled.to_vec());
    assert_eq!(settlement.next_nonce, Some(1));
    // The facilitator paid the fee: the wallet is charged none, and the host bore none.
    assert_eq!(settlement.fee_units, 0);
    assert_eq!(settlement.host_fee_units, None);
    // A settled authorization never lapses, however old its blockhash becomes.
    w.f.chain.0.lock().unwrap().height = 9_000;
    assert!(!w.f.runtime.lapsed(&prepared).unwrap());
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Confirmed);
}

#[test]
fn an_authorization_that_nobody_settles_lapses_with_its_blockhash() {
    let w = world();
    let server = w.server();
    let seller = w.seller("quickfx.1.1800000000.0a0b0c", true, false);
    let challenge = seller.challenge().unwrap();
    let context = challenge.context();
    let named = facilitator_of(&challenge, "call-0001");
    let outcome = w
        .client(&server, false)
        .pay_seller("call-0001", &context, Some(named), None, Duration::ZERO)
        .unwrap();
    assert_eq!(outcome.status, Status::Submitted);
    let prepared = server.prepared.borrow()["call-0001"].clone();
    let signed = server.signed.borrow()["call-0001"].clone();
    // The last valid height is not past it; one more is the lapse, which only this network's
    // own heights and history prove.
    w.f.chain.0.lock().unwrap().height = 1_150;
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Submitted);
    assert!(!w.f.runtime.lapsed(&prepared).unwrap());
    w.f.chain.0.lock().unwrap().height = 1_151;
    w.f.chain.0.lock().unwrap().genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    assert!(w.f.runtime.status(&signed).unwrap_err().config);
    w.f.chain.0.lock().unwrap().genesis = DEVNET_GENESIS.into();
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Failed);
    assert!(w.f.runtime.lapsed(&prepared).unwrap());
    assert!(w.f.runtime.observe(&signed).unwrap().is_none());
    assert_eq!(w.f.balance(&w.seller_account), 0);
    // The agent's own RPC proves the end: the authorization failed and paid nothing.
    let read = w
        .client(&server, true)
        .status("call-0001", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Failed);
    assert_eq!(read.document["lapsed"], true);
    assert!(read.document.get("settlement").is_none());
    // Without it the server's word is no proof: the end is not established.
    server.claims_lapse.set(true);
    let blind = w
        .client(&server, false)
        .status("call-0001", Duration::ZERO)
        .unwrap();
    assert_eq!(blind.status, Status::SubmissionUnknown);
    // The facilitator comes too late: it checks the payment against the seller's requirement,
    // signs it as fee payer and sends it, and the ledger refuses its expired blockhash. Nothing
    // moved, and the authorization stays failed.
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let sent = w.submissions();
    let late = seller.try_settles(&w.f.chain, &w.facilitator, &proof);
    assert!(late.is_err(), "the ledger took an expired payment");
    assert_eq!(w.submissions(), sent + 1, "the facilitator sent it");
    assert_eq!(w.f.balance(&w.seller_account), 0);
    assert_eq!(w.f.balance(&w.f.wallet.token_account()), 10 * TOKEN);
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Failed);
    assert!(w.f.runtime.observe(&signed).unwrap().is_none());
}

#[test]
fn a_seller_that_allows_less_than_one_blockhash_gets_no_authorization() {
    let w = world();
    let server = w.server();
    // 60 seconds admit 120 blocks; the server's blockhash is valid for 150.
    let seller = Seller {
        timeout: 60,
        ..w.seller("quickfx.1.1800000000.0a0b0c", true, false)
    };
    let challenge = seller.challenge().unwrap();
    assert_eq!(challenge.settle_within, Some(60));
    let named = facilitator_of(&challenge, "call-0001");
    let refused = w
        .client(&server, false)
        .pay_seller(
            "call-0001",
            &challenge.context(),
            Some(named),
            None,
            Duration::ZERO,
        )
        .err()
        .unwrap();
    assert!(
        refused.message.contains("the seller allows 120"),
        "{}",
        refused.message
    );
    assert_eq!(server.phases(), ["prepare"], "nothing was signed");
    // 75 seconds admit the whole life of a blockhash.
    let seller = Seller {
        timeout: 75,
        ..w.seller("quickfx.1.1800000001.0a0b0c", true, false)
    };
    let challenge = seller.challenge().unwrap();
    let named = facilitator_of(&challenge, "call-0002");
    let outcome = w
        .client(&server, false)
        .pay_seller(
            "call-0002",
            &challenge.context(),
            Some(named),
            None,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Submitted);

    // The bank read after the blockhash can see a later height than the bank that gave it:
    // two blocks later, 148 blocks of the blockhash are left, which 74 seconds admit. The
    // seller still allows less than the blockhash's life, and the server refuses it as it does
    // when both reads see one height.
    {
        let mut state = w.f.chain.0.lock().unwrap();
        state.height = 1_002;
        state.recent_lag = 2;
    }
    let seller = Seller {
        timeout: 74,
        ..w.seller("quickfx.1.1800000002.0a0b0c", true, false)
    };
    let challenge = seller.challenge().unwrap();
    let named = facilitator_of(&challenge, "call-0003");
    let refused = w
        .client(&server, false)
        .pay_seller(
            "call-0003",
            &challenge.context(),
            Some(named),
            None,
            Duration::ZERO,
        )
        .err()
        .unwrap();
    assert!(
        refused
            .message
            .contains("valid for 150 blocks; the seller allows 148"),
        "{}",
        refused.message
    );
    // 75 seconds admit it; the authorization records the later height.
    let seller = Seller {
        timeout: 75,
        ..w.seller("quickfx.1.1800000003.0a0b0c", true, false)
    };
    let challenge = seller.challenge().unwrap();
    let named = facilitator_of(&challenge, "call-0004");
    let outcome = w
        .client(&server, false)
        .pay_seller(
            "call-0004",
            &challenge.context(),
            Some(named),
            None,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Submitted);
    let authorization = &outcome.document["paymentAuthorization"];
    assert_eq!(authorization["lastValidBlockHeight"], 1_150);
    assert_eq!(authorization["blockHeight"], 1_002);
}

#[test]
fn a_payment_that_could_settle_after_the_sellers_offer_ends_is_not_signed() {
    let w = world();
    let server = w.server();
    // The server's blockhash is valid for 150 blocks, which take 75 seconds at the bound's
    // block time: a payment prepared now could settle until NOW + 75.
    for (exact, settled, id, request) in [
        (false, true, "northwind.0.1800000000.a1b2c3", "call-0101"),
        (true, false, "quickfx.1.1800000000.0a0b0c", "call-0102"),
    ] {
        let seller = w.seller(id, exact, settled);
        let challenge = seller.challenge().unwrap();
        let named = exact.then(|| facilitator_of(&challenge, request));
        let refused = w
            .client(&server, false)
            .pay_seller(
                request,
                &challenge.context(),
                named,
                Some(NOW + 75),
                Duration::ZERO,
            )
            .err()
            .unwrap();
        assert!(
            refused.message.contains("The seller's offer ends at"),
            "{}",
            refused.message
        );
        // The intent stays retained under the offer's end: a repeat is refused again, and
        // nothing was signed.
        let named = exact.then(|| facilitator_of(&challenge, request));
        assert!(
            w.client(&server, false)
                .pay_seller(
                    request,
                    &challenge.context(),
                    named,
                    Some(NOW + 3_600),
                    Duration::ZERO,
                )
                .is_err()
        );
    }
    assert_eq!(server.phases(), ["prepare"; 4], "nothing was signed");
    assert_eq!(w.submissions(), 0);
    assert_eq!(w.f.balance(&w.seller_account), 0);
    // An offer that outlasts the payment's blockhash is paid.
    let seller = w.seller("northwind.0.1800000000.d4e5f6", false, true);
    let outcome = w
        .client(&server, false)
        .pay_seller(
            "call-0001",
            &seller.challenge().unwrap().context(),
            None,
            Some(NOW + 76),
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Confirmed);
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
}

#[test]
fn a_seller_that_hands_its_account_to_another_owner_after_the_check_is_not_paid() {
    let w = world();
    let server = w.server();
    let treasury = address(&signer(43));

    // The payer settles: the server prepares and both sign while the seller owns its account.
    // The seller hands the account to its new treasury before the payment runs: the payment
    // fails and moves nothing, as the seller's check of the proof would refuse it.
    let seller = w.seller("northwind.0.1800000000.0f0f0f", false, true);
    let context = seller.challenge().unwrap().context();
    let request = allowit_solana::agent::purchase(&w.profile, "call-0201", &context, None).unwrap();
    let (rt, i) = (&w.f.runtime, w.f.installed());
    let packet = rt
        .read_request(&i, &serde_json::to_vec(&request).unwrap())
        .unwrap();
    let prepared = rt
        .prepare(
            &i,
            &packet,
            &Terms::default(),
            Some(&Accounting::default()),
            Validity {
                now: NOW,
                expires_at: NOW + 60,
            },
        )
        .unwrap();
    let prepared = rt.revalidate(&i, &prepared, NOW).unwrap();
    let signatures = [
        rt.sign(&i, &prepared, &w.f.agent, NOW).unwrap(),
        rt.sign(&i, &prepared, &w.f.server, NOW).unwrap(),
    ];
    let signed = rt.authorize(&i, &prepared, &signatures, NOW).unwrap();
    hand_over(&w.f.chain, &w.seller_account, &treasury);
    rt.broadcast(&signed, NOW).unwrap();
    assert_eq!(rt.status(&signed).unwrap(), Status::Failed);
    let receipt = rt.observe(&signed).unwrap().unwrap().info().unwrap();
    assert_eq!(receipt.status, Status::Failed);
    assert_eq!(w.f.balance(&w.seller_account), 0);
    assert_eq!(w.f.balance(&w.f.wallet.token_account()), 10 * TOKEN);
    hand_over(&w.f.chain, &w.seller_account, &w.seller);

    // The seller settles: the agent and the server signed the authorization, and the seller
    // hands its account over before its facilitator sends it. The facilitator's check takes the
    // payment; the ledger runs it and it fails, and nothing moved.
    let seller = w.seller("quickfx.1.1800000000.0f0f0f", true, false);
    let challenge = seller.challenge().unwrap();
    let named = facilitator_of(&challenge, "call-0202");
    let outcome = w
        .client(&server, false)
        .pay_seller(
            "call-0202",
            &challenge.context(),
            Some(named),
            None,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Submitted);
    hand_over(&w.f.chain, &w.seller_account, &treasury);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let settled = seller.settles(&w.f.chain, &w.facilitator, &proof);
    assert!(w.f.chain.0.lock().unwrap().finalized[&settled].failed);
    assert_eq!(w.f.balance(&w.seller_account), 0);
    assert_eq!(w.f.balance(&w.f.wallet.token_account()), 10 * TOKEN);

    // The failed settlement finalizes between the client's read of the receipt and its read
    // of the status, which then says `failed`: that is no lapse. The client reads the receipt
    // again and states the transaction and the fee that the facilitator paid.
    server.claims_lapse.set(true);
    w.f.chain.0.lock().unwrap().stale_histories = 1;
    let read = w
        .client(&server, true)
        .status("call-0202", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Failed);
    assert!(read.document.get("lapsed").is_none(), "{}", read.document);
    assert_eq!(
        read.document["signature"],
        bs58::encode(settled).into_string()
    );
    assert_eq!(read.document["settlement"]["fee"]["units"], "15001");
    assert!(read.document["settlement"]["amount"].is_null());
}

#[test]
fn a_settlement_in_the_newest_part_of_a_long_history_is_read_before_anyone_names_it() {
    let w = world();
    let server = w.server();
    let seller = w.seller("quickfx.1.1800000000.1e1e1e", true, false);
    let challenge = seller.challenge().unwrap();
    let named = facilitator_of(&challenge, "call-0301");
    let outcome = w
        .client(&server, false)
        .pay_seller(
            "call-0301",
            &challenge.context(),
            Some(named),
            None,
            Duration::ZERO,
        )
        .unwrap();
    let signed = server.signed.borrow()["call-0301"].clone();
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let settled = seller.settles(&w.f.chain, &w.facilitator, &proof);
    // The wallet's history is longer than a read takes, and the read lists the settlement
    // among its newest rows. Neither the journal nor the server names it yet.
    w.f.chain.0.lock().unwrap().history_bound = Some(1);
    server.claims_lapse.set(true);
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert!(w.f.runtime.observe(&signed).unwrap().is_some());
    let read = w
        .client(&server, true)
        .status("call-0301", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(
        read.document["signature"],
        bs58::encode(settled).into_string()
    );
    // A read that does not reach it proves nothing, even past the blockhash's last valid
    // height: no lapse is stated.
    let unsettled = w.seller("quickfx.1.1800000000.2f2f2f", true, false);
    let other = unsettled.challenge().unwrap();
    let named = facilitator_of(&other, "call-0302");
    w.f.chain.0.lock().unwrap().history_bound = None;
    server.claims_lapse.set(false);
    w.client(&server, false)
        .pay_seller(
            "call-0302",
            &other.context(),
            Some(named),
            None,
            Duration::ZERO,
        )
        .unwrap();
    let unsent = server.signed.borrow()["call-0302"].clone();
    {
        let mut state = w.f.chain.0.lock().unwrap();
        state.height = 1_151;
        state.history_bound = Some(0);
    }
    assert!(w.f.runtime.status(&unsent).is_err());
    w.f.chain.0.lock().unwrap().history_bound = None;
    assert_eq!(w.f.runtime.status(&unsent).unwrap(), Status::Failed);
}

#[test]
fn the_offer_check_takes_no_block_height_from_the_server() {
    let w = world();
    let server = w.server();
    // The server reports that the payment's blockhash has no block left, so that a payment
    // signed now would seem to land at once. A blockhash that is valid now can live 150 more
    // blocks, 75 seconds at the bound's block time: an offer that ends in 20 seconds is not
    // paid, whatever the server says.
    server.reports_height.set(Some(1_150));
    let seller = w.seller("northwind.0.1800000000.3a3a3a", false, true);
    let refused = w
        .client(&server, false)
        .pay_seller(
            "call-0401",
            &seller.challenge().unwrap().context(),
            None,
            Some(NOW + 20),
            Duration::ZERO,
        )
        .err()
        .unwrap();
    assert!(
        refused
            .message
            .contains("could still settle until 1800000075"),
        "{}",
        refused.message
    );
    assert_eq!(server.phases(), ["prepare"], "nothing was signed");
    assert_eq!(w.f.balance(&w.seller_account), 0);
}
