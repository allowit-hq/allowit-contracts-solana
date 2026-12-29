//! A paid call from a Native wallet on a ledger, from the seller's HTTP 402 to the proof that
//! the seller takes. The seller states its offers as the project's Devnet test sellers do. A
//! seller that takes the proof of a settled transfer is paid by the wallet's server, and the
//! proof names the settled transaction. A seller that offers only x402 `exact` gets a payment
//! authorization, which its facilitator signs as fee payer and sends. The server is the rail's
//! own runtime over LiteSVM behind the two backend routes.
mod common;
use common::paid::{Kept, OFFER_EXPIRY, RESOURCE, Seller, Server, hand_over, open_account};
use common::*;

use allowit_core::vendor::{
    paid_service::{Challenge, SettledBy},
    runtime::{ObservedAuthorization, Signed},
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
    profile: PublicProfile,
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
            issued_at: NOW,
            expires_at: OFFER_EXPIRY,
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

/// Optionally run the installed reference verifier on the authorization that the ledger
/// test sends. The signer only supplies its public address and simulates locally.
fn verify_with_reference(proof: &allowit_core::vendor::paid_service::Proof, legacy_wire: &[u8]) {
    let Some(path) = std::env::var_os("ALLOWIT_TEST_X402_REFERENCE_DIR") else {
        return;
    };
    let result = std::process::Command::new("node")
        .current_dir(path)
        .args([
            "--input-type=module",
            "-e",
            r#"
import { ExactSvmScheme } from '@x402/svm/exact/facilitator';
const proof = JSON.parse(Buffer.from(process.argv[1], 'base64').toString());
const signer = {
    getAddresses: () => [proof.accepted.extra.feePayer],
    simulateTransaction: async () => {},
};
const reference = new ExactSvmScheme(signer, undefined, { maxRequiredSignatures: 3 });
const verified = await reference.verify(proof, proof.accepted);
if (!verified.isValid) throw new Error(JSON.stringify(verified));
console.log('Reference facilitator accepted the rail authorization.');
const old = { ...proof, payload: { transaction: process.argv[2] } };
const rejected = await reference.verify(old, old.accepted);
if (rejected.isValid || rejected.invalidReason !== 'invalid_exact_svm_payload_unknown_instruction') {
    throw new Error(JSON.stringify(rejected));
}
console.log('Reference facilitator rejected the legacy ATA guard as an unknown instruction.');
"#,
            &proof.value,
            &STANDARD.encode(legacy_wire),
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    print!("{}", String::from_utf8_lossy(&result.stdout));
}

/// The facilitator of `challenge` for the request `id`, as the rail's execution names it at
/// the fixture's time.
fn facilitator_of(challenge: &Challenge, id: &str) -> Facilitator {
    let read = x402::remembered_at(&challenge.context(), NOW)
        .unwrap()
        .expect("the hook keeps what it read");
    assert_eq!(read, *challenge);
    let (fee_payer, memo, settle_within) = x402::facilitated_at(&read, id, NOW).unwrap();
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
    assert!(challenge.id.as_deref().unwrap().starts_with("settled:"));
    assert_eq!(challenge.resource, RESOURCE);
    let context = challenge.context();

    let client = w.client(&server, false);
    let outcome = client
        .pay_seller(
            "call-0001",
            &context,
            None,
            challenge.expires_at,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Confirmed);
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    assert_eq!(w.f.balance(&w.f.wallet.token_account()), 10 * TOKEN - PRICE);
    // The preparation names what it buys, and the request names the seller's wallet address:
    // the server's key paid the fee and sent the payment.
    let calls = server.calls.borrow().clone();
    assert_eq!(server.phases(), ["prepare", "submit"]);
    assert_eq!(calls[0]["paidService"]["challengeId"], seller.challenge_id);
    assert_eq!(calls[0]["request"]["recipient"], w.seller.to_string());
    assert_eq!(
        calls[0]["request"]["purchase"],
        json!({"guard": {"expiresAt": challenge.expires_at}})
    );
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
    seller.takes_settled(&w.f.chain, &proof, NOW).unwrap();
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
    assert!(dear.takes_settled(&w.f.chain, &proof, NOW).is_err());
    let renewed = w.seller("northwind.0.1800000999.d4e5f6", true, true);
    assert!(renewed.takes_settled(&w.f.chain, &proof, NOW).is_err());
}

#[test]
fn settled_proof_rejects_a_signature_already_used_for_another_challenge() {
    let w = world();
    let server = w.server();
    let first = w.seller("northwind.0.1800000000.0f1101", false, true);
    let second = w.seller("northwind.0.1800000000.0f1102", false, true);
    let challenge = first.challenge().unwrap();
    let outcome = w
        .client(&server, true)
        .pay_seller(
            "call-1801",
            &challenge.context(),
            None,
            challenge.expires_at,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Confirmed);
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    first.takes_settled(&w.f.chain, &proof, NOW).unwrap();
    first.takes_settled(&w.f.chain, &proof, NOW).unwrap();

    let mut other = proof;
    let mut document: serde_json::Value =
        serde_json::from_slice(&STANDARD.decode(&other.value).unwrap()).unwrap();
    document["payload"]["challengeId"] = json!(second.challenge_id);
    other.value = STANDARD.encode(serde_json::to_vec(&document).unwrap());
    assert_eq!(
        second.takes_settled(&w.f.chain, &other, NOW).unwrap_err(),
        "transaction already used"
    );
}

#[test]
fn new_purchase_requires_cached_offer_for_legacy_id() {
    let w = world();
    let server = w.server();
    let seller = w.seller("northwind.0.1800000000.8eaa12", false, true);
    let mut old_offer = seller.challenge().unwrap();
    old_offer.id = Some(seller.challenge_id.into());
    old_offer.expires_at = Some(NOW - 1);
    old_offer.terms["accepted"]["extra"]["expiresAt"] = json!(NOW - 1);
    let refused = w
        .client(&server, false)
        .pay_seller(
            "call-1701",
            &old_offer.context(),
            None,
            None,
            Duration::ZERO,
        )
        .err()
        .expect("an uncached offer must be refused");
    assert!(refused.message.contains("offer"), "{}", refused.message);
    assert!(server.phases().is_empty());
    assert_eq!(w.submissions(), 0);
}

#[test]
fn settled_transfer_receipt_requires_the_agents_signature() {
    let w = world();
    let server = w.server();
    let challenge = w
        .seller("northwind.0.1800000000.8eaa26", false, true)
        .challenge()
        .unwrap();
    let request = "call-1720";
    let client = w.client(&server, false);
    let outcome = client
        .pay_seller(
            request,
            &challenge.context(),
            None,
            challenge.expires_at,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Confirmed);
    assert!(x402::proof(&challenge, &outcome.document).is_ok());
    let mut receipts = server.receipts.borrow_mut();
    let mut doc: allowit_solana::packets::ReceiptDoc =
        serde_json::from_value(serde_json::to_value(&receipts[request]).unwrap()).unwrap();
    let mut wire = STANDARD.decode(&doc.wire).unwrap();
    assert_eq!(wire[0], 2);
    wire[65..129].fill(0);
    doc.wire = STANDARD.encode(wire);
    receipts.insert(
        request.into(),
        allowit_solana::packets::receipt(&doc).unwrap(),
    );
    drop(receipts);

    assert!(client.status(request, Duration::ZERO).is_err());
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
            challenge.expires_at,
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
    let mut seller_context = context.clone();
    seller_context.challenge_id = Some(seller.challenge_id.into());
    assert_eq!(calls[0]["paidService"], json!(seller_context));
    assert_eq!(
        calls[0]["request"]["purchase"],
        json!({"guard": {"expiresAt": challenge.expires_at}, "settledBy": {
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
    let legacy =
        w.f.wallet
            .purchase(
                &w.seller,
                PRICE,
                DECIMALS,
                allowit_solana::packets::PURCHASE_BUDGET,
                Some(&named.memo),
                &address(&w.facilitator),
                w.f.chain.recent().unwrap().blockhash,
            )
            .unwrap();
    let legacy_wire = legacy
        .wire(&[
            legacy.sign(&w.f.agent).unwrap(),
            legacy.sign(&w.f.server).unwrap(),
        ])
        .unwrap();
    verify_with_reference(&proof, &legacy_wire);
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
    // The agent's own RPC finds the blockhash valid at this bank, and its journal keeps it: a
    // later bank that no longer takes the blockhash proves the lapse to it.
    let read = w
        .client(&server, true)
        .status("call-0001", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Submitted);
    assert!(read.document.get("lapsed").is_none(), "{}", read.document);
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
    // 60 seconds admit 120 blocks, and a fresh blockhash lives 150. The agent refuses the offer
    // before the server prepares anything.
    let seller = Seller {
        timeout: 60,
        ..w.seller("quickfx.1.1800000000.0a0b0c", true, false)
    };
    let refused = seller.challenge().unwrap_err();
    assert!(
        refused.message.contains("at least 75 seconds"),
        "{}",
        refused.message
    );
    assert!(server.phases().is_empty(), "nothing was prepared");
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
    // two blocks later, 148 blocks of the blockhash are left. 75 seconds admit it, and the
    // authorization records the later height.
    {
        let mut state = w.f.chain.0.lock().unwrap();
        state.height = 1_002;
        state.recent_lag = 2;
    }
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
fn agent_refuses_a_prepared_exact_payment_below_seventy_five_seconds() {
    let w = world();
    let server = w.server();
    let request = "call-0003";
    authorize(&w, &server, "quickfx.1.1800000000.0a0b0d", request, false);
    let mut doc: allowit_solana::packets::PreparedDoc =
        serde_json::from_value(serde_json::to_value(&server.prepared.borrow()[request]).unwrap())
            .unwrap();
    doc.observed_height = 1_000;
    doc.last_valid_block_height = 1_000;
    // First verify that the prepared message works with both reported heights equal.
    let bytes = serde_json::to_vec(&doc).unwrap();
    allowit_solana::agent::check_prepared(&w.profile, &doc.request, &bytes, NOW).unwrap();

    // The timeout is a term of the authorization and does not change the signed instructions.
    // Exercise the agent signing entry point directly so the seller parser cannot refuse first.
    doc.request
        .purchase
        .as_mut()
        .unwrap()
        .settled_by
        .as_mut()
        .unwrap()
        .settle_within = 74;
    doc.request_hash = allowit_solana::packets::request_hash(&doc.request).unwrap();
    let bytes = serde_json::to_vec(&doc).unwrap();
    let refused =
        allowit_solana::agent::sign(&w.profile, &doc.request, &bytes, &w.f.agent, NOW).unwrap_err();
    assert!(
        refused.message.contains("75 seconds"),
        "{}",
        refused.message
    );
}

#[test]
fn the_native_exact_deadline_rolls_back_the_transfer_with_a_live_blockhash() {
    let w = world();
    let server = w.server();
    let seller = w.seller("quickfx.1.1800000000.105ffe", true, false);
    let challenge = seller.challenge().unwrap();
    let request = "call-0102";
    let named = facilitator_of(&challenge, request);
    let expires_at = challenge.expires_at.unwrap();
    let outcome = w
        .client(&server, true)
        .pay_seller(
            request,
            &challenge.context(),
            Some(named),
            Some(expires_at),
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Submitted);
    {
        let mut state = w.f.chain.0.lock().unwrap();
        state.clock = expires_at;
        assert_eq!(state.height, 1_000);
        assert!(state.issued.values().any(|height| *height > state.height));
    }
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let signature = seller.settles(&w.f.chain, &w.facilitator, &proof);
    assert!(w.f.chain.0.lock().unwrap().finalized[&signature].failed);
    assert_eq!(w.f.balance(&w.seller_account), 0);
    assert_eq!(w.f.balance(&w.f.wallet.token_account()), 10 * TOKEN);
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

    // The server claims a lapse, and neither of the agent's history reads reaches a bank that
    // finalized the settlement. No lapse is stated.
    server.claims_lapse.set(true);
    w.f.chain.0.lock().unwrap().stale_histories = 2;
    let read = w
        .client(&server, true)
        .status("call-0202", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::SubmissionUnknown);
    assert!(read.document.get("lapsed").is_none(), "{}", read.document);
    assert!(read.document["paymentAuthorization"].is_object());
    // A node that has finalized it shows the failed settlement: its transaction and the fee
    // that the facilitator paid.
    let failed = |read: &allowit_core::vendor::execution::Outcome| {
        assert_eq!(read.status, Status::Failed);
        assert!(read.document.get("lapsed").is_none(), "{}", read.document);
        assert_eq!(
            read.document["signature"],
            bs58::encode(settled).into_string()
        );
        assert_eq!(read.document["settlement"]["fee"]["units"], "15001");
        assert!(read.document["settlement"]["amount"].is_null());
    };
    failed(
        &w.client(&server, true)
            .status("call-0202", Duration::ZERO)
            .unwrap(),
    );
    // The journal keeps that transaction: once the wallet's history is longer than a read
    // takes, and the server names no receipt, the read by its signature still shows it.
    w.f.chain.0.lock().unwrap().history_bound = Some(0);
    failed(
        &w.client(&server, true)
            .status("call-0202", Duration::ZERO)
            .unwrap(),
    );
    w.f.chain.0.lock().unwrap().history_bound = None;
}

#[test]
fn a_seller_whose_pay_to_is_the_servers_key_is_checked_when_the_payment_runs() {
    let w = world();
    let treasury = address(&signer(43));
    // The seller names the wallet's server key as its pay-to address, which also pays the fee
    // of a payment that the payer settles. The payment still checks that the key owns the
    // credited account when it runs: handed to another owner, the account is not paid.
    let key = address(&w.f.server);
    let account = open_account(&w.f.chain, &key);
    let seller = Seller {
        pay_to: key,
        ..w.seller("northwind.0.1800000000.6b6b6b", false, true)
    };
    let context = seller.challenge().unwrap().context();
    let request = allowit_solana::agent::purchase(&w.profile, "call-0251", &context, None).unwrap();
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
    hand_over(&w.f.chain, &account, &treasury);
    rt.broadcast(&signed, NOW).unwrap();
    assert_eq!(rt.status(&signed).unwrap(), Status::Failed);
    assert_eq!(w.f.balance(&account), 0);
    assert_eq!(w.f.balance(&w.f.wallet.token_account()), 10 * TOKEN);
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
fn an_expired_native_offer_is_refused_even_when_the_server_reports_no_blocks_left() {
    let issued_at = 1_700_000_000;
    let expires_at = issued_at + 1;
    let w = world();
    let server = w.server();
    server.clock.set(issued_at);
    w.f.chain.0.lock().unwrap().clock = issued_at;
    // The offer deadline is checked against the agent's time, regardless of the block height.
    server.reports_height.set(Some(1_150));
    let seller = Seller {
        issued_at,
        expires_at,
        ..w.seller("northwind.0.1800000000.3a3a3a", false, true)
    };
    let clock = || {
        Ok(if server.prepared.borrow().is_empty() {
            issued_at
        } else {
            expires_at
        })
    };
    let mut client = w.client(&server, false);
    client.clock = &clock;
    let refused = client
        .pay_seller(
            "call-0401",
            &seller.challenge().unwrap().context(),
            None,
            Some(expires_at),
            Duration::ZERO,
        )
        .err()
        .unwrap();
    assert!(
        refused.message.contains("The seller's offer has expired"),
        "{}",
        refused.message
    );
    assert_eq!(server.phases(), ["prepare"], "nothing was signed");
    assert!(server.prepared.borrow().contains_key("call-0401"));
    assert_eq!(w.f.balance(&w.seller_account), 0);
}

/// An `exact` payment of a fresh offer of the test seller with challenge id `id`, which the
/// client of `w` makes through `server` under `request`. Returns the challenge, the outcome and
/// the signed authorization that the server keeps.
fn authorize(
    w: &World,
    server: &Server<'_>,
    id: &'static str,
    request: &str,
    chain: bool,
) -> (
    Seller,
    Challenge,
    allowit_core::vendor::execution::Outcome,
    Signed,
) {
    let seller = w.seller(id, true, false);
    let challenge = seller.challenge().unwrap();
    let named = facilitator_of(&challenge, request);
    let outcome = w
        .client(server, chain)
        .pay_seller(
            request,
            &challenge.context(),
            Some(named),
            None,
            Duration::ZERO,
        )
        .unwrap();
    let signed = server.signed.borrow()[request].clone();
    (seller, challenge, outcome, signed)
}

#[test]
fn the_agents_own_read_takes_no_last_valid_height_from_the_server() {
    let w = world();
    let server = w.server();
    // The server reports that the authorization's blockhash has no block left: its last valid
    // height is the height that it read. The blockhash is fresh and lives 150 more blocks.
    server.reports_last_valid.set(Some(1_000));
    let (seller, challenge, outcome, signed) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.7d7d7d",
        "call-0501",
        true,
    );
    assert_eq!(outcome.status, Status::Submitted);
    assert_eq!(
        outcome.document["paymentAuthorization"]["lastValidBlockHeight"],
        1_000
    );
    // The reported height has passed, but the ledger still takes the hash. The client keeps
    // the payment open even when the server explicitly says it failed.
    w.f.chain.0.lock().unwrap().height = 1_001;
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Submitted);
    server.claims_lapse.set(true);
    let read = w
        .client(&server, true)
        .status("call-0501", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::SubmissionUnknown);
    assert!(read.document.get("lapsed").is_none(), "{}", read.document);
    server.claims_lapse.set(false);
    // It can still settle, and the agent reads the settlement.
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let settled = seller.settles(&w.f.chain, &w.facilitator, &proof);
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    let read = w
        .client(&server, true)
        .status("call-0501", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(
        read.document["signature"],
        bs58::encode(settled).into_string()
    );
    server.reports_last_valid.set(None);

    // An authorization that nobody settles lapses once a bank after the one at which the
    // agent found its blockhash valid no longer takes it.
    let (_, _, outcome, _) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.7e7e7e",
        "call-0502",
        true,
    );
    assert_eq!(outcome.status, Status::Submitted);
    // At its last valid height the blockhash is still taken; one block past it, it is not.
    let last_valid = outcome.document["paymentAuthorization"]["lastValidBlockHeight"]
        .as_u64()
        .unwrap();
    w.f.chain.0.lock().unwrap().height = last_valid;
    let read = w
        .client(&server, true)
        .status("call-0502", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Submitted);
    assert!(read.document.get("lapsed").is_none(), "{}", read.document);
    w.f.chain.0.lock().unwrap().height = last_valid + 1;
    let read = w
        .client(&server, true)
        .status("call-0502", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Failed);
    assert_eq!(read.document["lapsed"], true);
}

#[test]
fn a_busy_wallet_still_hands_its_authorization_over() {
    let w = world();
    let server = w.server();
    // The wallet's history is longer than a read takes, and the new authorization has no
    // transaction yet: the read proves nothing, and the authorization goes to the caller.
    w.f.chain.0.lock().unwrap().history_bound = Some(0);
    let (seller, challenge, outcome, _) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.8a8a8a",
        "call-0601",
        true,
    );
    assert_eq!(outcome.status, Status::Submitted);
    assert!(outcome.document["paymentAuthorization"].is_object());
    // A ledger that does not answer is no reason to keep it either.
    {
        let mut state = w.f.chain.0.lock().unwrap();
        state.history_bound = None;
        state.unread = Some(allowit_solana::plugin::NETWORK_UNAVAILABLE);
    }
    let read = w
        .client(&server, true)
        .status("call-0601", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::SubmissionUnknown);
    assert!(read.document["paymentAuthorization"].is_object());
    w.f.chain.0.lock().unwrap().unread = None;
    // The seller settles it with the proof.
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    seller.settles(&w.f.chain, &w.facilitator, &proof);
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    let read = w
        .client(&server, true)
        .status("call-0601", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
}

#[test]
fn a_history_from_a_node_behind_the_bank_proves_no_lapse() {
    let w = world();
    let server = w.server();
    let (seller, challenge, outcome, signed) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.9b9b9b",
        "call-0701",
        false,
    );
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    seller.settles(&w.f.chain, &w.facilitator, &proof);
    let (_, _, _, unsent) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.9c9c9c",
        "call-0702",
        false,
    );
    // Both history reads come from a bank that has not reached the validity window, even
    // though another node has passed it. The status remains uncertain until history recovers.
    w.f.chain.0.lock().unwrap().height = 1_151;
    for (packet, fresh) in [(&signed, Status::Confirmed), (&unsent, Status::Failed)] {
        w.f.chain.0.lock().unwrap().stale_histories = 2;
        assert_eq!(
            w.f.runtime.status(packet).unwrap_err().code,
            Error::uncertain("").code
        );
        assert_eq!(w.f.runtime.status(packet).unwrap(), fresh);
    }
    let prepared = server.prepared.borrow()["call-0702"].clone();
    w.f.chain.0.lock().unwrap().stale_histories = 2;
    assert_eq!(
        w.f.runtime.lapsed(&prepared).unwrap_err().code,
        Error::uncertain("").code
    );
    assert!(w.f.runtime.lapsed(&prepared).unwrap());
}

#[test]
fn a_receipt_without_the_agents_and_the_servers_signatures_is_no_settlement() {
    use allowit_core::vendor::runtime::PacketProvider as _;
    use allowit_solana::packets::{PACKETS, ReceiptDoc};
    let w = world();
    let server = w.server();
    let (seller, challenge, outcome, signed) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.4d4d4d",
        "call-0801",
        false,
    );
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    seller.settles(&w.f.chain, &w.facilitator, &proof);
    let receipt = w.f.runtime.observe(&signed).unwrap().unwrap();
    PACKETS.verify_receipt(&receipt.0, &signed.0).unwrap();
    // The same receipt, whose transaction holds the facilitator's signature over the
    // payment's message and nothing in the agent's and the server's places: the ledger takes
    // no such transaction.
    let mut doc: ReceiptDoc =
        serde_json::from_value(serde_json::to_value(&receipt).unwrap()).unwrap();
    let mut wire = STANDARD.decode(&doc.wire).unwrap();
    wire[65..193].fill(0);
    doc.wire = STANDARD.encode(&wire);
    let forged = allowit_solana::packets::receipt(&doc).unwrap();
    assert!(PACKETS.verify_receipt(&forged.0, &signed.0).is_err());
    // A client without its own RPC refuses it from the server.
    server
        .receipts
        .borrow_mut()
        .insert("call-0801".into(), forged);
    assert!(
        w.client(&server, false)
            .status("call-0801", Duration::ZERO)
            .is_err()
    );
    server
        .receipts
        .borrow_mut()
        .insert("call-0801".into(), receipt);
    let read = w
        .client(&server, false)
        .status("call-0801", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
}

#[test]
fn authorization_history_refuses_a_carrier_missing_the_agent_signature() {
    let w = world();
    let server = w.server();
    let request = "call-0802";
    let (seller, challenge, outcome, signed) =
        authorize(&w, &server, "quickfx.1.1800000000.4d4d4e", request, false);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = seller.settles(&w.f.chain, &w.facilitator, &proof);
    {
        let mut state = w.f.chain.0.lock().unwrap();
        let wire = &mut state.finalized.get_mut(&carrier).unwrap().wire;
        let message_at = 1 + 64 * usize::from(wire[0]);
        let message = wincode::deserialize::<Message>(&wire[message_at..]).unwrap();
        let agent_slot = message
            .account_keys
            .iter()
            .position(|key| *key == address(&w.f.agent))
            .unwrap();
        assert!((1..3).contains(&agent_slot));
        wire[1 + 64 * agent_slot..1 + 64 * (agent_slot + 1)].fill(0);
    }

    // Keep the apparent balance credit but make the client find the transaction through history.
    server.claims_lapse.set(true);
    let read = w
        .client(&server, true)
        .status(request, Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::SubmissionUnknown);
    assert!(read.document.get("settlement").is_none());
    assert!(journal_record(&w, request).get("settlement").is_none());
    assert!(w.f.runtime.observe(&signed).is_err());
    assert!(w.f.runtime.status(&signed).is_err());
}

#[test]
fn status_keeps_validity_when_history_is_unavailable() {
    let w = world();
    let server = w.server();
    let request = "call-0803";
    authorize(&w, &server, "quickfx.1.1800000000.4d4d4f", request, false);
    server.claims_lapse.set(true);
    let reads_before = {
        let mut state = w.f.chain.0.lock().unwrap();
        state.stale_histories = 2;
        state.history_reads
    };
    let client = w.client(&server, true);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::SubmissionUnknown);
    let valid_at = journal_record(&w, request)["validAt"].clone();
    {
        let mut state = w.f.chain.0.lock().unwrap();
        assert_eq!(state.history_reads, reads_before + 2);
        state.height = 1_151;
        state.clock = NOW + 80;
    }
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::Failed);
    assert_eq!(read.document["lapsed"], true);
    assert_eq!(valid_at, 1_000);
}

#[test]
fn exact_offer_accepts_the_seller_as_fee_payer() {
    let w = world();
    let server = w.server();
    let seller_key = signer(41);
    w.f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .airdrop(&w.seller, 1_000_000_000)
        .unwrap();
    let seller = Seller {
        facilitator: Some(w.seller),
        timeout: 75,
        ..w.seller("quickfx.1.1800000000.5c5c5c", true, false)
    };
    let request = "call-1101";
    let challenge = seller.challenge().unwrap();
    let outcome = w
        .client(&server, true)
        .pay_seller(
            request,
            &challenge.context(),
            Some(facilitator_of(&challenge, request)),
            challenge.expires_at,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Submitted);
    assert_eq!(w.submissions(), 0);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = seller.settles(&w.f.chain, &seller_key, &proof);
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    let read = w
        .client(&server, true)
        .status(request, Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(
        read.document["signature"],
        bs58::encode(carrier).into_string()
    );
}

#[test]
fn a_server_clock_ahead_hides_no_settlement_from_the_agents_read() {
    let w = world();
    let server = w.server();
    // The server's clock is 12 minutes ahead: it dates the preparation 720 seconds after the
    // agent signs. The seller settles the authorization at once.
    server.clock.set(NOW + 720);
    let (seller, challenge, outcome, signed) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.3c3c3c",
        "call-0901",
        true,
    );
    assert_eq!(outcome.status, Status::Submitted);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let settled = seller.settles(&w.f.chain, &w.facilitator, &proof);
    // The server names no settlement and says that the authorization lapsed, and the
    // blockhash has expired. The agent's own read searches the history from the time at which
    // it signed, by its own clock, and finds the settlement, whose block time is before the
    // server's time of preparation.
    w.f.chain.0.lock().unwrap().height = 1_151;
    let prepared = server.prepared.borrow()["call-0901"].clone();
    assert!(!w.f.runtime.lapsed(&prepared).unwrap());
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(
        w.f.runtime
            .observe_authorizations(&[prepared])
            .unwrap()
            .len(),
        1
    );
    server.claims_lapse.set(true);
    let read = w
        .client(&server, true)
        .status("call-0901", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(
        read.document["signature"],
        bs58::encode(settled).into_string()
    );
    assert!(read.document.get("lapsed").is_none(), "{}", read.document);
}

/// The client's journal record of `request_id`.
fn journal_record(w: &World, request_id: &str) -> serde_json::Value {
    w.journal
        .0
        .borrow()
        .values()
        .find(|record| record["requestId"] == request_id)
        .cloned()
        .unwrap()
}

#[test]
fn fresh_handoff_reads_no_history_before_or_after_the_reply() {
    let w = world();
    let server = w.server().counting(&w.f.chain);
    let reads = || {
        let state = w.f.chain.0.lock().unwrap();
        (state.history_reads, state.transaction_reads)
    };
    // Put a settled payment in the history so scanning it would also read a transaction.
    let (prior, challenge, outcome, _) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.4b4b4b",
        "call-1200",
        false,
    );
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    prior.settles(&w.f.chain, &w.facilitator, &proof);
    // The server hands over the authorization and the client checks its blockhash without
    // searching history or looking up any transaction.
    let before = reads();
    let (seller, challenge, outcome, _) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.4c4c4c",
        "call-1201",
        true,
    );
    assert_eq!(outcome.status, Status::Submitted);
    assert!(outcome.document["paymentAuthorization"].is_object());
    assert_eq!(reads(), before);
    // The journal keeps the bank at which the blockhash was valid, and the agent's time of
    // signature.
    let record = journal_record(&w, "call-1201");
    assert_eq!(record["validAt"], 1_000);
    assert_eq!(record["signedAt"], NOW);
    // A repeat of the request hands it over again the same way.
    let named = facilitator_of(&challenge, "call-1201");
    let again = w
        .client(&server, true)
        .pay_seller(
            "call-1201",
            &challenge.context(),
            Some(named),
            None,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(again.status, Status::Submitted);
    assert_eq!(
        again.document["paymentAuthorization"],
        outcome.document["paymentAuthorization"]
    );
    assert_eq!(reads(), server.reads_at_reply.get());
    // A status read searches the history: the settlement that nobody names is found there.
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    seller.settles(&w.f.chain, &w.facilitator, &proof);
    server.claims_lapse.set(true);
    let read = w
        .client(&server, true)
        .status("call-1201", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert!(reads().0 > server.reads_at_reply.get().0);
}

#[test]
fn a_refusal_of_the_agents_rpc_keeps_no_authorization_from_the_caller() {
    let w = world();
    let server = w.server();
    // The agent's RPC refuses every read of a blockhash, with a refusal that is not one of a
    // node behind the bank: the authorization still goes to the caller, and a status read
    // still answers.
    w.f.chain.0.lock().unwrap().refuse_blockhash_reads = true;
    let (seller, challenge, outcome, _) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.6c6c6c",
        "call-1301",
        true,
    );
    assert_eq!(outcome.status, Status::Submitted);
    assert!(outcome.document["paymentAuthorization"].is_object());
    assert!(journal_record(&w, "call-1301").get("validAt").is_none());
    let read = w
        .client(&server, true)
        .status("call-1301", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::SubmissionUnknown);
    assert!(read.document["paymentAuthorization"].is_object());
    // The validity read now succeeds, but the history read reaches a replica behind that
    // bank. The server names no receipt and the client still hands over the authorization.
    {
        let mut state = w.f.chain.0.lock().unwrap();
        state.refuse_blockhash_reads = false;
        state.stale_histories = 1;
    }
    server.claims_lapse.set(true);
    let read = w
        .client(&server, true)
        .status("call-1301", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::SubmissionUnknown);
    assert!(read.document["paymentAuthorization"].is_object());
    // The seller settles it, and the server names the settlement: the agent reads it by its
    // signature, which needs no blockhash.
    server.claims_lapse.set(false);
    w.f.chain.0.lock().unwrap().refuse_blockhash_reads = true;
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    seller.settles(&w.f.chain, &w.facilitator, &proof);
    let read = w
        .client(&server, true)
        .status("call-1301", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
}

#[test]
fn an_authorization_whose_blockhash_the_agent_never_found_valid_still_lapses() {
    let w = world();
    let server = w.server();
    // The agent's RPC answers no read of the blockhash while the authorization lives: the
    // journal keeps no bank at which it was valid.
    w.f.chain.0.lock().unwrap().refuse_blockhash_reads = true;
    let (_, _, outcome, _) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.6d6d6d",
        "call-1401",
        true,
    );
    assert_eq!(outcome.status, Status::Submitted);
    assert!(journal_record(&w, "call-1401").get("validAt").is_none());
    // The RPC recovers after the blockhash expired. A bank that no longer takes it, dated less
    // than ten minutes after the agent signed, could be a node behind the bank that gave the
    // blockhash: no lapse.
    {
        let mut state = w.f.chain.0.lock().unwrap();
        state.refuse_blockhash_reads = false;
        state.height = 1_151;
        state.clock = NOW + 599;
    }
    let read = w
        .client(&server, true)
        .status("call-1401", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::SubmissionUnknown);
    assert!(read.document.get("lapsed").is_none(), "{}", read.document);
    // Ten minutes after the agent signed, the bank is past the one that gave the blockhash,
    // and its history holds no transaction of the authorization: it lapsed.
    w.f.chain.0.lock().unwrap().clock = NOW + 600;
    let read = w
        .client(&server, true)
        .status("call-1401", Duration::ZERO)
        .unwrap();
    assert_eq!(read.status, Status::Failed);
    assert_eq!(read.document["lapsed"], true);
    assert_eq!(w.f.balance(&w.seller_account), 0);
}

#[test]
fn an_older_authorization_without_a_signing_time_can_still_lapse() {
    let w = world();
    let server = w.server();
    let request = "call-1402";
    authorize(&w, &server, "quickfx.1.1800000000.6d6d6e", request, false);
    // Older journals kept neither the signing time nor a bank at which the hash was valid
    // when the agent could not read the ledger.
    for record in w.journal.0.borrow_mut().values_mut() {
        record.as_object_mut().unwrap().remove("signedAt");
    }
    {
        let mut state = w.f.chain.0.lock().unwrap();
        state.height = 1_151;
        state.clock = NOW + 700;
        state.history_bound = Some(4_000);
        let at = w.f.wallet.token_account();
        state.named.remove(&at);
        for n in 0..=4_000u64 {
            let mut signature = [98; 64];
            signature[..8].copy_from_slice(&n.to_le_bytes());
            state.heights.insert(signature, 999);
            state.named.entry(at).or_default().push(signature);
        }
    }
    let mut client = w.client(&server, true);
    client.clock = &|| Ok(NOW + 700);
    let before = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(before.status, Status::SubmissionUnknown);
    assert_eq!(journal_record(&w, request)["legacyReadAt"], NOW + 700);
    assert!(journal_record(&w, request).get("signedAt").is_none());

    // A later client uses the retained upper bound from the first read.
    w.f.chain.0.lock().unwrap().clock = NOW + 1_300;
    client.clock = &|| Ok(NOW + 1_300);
    let after = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(after.status, Status::Failed);
    assert_eq!(after.document["lapsed"], true);
}

#[test]
fn legacy_lapse_keeps_the_first_status_time_during_rpc_failure() {
    let w = world();
    let server = w.server();
    let request = "call-1802";
    authorize(&w, &server, "quickfx.1.1800000000.0f1103", request, false);
    for record in w.journal.0.borrow_mut().values_mut() {
        record.as_object_mut().unwrap().remove("signedAt");
    }
    assert!(journal_record(&w, request).get("validAt").is_none());
    server.claims_lapse.set(true);
    let unavailable = history_rpc(|_, _| Err(Error::uncertain("RPC unavailable")));
    let mut client = w.client(&server, false);
    client.chain = Some(&unavailable);
    let before = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(before.status, Status::SubmissionUnknown);
    let saved = journal_record(&w, request);

    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let recovered = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getSignaturesForAddress" => Ok(json!([])),
        "getBlock" => Ok(history_block(params[0].as_u64().unwrap(), &hash, json!([]))),
        "getBlockTime" if params[0] == 1151 => Ok(json!(NOW + 600)),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    client.chain = Some(&recovered);
    client.clock = &|| Ok(NOW + 600);
    let after = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(after.status, Status::Failed);
    assert_eq!(after.document["lapsed"], true);
    assert_eq!(saved["legacyReadAt"], NOW);
    assert_eq!(journal_record(&w, request)["legacyReadAt"], NOW);
}

#[test]
fn a_missing_history_transaction_cannot_hide_the_next_carrier_or_prove_lapse() {
    let w = world();
    let server = w.server();
    let request = "call-1501";
    let (seller, challenge, outcome, signed) =
        authorize(&w, &server, "quickfx.1.1800000000.35ab45", request, true);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = seller.settles(&w.f.chain, &w.facilitator, &proof);
    let at = w.f.wallet.token_account();
    {
        let mut state = w.f.chain.0.lock().unwrap();
        state.height = 1_151;
        let missing = [97; 64];
        state.heights.insert(missing, 1_150);
        state.named.entry(at).or_default().push(missing);
    }
    let prepared = server.prepared.borrow()[request].clone();
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert!(!w.f.runtime.lapsed(&prepared).unwrap());
    server.claims_lapse.set(true);
    assert_eq!(
        w.client(&server, true)
            .status(request, Duration::ZERO)
            .unwrap()
            .status,
        Status::Confirmed
    );
    w.f.chain.0.lock().unwrap().finalized.remove(&carrier);
    assert!(w.f.runtime.lapsed(&prepared).is_err());
}

/// A node of the history tests. A node that gives a transaction gives the height of its block
/// as well, which its receipt names: the test ledger's slots are its block heights.
fn history_rpc(
    call: impl Fn(&str, serde_json::Value) -> Result<serde_json::Value> + Send + Sync + 'static,
) -> Runtime {
    let given = std::sync::Mutex::new(std::collections::BTreeSet::new());
    let call = move |method: &str, params: serde_json::Value| {
        if method == "getBlock"
            && params[1]["transactionDetails"] == "none"
            && params[0]
                .as_u64()
                .is_some_and(|slot| given.lock().unwrap().contains(&slot))
        {
            return Ok(json!({"blockHeight": params[0]}));
        }
        let reply = call(method, params)?;
        if method == "getTransaction"
            && let Some(slot) = reply["slot"].as_u64()
        {
            given.lock().unwrap().insert(slot);
        }
        Ok(reply)
    };
    struct Transport<F>(F);
    impl<F> allowit_core::vendor::runtime::Transport for Transport<F>
    where
        F: Fn(&str, serde_json::Value) -> Result<serde_json::Value> + Send + Sync,
    {
        fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
            (self.0)(method, params)
        }
    }
    Runtime::new(
        DEVNET,
        Arc::new(allowit_solana::rpc::Rpc(Arc::new(Transport(call)))),
    )
    .unwrap()
}

fn prepared_blockhash(prepared: &allowit_core::vendor::runtime::Prepared) -> String {
    let doc = serde_json::to_value(prepared).unwrap();
    let message = STANDARD.decode(doc["message"].as_str().unwrap()).unwrap();
    wincode::deserialize::<Message>(&message)
        .unwrap()
        .recent_blockhash
        .to_string()
}

fn history_block(
    height: u64,
    issued_hash: &str,
    transactions: serde_json::Value,
) -> serde_json::Value {
    let blockhash = |height| {
        if height == 1_000 {
            return issued_hash.to_owned();
        }
        let mut bytes = [8; 32];
        bytes[..8].copy_from_slice(&u64::to_le_bytes(height));
        solana_hash::Hash::new_from_array(bytes).to_string()
    };
    json!({
        "blockHeight": height,
        "blockhash": blockhash(height),
        "parentSlot": height - 1,
        "previousBlockhash": blockhash(height - 1),
        "transactions": transactions,
    })
}

fn history_transaction(finalized: &allowit_solana::payment::Finalized) -> serde_json::Value {
    let balances = |after| {
        finalized
            .balances
            .iter()
            .map(|balance| {
                let amount = if after { balance.after } else { balance.before };
                json!({"accountIndex":balance.index,"mint":balance.mint.to_string(),
                    "uiTokenAmount":{"amount":amount.to_string()}})
            })
            .collect::<Vec<_>>()
    };
    json!({
        "slot":finalized.slot,"blockTime":finalized.block_time,
        "transaction":[STANDARD.encode(&finalized.wire),"base64"],
        "meta":{"err":null,"fee":finalized.fee,
            "preTokenBalances":balances(false),"postTokenBalances":balances(true)}
    })
}

/// A version 1 transaction that `payer` signed, and its signature: the version byte, the
/// header of one signer, an empty config mask, a lifetime hash, no instruction, one address,
/// and the signature of all of that at the end.
fn v1_transaction(payer: &KeySigner) -> (Vec<u8>, [u8; 64]) {
    let mut wire = vec![0x81, 1, 0, 0];
    wire.extend_from_slice(&[0; 4]);
    wire.extend_from_slice(&[9; 32]);
    wire.extend_from_slice(&[0, 1]);
    wire.extend_from_slice(&address(payer).to_bytes());
    let signature: [u8; 64] = payer.sign_bytes(&wire).unwrap()[..].try_into().unwrap();
    wire.extend_from_slice(&signature);
    (wire, signature)
}

#[test]
fn lapse_recovers_after_ten_minutes_at_normal_block_rate() {
    let w = world();
    let server = w.server();
    let request = "call-1702";
    authorize(&w, &server, "quickfx.1.1800000000.8eaa13", request, false);
    assert!(journal_record(&w, request).get("validAt").is_none());
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":4400},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":4400,"blockHeight":2200})),
        "getSignaturesForAddress" => Ok(json!([])),
        "getBlocksWithLimit" => {
            let start = params[0].as_u64().unwrap().max(2000);
            Ok(json!([start.next_multiple_of(2)]))
        }
        "getBlock" => {
            let slot = params[0].as_u64().unwrap();
            assert_eq!(slot % 2, 0);
            let height = slot / 2;
            let mut block = history_block(height, &hash, json!([]));
            block["parentSlot"] = json!(slot - 2);
            Ok(block)
        }
        "getBlockTime" if params[0] == 4400 => Ok(json!(NOW + 600)),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let outcome = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(outcome.status, Status::Failed);
    assert_eq!(outcome.document["lapsed"], true);
}

#[test]
fn observe_returns_the_carrier_found_by_status() {
    let w = world();
    let server = w.server();
    let request = "call-1703";
    let (seller, challenge, outcome, signed) =
        authorize(&w, &server, "quickfx.1.1800000000.8eaa14", request, false);
    w.f.chain.0.lock().unwrap().height = 1_020;
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = seller.settles(&w.f.chain, &w.facilitator, &proof);
    let finalized = w.f.chain.0.lock().unwrap().finalized[&carrier].clone();
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let account = w.f.wallet.token_account().to_string();
    let signature = bs58::encode(carrier).into_string();
    let transaction = history_transaction(&finalized);
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getSignaturesForAddress" => Ok(json!([])),
        "getTransaction" if params[0] == signature => Ok(transaction.clone()),
        "getBlockTime" if params[0] == 1151 => Ok(json!(NOW + 80)),
        "getBlock" => {
            let height = params[0].as_u64().unwrap();
            let rows = if height == 1_020 {
                json!([{"transaction":{
                    "accountKeys":[{"pubkey":account}],
                    "signatures":[signature]
                }}])
            } else {
                json!([])
            };
            Ok(history_block(height, &hash, rows))
        }
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    assert_eq!(rpc.status(&signed).unwrap(), Status::Confirmed);
    let checked = rpc.observe(&signed).unwrap();
    let unchecked = rpc.observe_transaction(&signed).unwrap();
    let expected = rpc.observe_carrier(&signed, &carrier).unwrap().unwrap();
    assert_eq!(checked.unwrap().bytes(), expected.bytes());
    assert_eq!(unchecked.unwrap().bytes(), expected.bytes());
}

#[test]
fn carrier_remains_observable_after_four_thousand_newer_credits() {
    observe_amid_newer_credits(true);
}

#[test]
fn block_scan_finds_carrier_after_four_thousand_newer_credits() {
    observe_amid_newer_credits(false);
}

fn observe_amid_newer_credits(index_available: bool) {
    let w = world();
    let server = w.server();
    let request = "call-1705";
    let (seller, challenge, outcome, signed) =
        authorize(&w, &server, "quickfx.1.1800000000.8eaa16", request, false);
    w.f.chain.0.lock().unwrap().height = 1_020;
    let carrier = seller.settles(
        &w.f.chain,
        &w.facilitator,
        &x402::proof(&challenge, &outcome.document).unwrap(),
    );
    let transaction = history_transaction(&w.f.chain.0.lock().unwrap().finalized[&carrier]);
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let account = w.f.wallet.token_account().to_string();
    let signature = bs58::encode(carrier).into_string();
    let mut rows: Vec<_> = (0..4001u64)
        .map(|n| {
            let mut bytes = [5; 64];
            bytes[..8].copy_from_slice(&n.to_le_bytes());
            (1150 - n * 130 / 4001, bs58::encode(bytes).into_string())
        })
        .collect();
    rows.push((1020, signature.clone()));
    let credit = json!({"slot":1150,"version":1,
        "transaction":[STANDARD.encode([0x81, 0]),"base64"],
        "meta":{"err":null,"fee":5000,"preTokenBalances":[],"postTokenBalances":[]}
    });
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        "getBlockTime" => Ok(json!(NOW + 80)),
        "getSignaturesForAddress" if index_available => {
            let offset = params[1]["before"].as_str().map_or(0, |before| {
                rows.iter()
                    .position(|(_, signature)| signature == before)
                    .unwrap()
                    + 1
            });
            Ok(json!(
                rows.iter()
                    .skip(offset)
                    .take(1000)
                    .map(|(slot, signature)| { json!({"slot":slot,"signature":signature}) })
                    .collect::<Vec<_>>()
            ))
        }
        "getSignaturesForAddress" => Err(Error::uncertain("address index unavailable")),
        "getTransaction" if params[0] == signature => Ok(transaction.clone()),
        "getTransaction" => Ok(credit.clone()),
        "getBlock" if !index_available => {
            let height = params[0].as_u64().unwrap();
            let transactions = rows
                .iter()
                .filter(|(slot, _)| *slot == height)
                .map(|(_, signature)| {
                    json!({"transaction":{
                        "accountKeys":[{"pubkey":account}], "signatures":[signature]
                    }})
                })
                .collect::<Vec<_>>();
            Ok(history_block(height, &hash, json!(transactions)))
        }
        "getBlock" | "getBlocksWithLimit" => Err(Error::uncertain("block archive unavailable")),
        _ => panic!("unexpected RPC request {method}"),
    });
    let expected = rpc.observe_carrier(&signed, &carrier).unwrap().unwrap();
    assert_eq!(rpc.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(
        rpc.observe(&signed).unwrap().unwrap().bytes(),
        expected.bytes()
    );
    assert_eq!(
        rpc.observe_transaction(&signed).unwrap().unwrap().bytes(),
        expected.bytes()
    );
}

#[test]
fn empty_block_account_keys_cannot_prove_lapse() {
    let w = world();
    let server = w.server();
    let request = "call-1706";
    let (seller, challenge, outcome, signed) =
        authorize(&w, &server, "quickfx.1.1800000000.8eaa17", request, false);
    w.f.chain.0.lock().unwrap().height = 1_020;
    let carrier = seller.settles(
        &w.f.chain,
        &w.facilitator,
        &x402::proof(&challenge, &outcome.document).unwrap(),
    );
    let transaction = history_transaction(&w.f.chain.0.lock().unwrap().finalized[&carrier]);
    let prepared = server.prepared.borrow()[request].clone();
    let hash = prepared_blockhash(&prepared);
    let signature = bs58::encode(carrier).into_string();
    // The block at 1,020 lists the carrier with no account keys: a reply that shows nothing
    // of what the transaction named. The address index lists it.
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getSignaturesForAddress" => Ok(json!([{"slot":1020,"signature":signature}])),
        "getTransaction" if params[0] == signature => Ok(transaction.clone()),
        "getBlockTime" => Ok(json!(NOW + 80)),
        "getBlock" => {
            let height = params[0].as_u64().unwrap();
            let rows = if height == 1_020 {
                json!([{"transaction":{"accountKeys":[],"signatures":[signature]}}])
            } else {
                json!([])
            };
            Ok(history_block(height, &hash, rows))
        }
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    assert!(!rpc.lapsed(&prepared).unwrap());
    assert_eq!(rpc.status(&signed).unwrap(), Status::Confirmed);
    let expected = rpc.observe_carrier(&signed, &carrier).unwrap().unwrap();
    assert_eq!(
        rpc.observe(&signed).unwrap().unwrap().bytes(),
        expected.bytes()
    );
    // The reservation stays held: the client's status read gives the carrier, not the lapse.
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_ne!(read.status, Status::Failed);
    assert_ne!(read.document["lapsed"], true);
}

#[test]
fn busy_validity_window_returns_carrier_before_status_timeout() {
    busy_window_returns_carrier(false);
}

/// The newer transactions of the window have the authorization's account keys but other
/// messages: the carrier is still looked up first.
#[test]
fn busy_window_with_identical_account_keys_returns_the_carrier_before_timeout() {
    busy_window_returns_carrier(true);
}

fn busy_window_returns_carrier(same_keys: bool) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let w = world();
    let server = w.server();
    let request = "call-1707";
    let (seller, challenge, outcome, signed) =
        authorize(&w, &server, "quickfx.1.1800000000.8eaa18", request, false);
    w.f.chain.0.lock().unwrap().height = 1_020;
    let carrier = seller.settles(
        &w.f.chain,
        &w.facilitator,
        &x402::proof(&challenge, &outcome.document).unwrap(),
    );
    let transaction = history_transaction(&w.f.chain.0.lock().unwrap().finalized[&carrier]);
    let prepared = server.prepared.borrow()[request].clone();
    let hash = prepared_blockhash(&prepared);
    let account = w.f.wallet.token_account().to_string();
    let doc = serde_json::to_value(&prepared).unwrap();
    let message = STANDARD.decode(doc["message"].as_str().unwrap()).unwrap();
    let carrier_keys: Vec<String> = wincode::deserialize::<Message>(&message)
        .unwrap()
        .account_keys
        .iter()
        .map(ToString::to_string)
        .collect();
    let signature = bs58::encode(carrier).into_string();
    // 4,001 newer credits of the wallet fill the window after the carrier at 1,020. At 50 ms a
    // lookup, a status read that looked them up first would pass the client's 180-second
    // backend deadline before it reached the carrier.
    let credits: Vec<_> = (0..4001u64)
        .map(|n| {
            let mut bytes = [5; 64];
            bytes[..8].copy_from_slice(&n.to_le_bytes());
            (1150 - n * 130 / 4001, bs58::encode(bytes).into_string())
        })
        .collect();
    let credit = json!({"slot":1150,"version":1,
        "transaction":[STANDARD.encode([0x81, 0]),"base64"],
        "meta":{"err":null,"fee":5000,"preTokenBalances":[],"postTokenBalances":[]}
    });
    let lookups = Arc::new(AtomicUsize::new(0));
    let counted = lookups.clone();
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        "getBlockTime" => Ok(json!(NOW + 80)),
        "getSignaturesForAddress" => Err(Error::uncertain("address index unavailable")),
        "getTransaction" => {
            counted.fetch_add(1, Ordering::SeqCst);
            if params[0] == signature {
                Ok(transaction.clone())
            } else {
                Ok(credit.clone())
            }
        }
        "getBlock" => {
            let height = params[0].as_u64().unwrap();
            let credit_keys: Vec<_> = if same_keys {
                carrier_keys
                    .iter()
                    .map(|key| json!({"pubkey": key}))
                    .collect()
            } else {
                vec![json!({"pubkey": account})]
            };
            let mut rows: Vec<_> = credits
                .iter()
                .filter(|(slot, _)| *slot == height)
                .map(|(_, credit)| {
                    json!({"transaction":{
                        "accountKeys": credit_keys, "signatures":[credit]
                    }})
                })
                .collect();
            if height == 1_020 {
                rows.push(json!({"transaction":{
                    "accountKeys": carrier_keys
                        .iter()
                        .map(|key| json!({"pubkey": key}))
                        .collect::<Vec<_>>(),
                    "signatures": [signature],
                }}));
            }
            Ok(history_block(height, &hash, json!(rows)))
        }
        _ => panic!("unexpected RPC request {method}"),
    });
    assert_eq!(rpc.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
    let expected = rpc.observe_carrier(&signed, &carrier).unwrap().unwrap();
    lookups.store(0, Ordering::SeqCst);
    assert_eq!(
        rpc.observe(&signed).unwrap().unwrap().bytes(),
        expected.bytes()
    );
    assert_eq!(lookups.load(Ordering::SeqCst), 1);
}

/// The first page of the address index lists the carrier and then a row with an invalid
/// signature: the carrier listed before it is still read.
#[test]
fn malformed_first_page_row_preserves_readable_carrier() {
    let w = world();
    let server = w.server();
    let request = "call-1708";
    let (seller, challenge, outcome, signed) =
        authorize(&w, &server, "quickfx.1.1800000000.8eaa19", request, false);
    w.f.chain.0.lock().unwrap().height = 1020;
    let carrier = seller.settles(
        &w.f.chain,
        &w.facilitator,
        &x402::proof(&challenge, &outcome.document).unwrap(),
    );
    let transaction = history_transaction(&w.f.chain.0.lock().unwrap().finalized[&carrier]);
    let signature = bs58::encode(carrier).into_string();
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1021},"value":true})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1021,"blockHeight":1021})),
        "getSignaturesForAddress" => Ok(json!([
            {"slot":1020,"signature":signature},
            {"slot":1020,"signature":"not-a-signature"},
        ])),
        "getTransaction" if params[0] == signature => Ok(transaction.clone()),
        "getBlockTime" => Ok(json!(NOW)),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        "getBlock" | "getBlocksWithLimit" => Err(Error::uncertain("block archive unavailable")),
        _ => panic!("unexpected RPC request {method}"),
    });
    let expected = rpc.observe_carrier(&signed, &carrier).unwrap().unwrap();
    assert_eq!(
        rpc.observe(&signed).unwrap().unwrap().bytes(),
        expected.bytes()
    );
    assert_eq!(rpc.status(&signed).unwrap(), Status::Confirmed);
}

/// A client without its own RPC reads a verified receipt from the backend: the journal keeps
/// its carrier, and a later read through the agent's RPC recovers the payment while the
/// backend is unavailable.
#[test]
fn backend_receipt_preserves_carrier_for_offline_recovery() {
    use allowit_solana::client::{Backend, STATUS_PATH, Sent};

    struct Offline;
    impl Backend for Offline {
        fn origin(&self) -> &str {
            "https://allowit.example"
        }
        fn post(&self, path: &str, _: &serde_json::Value) -> Result<Sent> {
            assert_eq!(path, STATUS_PATH);
            Ok(Sent::Unanswered)
        }
    }

    let w = world();
    let server = w.server();
    let request = "call-1709";
    let (seller, challenge, outcome, _) =
        authorize(&w, &server, "quickfx.1.1800000000.8eaa20", request, false);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = seller.settles(&w.f.chain, &w.facilitator, &proof);
    let mut client = w.client(&server, false);
    let online = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(online.status, Status::Confirmed);
    let signature = bs58::encode(carrier).into_string();
    assert_eq!(online.document["signature"], signature);
    assert_eq!(journal_record(&w, request)["settlement"], signature);

    let transaction = history_transaction(&w.f.chain.0.lock().unwrap().finalized[&carrier]);
    let rpc_signature = signature.clone();
    let rpc = history_rpc(move |method, params| match method {
        "getTransaction" if params[0] == rpc_signature => Ok(transaction.clone()),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1000,"blockHeight":1000})),
        "getBlockTime" if params[0] == 1000 => Ok(json!(NOW)),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    client.backend = &Offline;
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(read.document["signature"], signature);
    assert_eq!(read.document["paidService"], online.document["paidService"]);
    let recovered = x402::proof(&challenge, &read.document).unwrap();
    assert_eq!(recovered.header, proof.header);
    assert_eq!(recovered.value, proof.value);
}

#[test]
fn status_finds_carrier_when_blockhash_rpc_is_unavailable() {
    status_finds_carrier(false);
}

#[test]
fn status_searches_history_when_the_named_carrier_lookup_fails() {
    status_finds_carrier(true);
}

#[test]
fn retained_exact_purchase_reproduces_its_proof_during_backend_outage() {
    use allowit_core::vendor::execution::Settlement;
    use allowit_solana::client::{Backend, STATUS_PATH, Sent};

    struct Offline;
    impl Backend for Offline {
        fn origin(&self) -> &str {
            "https://allowit.example"
        }
        fn post(&self, path: &str, _: &serde_json::Value) -> Result<Sent> {
            assert_eq!(path, STATUS_PATH);
            Ok(Sent::Unanswered)
        }
    }

    let w = world();
    let server = w.server();
    let request = "call-1710";
    let (seller, challenge, outcome, _) =
        authorize(&w, &server, "quickfx.1.1800000000.8eaa21", request, false);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = seller.settles(&w.f.chain, &w.facilitator, &proof);
    let mut client = w.client(&server, true);
    let online = client.status(request, Duration::ZERO).unwrap();
    let signature = bs58::encode(carrier).into_string();
    assert_eq!(journal_record(&w, request)["settlement"], signature);

    let transaction = history_transaction(&w.f.chain.0.lock().unwrap().finalized[&carrier]);
    let rpc_signature = signature.clone();
    let rpc = history_rpc(move |method, params| match method {
        "getTransaction" if params[0] == rpc_signature => Ok(transaction.clone()),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1000,"blockHeight":1000})),
        "getBlockTime" if params[0] == 1000 => Ok(json!(NOW)),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    client.backend = &Offline;
    client.chain = Some(&rpc);
    let read = client
        .pay_seller(
            request,
            &challenge.context(),
            Some(facilitator_of(&challenge, request)),
            challenge.expires_at,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(read.document["signature"], signature);
    assert!(read.document[Settlement::KEY].is_object());
    assert_eq!(
        read.document[Settlement::KEY],
        online.document[Settlement::KEY]
    );
    assert_eq!(read.document["paidService"], online.document["paidService"]);
    let recovered = x402::proof(&challenge, &read.document).unwrap();
    assert_eq!(recovered.header, proof.header);
    assert_eq!(recovered.value, proof.value);

    let unreadable = history_rpc(move |method, params| match method {
        "getTransaction" if params[0] == signature => Ok(json!(null)),
        _ => panic!("unexpected RPC request {method}"),
    });
    client.chain = Some(&unreadable);
    let error = client.status(request, Duration::ZERO).err().unwrap();
    assert!(
        error
            .message
            .starts_with("The Allowit server did not answer.")
    );
}

fn status_finds_carrier(named_lookup_fails: bool) {
    use allowit_solana::client::{Backend, STATUS_PATH, Sent};

    struct Pending<'a>(&'a Server<'a>, Option<String>);
    impl Backend for Pending<'_> {
        fn origin(&self) -> &str {
            self.0.origin()
        }
        fn post(&self, path: &str, body: &serde_json::Value) -> Result<Sent> {
            assert_eq!(path, STATUS_PATH);
            let Sent::Reply(200, reply) = self.0.post(path, body)? else {
                panic!("expected a status reply");
            };
            let mut reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
            reply["operation"]["status"] = json!(Status::Submitted);
            if let Some(named) = &self.1 {
                assert!(reply["receipt"].is_object());
                reply["receipt"]["signature"] = json!(named);
            } else {
                reply["receipt"] = serde_json::Value::Null;
            }
            Ok(Sent::Reply(200, serde_json::to_vec(&reply).unwrap()))
        }
    }

    let w = world();
    let server = w.server();
    let request = "call-1706";
    let (seller, challenge, outcome, _) =
        authorize(&w, &server, "quickfx.1.1800000000.8eaa17", request, false);
    w.f.chain.0.lock().unwrap().height = 1020;
    let carrier = seller.settles(
        &w.f.chain,
        &w.facilitator,
        &x402::proof(&challenge, &outcome.document).unwrap(),
    );
    let transaction = history_transaction(&w.f.chain.0.lock().unwrap().finalized[&carrier]);
    let signature = bs58::encode(carrier).into_string();
    let rpc_signature = signature.clone();
    let named = named_lookup_fails.then(|| bs58::encode([42; 64]).into_string());
    let refused = named.clone();
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let named_reads = attempts.clone();
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" if named_lookup_fails => {
            Ok(json!({"context":{"slot":1020},"value":true}))
        }
        "isBlockhashValid" => Err(Error::uncertain("blockhash validity unavailable")),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1020,"blockHeight":1020})),
        "getSignaturesForAddress" => Ok(json!([{"slot":1020,"signature":rpc_signature}])),
        "getTransaction" if params[0] == rpc_signature => Ok(transaction.clone()),
        "getTransaction" if refused.as_ref().is_some_and(|named| params[0] == *named) => {
            named_reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(Error::uncertain("named transaction lookup refused"))
        }
        "getBlockTime" if params[0] == 1020 => Ok(json!(NOW)),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    let backend = Pending(&server, named);
    let mut client = w.client(&server, false);
    client.backend = &backend;
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(
        attempts.load(std::sync::atomic::Ordering::Relaxed),
        usize::from(named_lookup_fails)
    );
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(read.document["signature"], signature);
}

#[test]
fn post_expiry_credit_does_not_prevent_lapse() {
    let w = world();
    let server = w.server();
    let request = "call-1721";
    authorize(&w, &server, "quickfx.1.1800000000.8eaa27", request, true);
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let account = w.f.wallet.token_account().to_string();
    let signature = bs58::encode([43; 64]).into_string();
    server.claims_lapse.set(true);
    for (credit_height, expected) in [(1151, Status::Failed), (1150, Status::SubmissionUnknown)] {
        let (hash, account, signature) = (hash.clone(), account.clone(), signature.clone());
        let rpc = history_rpc(move |method, params| match method {
            "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
            "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
            "getSignaturesForAddress" => Ok(json!([{"slot":credit_height,"signature":signature}])),
            "getBlock" => {
                let height = params[0].as_u64().unwrap();
                let transactions = if height == credit_height {
                    json!([{"transaction": {
                        "accountKeys": [{"pubkey": account}],
                        "signatures": [signature],
                    }}])
                } else {
                    json!([])
                };
                Ok(history_block(height, &hash, transactions))
            }
            "getTransaction" if params[0] == signature => Ok(serde_json::Value::Null),
            "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
            _ => panic!("unexpected RPC request {method}"),
        });
        let mut client = w.client(&server, false);
        client.chain = Some(&rpc);
        let read = client.status(request, Duration::ZERO).unwrap();
        assert_eq!(read.status, expected, "credit at height {credit_height}");
        assert_eq!(
            read.document["lapsed"].as_bool(),
            (expected == Status::Failed).then_some(true)
        );
    }
}

#[test]
fn issuing_block_credit_does_not_prevent_lapse() {
    let w = world();
    let server = w.server();
    let request = "call-1803";
    authorize(&w, &server, "quickfx.1.1800000000.0f1104", request, true);
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let account = w.f.wallet.token_account().to_string();
    let signature = bs58::encode([43; 64]).into_string();
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getSignaturesForAddress" => Ok(json!([{"slot":1000,"signature":signature}])),
        "getBlock" => {
            let height = params[0].as_u64().unwrap();
            let transactions = if height == 1000 {
                json!([{"transaction": {
                    "accountKeys": [{"pubkey": account}],
                    "signatures": [signature],
                }}])
            } else {
                json!([])
            };
            Ok(history_block(height, &hash, transactions))
        }
        "getTransaction" if params[0] == signature => Ok(serde_json::Value::Null),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::Failed);
    assert_eq!(read.document["lapsed"], true);
}

#[test]
fn lapse_does_not_require_an_address_index() {
    let w = world();
    let server = w.server();
    let request = "call-1704";
    authorize(&w, &server, "quickfx.1.1800000000.8eaa15", request, true);
    assert_eq!(journal_record(&w, request)["validAt"], 1_000);
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getSignaturesForAddress" => Err(Error::uncertain("address index unavailable")),
        "getBlock" => Ok(history_block(params[0].as_u64().unwrap(), &hash, json!([]))),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let outcome = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(outcome.status, Status::Failed);
    assert_eq!(outcome.document["lapsed"], true);
    assert_eq!(
        rpc.status(&server.signed.borrow()[request]).unwrap(),
        Status::Failed
    );
    assert!(rpc.lapsed(&server.prepared.borrow()[request]).unwrap());
}

#[test]
fn lapse_accepts_a_header_only_issuing_block() {
    let w = world();
    let server = w.server();
    let request = "call-1711";
    authorize(&w, &server, "quickfx.1.1800000000.8eaa22", request, true);
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let blocks = |missing_accounts| {
        let hash = hash.clone();
        history_rpc(move |method, params| match method {
            "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
            "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
            "getSignaturesForAddress" => Err(Error::uncertain("address index unavailable")),
            "getBlock" => {
                let slot = params[0].as_u64().unwrap();
                let details = &params[1]["transactionDetails"];
                if (slot == 1000 || Some(slot) == missing_accounts) && details == "accounts" {
                    return Err(Error::uncertain("block transaction accounts unavailable"));
                }
                let mut block = history_block(slot, &hash, json!([]));
                if details == "none" {
                    block.as_object_mut().unwrap().remove("transactions");
                }
                Ok(block)
            }
            "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
            _ => panic!("unexpected RPC request {method}"),
        })
    };
    let rpc = blocks(None);
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let outcome = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(outcome.status, Status::Failed);
    assert_eq!(outcome.document["lapsed"], true);
    assert_eq!(
        rpc.status(&server.signed.borrow()[request]).unwrap(),
        Status::Failed
    );

    let incomplete = blocks(Some(1001));
    client.chain = Some(&incomplete);
    let outcome = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(outcome.status, Status::SubmissionUnknown);
    assert!(outcome.document.get("lapsed").is_none());
}

#[test]
fn retention_from_another_replica_cannot_prove_lapse() {
    let w = world();
    let server = w.server();
    let (seller, challenge, outcome, signed) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.36ab45",
        "call-1601",
        true,
    );
    w.f.chain.0.lock().unwrap().height = 1_020;
    seller.settles(
        &w.f.chain,
        &w.facilitator,
        &x402::proof(&challenge, &outcome.document).unwrap(),
    );
    let prepared = server.prepared.borrow();
    let hash = prepared_blockhash(&prepared["call-1601"]);
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1200},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1200,"blockHeight":1200})),
        "getSignaturesForAddress" => Ok(json!([])),
        "minimumLedgerSlot" => Ok(json!(900)),
        "getBlocksWithLimit" => Ok(json!([1000])),
        "getBlock" if params[0] == 1000 => Ok(history_block(1000, &hash, json!([]))),
        "getBlock" if params[0].as_u64().is_some_and(|slot| slot > 1150) => {
            Ok(history_block(params[0].as_u64().unwrap(), &hash, json!([])))
        }
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => Err(Error::uncertain("the issuing block was pruned")),
    });
    let known = allowit_solana::runtime::AuthorizationKnown {
        valid_at: Some(1_000),
        ..Default::default()
    };
    let read = rpc.read_authorization(&signed, known, true).unwrap();
    assert!(read.receipt.is_none());
    assert!(!read.lapsed);
}

/// The finalized bank is behind the block that gave the blockhash, and calls the blockhash
/// invalid. The confirmed bank takes it. So the authorization has not lapsed, also when its signing
/// time is long ago by the bank's clock, and the confirmed slot is what a later lapse must pass.
#[test]
fn a_finalized_bank_behind_the_blockhash_proves_no_lapse() {
    let w = world();
    let server = w.server();
    let request = "call-1805";
    let (_, _, _, signed) = authorize(&w, &server, "quickfx.1.1800000000.0f1106", request, false);
    let prepared = server.prepared.borrow()[request].clone();
    for index in [true, false] {
        let rpc = history_rpc(move |method, params| match method {
            "isBlockhashValid" if params[1]["commitment"] == "confirmed" => {
                Ok(json!({"context":{"slot":1005},"value":true}))
            }
            "isBlockhashValid" => {
                assert_eq!(params[1]["commitment"], "finalized");
                Ok(json!({"context":{"slot":990},"value":false}))
            }
            "getEpochInfo" => Ok(json!({"absoluteSlot":990,"blockHeight":990})),
            "getSignaturesForAddress" if index => Ok(json!([])),
            "getBlockTime" => Ok(json!(NOW + 100_000)),
            "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
            _ => Err(Error::uncertain("unavailable")),
        });
        for search in [false, true] {
            let known = allowit_solana::runtime::AuthorizationKnown {
                signed_at: Some(NOW),
                ..Default::default()
            };
            let read = rpc.read_authorization(&signed, known, search).unwrap();
            assert_eq!(read.valid_at, Some(1_005));
            assert!(!read.lapsed && read.receipt.is_none());
        }
        if index {
            assert_eq!(rpc.status(&signed).unwrap(), Status::Submitted);
            assert!(!rpc.lapsed(&prepared).unwrap());
        } else {
            assert!(rpc.status(&signed).is_err());
        }
    }
}

#[test]
fn runtime_lapses_despite_overstated_height() {
    let w = world();
    let server = w.server();
    server.reports_last_valid.set(Some(1_200));
    let request = "call-1804";
    let (_, _, _, signed) = authorize(&w, &server, "quickfx.1.1800000000.0f1105", request, false);
    let prepared = server.prepared.borrow()[request].clone();
    let hash = prepared_blockhash(&prepared);

    for (height, expected) in [(1150, Status::Submitted), (1151, Status::Failed)] {
        let hash = hash.clone();
        let rpc = history_rpc(move |method, params| match method {
            "isBlockhashValid" => Ok(json!({"context":{"slot":height},"value":height == 1150})),
            "getEpochInfo" => Ok(json!({"absoluteSlot":height,"blockHeight":height})),
            "getSignaturesForAddress" => Ok(json!([])),
            "getBlock" => Ok(history_block(params[0].as_u64().unwrap(), &hash, json!([]))),
            "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
            _ => panic!("unexpected RPC request {method}"),
        });
        assert_eq!(
            (rpc.status(&signed).unwrap(), rpc.lapsed(&prepared).unwrap()),
            (expected.clone(), expected == Status::Failed)
        );
    }
}

#[test]
fn agent_proves_lapse_despite_wrong_server_height() {
    let w = world();
    let server = w.server();
    server.reports_last_valid.set(Some(1_000));
    let request = "call-1605";
    authorize(&w, &server, "quickfx.1.1800000000.36ab46", request, true);
    let prepared = server.prepared.borrow()[request].clone();
    let hash = prepared_blockhash(&prepared);
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1500},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1500,"blockHeight":1500})),
        "getSignaturesForAddress" => Ok(json!([])),
        "getBlocksWithLimit" => Ok(json!([params[0].as_u64().unwrap()])),
        "getBlock" => Ok(history_block(params[0].as_u64().unwrap(), &hash, json!([]))),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => Err(Error::uncertain("RPC does not have that block")),
    });
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::Failed);
    assert_eq!(read.document["lapsed"], true);
}

#[test]
fn old_authorization_lapses_despite_wrong_server_height() {
    let w = world();
    let server = w.server();
    server.reports_last_valid.set(Some(1_000));
    let request = "call-1606";
    authorize(&w, &server, "quickfx.1.1800000000.36ab47", request, false);
    assert!(journal_record(&w, request).get("validAt").is_none());
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":2200},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":2200,"blockHeight":2200})),
        "getSignaturesForAddress" => Ok(json!([])),
        "getBlocksWithLimit" => Ok(json!([params[0].as_u64().unwrap()])),
        "getBlock" => Ok(history_block(params[0].as_u64().unwrap(), &hash, json!([]))),
        "getBlockTime" if params[0] == 2200 => Ok(json!(NOW + 600)),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::Failed);
    assert_eq!(read.document["lapsed"], true);
}

#[test]
fn a_refused_second_page_preserves_the_first_page_carrier() {
    let w = world();
    let server = w.server();
    let (seller, challenge, outcome, signed) = authorize(
        &w,
        &server,
        "quickfx.1.1800000000.37ab45",
        "call-1602",
        true,
    );
    let carrier = seller.settles(
        &w.f.chain,
        &w.facilitator,
        &x402::proof(&challenge, &outcome.document).unwrap(),
    );
    let finalized = w.f.chain.0.lock().unwrap().finalized[&carrier].clone();
    let signature = bs58::encode(carrier).into_string();
    let rows: Vec<_> = (0..1000u64)
        .map(|n| {
            let id = if n == 0 {
                signature.clone()
            } else {
                bs58::encode([n.to_le_bytes(); 8].concat()).into_string()
            };
            json!({"signature": id, "slot": if n == 0 { 1101 } else { 1100 }})
        })
        .collect();
    let balances = |after| {
        finalized
            .balances
            .iter()
            .map(|balance| {
                let amount = if after { balance.after } else { balance.before };
                json!({"accountIndex":balance.index,"mint":balance.mint.to_string(),
                "uiTokenAmount":{"amount":amount.to_string()}})
            })
            .collect::<Vec<_>>()
    };
    let transaction = json!({
        "slot":1101,"blockTime":finalized.block_time,
        "transaction":[STANDARD.encode(&finalized.wire),"base64"],
        "meta":{"err":null,"fee":finalized.fee,
            "preTokenBalances":balances(false),"postTokenBalances":balances(true)}
    });
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1200},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1200,"blockHeight":1200})),
        "getSignaturesForAddress" if params[1]["before"].is_null() => Ok(json!(rows)),
        "getSignaturesForAddress" => Err(Error::uncertain(
            "Minimum context slot has not been reached",
        )),
        "getTransaction" if params[0] == signature => Ok(transaction.clone()),
        "getBlockTime" => Ok(json!(NOW + 80)),
        // The blocks of the expired window do not answer: the address index is searched.
        "getBlock" | "getBlocksWithLimit" => Err(Error::uncertain("block archive unavailable")),
        _ => panic!("unexpected RPC request {method}"),
    });
    let read = rpc
        .read_authorization(&signed, Default::default(), true)
        .unwrap();
    assert_eq!(read.carrier, Some(carrier));
    assert!(read.receipt.is_some());
    assert!(!read.lapsed);
}

#[test]
fn an_unrelated_v1_credit_does_not_prevent_lapse() {
    let w = world();
    let server = w.server();
    let request = "call-1603";
    authorize(&w, &server, "quickfx.1.1800000000.38ab45", request, true);
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let account = w.f.wallet.token_account().to_string();
    let (wire, signature) = v1_transaction(&signer(38));
    let signature = bs58::encode(signature).into_string();
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1200},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1200,"blockHeight":1200})),
        "getSignaturesForAddress" => Ok(json!([{"signature": signature,"slot":1100}])),
        "getBlock" => {
            let height = params[0].as_u64().unwrap();
            let transactions = if height == 1100 {
                json!([{"transaction": {
                    "accountKeys": [{"pubkey": account}],
                    "signatures": [signature],
                }}])
            } else {
                json!([])
            };
            Ok(history_block(height, &hash, transactions))
        }
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        "getTransaction" if params[1]["maxSupportedTransactionVersion"] == 1 => {
            assert_eq!(params[0], signature);
            let mint = USDC_DEVNET;
            Ok(
                json!({"slot":1100,"version":1,"transaction":[STANDARD.encode(&wire),"base64"],
                    "meta":{"err":null,"fee":5000,
                        "preTokenBalances":[{"accountIndex":1,"mint":mint,"uiTokenAmount":{"amount":"10"}}],
                        "postTokenBalances":[{"accountIndex":1,"mint":mint,"uiTokenAmount":{"amount":"11"}}]}
                }),
            )
        }
        "getTransaction" => Err(Error::usage("unsupported transaction version 1")),
        _ => panic!("unexpected RPC request {method}"),
    });
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::Failed);
    assert_eq!(read.document["lapsed"], true);
}

#[test]
fn the_settled_proof_fixture_rejects_a_transfer_older_than_the_challenge() {
    let w = world();
    let server = w.server();
    let seller = w.seller("northwind.0.1800000000.39ab45", false, true);
    let challenge = seller.challenge().unwrap();
    let outcome = w
        .client(&server, false)
        .pay_seller(
            "call-1604",
            &challenge.context(),
            None,
            challenge.expires_at,
            Duration::ZERO,
        )
        .unwrap();
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    let signature: [u8; 64] = bs58::decode(outcome.document["signature"].as_str().unwrap())
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    for (block_time, accepted) in [(Some(NOW - 5), true), (Some(NOW - 6), false), (None, false)] {
        w.f.chain
            .0
            .lock()
            .unwrap()
            .finalized
            .get_mut(&signature)
            .unwrap()
            .block_time = block_time;
        assert_eq!(
            seller.takes_settled(&w.f.chain, &proof, NOW).is_ok(),
            accepted
        );
    }
}

#[test]
fn settled_proof_fixture_rejects_expired_challenge() {
    let w = world();
    let server = w.server();
    let seller = Seller {
        expires_at: NOW + 600,
        ..w.seller("northwind.0.1800000000.8eaa16", false, true)
    };
    let challenge = seller.challenge().unwrap();
    w.f.chain.0.lock().unwrap().clock = NOW + 594;
    let outcome = w
        .client(&server, false)
        .pay_seller(
            "call-1705",
            &challenge.context(),
            None,
            None,
            Duration::ZERO,
        )
        .unwrap();
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    assert_eq!(w.f.balance(&w.seller_account), PRICE);
    seller.takes_settled(&w.f.chain, &proof, NOW + 600).unwrap();
    assert_eq!(
        seller
            .takes_settled(&w.f.chain, &proof, NOW + 601)
            .unwrap_err(),
        "challenge expired"
    );
}

#[test]
fn settled_proof_uses_the_owner_at_finalization() {
    let w = world();
    let server = w.server();
    let seller = w.seller("northwind.0.1800000000.39ab46", false, true);
    let other_owner = address(&signer(42));
    let other_account = open_account(&w.f.chain, &other_owner);
    let other = Seller {
        pay_to: other_owner,
        ..seller
    };
    let challenge = other.challenge().unwrap();
    let outcome = w
        .client(&server, false)
        .pay_seller(
            "call-1606",
            &challenge.context(),
            None,
            challenge.expires_at,
            Duration::ZERO,
        )
        .unwrap();
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    assert_eq!(w.f.balance(&other_account), PRICE);
    other.takes_settled(&w.f.chain, &proof, NOW).unwrap();

    // The later owner of the credited account was not credited by the transaction.
    hand_over(&w.f.chain, &other_account, &w.seller);
    assert_eq!(
        seller.takes_settled(&w.f.chain, &proof, NOW).unwrap_err(),
        "credited 0 of 20000"
    );
    other.takes_settled(&w.f.chain, &proof, NOW).unwrap();
}

#[test]
fn truncated_carrier_cannot_prove_lapse() {
    let w = world();
    let server = w.server();
    let request = "call-1901";
    let (seller, challenge, outcome, _) =
        authorize(&w, &server, "quickfx.1.1800000000.9f9f01", request, true);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = seller.settles(&w.f.chain, &w.facilitator, &proof);
    let mut truncated = w.f.chain.0.lock().unwrap().finalized[&carrier].clone();
    truncated.wire.pop();
    let transaction = history_transaction(&truncated);
    let hash = prepared_blockhash(&server.prepared.borrow()[request]);
    let account = w.f.wallet.token_account().to_string();
    let signature = bs58::encode(carrier).into_string();
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getSignaturesForAddress" => Ok(json!([{"slot":1100,"signature":signature}])),
        "getBlock" => {
            let height = params[0].as_u64().unwrap();
            let transactions = if height == 1100 {
                json!([{"transaction": {
                    "accountKeys": [{"pubkey": account}],
                    "signatures": [signature],
                }}])
            } else {
                json!([])
            };
            Ok(history_block(height, &hash, transactions))
        }
        // The lookup keeps the carrier's signature but loses the end of its message.
        "getTransaction" if params[0] == signature => Ok(transaction.clone()),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::SubmissionUnknown);
    assert!(read.document.get("lapsed").is_none(), "{}", read.document);
}

#[test]
fn stale_status_reply_preserves_journaled_settlement() {
    use allowit_core::vendor::execution::Settlement;
    use allowit_solana::client::{Backend, STATUS_PATH, Sent};

    /// A backend whose status reply went back to `prepared` and lost the signed payment.
    struct Stale<'a>(&'a Server<'a>);
    impl Backend for Stale<'_> {
        fn origin(&self) -> &str {
            self.0.origin()
        }
        fn post(&self, path: &str, body: &serde_json::Value) -> Result<Sent> {
            assert_eq!(path, STATUS_PATH);
            let Sent::Reply(200, reply) = self.0.post(path, body)? else {
                panic!("expected a status reply");
            };
            let mut reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
            reply["operation"]["status"] = json!(Status::Prepared);
            let fields = reply.as_object_mut().unwrap();
            fields.remove("signedOperation");
            fields.remove("receipt");
            Ok(Sent::Reply(200, serde_json::to_vec(&reply).unwrap()))
        }
    }

    let w = world();
    let server = w.server();
    let request = "call-1902";
    let (seller, challenge, outcome, _) =
        authorize(&w, &server, "quickfx.1.1800000000.9f9f02", request, false);
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = seller.settles(&w.f.chain, &w.facilitator, &proof);
    let mut client = w.client(&server, true);
    let online = client.status(request, Duration::ZERO).unwrap();
    let signature = bs58::encode(carrier).into_string();
    assert_eq!(journal_record(&w, request)["settlement"], signature);

    let transaction = history_transaction(&w.f.chain.0.lock().unwrap().finalized[&carrier]);
    let rpc_signature = signature.clone();
    let rpc = history_rpc(move |method, params| match method {
        "getTransaction" if params[0] == rpc_signature => Ok(transaction.clone()),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1000,"blockHeight":1000})),
        "getBlockTime" if params[0] == 1000 => Ok(json!(NOW)),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    let stale = Stale(&server);
    client.backend = &stale;
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(read.document["signature"], signature);
    assert_eq!(
        read.document[Settlement::KEY],
        online.document[Settlement::KEY]
    );
    let recovered = x402::proof(&challenge, &read.document).unwrap();
    assert_eq!(recovered.header, proof.header);
    assert_eq!(recovered.value, proof.value);
}

#[test]
fn first_page_carrier_is_returned_within_status_deadline() {
    use allowit_solana::client::{Backend, STATUS_PATH, Sent};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Pending<'a>(&'a Server<'a>);
    impl Backend for Pending<'_> {
        fn origin(&self) -> &str {
            self.0.origin()
        }
        fn post(&self, path: &str, body: &serde_json::Value) -> Result<Sent> {
            assert_eq!(path, STATUS_PATH);
            let Sent::Reply(200, reply) = self.0.post(path, body)? else {
                panic!("expected a status reply");
            };
            let mut reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
            reply["operation"]["status"] = json!(Status::Submitted);
            reply["receipt"] = serde_json::Value::Null;
            Ok(Sent::Reply(200, serde_json::to_vec(&reply).unwrap()))
        }
    }

    /// The client's longest wait for one answer of the backend, and one page's simulated time.
    const DEADLINE_SECS: u64 = 180;
    const PAGE_SECS: u64 = 14;
    const PAGE: usize = 1_000;
    let w = world();
    let server = w.server();
    let request = "call-1903";
    let (seller, challenge, outcome, _) =
        authorize(&w, &server, "quickfx.1.1800000000.9f9f03", request, false);
    w.f.chain.0.lock().unwrap().height = 1020;
    let carrier = seller.settles(
        &w.f.chain,
        &w.facilitator,
        &x402::proof(&challenge, &outcome.document).unwrap(),
    );
    let transaction = history_transaction(&w.f.chain.0.lock().unwrap().finalized[&carrier]);
    let signature = bs58::encode(carrier).into_string();
    let rpc_signature = signature.clone();
    let elapsed = Arc::new(AtomicU64::new(0));
    let clock = elapsed.clone();
    let pages = Arc::new(AtomicU64::new(0));
    let served = pages.clone();
    // The carrier is the newest row; thirteen full pages of older activity follow the first.
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Err(Error::uncertain("blockhash validity unavailable")),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1020,"blockHeight":1020})),
        "getSignaturesForAddress" => {
            clock.fetch_add(PAGE_SECS, Ordering::Relaxed);
            let page = usize::try_from(served.fetch_add(1, Ordering::Relaxed)).unwrap();
            if page > 13 {
                return Ok(json!([]));
            }
            let rows: Vec<_> = (0..PAGE)
                .map(|row| {
                    let index = page * PAGE + row;
                    let slot = 1020 - u64::try_from(index / 100).unwrap();
                    if index == 0 {
                        return json!({"slot": slot, "signature": rpc_signature});
                    }
                    let mut older = [7; 64];
                    older[..8].copy_from_slice(&u64::try_from(index).unwrap().to_le_bytes());
                    json!({"slot": slot, "signature": bs58::encode(older).into_string()})
                })
                .collect();
            Ok(json!(rows))
        }
        "getTransaction" if params[0] == rpc_signature => Ok(transaction.clone()),
        "getBlockTime" if params[0] == 1020 => Ok(json!(NOW)),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    let backend = Pending(&server);
    let mut client = w.client(&server, false);
    client.backend = &backend;
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::Confirmed);
    assert_eq!(read.document["signature"], signature);
    let spent = elapsed.load(Ordering::Relaxed);
    assert!(
        spent < DEADLINE_SECS,
        "the history read took {spent} s over {} pages",
        pages.load(Ordering::Relaxed)
    );
}

#[test]
fn retained_exact_retry_uses_journaled_facilitator() {
    let w = world();
    let server = w.server();
    let request = "call-1904";
    let (_, challenge, outcome, _) =
        authorize(&w, &server, "quickfx.1.1800000000.9f9f04", request, false);
    assert_eq!(outcome.status, Status::Submitted);
    // The retry names no facilitator and no deadline: the journal holds both.
    let retried = w
        .client(&server, false)
        .pay_seller(request, &challenge.context(), None, None, Duration::ZERO)
        .unwrap();
    assert_eq!(retried.status, Status::Submitted);
    assert_eq!(
        retried.document["paymentAuthorization"],
        outcome.document["paymentAuthorization"]
    );
    assert_eq!(
        x402::proof(&challenge, &retried.document).unwrap().value,
        x402::proof(&challenge, &outcome.document).unwrap().value
    );
    // A facilitator that the caller names must be the journaled one.
    let other = Facilitator {
        fee_payer: w.seller.to_string(),
        ..facilitator_of(&challenge, request)
    };
    let refused = w
        .client(&server, false)
        .pay_seller(
            request,
            &challenge.context(),
            Some(other),
            None,
            Duration::ZERO,
        )
        .err()
        .unwrap();
    assert!(
        refused.message.contains("binds different input"),
        "{}",
        refused.message
    );
}

/// The blocks of an expired authorization's validity window, all readable, with the wallet's
/// transaction `listed` at the height `at`, and the reply of the lookup of that transaction.
fn window_rpc(
    hash: String,
    account: String,
    listed: Option<(u64, String)>,
    lookup: serde_json::Value,
) -> Runtime {
    history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getSignaturesForAddress" => Ok(json!(
            listed
                .iter()
                .map(|(slot, signature)| json!({"slot":slot,"signature":signature}))
                .collect::<Vec<_>>()
        )),
        "getBlock" => {
            let height = params[0].as_u64().unwrap();
            let rows = match &listed {
                Some((at, signature)) if *at == height => json!([{"transaction": {
                    "accountKeys": [{"pubkey": account}],
                    "signatures": [signature],
                }}]),
                _ => json!([]),
            };
            Ok(history_block(height, &hash, rows))
        }
        "getTransaction" if listed.as_ref().is_some_and(|(_, id)| params[0] == *id) => {
            Ok(lookup.clone())
        }
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    })
}

#[test]
fn truncated_v1_reply_cannot_prove_lapse() {
    let w = world();
    let server = w.server();
    let request = "call-2001";
    let (_, _, _, signed) = authorize(&w, &server, "quickfx.1.1800000000.a0a001", request, true);
    let prepared = server.prepared.borrow()[request].clone();
    let hash = prepared_blockhash(&prepared);
    let account = w.f.wallet.token_account().to_string();
    let (whole, signature) = v1_transaction(&signer(38));
    let listed = Some((1_020, bs58::encode(signature).into_string()));
    let reply = |wire: &[u8]| {
        json!({"slot":1020,"version":1,"transaction":[STANDARD.encode(wire),"base64"],
            "meta":{"err":null,"fee":5000,"preTokenBalances":[],"postTokenBalances":[]}})
    };
    server.claims_lapse.set(true);
    // The reply keeps only the version byte, then loses its last byte, then states another
    // signature than the listed one: none is the version 1 transaction of that signature, so
    // the carrier could stand in its place.
    let mut other = whole.clone();
    let end = other.len() - 1;
    other[end] ^= 1;
    for wire in [&whole[..1], &whole[..whole.len() - 1], &other[..]] {
        let rpc = window_rpc(hash.clone(), account.clone(), listed.clone(), reply(wire));
        assert!(rpc.status(&signed).is_err());
        assert!(rpc.lapsed(&prepared).is_err());
        let mut client = w.client(&server, false);
        client.chain = Some(&rpc);
        let read = client.status(request, Duration::ZERO).unwrap();
        assert_eq!(read.status, Status::SubmissionUnknown);
        assert!(read.document.get("lapsed").is_none(), "{}", read.document);
    }
    // The whole transaction, signed by its fee payer, is another transaction than the carrier.
    let rpc = window_rpc(hash, account, listed, reply(&whole));
    assert_eq!(rpc.status(&signed).unwrap(), Status::Failed);
    assert!(rpc.lapsed(&prepared).unwrap());
}

#[test]
fn expired_authorization_lapses_before_old_history_exhausts_status_deadline() {
    use std::sync::atomic::{AtomicU64, Ordering};

    /// The client's longest wait for one answer of the backend, and one lookup's simulated time.
    const DEADLINE_MS: u64 = 180_000;
    const LOOKUP_MS: u64 = 200;
    let w = world();
    let server = w.server();
    let request = "call-2002";
    let (_, _, _, signed) = authorize(&w, &server, "quickfx.1.1800000000.a0a002", request, true);
    let prepared = server.prepared.borrow()[request].clone();
    let hash = prepared_blockhash(&prepared);
    let elapsed = Arc::new(AtomicU64::new(0));
    let clock = elapsed.clone();
    // A thousand transactions of the wallet's account from before the blockhash was issued,
    // and a validity window whose every block is readable and names the account nowhere.
    let old: Vec<_> = (0..1_000u64)
        .map(|n| {
            let mut id = [6; 64];
            id[..8].copy_from_slice(&n.to_le_bytes());
            json!({"slot": 900 - n / 10, "signature": bs58::encode(id).into_string()})
        })
        .collect();
    let rpc = history_rpc(move |method, params| match method {
        "isBlockhashValid" => Ok(json!({"context":{"slot":1151},"value":false})),
        "getEpochInfo" => Ok(json!({"absoluteSlot":1151,"blockHeight":1151})),
        "getSignaturesForAddress" if params[1]["before"].is_null() => Ok(json!(old)),
        "getSignaturesForAddress" => Ok(json!([])),
        "getTransaction" => {
            clock.fetch_add(LOOKUP_MS, Ordering::Relaxed);
            Ok(json!({"slot":900,"version":"legacy",
                "transaction":[STANDARD.encode([1u8; 200]),"base64"],
                "meta":{"err":null,"fee":5000,"preTokenBalances":[],"postTokenBalances":[]}}))
        }
        "getBlock" => Ok(history_block(params[0].as_u64().unwrap(), &hash, json!([]))),
        "getGenesisHash" => Ok(json!(DEVNET_GENESIS)),
        _ => panic!("unexpected RPC request {method}"),
    });
    assert_eq!(rpc.status(&signed).unwrap(), Status::Failed);
    assert!(rpc.lapsed(&prepared).unwrap());
    assert!(rpc.observe(&signed).unwrap().is_none());
    server.claims_lapse.set(true);
    let mut client = w.client(&server, false);
    client.chain = Some(&rpc);
    let read = client.status(request, Duration::ZERO).unwrap();
    assert_eq!(read.status, Status::Failed);
    assert_eq!(read.document["lapsed"], true);
    let spent = elapsed.load(Ordering::Relaxed);
    assert!(
        spent < DEADLINE_MS,
        "four reads looked old transactions up for {spent} ms"
    );
}

#[test]
fn a_failed_carrier_ends_the_authorization_by_its_receipt_and_not_as_a_lapse() {
    let w = world();
    let server = w.server();
    let seller = w.seller("quickfx.1.1800000000.a0a003", true, false);
    let challenge = seller.challenge().unwrap();
    let request = "call-2003";
    let outcome = w
        .client(&server, true)
        .pay_seller(
            request,
            &challenge.context(),
            Some(facilitator_of(&challenge, request)),
            challenge.expires_at,
            Duration::ZERO,
        )
        .unwrap();
    let signed = server.signed.borrow()[request].clone();
    let prepared = server.prepared.borrow()[request].clone();
    // No transaction yet: the first receipt read finds none, under a live blockhash.
    assert!(w.f.runtime.observe(&signed).unwrap().is_none());
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Submitted);
    // The facilitator's transaction then fails on the ledger, past the offer's deadline, while
    // the blockhash still lives.
    w.f.chain.0.lock().unwrap().clock = challenge.expires_at.unwrap();
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = seller.settles(&w.f.chain, &w.facilitator, &proof);
    let finalized = w.f.chain.0.lock().unwrap().finalized[&carrier].clone();
    assert!(finalized.failed);
    // The status states no failure without the receipt: a failed status alone is the lapse.
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Submitted);
    assert!(!w.f.runtime.lapsed(&prepared).unwrap());
    // The receipt ends it: failed, with the facilitator's signature and the fee that it paid.
    let receipt = w.f.runtime.observe(&signed).unwrap().unwrap();
    receipt.verify_operation(&signed).unwrap();
    let info = receipt.info().unwrap();
    assert_eq!(info.status, Status::Failed);
    let document = serde_json::to_value(&receipt).unwrap();
    assert_eq!(document["signature"], bs58::encode(carrier).into_string());
    assert_eq!(document["feeLamports"], finalized.fee);
    assert!(finalized.fee > 0);
    // So it stays past the blockhash: the failed transaction is never read as a lapse.
    w.f.chain.0.lock().unwrap().height = 1_151;
    assert_eq!(w.f.runtime.status(&signed).unwrap(), Status::Submitted);
    assert!(!w.f.runtime.lapsed(&prepared).unwrap());
    let observed = w.f.runtime.observe_authorizations(&[prepared]).unwrap();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].status, Status::Failed);
    assert_eq!(
        observed[0].receipt.bytes(),
        w.f.runtime.observe(&signed).unwrap().unwrap().bytes()
    );
}

#[test]
fn retained_purchase_refuses_a_conflicting_deadline() {
    let w = world();
    let server = w.server();
    let seller = Seller {
        expires_at: NOW + 600,
        ..w.seller("quickfx.1.1800000000.a0a004", true, false)
    };
    let challenge = seller.challenge().unwrap();
    let request = "call-2004";
    let named = facilitator_of(&challenge, request);
    // The server prepares nothing at the end of its UTC day: the purchase stays retained and
    // unsigned, with the offer's deadline.
    server.clock.set(NOW - NOW % 86_400 + 86_399);
    assert!(
        w.client(&server, false)
            .pay_seller(
                request,
                &challenge.context(),
                Some(named.clone()),
                None,
                Duration::ZERO,
            )
            .is_err()
    );
    server.clock.set(NOW);
    let kept = journal_record(&w, request);
    assert_eq!(kept["offerExpiresAt"], NOW + 600);
    assert!(kept["agentSignature"].is_null(), "{kept}");
    let calls = server.calls.borrow().len();
    // The retry names an earlier deadline, which has passed at its time: it is another payment
    // than the retained one, and nothing is asked of the server or signed.
    let later = || Ok(NOW + 80);
    let mut client = w.client(&server, false);
    client.clock = &later;
    for facilitator in [Some(named.clone()), None] {
        let refused = client
            .pay_seller(
                request,
                &challenge.context(),
                facilitator,
                Some(NOW + 75),
                Duration::ZERO,
            )
            .err()
            .unwrap();
        assert!(
            refused.message.contains("another deadline"),
            "{}",
            refused.message
        );
    }
    assert_eq!(server.calls.borrow().len(), calls);
    assert_eq!(journal_record(&w, request), kept);
    assert!(server.signed.borrow().get(request).is_none());
    // The retained deadline, when the caller names it, continues the purchase.
    server.clock.set(NOW + 80);
    let outcome = client
        .pay_seller(
            request,
            &challenge.context(),
            Some(named),
            Some(NOW + 600),
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Submitted);
}

#[test]
fn exact_payment_is_signed_only_where_it_counts_in_its_settlement_day() {
    const MIDNIGHT: u64 = NOW - NOW % 86_400 + 86_400;
    let w = world();
    let server = w.server();
    let pay = |seller: &Seller, request: &str, at: u64| {
        server.clock.set(at);
        w.f.chain.0.lock().unwrap().clock = at;
        let clock = move || Ok(at);
        let mut client = w.client(&server, false);
        client.clock = &clock;
        let challenge = seller.challenge()?;
        let outcome = client.pay_seller(
            request,
            &challenge.context(),
            Some(facilitator_of(&challenge, request)),
            None,
            Duration::ZERO,
        )?;
        Ok::<_, Error>((challenge, outcome))
    };
    let seller = |id, issued_at, expires_at| Seller {
        issued_at,
        expires_at,
        ..w.seller(id, true, false)
    };
    // 23:57:59: the facilitator could settle this authorization after midnight while its
    // blockhash lives, and the server would have counted it in the day before. The offer's
    // deadline is past midnight, so nothing on the ledger ends it with the day: it is refused
    // through the last twelve minutes, before anyone signs.
    for (request, at) in [("call-2101", MIDNIGHT - 121), ("call-2102", MIDNIGHT - 720)] {
        let refused = pay(
            &seller("quickfx.1.1800000000.a0a101", at, OFFER_EXPIRY),
            request,
            at,
        )
        .err()
        .unwrap();
        assert!(refused.message.contains("UTC day"), "{}", refused.message);
        assert!(journal_record(&w, request)["agentSignature"].is_null());
    }
    assert!(server.signed.borrow().is_empty());
    // One second earlier it is signed.
    let (_, outcome) = pay(
        &seller("quickfx.1.1800000000.a0a102", MIDNIGHT - 721, OFFER_EXPIRY),
        "call-2103",
        MIDNIGHT - 721,
    )
    .unwrap();
    assert_eq!(outcome.status, Status::Submitted);
    // An offer that ends at midnight is signed at 23:57:59 too: its deadline assertion fails
    // the transaction on the next day, so the next day's allowance loses nothing to it.
    let at = MIDNIGHT - 121;
    let dated = seller("quickfx.1.1800000000.a0a103", at, MIDNIGHT);
    let (challenge, outcome) = pay(&dated, "call-2104", at).unwrap();
    assert_eq!(outcome.status, Status::Submitted);
    // The ledger takes it at midnight, under its live blockhash.
    w.f.chain.0.lock().unwrap().clock = MIDNIGHT;
    let proof = x402::proof(&challenge, &outcome.document).unwrap();
    let carrier = dated.settles(&w.f.chain, &w.facilitator, &proof);
    let finalized = w.f.chain.0.lock().unwrap().finalized[&carrier].clone();
    assert!(finalized.block_time.is_some_and(|time| time >= MIDNIGHT));
    assert!(finalized.failed);
    assert_eq!(w.f.balance(&w.seller_account), 0);
    // An offer that ends one second after midnight could still move money on the next day.
    let refused = pay(
        &seller("quickfx.1.1800000000.a0a104", at, MIDNIGHT + 1),
        "call-2105",
        at,
    )
    .err()
    .unwrap();
    assert!(refused.message.contains("UTC day"), "{}", refused.message);
    // A payment that the server sends itself keeps the two minutes of every payment.
    let settled = Seller {
        issued_at: at,
        ..w.seller("northwind.0.1800000000.a0a105", false, true)
    };
    server.clock.set(at);
    w.f.chain.0.lock().unwrap().clock = at;
    let clock = move || Ok(at);
    let mut client = w.client(&server, false);
    client.clock = &clock;
    let outcome = client
        .pay_seller(
            "call-2106",
            &settled.challenge().unwrap().context(),
            None,
            None,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(outcome.status, Status::Confirmed);
}
