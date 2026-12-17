//! Exercise cache eviction in its own process so it cannot displace other tests' offers.
mod common;
use common::paid::{OFFER_EXPIRY, Seller};
use common::*;

use allowit_core::vendor::{
    execution::Request as BuildRequest,
    input::asset::{Amount, Asset},
    plugin::RailPlugin as _,
    profiles::Profile,
};
use allowit_solana::PLUGIN;
use serde_json::{json, value::RawValue};
use std::time::Duration;

#[test]
fn build_refuses_an_evicted_dated_settled_offer() {
    let bytes = (PLUGIN.test_support().fixtures)().public_profile;
    let (description, binding) = PLUGIN.decode_profile(DEVNET, &bytes).unwrap();
    let profile = Profile {
        description,
        backend: "https://allowit.example".into(),
        binding,
        descriptor: RawValue::from_string(String::from_utf8(bytes).unwrap()).unwrap(),
        authority: None,
    };
    let seller = Seller {
        pay_to: Address::new_from_array([8; 32]),
        units: 20_000,
        challenge_id: "build-dated",
        issued_at: NOW,
        expires_at: OFFER_EXPIRY,
        facilitator: None,
        settled: true,
        timeout: 600,
    };
    let challenge = seller.challenge().unwrap();
    let mut request = BuildRequest {
        op: "transfer".into(),
        to: seller.pay_to.to_string(),
        amount: Amount {
            asset: Asset::Installed,
            quantity: u128::from(seller.units),
            decimals: None,
            text: seller.units.to_string(),
        },
        token_out: None,
        args: None,
        request_id: "call-1800".into(),
        wait: Duration::ZERO,
        build_only: true,
        wallet: None,
        paid_service: Some(challenge.context()),
    };
    let opener = || Err(Error::config("building a request opens no store"));
    let build = |request: &BuildRequest| PLUGIN.execution().build(&profile, &opener, None, request);
    let built = build(&request).unwrap();
    assert_eq!(
        built["input"]["purchase"]["guard"]["expiresAt"],
        json!(OFFER_EXPIRY)
    );
    for offset in 1..=64 {
        Seller {
            units: seller.units + offset,
            ..seller
        }
        .challenge()
        .unwrap();
    }
    assert!(
        allowit_solana::x402::remembered(&challenge.context())
            .unwrap()
            .is_none()
    );
    request.request_id = "call-1801".into();
    let refused = build(&request).unwrap_err();
    assert!(
        refused.message.contains("not at hand"),
        "{}",
        refused.message
    );
}
