#![cfg(not(feature = "test-support"))]

use allowit_core::vendor::plugin::RailPlugin;
use allowit_solana::{networks::DEVNET, plugin::PLUGIN};
use serde_json::{Value, json};

#[test]
fn the_default_plugin_has_only_the_plain_offline_ledger() {
    let ledger = (PLUGIN.test_support().fixtures)().chain.unwrap();
    assert_eq!(
        ledger.call("getEpochInfo", Value::Null).unwrap()["blockHeight"],
        1_000
    );
    for (method, params) in [
        ("allowitReplay_deployOutcome", Value::Null),
        ("allowitReplay_paymentFacts", Value::Null),
        ("allowitReplay_reservation", json!(DEVNET)),
    ] {
        assert!(ledger.call(method, params).is_err(), "{method}");
    }
}
