use allowit_core::vendor::plugin::RailPlugin;
use allowit_solana::{networks::DEVNET, plugin::PLUGIN};
use serde_json::Value;

#[test]
fn a_deployment_outcome_contains_the_registered_policy_document() {
    let fixture = (PLUGIN.test_support().fixtures)();
    let replay = fixture.chain.unwrap();
    let deployment = replay
        .call("allowitReplay_deployOutcome", Value::Null)
        .unwrap();
    let original = &deployment["draft"];
    let policy = &deployment["outcome"]["selection"]["policy"];
    assert_eq!(policy["code"], original["code"]);
    let kept = PLUGIN.draft_params(DEVNET, policy).unwrap();
    let expected = PLUGIN.draft_params(DEVNET, original).unwrap();
    assert_eq!(kept.params, expected.params);
}
