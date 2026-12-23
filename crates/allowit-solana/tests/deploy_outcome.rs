use allowit_core::vendor::{KeyProvider, PrivateSigner, plugin::RailPlugin, wallet::Signer};
use allowit_core::vendor::{error::Result, owner::Deploy};
use allowit_solana::{
    KEYS,
    client::Records,
    config::{hex32, source_hash},
    networks::{DEVNET, USDC_DEVNET},
    vault_client::{Host, deploy_with, installation},
};
use serde_json::{Value, json};
use std::{cell::RefCell, collections::BTreeMap};

const SOURCE: &str = "use allowit::prelude::*;
pub fn execute(ctx: &AllowitContext) -> allowit::Result {
    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;
    Ok(())
}
";

struct OwnerKey(Box<dyn PrivateSigner>);
impl Signer for OwnerKey {
    fn network(&self) -> &str {
        DEVNET
    }

    fn address(&self) -> &str {
        self.0.address()
    }

    fn sign_hash(&self, digest: &[u8]) -> Result<Vec<u8>> {
        self.0.sign_hash(digest)
    }
}

#[derive(Default)]
struct Book(RefCell<BTreeMap<String, Value>>);

impl Records for Book {
    fn load(&self, name: &str) -> Result<Option<Value>> {
        Ok(self.0.borrow().get(name).cloned())
    }
    fn save(&self, name: &str, record: &Value) -> Result<()> {
        self.0.borrow_mut().insert(name.into(), record.clone());
        Ok(())
    }
}

/// A Standard vault draft of Devnet, as the server drafts it from the network's template.
fn draft() -> Value {
    let hash = hex32::encode(&source_hash(SOURCE));
    json!({"id": "policy-1", "revision": 1, "network": DEVNET, "code": SOURCE,
        "sourceHash": hash, "walletKind": "standard",
        "runtime": {"instanceBinding": {"route": "vault", "template": true,
            "tier": "common", "policyInstance": "07".repeat(32), "asset": USDC_DEVNET,
            "assetIssuer": USDC_DEVNET, "assetSymbol": "USDC", "maxFeeUnits": 20_000,
            "portable": {"sourceHash": hash, "unresolved": [],
                "params": {"payment_limit": {"Int": "5000000"}}}}}})
}

#[test]
fn a_deployment_outcome_contains_the_registered_policy_document() {
    let owner_key = OwnerKey(KEYS.derive(&[3; 32]).unwrap());
    let agent = KEYS.derive(&[4; 32]).unwrap();
    let server = KEYS.derive(&[5; 32]).unwrap();
    let draft = draft();
    let config = installation(
        &draft,
        owner_key.address(),
        agent.address(),
        server.address(),
        &[],
    )
    .unwrap();
    // The ledger holds the vault already: the server answers the preparation with the
    // installation, and the client builds the outcome from that answer.
    let reply = json!({"installed": true, "policyId": "policy-1", "installation": {
        "wallet": config.wallet,
        "policyInstance": hex32::encode(&config.policy_instance)}});
    let answer = |path: &str, _: &Value| -> Result<Value> {
        assert_eq!(path, "/api/native/deploy/prepare");
        Ok(reply.clone())
    };
    let book = Book::default();
    let bytes = serde_json::to_vec(&draft).unwrap();
    let outcome = deploy_with(
        &Host {
            server: &answer,
            records: &book,
            signer: &owner_key,
            runtime: None,
        },
        DEVNET,
        server.address(),
        Deploy {
            draft: &bytes,
            agent: agent.address(),
            server: server.address(),
            executable: &[],
            request_id: "deploy-1",
            fee_limit: "1000000",
            amount: None,
            fee_asset_amount: None,
        },
    )
    .unwrap();
    assert_eq!(outcome["wallet"], json!(config.wallet));

    let policy = &outcome["selection"]["policy"];
    assert_eq!(policy["code"], SOURCE);
    let rail = &allowit_solana::plugin::PLUGIN;
    let kept = rail.draft_params(DEVNET, policy).unwrap();
    let expected = rail.draft_params(DEVNET, &draft).unwrap();
    assert_eq!(kept.params, expected.params);
}
