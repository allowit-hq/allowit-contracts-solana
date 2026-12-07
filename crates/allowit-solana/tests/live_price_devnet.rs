//! The price read of the test vault that this repository deployed on Solana Devnet. Ignored by
//! default: it reads the public Devnet RPC, or the endpoint in `ALLOWIT_LIVE_RPC`. It reads only:
//! it signs nothing and spends nothing. With `ALLOWIT_LIVE_HOLDER`, the read also values that
//! holder's shares.
//!
//! ```sh
//! cargo test -p allowit-solana --test live_price_devnet -- --ignored --nocapture
//! ```
use allowit_core::vendor::price::PriceObservation;
use allowit_solana::{DEVNET, USDC_DEVNET, networks::TEST_VAULT_DEVNET, price};
use serde_json::json;

/// The state of the vault `devnet-usdc` of the test vault program on Devnet.
const VAULT: &str = "523htaHskBWTA2r8pY6TcA99HTr71sdGiXHQEfkkcicM";

#[test]
#[ignore = "reads Solana Devnet"]
fn the_deployed_test_vault_answers_a_price_in_the_common_form_on_devnet() {
    let mut facts = json!({"network": DEVNET});
    if let Ok(rpc) = std::env::var("ALLOWIT_LIVE_RPC") {
        facts["rpc"] = rpc.into();
    }
    // The host names no program: the rail approves its own deployment on Devnet.
    let mut args = json!({"from": VAULT, "to": "USDC"});
    let holder = std::env::var("ALLOWIT_LIVE_HOLDER").ok();
    if let Some(holder) = &holder {
        args["holder"] = holder.as_str().into();
    }
    // A holder's shares at a share price near the top of 64 bits can be worth more than 64
    // bits: the read refuses that, and there is nothing more to check.
    let answer = match price::price(&args, &facts) {
        Err(error) if holder.is_some() && error.contains("overflows") => return,
        answer => answer.unwrap(),
    };
    println!("{answer:#}");
    let seen = PriceObservation::from_value(&answer).unwrap();
    let vault = seen.vault.as_ref().expect("a vault observation");
    assert_eq!(vault.code.as_deref(), Some(TEST_VAULT_DEVNET));
    assert_eq!(vault.asset, USDC_DEVNET);
    assert_eq!(vault.asset_code.as_deref(), Some("USDC"));
    assert_eq!(vault.asset_decimals, 6);
    assert!(seen.price > 0 && vault.ledger > 0 && seen.observed_at > 0);
    assert_eq!(vault.shares, 10i128.pow(vault.share_decimals.into()));
    // Depth is the quoted shares exactly when the vault can redeem them in the observed bank.
    assert_eq!(seen.depth, if vault.executable { vault.shares } else { 0 });
    let (supply, reserves) = (vault.share_supply.unwrap(), vault.reserves.unwrap());
    assert_eq!(
        vault.executable,
        vault.paid > 0
            && reserves >= vault.paid
            && supply >= vault.shares
            && vault.held.is_none_or(|held| held >= vault.shares)
    );
    if holder.is_some() {
        let held = vault.held.expect("the holder's shares");
        let worth = held * vault.paid / vault.shares;
        assert_eq!(vault.held_value, Some(worth));
    }
    // A redeem of more shares than exist is a quote, never depth. A deposit between the two
    // reads can mint them: the claim holds for the supply that the second read itself states.
    // A supply at the top of 64 bits leaves no share unit more to ask for.
    if supply >= i128::from(u64::MAX) {
        return;
    }
    let more = supply + 1;
    // At a share price near the top of 64 bits, the payout of that many shares does not fit:
    // the read refuses it, which is no depth either.
    let answer = match price::price(&json!({"from": VAULT, "amount": more.to_string()}), &facts) {
        Ok(answer) => answer,
        Err(error) => return assert!(error.contains("overflows"), "{error}"),
    };
    let seen = PriceObservation::from_value(&answer).unwrap();
    let vault = seen.vault.unwrap();
    if vault.share_supply.unwrap() < more {
        assert!(!vault.executable);
        assert_eq!(seen.depth, 0);
    }
}
