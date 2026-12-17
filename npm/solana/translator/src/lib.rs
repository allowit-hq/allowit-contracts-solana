//! The Solana rail's reading of a policy source, built for the browser
//! (`npm/solana/dist/policy-translator.wasm`): what a wallet of a reviewed source enforces on
//! chain. The owner's page derives it from the source that the owner reviewed, so an owner
//! step is compared with the owner's own policy and not with what a service states of it.
//!
//! The rules plan is the rail crate's own translator: this package compiles the crate's file
//! `crates/allowit-solana/src/custom_plan.rs` itself, a second time, and holds no copy of it.
//! The standard rules are Core's derivation, as `vault::standard_rules` of the crate reads it.
//! The gates of a source before its plan ([`custom_build::onchain_part`], [`vault::kept_keys`])
//! are stated here again, because their files in the crate hold what no browser build holds.
//! `tests/owner-intent.test.mjs` and the fixture of owner steps hold this build to what the
//! crate makes: every honest step of the crate must pass the comparison that reads this build.
//!
//! The page writes the source text to the buffer of [`policy_input`] and calls
//! [`policy_read`], which writes the JSON answer to the same buffer and returns its length:
//!
//! ```json
//! {"standard": {"rules": ["payment_limit"]} | {"error": "…"},
//!  "custom": {"plan": "01…", "keys": ["payment_limit"], "kept": 4, "state": []}
//!    | {"refusal": "…", "kept": 4, "state": ["spent_today"]} | {"error": "…"}}
//! ```
//!
//! `standard.rules` are the canonical checks that a Standard wallet enforces, in source order.
//! `custom.plan` is the stored form of the rules plan, as hexadecimal text, and `keys` are the
//! params that it reads; `refusal` says why the source has no plan, and its wallet then takes a
//! check program of its own. `kept` is the number of bytes that the wallet's check state holds
//! after the owner's values: the kept state's length and the room of the state that the policy
//! keeps on chain (`vault::check_state_len` of the crate), and `state` names those state keys
//! (`vault::kept_keys` of the crate). `error` is a source that no wallet of that kind holds.
// The crate's folder of sources: `custom_plan.rs` reads its own module `custom_plan/earlier.rs`
// from there, as in the crate. The reading of an earlier rules build serves the crate's
// recovery of earlier wallets, which the browser does not read.
#[path = "../../../../crates/allowit-solana/src"]
#[allow(dead_code)]
mod rail {
    pub mod custom_plan;
}
pub use rail::custom_plan;

use allowit_core::vendor::error::{Error, Result};
use serde_json::{Value, json};
use std::cell::RefCell;

/// The gates of a policy source before a check program or a rules plan, as
/// `crates/allowit-solana/src/custom_build.rs` states them.
pub mod custom_build {
    use super::{Error, Result};

    /// The largest policy source that the build compiles.
    const MAX_SOURCE_BYTES: usize = 262_144;
    /// The text that the compiled part of a policy must not hold.
    const FORBIDDEN_TEXT: [&str; 5] = [
        "unsafe",
        "include!",
        "include_str!",
        "include_bytes!",
        "#[path",
    ];

    /// The on-chain part of `source`, or the refusal of a source that a Custom wallet of the
    /// rail cannot hold: `custom_build::onchain_part` of the crate.
    pub fn onchain_part(source: &str) -> Result<String> {
        if source.len() > MAX_SOURCE_BYTES {
            return Err(Error::usage(
                "The policy source exceeds the custom wallet build limit",
            ));
        }
        let gate = |reason: String| {
            Error::usage(format!(
                "The policy source does not pass the policy source gate: {reason}. Draft the policy again."
            ))
        };
        let derived =
            allowit_core::policy_source::derive(source).map_err(|error| gate(error.to_string()))?;
        allowit_core::policy_source::source_shape(&derived.source)
            .map_err(|error| gate(error.to_string()))?;
        if let Some(text) = FORBIDDEN_TEXT
            .iter()
            .find(|text| derived.source.contains(*text))
        {
            return Err(gate(format!(
                "a policy source is one safe file: it must not use `{text}`"
            )));
        }
        crate::vault::kept_keys(source).map_err(|error| {
            Error::usage(format!("{}. Draft the policy with fewer.", error.message))
        })?;
        Ok(derived.source)
    }
}

/// What the crate's `vault` module reads of a source alone.
pub mod vault {
    use super::{Error, Result};

    /// The standard params, in the order of their rule indices, as the rules plan lists them.
    pub const STANDARD_PARAMS: [&str; 9] = super::custom_plan::RULES;
    /// The most state keys that a check program keeps on chain.
    pub const MAX_KEPT_KEYS: usize = 8;
    /// The most bytes of the stored form of one state value that a check program keeps.
    pub const MAX_STATE_VALUE: usize = 64;

    /// The bytes of a check state of `source` after the owner's values: the kept state's
    /// length, then the room of its keys (`vault::check_state_len` and `vault::kept_room` of
    /// the crate).
    pub fn kept_len(source: &str) -> Result<usize> {
        let keys = kept_keys(source)?;
        Ok(2 + 2
            + keys
                .iter()
                .map(|(key, _)| 1 + key.len() + 8 + MAX_STATE_VALUE)
                .sum::<usize>())
    }

    /// The state keys that the check program of `source` keeps on chain: `vault::kept_keys` of
    /// the crate.
    pub fn kept_keys(source: &str) -> Result<Vec<(String, bool)>> {
        let derived = allowit_core::policy_source::derive(source).map_err(|error| {
            Error::usage(format!("The policy source cannot be derived: {error}"))
        })?;
        let keys: Vec<(String, bool)> = derived
            .state
            .into_iter()
            .filter(|entry| entry.keeper == allowit_core::policy_source::Keeper::Chain)
            .map(|entry| (entry.key, entry.daily))
            .collect();
        if keys.len() > MAX_KEPT_KEYS {
            return Err(Error::usage(format!(
                "The policy keeps {} state keys on chain, and a Custom wallet on Solana keeps at most {MAX_KEPT_KEYS}",
                keys.len()
            )));
        }
        Ok(keys)
    }

    /// The standard rules that a Standard vault of `source` enforces on chain, in source
    /// order: `vault::standard_rules` of the crate.
    pub fn standard_rules(source: &str) -> Result<Vec<String>> {
        let derived = allowit_core::policy_source::derive(source).map_err(|error| {
            Error::usage(format!("The policy source cannot be derived: {error}"))
        })?;
        Ok(derived
            .kept
            .into_iter()
            .filter(|check| STANDARD_PARAMS.contains(&check.as_str()))
            .collect())
    }
}

/// The most bytes of a source and of an answer.
pub const BUFFER_BYTES: usize = 512 * 1024;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The params that the steps of a plan read, in their order and without repetition.
fn plan_keys(steps: &[custom_plan::Step]) -> Vec<String> {
    custom_plan::missing_keys(steps, &[])
        .into_iter()
        .map(str::to_owned)
        .collect()
}

fn custom(source: &str) -> Value {
    let read = custom_plan::plan(source).and_then(|plan| {
        let state: Vec<String> = vault::kept_keys(source)?
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        Ok((plan, vault::kept_len(source)?, state))
    });
    match read {
        Err(error) => json!({"error": error.message}),
        Ok((Err(refusal), kept, state)) => {
            json!({"refusal": refusal.0, "kept": kept, "state": state})
        }
        Ok((Ok(steps), kept, state)) => match custom_plan::encode(&steps) {
            Ok(plan) => json!({
                "plan": hex(&plan),
                "keys": plan_keys(&steps),
                "kept": kept,
                "state": state
            }),
            Err(error) => json!({"error": error.message}),
        },
    }
}

/// The answer for the policy source `source`, as JSON text.
pub fn read(source: &str) -> String {
    let standard = match vault::standard_rules(source) {
        Ok(rules) => json!({"rules": rules}),
        Err(error) => json!({"error": error.message}),
    };
    json!({"standard": standard, "custom": custom(source)}).to_string()
}

thread_local! {
    static BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; BUFFER_BYTES]);
}

/// The buffer of a source and of its answer: [`BUFFER_BYTES`] bytes.
#[unsafe(no_mangle)]
pub extern "C" fn policy_input() -> *mut u8 {
    BUFFER.with(|buffer| buffer.borrow_mut().as_mut_ptr())
}

/// Reads the source in the first `len` bytes of the buffer and writes the answer there. The
/// length of the answer, or 0 for a source that is no UTF-8 text and for a source or an answer
/// that the buffer does not hold.
#[unsafe(no_mangle)]
pub extern "C" fn policy_read(len: usize) -> usize {
    BUFFER.with(|buffer| {
        let mut buffer = buffer.borrow_mut();
        let Some(Ok(source)) = buffer.get(..len).map(std::str::from_utf8) else {
            return 0;
        };
        let answer = read(source);
        if answer.len() > buffer.len() {
            return 0;
        }
        buffer[..answer.len()].copy_from_slice(answer.as_bytes());
        answer.len()
    })
}
