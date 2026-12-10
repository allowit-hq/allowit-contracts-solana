//! Allowit Core for the browser build of the Solana rail's policy translator. The rail crate
//! takes Core with its vendor contracts, which need Core's transport and build for no browser.
//! The translator reads one path of them, the error type, which Core itself defines in its
//! client part. This package is Core's own items with that one path added, so the rail's
//! source file `custom_plan.rs` compiles for the browser unchanged.
pub use real::*;

/// The paths of Core's vendor contracts that the translator reads.
pub mod vendor {
    pub use real::client::error;
}
