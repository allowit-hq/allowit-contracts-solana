//! One pass of an owner-signed step that a server sends, and this rail's journal of the step.
//!
//! The rail owns the order of a pass and the record that it writes; the caller owns the store
//! behind the journal and lets one pass at a time run a step (Core's
//! `RuntimeProvider::run_owner_step`). The record is this rail's own: the caller keeps its bytes
//! and reads none of them.
//!
//! A pass keeps Core's rules. Only three answers end a step that possibly left: its receipt;
//! the proof that it never ran and can no longer run; or the proof that it can no longer run,
//! when no receipt of it answers and its history proves nothing. The record says "possibly
//! sent" before the bytes leave. At its send cutoff a step that possibly left is closed and
//! never sent again. A lookup that fails sends nothing.
//!
//! The order of a pass:
//!
//! 1. The record is read, or started as "not sent". It binds the signed bytes and the
//!    installation's whole configuration: a record of other bytes or of another configuration
//!    is refused. Before its first lookup and before a first send, a pass asks the endpoint
//!    for its network: an endpoint of another network decides nothing and gets no signed
//!    bytes. Before a first send it also reads the newest block height: a step that has too few
//!    blocks left is refused as expired, and it stays "not sent".
//! 2. A step that possibly left is closed when the clock has reached its send cutoff, before
//!    the lookup and again after it, and looked up. Its receipt ends it; the record keeps no
//!    receipt, so each later pass reads it again.
//! 3. A closed step without a receipt reads the ledger's status of its signature. With no
//!    status at a finalized block height past its blockhash the step can no longer run. The
//!    owner's finalized history, which lists every step that the owner paid for, then decides:
//!    without the step, it lapsed. A history that proves nothing ends the step without a
//!    result: the rail claims no lapse of it, the record keeps that end, and every later pass
//!    looks the receipt up once more.
//! 4. A step that is not closed is sent again with the same signed bytes, also one that the
//!    node accepted: a node that accepts a transaction only forwards it, and the ledger applies
//!    one signature once. The record takes "possibly sent" before the first send, the cutoff
//!    is read once more after that write, and the record takes the send's answer after the
//!    send.
//!
//! A send that the node refuses proves nothing of the step by itself, so a pass never answers
//! "not sent": the step is possibly sent until its receipt or its lapse. A wallet of this rail
//! has no lifetime on its network that runs out, so a pass gives no notice.
use super::Runtime;
use crate::config::hex32;
use crate::lifetime;
use crate::native::Address;
use crate::owner::Status as Seen;
use crate::packets::OwnerDoc;
use crate::plugin::NETWORK_UNAVAILABLE;
use allowit_core::vendor::{
    RuntimeProvider as _,
    error::{Error, Result},
    runtime::{
        Installation, OWNER_TRANSACTION_EXPIRED, OwnerSigned, OwnerStepJournal, OwnerStepPass,
        OwnerStepState, Status,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const RECORD_VERSION: u8 = 1;

/// What the record says of the step's sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Progress {
    /// The step never left.
    NotSent,
    /// The step possibly left: a send began, and its outcome is not known.
    PossiblySent,
    /// The node accepted the step, or the ledger held a status of it.
    Accepted,
    /// The proof showed that the step never ran and can no longer run.
    Lapsed,
    /// The step can no longer run, no receipt of it answered and its history proved nothing:
    /// its result was not read.
    Ended,
}
/// This rail's record of one owner-signed step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StepRecord {
    version: u8,
    /// The SHA-256 of the signed transaction: the record is of these bytes alone.
    step: String,
    /// The SHA-256 of the whole configuration of the installation that the step acts on, or
    /// none for a step that leaves before its wallet is installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installation: Option<String>,
    sent: Progress,
    /// The step reached its send cutoff after it possibly left: it is never sent again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    closed: bool,
}
impl StepRecord {
    fn possibly_sent(&self) -> bool {
        matches!(self.sent, Progress::PossiblySent | Progress::Accepted)
    }
}

/// The clock of a check or a send in a pass that began at `started` with the caller's `now`:
/// the second after `now` plus the whole seconds that the pass has taken. `now` names a whole
/// second that the caller read before the pass.
fn later(now: u64, started: std::time::Instant) -> u64 {
    now.saturating_add(1)
        .saturating_add(started.elapsed().as_secs())
}
fn digest(bytes: &[u8]) -> String {
    hex32::encode(&Sha256::digest(bytes).into())
}
fn save(journal: &mut dyn OwnerStepJournal, record: &StepRecord) -> Result<()> {
    journal.save(
        &serde_json::to_vec(record)
            .map_err(|_| Error::config("Cannot encode the owner step record"))?,
    )
}
fn pass(state: OwnerStepState) -> OwnerStepPass {
    OwnerStepPass {
        state,
        warnings: Vec::new(),
    }
}
fn step_expired() -> Error {
    Error::coded(
        OWNER_TRANSACTION_EXPIRED,
        "The owner step is past its send cutoff",
    )
}
/// A read of the ledger that failed decides nothing: an uncertain error, and the caller asks
/// again. A call that got no answer keeps its code: nothing was observed, and the caller's
/// retry is safe.
fn unread(failed: Error) -> Error {
    if failed.code == Error::uncertain("").code || failed.code == NETWORK_UNAVAILABLE {
        return failed;
    }
    Error::uncertain(format!(
        "The Solana ledger gave no answer that decides the owner step: {}",
        failed.message
    ))
}

/// The answer of the endpoint's network check: a refusal of another network stays as it is, and
/// a read that failed is an uncertain error.
fn unread_network(failed: Error) -> Error {
    if failed.config {
        return failed;
    }
    unread(failed)
}

impl Runtime {
    pub(super) fn owner_pass(
        &self,
        journal: &mut dyn OwnerStepJournal,
        p: &OwnerSigned,
        on: Option<&Installation>,
        now: u64,
    ) -> Result<OwnerStepPass> {
        // The pass's time counts from its first statement.
        let started = std::time::Instant::now();
        let clock = || later(now, started);
        let (doc, wire, signature) = self.owner_doc(p)?;
        let step = digest(&wire);
        let installation = on.map(|i| digest(i.native_document()));
        let mut record = match journal.load()? {
            Some(bytes) => {
                let held: StepRecord = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::config("The owner step record is not this rail's"))?;
                if held.version != RECORD_VERSION {
                    return Err(Error::config(
                        "The owner step record has another version than this rail writes",
                    ));
                }
                if held.step != step {
                    return Err(Error::config(
                        "The owner step record binds other signed bytes",
                    ));
                }
                if held.installation != installation {
                    return Err(Error::config(
                        "The owner step record binds another installation",
                    ));
                }
                held
            }
            None => StepRecord {
                version: RECORD_VERSION,
                step,
                installation,
                sent: Progress::NotSent,
                closed: false,
            },
        };
        let expires_at = doc.original.expires_at;
        if record.sent == Progress::Lapsed {
            return Ok(pass(OwnerStepState::Lapsed));
        }
        // A step that ended without a result is looked up once more in every pass: a receipt
        // that answers late is its result. The record keeps no receipt: it stays "ended".
        if record.sent == Progress::Ended {
            self.endpoint_network().map_err(unread_network)?;
            return Ok(pass(match self.observe_owner(p).map_err(unread)? {
                Some(receipt) => OwnerStepState::Settled(receipt),
                None => OwnerStepState::Ended,
            }));
        }
        if record.possibly_sent() {
            // The cutoff is final for a step that possibly left: it closes when the clock has
            // reached the cutoff, before the lookup and again after it, also after a lookup
            // that failed.
            let close = |record: &mut StepRecord, journal: &mut dyn OwnerStepJournal| {
                if !record.closed && clock() >= expires_at {
                    record.closed = true;
                    save(journal, record)?;
                }
                Ok::<(), Error>(())
            };
            close(&mut record, journal)?;
            // What an endpoint of another network holds or lacks ends nothing.
            self.endpoint_network().map_err(unread_network)?;
            // The receipt is the step's result, whatever the clock says now. The record keeps
            // none: a later pass reads the receipt again.
            let missed = match self.observe_owner(p) {
                Ok(Some(receipt)) => return Ok(pass(OwnerStepState::Settled(receipt))),
                Ok(None) => Ok(()),
                Err(failed) => Err(unread(failed)),
            };
            close(&mut record, journal)?;
            missed?;
            if record.closed {
                return self.closed_step(journal, &mut record, &doc.original, &signature);
            }
        }
        // The step never left, or it possibly left and no receipt of it answers: the same
        // signed bytes go out, and the ledger applies them at most once. A step that the node
        // accepted goes out again too: the node forwarded it, and it can still be dropped.
        let possibly_sent = record.possibly_sent();
        if clock() >= expires_at {
            if possibly_sent {
                record.closed = true;
                save(journal, &record)?;
                return Ok(pass(OwnerStepState::Pending));
            }
            // A step that never left keeps "not sent": the refusal of the cutoff is final.
            return Err(step_expired());
        }
        if !possibly_sent {
            // An endpoint of another network gets no signed bytes, and the record says nothing
            // of a send to it. A step that possibly left asked before its lookup.
            self.endpoint_network().map_err(unread_network)?;
            // The stated end comes from a measured slot time, and the network can be faster. So
            // the newest height is read too. This step never left: the record says "not sent", or
            // there is no record, and no other bytes of it exist. So the refusal leaves nothing
            // that could still settle, and the owner can sign a new step. A step that possibly
            // left never comes here: it ends by its receipt or by the finalized proof.
            if lifetime::too_late(
                &*self.chain,
                doc.original.last_valid_block_height,
                lifetime::SEND_MARGIN_BLOCKS,
            ) {
                return Err(step_expired());
            }
            // Recorded as possibly sent before the bytes leave.
            record.sent = Progress::PossiblySent;
            save(journal, &record)?;
            // The write took time: the cutoff is read once more. Nothing left in this pass.
            if clock() >= expires_at {
                record.sent = Progress::NotSent;
                save(journal, &record)?;
                return Err(step_expired());
            }
        }
        // A refusal of the node proves nothing by itself, and `send` asks the ledger after
        // one: the step is accepted, or its send stays uncertain.
        if self.send(&wire, &signature)? == Status::Submitted {
            record.sent = Progress::Accepted;
        }
        // The send took time too.
        if clock() >= expires_at {
            record.closed = true;
        }
        save(journal, &record)?;
        Ok(pass(OwnerStepState::Pending))
    }

    /// A step that possibly left, is past its send cutoff and has no receipt. A status of its
    /// signature means that the ledger holds the step: its receipt is read in a later pass.
    /// Within its blockhash it can still run. With no status at a finalized height past its
    /// blockhash it can no longer run: it lapsed when the owner's finalized history proves
    /// that it never ran, and it ended without a result when that history proves nothing.
    fn closed_step(
        &self,
        journal: &mut dyn OwnerStepJournal,
        record: &mut StepRecord,
        original: &OwnerDoc,
        signature: &[u8; 64],
    ) -> Result<OwnerStepPass> {
        let seen = self.chain.observe(signature).map_err(unread)?;
        if seen.status != Seen::Unknown || seen.finalized_height <= original.last_valid_block_height
        {
            return Ok(pass(OwnerStepState::Pending));
        }
        let owner: Address = original
            .owner
            .parse()
            .map_err(|_| Error::config("Invalid owner step"))?;
        let absent = self
            .chain
            .never_ran(signature, &owner, original.last_valid_block_height)
            .map_err(unread)?;
        Ok(pass(if absent {
            record.sent = Progress::Lapsed;
            save(journal, record)?;
            OwnerStepState::Lapsed
        } else {
            record.sent = Progress::Ended;
            save(journal, record)?;
            OwnerStepState::Ended
        }))
    }
}
