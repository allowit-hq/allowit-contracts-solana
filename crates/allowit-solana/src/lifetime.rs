//! How long a prepared transaction lives, and when it is too late to send one.
//!
//! A transaction lives as long as its blockhash: [`BLOCKHASH_LIFE_BLOCKS`] blocks. The time of
//! that depends on the network's speed. On 2026-12-29 a slot took about 240 ms on Devnet and
//! 210 ms on Mainnet, so a transaction lived about 36 seconds and 32 seconds.
//!
//! The rail states the end of a transaction as a Unix time. It counts the blocks from the newest
//! bank to the blockhash's last valid block height, takes off [`SEND_MARGIN_BLOCKS`] for the
//! send, and multiplies by the measured time of a slot. A block takes one slot or more, so the
//! time errs on the early side. That time is a cutoff for signing and sending. It never proves
//! that a transaction cannot land: only the finalized bank proves that.
use crate::owner::{BLOCKHASH_LIFE_BLOCKS, Ledger, Recent};
use crate::runtime::MAX_VALIDITY_SECS;
use allowit_core::vendor::error::{Error, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The time of a slot, in milliseconds, for an endpoint that gives no usable samples. It is
/// below every measured value, so the stated end is early and never late.
pub const FALLBACK_SLOT_MILLIS: u64 = 200;
/// The blocks that a signed transaction needs to reach a leader: about two seconds.
pub const SEND_MARGIN_BLOCKS: u64 = 8;
/// How many samples of a minute each the rail asks for.
pub(crate) const SAMPLES: usize = 5;
/// The RPC method that reports the samples.
pub(crate) const SAMPLES_METHOD: &str = "getRecentPerformanceSamples";
/// How long the samples of an endpoint are used.
const SAMPLES_AGE: Duration = Duration::from_secs(60);
/// The slot times that the rail believes, in milliseconds. A sample outside them is no
/// measurement.
const PLAUSIBLE_SLOT_MILLIS: std::ops::RangeInclusive<u64> = 50..=5_000;
/// The most endpoints whose samples are kept.
const ENDPOINTS: usize = 64;

/// The time of a slot in the fastest of `samples`, the reply of [`SAMPLES_METHOD`]. `None` when
/// the reply holds no sample, or one that is not readable.
pub(crate) fn slot_millis_of(samples: &Value) -> Option<u64> {
    samples
        .as_array()?
        .iter()
        .map(|sample| {
            let slots = sample["numSlots"].as_u64()?;
            let millis = sample["samplePeriodSecs"].as_u64()?.checked_mul(1_000)?;
            millis
                .checked_div(slots)
                .filter(|millis| PLAUSIBLE_SLOT_MILLIS.contains(millis))
        })
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .min()
}

/// The last samples of each endpoint. A failed read is kept too, so an endpoint without the
/// method is not asked before every transaction.
pub(crate) struct SampleCache(Mutex<BTreeMap<[u8; 32], Samples>>);
/// When the samples of an endpoint were asked for, and the reply, if the endpoint gave one.
type Samples = (Instant, Option<Value>);

impl SampleCache {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(BTreeMap::new()))
    }

    /// The samples of `endpoint` at `now`: the kept ones for a minute, then those of `ask`. The
    /// endpoint's URL can hold a key, so only its hash is kept.
    pub(crate) fn read(
        &self,
        endpoint: &str,
        now: Instant,
        ask: impl FnOnce() -> Result<Value>,
    ) -> Result<Value> {
        let key: [u8; 32] = Sha256::digest(endpoint.as_bytes()).into();
        let fresh = |at: &Instant| now.saturating_duration_since(*at) < SAMPLES_AGE;
        let lock = || {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        let kept = lock().get(&key).filter(|(at, _)| fresh(at)).cloned();
        let samples = match kept {
            Some((_, samples)) => samples,
            None => {
                // The lock is not held during the call.
                let samples = ask().ok();
                let mut kept = lock();
                kept.retain(|_, (at, _)| fresh(at));
                if kept.len() < ENDPOINTS {
                    kept.insert(key, (now, samples.clone()));
                }
                samples
            }
        };
        samples.ok_or_else(|| Error::config("The Solana RPC gave no performance samples"))
    }
}

/// The start of a preparation: the caller's Unix time, and the moment at which it was given.
/// The ledger reads of a preparation can take many seconds. The end of the transaction counts
/// from the blockhash, not from this start.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Preparation {
    pub(crate) now: u64,
    started: Instant,
}

impl Preparation {
    pub(crate) fn begin(now: u64) -> Self {
        Self {
            now,
            started: Instant::now(),
        }
    }

    /// A recent blockhash and the Unix time at which a transaction on it ends. This is the last
    /// read of a preparation. The measured slot time and the newest height are read before the
    /// blockhash, so no read uses up its life. A read of them that fails breaks nothing: the
    /// fallback takes its place.
    pub(crate) fn blockhash(&self, ledger: &dyn Ledger) -> Result<(Recent, u64)> {
        let slot_millis = ledger.slot_millis();
        // The time before the request, so a slow reply makes the end earlier and never later.
        let at = self.started.elapsed();
        let tip = ledger.tip().ok().map(|height| (height, at));
        let asked = self.started.elapsed();
        let recent = ledger.recent()?;
        let ends = ends_after(tip, asked, recent.last_valid_height, slot_millis).ok_or_else(
            || {
                Error::uncertain(
                    "The transaction has no time left to be signed: its blockhash is about to expire, or its preparation took too long. Nothing was signed. Try again.",
                )
            },
        )?;
        Ok((recent, self.now.saturating_add(ends.as_secs())))
    }
}

/// When a transaction with the last valid height `last_valid` ends, from the start of its
/// preparation. `tip` is the newest height and the time of its read, and `asked` is the time at
/// which the blockhash was asked for. The end is at most the whole life of a blockhash after
/// `asked`, and at most [`MAX_VALIDITY_SECS`] after the start, which older clients hold the end
/// to. `None` when less than a second is left.
fn ends_after(
    tip: Option<(u64, Duration)>,
    asked: Duration,
    last_valid: u64,
    slot_millis: u64,
) -> Option<Duration> {
    let life = |blocks: u64| {
        Duration::from_millis(
            blocks
                .saturating_sub(SEND_MARGIN_BLOCKS)
                .saturating_mul(slot_millis),
        )
    };
    let longest = (asked + life(BLOCKHASH_LIFE_BLOCKS)).min(Duration::from_secs(MAX_VALIDITY_SECS));
    let ends = match tip {
        Some((height, at)) => longest.min(at + life(last_valid.saturating_sub(height).min(1_000))),
        None => longest,
    };
    (ends >= asked + Duration::from_secs(1)).then_some(ends)
}

/// Whether the newest bank is within `margin` blocks of `last_valid`, or past it.
///
/// This only holds back a send. It proves no lapse, and it releases nothing. The newest bank is
/// asked, not the finalized one, which is about 32 blocks behind and still takes a transaction
/// that no leader can put into a block. A height that cannot be read says nothing: the answer is
/// `false`, and the send goes out as it would without this check.
pub(crate) fn too_late(ledger: &dyn Ledger, last_valid: u64, margin: u64) -> bool {
    ledger
        .tip()
        .is_ok_and(|height| height.saturating_add(margin) >= last_valid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner::{Account, Observation};
    use serde_json::json;
    use solana_address::Address;
    use solana_hash::Hash;
    use std::cell::{Cell, RefCell};

    fn sample(slots: u64) -> Value {
        json!({"slot": 1, "numSlots": slots, "numTransactions": 1, "samplePeriodSecs": 60})
    }
    const fn secs(secs: u64) -> Duration {
        Duration::from_secs(secs)
    }

    #[test]
    fn the_fastest_sample_gives_the_slot_time() {
        assert_eq!(
            slot_millis_of(&json!([sample(250), sample(254), sample(247)])),
            Some(236)
        );
        for bad in [
            Value::Null,
            json!({}),
            json!([]),
            json!([sample(0)]),
            json!([sample(100_000)]),
            json!([sample(1)]),
            json!([sample(250), {"numSlots": "250", "samplePeriodSecs": 60}]),
        ] {
            assert_eq!(slot_millis_of(&bad), None, "{bad}");
        }
    }

    #[test]
    fn slots_of_240_ms_give_about_36_seconds_and_never_60() {
        let ends = |tip, slot| ends_after(tip, secs(0), 1_150, slot).unwrap().as_secs();
        // 150 blocks are 36 seconds. The margin for the send takes two of them.
        assert_eq!(ends(Some((1_000, secs(0))), 240), 34);
        assert_eq!(ends(Some((1_000, secs(0))), 210), 29);
        // Blocks that passed already are not promised.
        assert_eq!(ends(Some((1_050, secs(0))), 240), 22);
        // Without a height the whole life of the blockhash counts, and no more.
        assert_eq!(ends(None, 240), 34);
        // A node that is behind cannot raise the end, and slow slots stay under the bound.
        assert_eq!(ends(Some((10, secs(0))), 240), 34);
        assert_eq!(ends(Some((1_000, secs(0))), 1_000), MAX_VALIDITY_SECS);
    }

    #[test]
    fn slow_reads_before_the_blockhash_do_not_eat_its_life() {
        let ends = |tip, asked| ends_after(tip, asked, 1_150, 240);
        // The other reads took 20 seconds: the end is 34 seconds after them.
        assert_eq!(
            ends(Some((1_000, secs(20))), secs(20)).unwrap().as_secs(),
            54
        );
        // The blockhash came 5 seconds after the height: the end still counts from the height.
        assert_eq!(
            ends(Some((1_000, secs(20))), secs(25)).unwrap().as_secs(),
            54
        );
        // The end is never more than 60 seconds after the start.
        assert_eq!(
            ends(Some((1_000, secs(40))), secs(40)),
            Some(secs(MAX_VALIDITY_SECS))
        );
        assert_eq!(ends(Some((1_000, secs(60))), secs(60)), None);
        // A blockhash at its end gives no transaction.
        assert_eq!(ends(Some((1_141, secs(0))), secs(0)), None);
        assert_eq!(ends(Some((1_151, secs(0))), secs(0)), None);
    }

    #[test]
    fn samples_are_asked_once_a_minute_for_each_endpoint() {
        let cache = SampleCache::new();
        let start = Instant::now();
        let asked = Cell::new(0);
        let ask = |answer: Result<Value>| {
            asked.set(asked.get() + 1);
            answer
        };
        let read =
            |endpoint, after, answer| cache.read(endpoint, start + secs(after), || ask(answer));
        assert_eq!(read("a", 0, Ok(json!(1))).unwrap(), json!(1));
        assert_eq!(read("a", 59, Ok(json!(2))).unwrap(), json!(1));
        assert_eq!(asked.get(), 1);
        assert_eq!(read("b", 59, Ok(json!(3))).unwrap(), json!(3));
        assert_eq!(read("a", 60, Ok(json!(4))).unwrap(), json!(4));
        assert_eq!(asked.get(), 3);
        // A failure is kept for the same minute.
        assert!(read("c", 60, Err(Error::config("no method"))).is_err());
        assert!(read("c", 119, Ok(json!(5))).is_err());
        assert_eq!(asked.get(), 4);
        assert_eq!(read("c", 120, Ok(json!(6))).unwrap(), json!(6));
    }

    /// A ledger that records the order of its reads.
    struct Reads {
        order: RefCell<Vec<&'static str>>,
        tip: Option<u64>,
    }
    impl Ledger for Reads {
        fn account(&self, _: &Address) -> Result<Option<Account>> {
            unreachable!()
        }
        fn deposit(&self, _: u64) -> Result<u64> {
            unreachable!()
        }
        fn recent(&self) -> Result<Recent> {
            self.order.borrow_mut().push("blockhash");
            Ok(Recent {
                blockhash: Hash::default(),
                last_valid_height: 1_150,
            })
        }
        fn tip(&self) -> Result<u64> {
            self.order.borrow_mut().push("tip");
            self.tip.ok_or_else(|| Error::uncertain("no height"))
        }
        fn slot_millis(&self) -> u64 {
            self.order.borrow_mut().push("slots");
            240
        }
        fn submit(&self, _: &[u8]) -> Result<()> {
            unreachable!()
        }
        fn observe(&self, _: &[u8; 64]) -> Result<Observation> {
            unreachable!()
        }
    }
    fn reads(tip: Option<u64>) -> Reads {
        Reads {
            order: RefCell::default(),
            tip,
        }
    }

    #[test]
    fn the_blockhash_is_the_last_read() {
        for tip in [Some(1_000), None] {
            let ledger = reads(tip);
            let (_, ends) = Preparation::begin(100).blockhash(&ledger).unwrap();
            assert_eq!(ends, 134);
            assert_eq!(*ledger.order.borrow(), ["slots", "tip", "blockhash"]);
        }
        let ended = Preparation::begin(100).blockhash(&reads(Some(1_145)));
        assert_eq!(ended.unwrap_err().code, Error::uncertain("").code);
    }

    #[test]
    fn a_send_is_too_late_shortly_before_the_end() {
        let late = |tip, margin| too_late(&reads(tip), 1_150, margin);
        assert!(!late(Some(1_141), SEND_MARGIN_BLOCKS));
        assert!(late(Some(1_142), SEND_MARGIN_BLOCKS));
        assert!(!late(Some(1_149), 0));
        assert!(late(Some(1_150), 0));
        assert!(!late(None, SEND_MARGIN_BLOCKS));
    }
}
