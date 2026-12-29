//! The Solana JSON-RPC behind the rail's ledger traits, over the caller's bounded transport, and
//! the owner's journal in the caller's store.
//!
//! Reads are of the finalized bank. A signature's status and the block height that proves a
//! lapse come from two calls, so [`Rpc::observe`] refuses a status answered by a node that is
//! behind the bank whose height it read: an older node cannot report "no status" for a
//! transaction that the newer bank holds.
use crate::lifetime;
use crate::loader;
use crate::owner::{
    Account, BLOCKHASH_LIFE_BLOCKS, Journal, Ledger, Observation, Recent, Retained, Status,
};
use crate::payment::{Finalized, Receipts, TokenBalance};
use crate::runtime::{Bank, BlockhashRead, Chain, History, HistoryStart, Program};
use crate::vault::UPGRADEABLE_LOADER;
use allowit_core::{
    client::store::Store,
    vendor::{
        error::{Error, Result},
        runtime::Transport,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use solana_address::Address;
use solana_hash::Hash;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

/// The largest account that the rail reads: a multisig is 355 bytes, a token account 165, and
/// the check state of a Custom wallet at most [`crate::vault::MAX_CHECK_STATE`].
const MAX_ACCOUNT_BYTES: usize = 2_048;
const _: () = assert!(
    crate::vault::MAX_CHECK_STATE <= MAX_ACCOUNT_BYTES,
    "the rail reads every check state that it writes"
);
/// The most bytes of a program's data account that the rail reads to hash its code.
const MAX_PROGRAM_BYTES: usize = 400_000;
/// The maximum wire size of a version 1 transaction, before base64 encoding.
const MAX_V1_TRANSACTION_BYTES: usize = 4_096;
const _: () = assert!(
    loader::MAX_CODE_LEN as usize + loader::PROGRAM_DATA_HEAD <= MAX_PROGRAM_BYTES,
    "the rail reads every program that it deploys"
);

/// A Solana RPC endpoint as the rail's ledger.
pub struct Rpc(pub Arc<dyn Transport>);

/// A failed call or an unreadable reply of a read that proves a state: an uncertain error. A call
/// that got no answer keeps its code.
fn uncertain(error: Error) -> Error {
    let mut unknown = Error::uncertain(error.message);
    if error.code == crate::plugin::NETWORK_UNAVAILABLE {
        unknown.code = error.code;
    }
    unknown
}

fn malformed(method: &str) -> Error {
    Error::config(format!(
        "The Solana RPC answered {method} in a form that the rail does not read"
    ))
}

impl Rpc {
    fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.0.call(method, params)
    }

    /// The account at `address` when the upgradeable loader owns it, from the finalized bank:
    /// a program's code or a code buffer, far larger than a wallet's accounts.
    fn loader_held(&self, address: &Address) -> Result<Option<loader::Held>> {
        let bad = || malformed("getAccountInfo");
        let reply = self.call(
            "getAccountInfo",
            json!([address.to_string(), {"encoding":"base64","commitment":"finalized"}]),
        )?;
        let value = reply.get("value").ok_or_else(bad)?;
        if value.is_null() {
            return Ok(None);
        }
        // An answer without an owner is no answer: it is never read as an absent account.
        if value["owner"].as_str().ok_or_else(bad)? != UPGRADEABLE_LOADER.to_string() {
            return Ok(None);
        }
        let encoded = value["data"]
            .as_array()
            .filter(|data| data.get(1).and_then(Value::as_str) == Some("base64"))
            .and_then(|data| data.first())
            .and_then(Value::as_str)
            .filter(|text| text.len() <= MAX_PROGRAM_BYTES.div_ceil(3) * 4)
            .ok_or_else(bad)?;
        Ok(Some(loader::Held {
            lamports: value["lamports"].as_u64().ok_or_else(bad)?,
            data: STANDARD.decode(encoded).map_err(|_| bad())?,
        }))
    }

    /// The accounts at `addresses` in one bank of `commitment`, with that bank's slot.
    fn accounts_in(
        &self,
        addresses: &[Address],
        commitment: &str,
    ) -> Result<(u64, Vec<Option<Account>>)> {
        let method = "getMultipleAccounts";
        let bad = || malformed(method);
        let named: Vec<String> = addresses.iter().map(Address::to_string).collect();
        let reply = self.call(
            method,
            json!([named, {"encoding":"base64","commitment":commitment}]),
        )?;
        let slot = reply["context"]["slot"].as_u64().ok_or_else(bad)?;
        let values = reply["value"]
            .as_array()
            .filter(|values| values.len() == addresses.len())
            .ok_or_else(bad)?;
        let accounts = values
            .iter()
            .map(|value| account_of(value, method, true))
            .collect::<Result<_>>()?;
        Ok((slot, accounts))
    }

    /// The accounts at `addresses` as one finalized bank holds them, with that bank's slot: one
    /// read, so every account is of the same ledger state.
    pub fn accounts_of_one_bank(
        &self,
        addresses: &[Address],
    ) -> Result<(u64, Vec<Option<Account>>)> {
        self.accounts_in(addresses, "finalized")
    }

    fn account_read_height(&self, slot: u64) -> Result<u64> {
        let block = self
            .call(
                "getBlock",
                json!([slot, {"commitment":"finalized","transactionDetails":"none",
                    "rewards":false,"maxSupportedTransactionVersion":1}]),
            )
            .map_err(uncertain)?;
        block["blockHeight"].as_u64().ok_or_else(|| {
            Error::uncertain(
                "The Solana RPC answered getBlock in a form that dates no account read; read again",
            )
        })
    }

    /// The time of the block of `slot`, when the node has it.
    pub fn block_time(&self, slot: u64) -> Result<Option<u64>> {
        Ok(self.call("getBlockTime", json!([slot]))?.as_u64())
    }

    /// Locate a finalized block by height even when intervening slots were skipped. The slot
    /// index only guides the search. The block itself must report the requested height.
    fn finalized_slot_at_height(&self, height: u64, bank: &History) -> Result<Option<u64>> {
        let mut low = height;
        // A block height advances by at most one per slot.
        let mut high = bank.slot.saturating_sub(bank.height - height);
        while low <= high {
            let probe = low + (high - low) / 2;
            let reply = self.call(
                "getBlocksWithLimit",
                json!([probe, 1, {"commitment":"finalized","minContextSlot":bank.slot}]),
            )?;
            let Some(slot) = reply[0].as_u64().filter(|slot| *slot >= probe) else {
                return Ok(None);
            };
            if slot <= high {
                let block = self.call(
                    "getBlock",
                    json!([slot, {"commitment":"finalized","transactionDetails":"none",
                        "rewards":false,"maxSupportedTransactionVersion":1}]),
                )?;
                match block["blockHeight"].as_u64() {
                    Some(found) if found == height => return Ok(Some(slot)),
                    Some(found) if found < height => {
                        low = slot + 1;
                        continue;
                    }
                    Some(_) => {}
                    None => return Ok(None),
                }
            }
            high = probe - 1;
        }
        Ok(None)
    }

    /// Read finalized blocks by parent slot and hash. Once the issuing hash establishes
    /// the validity window, only transaction accounts within that window matter for
    /// coverage. The finalized bank must be past the window to prove absence.
    ///
    /// A transaction whose account keys are exactly those of `message` and whose first
    /// signature is the fee payer's signature of `message` is listed before the others, and
    /// the third value holds those signatures: the block holds only transactions that their
    /// signers signed, so such a transaction carries `message`, and its lookup comes first
    /// however busy the window is, even among transactions with the same keys. A row that
    /// lists no account key, a key that is no address, no signature, or more signatures than
    /// keys is no block's transaction: its block is not covered, and its other rows still count.
    fn authorization_block_scan(
        &self,
        address: &Address,
        message: &[u8],
        hash: Hash,
        (mut slot, mut height): (u64, u64),
        mut history: History,
    ) -> (History, bool, HashSet<[u8; 64]>) {
        let bad = || malformed("getBlock");
        let scan_height = height;
        let mut expected_hash = None;
        let mut candidates = Vec::new();
        let mut oldest_unreadable = None;
        let address = address.to_string();
        let message_keys = crate::payment::account_keys(message).unwrap_or_default();
        let payer = message_keys.first().copied();
        let keys: Vec<String> = message_keys.iter().map(Address::to_string).collect();
        let hash = hash.to_string();
        let issuing_height = (|| -> Result<Option<u64>> {
            for _ in 0..HISTORY_BLOCKS {
                let accounts = self
                    .call(
                        "getBlock",
                        json!([slot, {"commitment":"finalized","transactionDetails":"accounts",
                            "rewards":false,"maxSupportedTransactionVersion":1}]),
                    )
                    .ok()
                    .filter(|block| {
                        block["blockhash"].is_string() && block["blockHeight"].is_u64()
                    });
                // A header can establish issuance and link its parents even when the node
                // cannot serve transaction accounts for this block.
                let header;
                let block = if let Some(block) = &accounts {
                    block
                } else {
                    header = self.call(
                        "getBlock",
                        json!([slot, {"commitment":"finalized","transactionDetails":"none",
                            "rewards":false,"maxSupportedTransactionVersion":1}]),
                    )?;
                    &header
                };
                let blockhash = block["blockhash"].as_str().ok_or_else(bad)?;
                if block["blockHeight"].as_u64() != Some(height)
                    || expected_hash
                        .as_deref()
                        .is_some_and(|expected| expected != blockhash)
                {
                    return Ok(None);
                }
                // A transaction can use this blockhash only after this block was produced.
                if blockhash == hash {
                    return Ok(Some(height));
                }
                // Each row is read on its own: a malformed row leaves its block uncovered, and
                // the carriers in the other rows of that block are still found.
                let read_row = |row: &Value| -> Result<Option<(bool, [u8; 64])>> {
                    let transaction = &row["transaction"];
                    let listed = transaction["accountKeys"]
                        .as_array()
                        .filter(|listed| !listed.is_empty())
                        .ok_or_else(bad)?
                        .iter()
                        .map(|key| {
                            key["pubkey"]
                                .as_str()
                                .filter(|text| text.parse::<Address>().is_ok())
                                .ok_or_else(bad)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    let signatures = transaction["signatures"]
                        .as_array()
                        .filter(|signatures| {
                            !signatures.is_empty() && signatures.len() <= listed.len()
                        })
                        .ok_or_else(bad)?;
                    if !listed.contains(&address.as_str()) {
                        return Ok(None);
                    }
                    let signature = signatures[0]
                        .as_str()
                        .and_then(decode_signature)
                        .ok_or_else(bad)?;
                    let carries = listed == keys
                        && payer.is_some_and(|payer| {
                            crate::payment::verify(&payer, message, &signature).is_ok()
                        });
                    Ok(Some((carries, signature)))
                };
                let rows = accounts
                    .as_ref()
                    .and_then(|block| block["transactions"].as_array());
                let mut covered = rows.is_some();
                for row in rows.into_iter().flatten() {
                    match read_row(row) {
                        Ok(Some((exact, signature))) => candidates.push((height, exact, signature)),
                        Ok(None) => {}
                        Err(_) => covered = false,
                    }
                }
                if !covered {
                    oldest_unreadable = Some(height);
                }
                let (Some(parent), Some(parent_hash), Some(parent_height)) = (
                    block["parentSlot"].as_u64().filter(|&parent| parent < slot),
                    block["previousBlockhash"].as_str(),
                    height.checked_sub(1),
                ) else {
                    return Ok(None);
                };
                (slot, height) = (parent, parent_height);
                expected_hash = Some(parent_hash.to_owned());
            }
            Ok(None)
        })()
        .ok()
        .flatten();
        let end = issuing_height.map(|height| height.saturating_add(BLOCKHASH_LIFE_BLOCKS));
        history.complete = end.is_some_and(|end| {
            scan_height >= end
                && history.height > end
                && oldest_unreadable.is_none_or(|height| height > end)
        });
        candidates.retain(|(height, _, _)| end.is_none_or(|end| *height <= end));
        let exact: HashSet<_> = candidates
            .iter()
            .filter(|(_, exact, _)| *exact)
            .map(|(_, _, signature)| *signature)
            .collect();
        history
            .signatures
            .extend(candidates.into_iter().map(|(_, _, signature)| signature));
        carriers_first(&mut history.signatures, &exact);
        (history, issuing_height.is_some(), exact)
    }

    /// Find the signed hash in finalized headers, retaining just the slots needed to cover
    /// its lifetime. The ancestry must be continuous even if the archive serves skipped slots.
    fn archived_authorization_start(
        &self,
        hash: Hash,
        bank: &History,
    ) -> Result<Option<(u64, u64)>> {
        let bad = || malformed("getBlock");
        let hash = hash.to_string();
        let (mut slot, mut height) = (bank.slot, bank.height);
        let mut expected_hash = None;
        let mut window = VecDeque::new();
        loop {
            let block = self.call(
                "getBlock",
                json!([slot, {"commitment":"finalized","transactionDetails":"none",
                    "rewards":false,"maxSupportedTransactionVersion":1}]),
            )?;
            let blockhash = block["blockhash"].as_str().ok_or_else(bad)?;
            if block["blockHeight"].as_u64() != Some(height)
                || expected_hash
                    .as_deref()
                    .is_some_and(|expected| expected != blockhash)
            {
                return Ok(None);
            }
            window.push_back((slot, height));
            if window.len() as u64 > BLOCKHASH_LIFE_BLOCKS + 1 {
                window.pop_front();
            }
            if blockhash == hash {
                return Ok(window.front().copied());
            }
            let (Some(parent), Some(parent_hash), Some(parent_height)) = (
                block["parentSlot"].as_u64().filter(|&parent| parent < slot),
                block["previousBlockhash"].as_str(),
                height.checked_sub(1),
            ) else {
                return Ok(None);
            };
            (slot, height) = (parent, parent_height);
            expected_hash = Some(parent_hash.to_owned());
        }
    }

    /// A finalized bank that can date a history read.
    fn history_bank(&self, min_slot: u64) -> Result<History> {
        let bank = self.call(
            "getEpochInfo",
            json!([{"commitment":"finalized","minContextSlot":min_slot}]),
        )?;
        let (Some(slot), Some(height)) =
            (bank["absoluteSlot"].as_u64(), bank["blockHeight"].as_u64())
        else {
            return Err(malformed("getEpochInfo"));
        };
        if slot < min_slot {
            return Err(Error::uncertain(
                "The Solana RPC answered from a bank before the one that the read needs; read again",
            ));
        }
        Ok(History {
            slot,
            height,
            ..History::default()
        })
    }
}

/// One account of an RPC answer; `None` for a null value.
fn account_of(value: &Value, method: &str, include_program_data: bool) -> Result<Option<Account>> {
    let bad = || malformed(method);
    if value.is_null() {
        return Ok(None);
    }
    let owner = value["owner"]
        .as_str()
        .and_then(|owner| owner.parse().ok())
        .ok_or_else(bad)?;
    let max_bytes = if include_program_data && owner == UPGRADEABLE_LOADER {
        MAX_PROGRAM_BYTES
    } else {
        MAX_ACCOUNT_BYTES
    };
    let data = value["data"].as_array().ok_or_else(bad)?;
    let encoded = data
        .first()
        .and_then(Value::as_str)
        .filter(|text| text.len() <= max_bytes.div_ceil(3) * 4)
        .ok_or_else(bad)?;
    if data.get(1).and_then(Value::as_str) != Some("base64") {
        return Err(bad());
    }
    let bytes = STANDARD.decode(encoded).map_err(|_| bad())?;
    if bytes.len() > max_bytes {
        return Err(bad());
    }
    Ok(Some(Account {
        lamports: value["lamports"].as_u64().ok_or_else(bad)?,
        owner,
        data: bytes,
    }))
}

impl Rpc {
    /// The account at `address` in the finalized bank of one `getAccountInfo` reply, with the
    /// whole reply, whose context names the slot of that bank.
    fn account_reply(&self, address: &Address) -> Result<(Value, Option<Account>)> {
        let bad = || malformed("getAccountInfo");
        let reply = self.call(
            "getAccountInfo",
            json!([address.to_string(), {"encoding":"base64","commitment":"finalized"}]),
        )?;
        let account = account_of(reply.get("value").ok_or_else(bad)?, "getAccountInfo", false)?;
        Ok((reply, account))
    }

    /// `isBlockhashValid` with `options`, and the slot of the bank that answered.
    fn blockhash_at(&self, blockhash: &Hash, options: Value) -> Result<BlockhashRead> {
        let bad = || malformed("isBlockhashValid");
        let reply = self.call("isBlockhashValid", json!([blockhash.to_string(), options]))?;
        Ok(BlockhashRead {
            slot: reply["context"]["slot"].as_u64().ok_or_else(bad)?,
            valid: reply["value"].as_bool().ok_or_else(bad)?,
        })
    }
}

impl Ledger for Rpc {
    /// The genesis hash of the endpoint's network. A call without a reply, and a reply that is
    /// no hash, prove nothing of the network: each is an uncertain error.
    fn network_genesis(&self) -> Result<String> {
        self.call("getGenesisHash", json!([]))
            .map_err(uncertain)?
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| uncertain(malformed("getGenesisHash")))
    }

    fn account(&self, address: &Address) -> Result<Option<Account>> {
        self.account_reply(address).map(|(_, account)| account)
    }

    fn newest_accounts(&self, addresses: &[Address]) -> Result<Vec<Option<Account>>> {
        self.accounts_in(addresses, "confirmed")
            .map(|(_, accounts)| accounts)
    }

    fn deposit(&self, len: u64) -> Result<u64> {
        self.call(
            "getMinimumBalanceForRentExemption",
            json!([len, {"commitment":"finalized"}]),
        )?
        .as_u64()
        .ok_or_else(|| malformed("getMinimumBalanceForRentExemption"))
    }

    fn recent(&self) -> Result<Recent> {
        let bad = || malformed("getLatestBlockhash");
        let reply = self.call("getLatestBlockhash", json!([{"commitment":"confirmed"}]))?;
        let value = &reply["value"];
        let bytes: [u8; 32] = value["blockhash"]
            .as_str()
            .filter(|text| text.len() <= 44)
            .and_then(|text| bs58::decode(text).into_vec().ok())
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(bad)?;
        Ok(Recent {
            blockhash: Hash::new_from_array(bytes),
            last_valid_height: value["lastValidBlockHeight"].as_u64().ok_or_else(bad)?,
        })
    }

    fn tip(&self) -> Result<u64> {
        self.call("getEpochInfo", json!([{"commitment":"processed"}]))?["blockHeight"]
            .as_u64()
            .ok_or_else(|| malformed("getEpochInfo"))
    }

    fn slot_millis(&self) -> u64 {
        self.call(lifetime::SAMPLES_METHOD, json!([lifetime::SAMPLES]))
            .ok()
            .and_then(|samples| lifetime::slot_millis_of(&samples))
            .unwrap_or(lifetime::FALLBACK_SLOT_MILLIS)
    }

    /// The node checks the transaction against its confirmed bank, the bank that gave its
    /// blockhash: a finalized bank does not know a confirmed blockhash yet. The network can drop a
    /// transaction, so the call names no `maxRetries`: the node then sends the identical bytes
    /// again until they are finalized or their blockhash expires. The same signed bytes run at
    /// most once. The rail can also send them again while they are valid. The node
    /// acknowledges the transaction by its first signature; any other answer is no
    /// acknowledgment.
    fn submit(&self, wire: &[u8]) -> Result<()> {
        let answer = self.call(
            "sendTransaction",
            json!([STANDARD.encode(wire), {"encoding":"base64","skipPreflight":false,
                "preflightCommitment":"confirmed"}]),
        )?;
        // The wire starts with the count of signatures (one byte below 128), then the first one.
        let signature = wire
            .first()
            .filter(|count| (1..128).contains(*count))
            .and_then(|_| wire.get(1..65))
            .map(|signature| bs58::encode(signature).into_string());
        if signature.is_some() && answer.as_str() == signature.as_deref() {
            Ok(())
        } else {
            Err(Error::config(
                "The Solana RPC did not acknowledge the transaction by its signature",
            ))
        }
    }

    fn observe(&self, signature: &[u8; 64]) -> Result<Observation> {
        let bank = self.call("getEpochInfo", json!([{"commitment":"finalized"}]))?;
        let bad = || malformed("getEpochInfo");
        let finalized_height = bank["blockHeight"].as_u64().ok_or_else(bad)?;
        let slot = bank["absoluteSlot"].as_u64().ok_or_else(bad)?;
        let bad = || malformed("getSignatureStatuses");
        let reply = self.call(
            "getSignatureStatuses",
            json!([[bs58::encode(signature).into_string()], {"searchTransactionHistory":true}]),
        )?;
        if reply["context"]["slot"].as_u64().ok_or_else(bad)? < slot {
            return Err(Error::config(
                "The Solana RPC answered a signature status from a node behind its finalized bank; ask again",
            ));
        }
        let row = reply["value"]
            .as_array()
            .filter(|rows| rows.len() == 1)
            .map(|rows| &rows[0])
            .ok_or_else(bad)?;
        let status = if row.is_null() {
            Status::Unknown
        } else if row["confirmationStatus"] == "finalized" {
            Status::Finalized {
                failed: !row.get("err").ok_or_else(bad)?.is_null(),
            }
        } else if row["confirmationStatus"].is_string() {
            Status::Pending
        } else {
            return Err(bad());
        };
        Ok(Observation {
            status,
            finalized_height,
        })
    }

    /// One page of the account's finalized history, newest first, from a node that has
    /// finalized a bank past `last_valid_height`. The proof is a listed transaction in a block
    /// no later than the block of the blockhash, reached with no row of `signature` before it:
    /// the history then covers every block in which the transaction could run. One page only: a
    /// second page may come from another node, which may order one slot's rows otherwise, and a
    /// row could then be missed at the cursor. The block height of a row is read from its
    /// block, since a row names only its slot. A history that ends before such a row, a longer
    /// one, a node that keeps none, and a block without a height prove nothing.
    fn never_ran(
        &self,
        signature: &[u8; 64],
        account: &Address,
        last_valid_height: u64,
    ) -> Result<bool> {
        let bad = || malformed("getSignaturesForAddress");
        let bank = self.call("getEpochInfo", json!([{"commitment":"finalized"}]))?;
        let height = bank["blockHeight"]
            .as_u64()
            .ok_or_else(|| malformed("getEpochInfo"))?;
        let slot = bank["absoluteSlot"]
            .as_u64()
            .ok_or_else(|| malformed("getEpochInfo"))?;
        if height <= last_valid_height || slot < height {
            return Ok(false);
        }
        let floor = last_valid_height.saturating_sub(BLOCKHASH_LIFE_BLOCKS);
        // A block's height is at most its slot, and no more below it than the finalized bank's
        // is: a row above this slot is in a block after the floor, and its block is not read.
        let candidates_from = floor.saturating_add(slot - height);
        let wanted = bs58::encode(signature).into_string();
        let reply = self.call(
            "getSignaturesForAddress",
            json!([account.to_string(),
                {"limit":HISTORY_PAGE,"commitment":"finalized","minContextSlot":slot}]),
        )?;
        let rows = reply.as_array().ok_or_else(bad)?;
        let mut listed = Vec::with_capacity(rows.len());
        for row in rows {
            let text = row["signature"].as_str().ok_or_else(bad)?;
            // The ledger holds a transaction of the signature: it ran.
            if text == wanted {
                return Ok(false);
            }
            listed.push(row["slot"].as_u64().ok_or_else(bad)?);
        }
        // The signature is in no row of the page. The page proves the absence when one of its
        // rows is in a block at or below the floor. The oldest row decides: when its block is
        // above the floor, so is every other row's. A block whose height the node does not
        // state decides nothing, and the next older slot is read, each slot once.
        let mut read: Vec<u64> = Vec::new();
        for at in listed.into_iter().rev() {
            if at > candidates_from || read.contains(&at) {
                continue;
            }
            if read.len() == FLOOR_BLOCKS {
                return Ok(false);
            }
            read.push(at);
            let block = self.call(
                "getBlock",
                json!([at, {"commitment":"finalized","transactionDetails":"none",
                    "rewards":false,"maxSupportedTransactionVersion":0}]),
            )?;
            if let Some(height) = block["blockHeight"].as_u64() {
                return Ok(height <= floor);
            }
        }
        Ok(false)
    }
}

/// The token balances of a finalized transaction: every account that `before` or `after` lists,
/// with zero where one of them does not list it (an account that the transaction opened or
/// closed).
fn balances(before: &Value, after: &Value) -> Result<Vec<TokenBalance>> {
    let bad = || malformed("getTransaction");
    let rows = |list: &Value| -> Result<Vec<(usize, Address, u64)>> {
        list.as_array()
            .ok_or_else(bad)?
            .iter()
            .map(|row| {
                Ok((
                    row["accountIndex"]
                        .as_u64()
                        .and_then(|index| usize::try_from(index).ok())
                        .ok_or_else(bad)?,
                    row["mint"]
                        .as_str()
                        .and_then(|mint| mint.parse().ok())
                        .ok_or_else(bad)?,
                    row["uiTokenAmount"]["amount"]
                        .as_str()
                        .and_then(|amount| amount.parse().ok())
                        .ok_or_else(bad)?,
                ))
            })
            .collect()
    };
    let (before, after) = (rows(before)?, rows(after)?);
    let mut out: Vec<TokenBalance> = after
        .iter()
        .map(|&(index, mint, amount)| TokenBalance {
            index,
            mint,
            before: before
                .iter()
                .find(|row| row.0 == index && row.1 == mint)
                .map_or(0, |row| row.2),
            after: amount,
        })
        .collect();
    for &(index, mint, amount) in &before {
        if !out.iter().any(|b| b.index == index && b.mint == mint) {
            out.push(TokenBalance {
                index,
                mint,
                before: amount,
                after: 0,
            });
        }
    }
    Ok(out)
}

impl Receipts for Rpc {
    fn transaction(&self, signature: &[u8; 64]) -> Result<Option<Finalized>> {
        let bad = || malformed("getTransaction");
        let reply = self.call(
            "getTransaction",
            json!([bs58::encode(signature).into_string(), {"encoding":"base64",
                "commitment":"finalized","maxSupportedTransactionVersion":1}]),
        )?;
        if reply.is_null() {
            return Ok(None);
        }
        let meta = reply["meta"].as_object().ok_or_else(bad)?;
        let max_wire = if reply["version"] == 1 {
            MAX_V1_TRANSACTION_BYTES
        } else {
            crate::native::MAX_TRANSACTION_BYTES
        };
        let wire = reply["transaction"][0]
            .as_str()
            .filter(|text| {
                text.len() <= max_wire.div_ceil(3) * 4 && reply["transaction"][1] == "base64"
            })
            .and_then(|text| STANDARD.decode(text).ok())
            .filter(|bytes| {
                bytes.len() <= max_wire && (bytes.first() == Some(&0x81)) == (reply["version"] == 1)
            })
            .ok_or_else(bad)?;
        Ok(Some(Finalized {
            wire,
            failed: !meta.get("err").ok_or_else(bad)?.is_null(),
            fee: meta.get("fee").and_then(Value::as_u64).ok_or_else(bad)?,
            slot: reply["slot"].as_u64().ok_or_else(bad)?,
            block_time: reply["blockTime"].as_u64(),
            balances: balances(
                meta.get("preTokenBalances").ok_or_else(bad)?,
                meta.get("postTokenBalances").ok_or_else(bad)?,
            )?,
        }))
    }
}

impl Chain for Rpc {
    /// The program account names its data account; the data account holds the upgrade
    /// authority and the code. Both are read from the finalized bank.
    fn program(&self, address: &Address) -> Result<Option<Program>> {
        let Some(program) = self.account(address)? else {
            return Ok(None);
        };
        let Some(data_account) = (program.owner == UPGRADEABLE_LOADER)
            .then(|| loader::program_data_of(&program.data))
            .flatten()
        else {
            return Ok(None);
        };
        Ok(self
            .loader_held(&data_account)?
            .and_then(|held| loader::program_code(&held.data))
            .map(|(immutable, digest)| Program { immutable, digest }))
    }

    fn supports_check_cleanup(&self, probe: &crate::native::Prepared) -> Result<bool> {
        let method = "simulateTransaction";
        let cleanup = probe
            .message()
            .instructions
            .len()
            .checked_sub(1)
            .ok_or_else(|| Error::config("The Custom cleanup probe is empty"))?;
        let wire = STANDARD.encode(probe.wire(&[])?);
        // The probe names a confirmed blockhash, which a finalized bank does not know yet.
        let reply = self.call(
            method,
            json!([wire, {"encoding": "base64", "commitment": "confirmed", "sigVerify": false}]),
        )?;
        let error = reply["value"].get("err").ok_or_else(|| malformed(method))?;
        if error.is_null() {
            return Ok(true);
        }
        if *error == json!({"InstructionError": [cleanup, "NotEnoughAccountKeys"]}) {
            return Ok(false);
        }
        Err(
            Error::uncertain("Custom check cleanup could not be verified")
                .with_details(error.clone()),
        )
    }

    fn loader_account(&self, address: &Address) -> Result<Option<loader::Held>> {
        self.loader_held(address)
    }

    /// The finalized bank's block height, and the time of its slot's block where the node
    /// states one. A node that cannot say the time still gives the height.
    fn block_height(&self, slot: u64) -> Result<u64> {
        let block = self
            .call(
                "getBlock",
                json!([slot, {"commitment":"finalized","transactionDetails":"none",
                    "rewards":false,"maxSupportedTransactionVersion":1}]),
            )
            .map_err(uncertain)?;
        block["blockHeight"].as_u64().ok_or_else(|| {
            Error::uncertain(
                "The Solana RPC answered getBlock without the height of the block of a transaction; read again",
            )
        })
    }

    fn bank(&self) -> Result<Bank> {
        let bad = || malformed("getEpochInfo");
        let bank = self.call("getEpochInfo", json!([{"commitment":"finalized"}]))?;
        let height = bank["blockHeight"].as_u64().ok_or_else(bad)?;
        let slot = bank["absoluteSlot"].as_u64().ok_or_else(bad)?;
        let time = self
            .call("getBlockTime", json!([slot]))
            .ok()
            .and_then(|time| time.as_u64());
        Ok(Bank { height, time })
    }

    /// The account in the finalized bank of one `getAccountInfo` reply, with the block height of
    /// that bank: the reply's context names its slot, and `getBlock` gives the height of the
    /// block of that slot, which is the same on every node. So the height is the height of the
    /// reply itself. A reply without its slot, a slot whose block the node does not give, and a
    /// call without a reply date nothing: each is an uncertain error.
    fn account_at(&self, address: &Address) -> Result<(u64, Option<Account>)> {
        let undated = |method: &str| {
            Error::uncertain(format!(
                "The Solana RPC answered {method} in a form that dates no account read; read again"
            ))
        };
        let (reply, account) = self.account_reply(address).map_err(uncertain)?;
        let slot = reply["context"]["slot"]
            .as_u64()
            .ok_or_else(|| undated("getAccountInfo"))?;
        Ok((self.account_read_height(slot)?, account))
    }

    fn accounts_at(&self, addresses: &[Address]) -> Result<(u64, Vec<Option<Account>>)> {
        let (slot, accounts) = self.accounts_of_one_bank(addresses).map_err(uncertain)?;
        Ok((self.account_read_height(slot)?, accounts))
    }

    /// Pages of `getSignaturesForAddress`, newest first, from a node that has finalized the slot
    /// of the bank read just before, which is at `min_slot` or past it. That bank is the one
    /// that the history states. The scan ends at the first row older than `start`, or at a
    /// short page. This finds candidate transactions. A failed continuation or a page limit
    /// leaves the history incomplete and preserves the signatures already read. A row without
    /// a slot or a valid signature is passed over: the other rows of its page still count, and
    /// the history is not complete.
    ///
    /// A page after the first may come from another node, which may order the rows of one slot
    /// otherwise: a cursor in that slot could pass over a row that the first node listed after
    /// it. So the next page starts after the last row with a slot newer than the page's oldest
    /// slot. Every node lists all rows in older slots after that cursor. The page already
    /// includes all rows in the cursor's own slot. A row read twice is listed once. A
    /// full page of one slot leaves no such row, and the read ends there, not complete; so does
    /// a page whose rows are not newest first.
    fn history(&self, address: &Address, start: HistoryStart, min_slot: u64) -> Result<History> {
        self.history_pages(address, start, min_slot, &mut |_| false)
    }

    /// [`Self::history`], passing each page's new signatures to `page_read` before the next page is
    /// read: a caller that finds what it searches for there stops the read.
    fn history_pages(
        &self,
        address: &Address,
        start: HistoryStart,
        min_slot: u64,
        page_read: &mut dyn FnMut(&[[u8; 64]]) -> bool,
    ) -> Result<History> {
        let bad = || malformed("getSignaturesForAddress");
        let mut history = self.history_bank(min_slot)?;
        let slot = history.slot;
        let since = match start {
            HistoryStart::Time(since) => since,
            HistoryStart::Blockhash(hash) => {
                return Ok(self
                    .authorization_block_scan(address, &[], hash, (slot, history.height), history)
                    .0);
            }
        };
        let mut found: Vec<[u8; 64]> = Vec::new();
        let mut listed = HashSet::new();
        let mut before: Option<(String, u64)> = None;
        let mut passed = 0;
        // A row without a slot or a signature names no transaction that a lookup could read:
        // the read passes over it and the other rows of its page, and it is not complete.
        let mut skipped = false;
        let scanned = (|| -> Result<bool> {
            loop {
                let mut config =
                    json!({"limit":HISTORY_PAGE,"commitment":"finalized","minContextSlot":slot});
                if let Some((cursor, _)) = &before {
                    config["before"] = json!(cursor);
                }
                let reply = self.call(
                    "getSignaturesForAddress",
                    json!([address.to_string(), config]),
                )?;
                let rows = reply
                    .as_array()
                    .filter(|rows| rows.len() <= HISTORY_PAGE)
                    .ok_or_else(bad)?;
                // The rows of the page with their slots: newest first, and none newer than the
                // cursor's slot.
                let mut page: Vec<(String, u64)> = Vec::with_capacity(rows.len());
                let mut newest = before.as_ref().map_or(u64::MAX, |(_, at)| *at);
                let mut reached = rows.len() < HISTORY_PAGE;
                for row in rows {
                    let Some(at) = row["slot"].as_u64() else {
                        skipped = true;
                        continue;
                    };
                    if at > newest {
                        return Err(bad());
                    }
                    newest = at;
                    if row["blockTime"].as_u64().is_some_and(|time| time < since) {
                        reached = true;
                        break;
                    }
                    let Some((text, signature)) = row["signature"]
                        .as_str()
                        .and_then(|text| Some((text, decode_signature(text)?)))
                    else {
                        skipped = true;
                        continue;
                    };
                    if listed.insert(signature) {
                        found.push(signature);
                    }
                    page.push((text.into(), at));
                }
                // The caller reads this page before the next one is requested.
                if page_read(&found[passed..]) {
                    return Ok(false);
                }
                passed = found.len();
                if reached {
                    return Ok(true);
                }
                let oldest = page.last().map_or(0, |(_, at)| *at);
                let Some(cursor) = page.iter().rev().find(|(_, at)| *at > oldest).cloned() else {
                    return Ok(false);
                };
                if before.as_ref().is_some_and(|(_, at)| cursor.1 >= *at) {
                    return Ok(false);
                }
                before = Some(cursor);
            }
        })();
        history.complete = match scanned {
            Err(error) if before.is_none() => return Err(error),
            Ok(true) => !skipped,
            _ => false,
        };
        history.signatures = found;
        Ok(history)
    }

    fn authorization_history(
        &self,
        address: &Address,
        message: &[u8],
        hash: Hash,
        last_valid_hint: u64,
        min_slot: u64,
    ) -> Result<History> {
        let bank = self.history_bank(min_slot)?;
        let tip = (bank.slot, bank.height);
        let end_hint = last_valid_hint;
        // The blockhash comes from a confirmed block, which this bank may not have finalized
        // yet. The bank then holds no part of the validity window, and the scans below would
        // walk back for a block that is ahead. The empty history is incomplete: it proves nothing.
        if (1..=HISTORY_BLOCKS).contains(
            &end_hint
                .saturating_sub(BLOCKHASH_LIFE_BLOCKS)
                .saturating_sub(bank.height),
        ) {
            return Ok(History {
                slot: bank.slot,
                height: bank.height,
                ..History::default()
            });
        }
        let mut partial = Vec::new();
        let mut exact = HashSet::new();
        // A usable height hint locates the end of an archived window in a few requests.
        if bank.height.saturating_sub(end_hint) >= HISTORY_BLOCKS - BLOCKHASH_LIFE_BLOCKS - 1
            && let Ok(Some(slot)) = self.finalized_slot_at_height(end_hint, &bank)
        {
            let (archived, _, carriers) = self.authorization_block_scan(
                address,
                message,
                hash,
                (slot, end_hint),
                bank.clone(),
            );
            if archived.complete {
                return Ok(archived);
            }
            partial = archived.signatures;
            exact.extend(carriers);
        }
        let (mut recent, found_hash, carriers) =
            self.authorization_block_scan(address, message, hash, tip, bank.clone());
        if recent.complete {
            return Ok(recent);
        }
        exact.extend(carriers);
        // When neither scan reached the issuing block with full coverage, use archived headers
        // to locate the actual window. Only its linked transaction blocks can prove absence.
        if !found_hash && let Ok(Some(start)) = self.archived_authorization_start(hash, &bank) {
            let (archived, _, carriers) =
                self.authorization_block_scan(address, message, hash, start, bank);
            if archived.complete {
                return Ok(archived);
            }
            partial.extend(archived.signatures);
            exact.extend(carriers);
        }
        let mut seen: HashSet<_> = recent.signatures.iter().copied().collect();
        recent
            .signatures
            .extend(partial.into_iter().filter(|id| seen.insert(*id)));
        carriers_first(&mut recent.signatures, &exact);
        Ok(recent)
    }

    /// `isBlockhashValid` at the finalized bank of a node at `min_slot` or past it, and the
    /// slot of that bank, which the reply's context names.
    fn blockhash_valid(&self, blockhash: &Hash, min_slot: u64) -> Result<BlockhashRead> {
        let read = self.blockhash_at(
            blockhash,
            json!({"commitment":"finalized","minContextSlot":min_slot}),
        )?;
        if read.slot < min_slot {
            return Err(Error::uncertain(
                "The Solana RPC answered from a bank before the one that the read needs; read again",
            ));
        }
        Ok(read)
    }

    fn blockhash_confirmed(&self, blockhash: &Hash) -> Result<BlockhashRead> {
        self.blockhash_at(blockhash, json!({"commitment":"confirmed"}))
    }

    fn block_time(&self, slot: u64) -> Option<u64> {
        Rpc::block_time(self, slot).ok().flatten()
    }
}

/// Move the signatures in `exact` to the front of `signatures`, each part in its order.
fn carriers_first(signatures: &mut [[u8; 64]], exact: &HashSet<[u8; 64]>) {
    signatures.sort_by_key(|signature| !exact.contains(signature));
}

/// The RPC limit on the rows of one page of an address's history.
const HISTORY_PAGE: usize = 1_000;
/// How far to read transaction blocks directly before locating an archived window by headers.
const HISTORY_BLOCKS: u64 = 512;
fn decode_signature(text: &str) -> Option<[u8; 64]> {
    if text.len() > 88 {
        return None;
    }
    bs58::decode(text).into_vec().ok()?.try_into().ok()
}

/// The most blocks that one proof of absence reads to find a row's block height.
const FLOOR_BLOCKS: usize = 8;

/// The retained transaction as its journal record.
fn record(retained: &Retained) -> Value {
    json!({
        "version": 1,
        "request": bs58::encode(retained.request).into_string(),
        "wire": STANDARD.encode(&retained.wire),
        "signature": bs58::encode(retained.signature).into_string(),
        "lastValidBlockHeight": retained.last_valid_height,
    })
}

/// A journal record as the retained transaction. A record that the rail did not write, or whose
/// signature is not the first signature of its bytes, is refused: nothing is sent from it.
fn retained(record: &Value) -> Result<Retained> {
    let bad =
        || Error::config("The owner journal holds a record that the Solana rail did not write");
    let object = record
        .as_object()
        .filter(|o| o.len() == 5)
        .ok_or_else(bad)?;
    if object.get("version") != Some(&json!(1)) {
        return Err(bad());
    }
    let text = |key: &str, max: usize| {
        object
            .get(key)
            .and_then(Value::as_str)
            .filter(|text| text.len() <= max)
            .ok_or_else(bad)
    };
    let request: [u8; 32] = bs58::decode(text("request", 44)?)
        .into_vec()
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(bad)?;
    let signature: [u8; 64] = bs58::decode(text("signature", 88)?)
        .into_vec()
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(bad)?;
    let wire = STANDARD.decode(text("wire", 1_644)?).map_err(|_| bad())?;
    if wire.len() < 65 || wire[1..65] != signature {
        return Err(bad());
    }
    Ok(Retained {
        request,
        wire,
        signature,
        last_valid_height: object
            .get("lastValidBlockHeight")
            .and_then(Value::as_u64)
            .ok_or_else(bad)?,
    })
}

/// The caller's store as the owner's journal: one record for each request id.
impl Journal for Store {
    fn load(&self, request_id: &str) -> Result<Option<Retained>> {
        Store::load::<Value>(self, request_id)?
            .as_ref()
            .map(retained)
            .transpose()
    }
    fn save(&self, request_id: &str, value: &Retained) -> Result<()> {
        Store::save(self, request_id, &record(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};
    use std::sync::Mutex;

    /// A transport that answers each method from a table and records what it was asked.
    struct Node {
        replies: Vec<(&'static str, Value)>,
        asked: Mutex<Vec<(String, Value)>>,
    }
    impl Transport for Node {
        fn call(&self, method: &str, params: Value) -> Result<Value> {
            self.asked.lock().unwrap().push((method.into(), params));
            self.replies
                .iter()
                .find(|(name, _)| *name == method)
                .map(|(_, reply)| reply.clone())
                .ok_or_else(|| Error::config("refused"))
        }
    }
    fn rpc(replies: Vec<(&'static str, Value)>) -> (Rpc, Arc<Node>) {
        let node = Arc::new(Node {
            replies,
            asked: Mutex::default(),
        });
        (Rpc(node.clone()), node)
    }

    #[test]
    fn custom_cleanup_probe_requires_the_legacy_error_from_the_cleanup_instruction() {
        let payer = Address::new_from_array([5; 32]);
        let instruction = solana_instruction::Instruction::new_with_bytes(
            Address::new_from_array([6; 32]),
            &[4],
            vec![],
        );
        let probe = crate::native::Prepared::new(
            &[instruction.clone(), instruction],
            &payer,
            Hash::default(),
        )
        .unwrap();
        for (error, supported) in [
            (Value::Null, Some(true)),
            (
                json!({"InstructionError": [1, "NotEnoughAccountKeys"]}),
                Some(false),
            ),
            (
                json!({"InstructionError": [0, "NotEnoughAccountKeys"]}),
                None,
            ),
            (json!({"InstructionError": [1, "InvalidAccountData"]}), None),
            (json!("BlockhashNotFound"), None),
        ] {
            let (ledger, node) = rpc(vec![(
                "simulateTransaction",
                json!({"value": {"err": error}}),
            )]);
            assert_eq!(ledger.supports_check_cleanup(&probe).ok(), supported);
            let asked = node.asked.lock().unwrap();
            assert_eq!(asked[0].1[1]["sigVerify"], false);
            let wire = STANDARD.decode(asked[0].1[0].as_str().unwrap()).unwrap();
            assert_eq!(&wire[1..65], &[0; 64]);
            assert_eq!(&wire[65..], probe.message_bytes());
        }
    }
    fn observed(height: u64, slot: u64, context: u64, row: Value) -> Result<Observation> {
        rpc(vec![
            (
                "getEpochInfo",
                json!({"blockHeight":height,"absoluteSlot":slot}),
            ),
            (
                "getSignatureStatuses",
                json!({"context":{"slot":context},"value":[row]}),
            ),
        ])
        .0
        .observe(&[7; 64])
    }

    /// The ledger of a transaction is the height of the finalized block of its slot, which
    /// `getBlock` gives: a skipped slot makes the two differ. A reply without the height is an
    /// uncertain error, and so is a node that refuses the call.
    #[test]
    fn the_height_of_a_transaction_is_the_height_of_its_finalized_block() {
        let (ledger, node) = rpc(vec![(
            "getBlock",
            json!({"blockHeight": 3_870_112, "blockTime": 1_800_000_000, "parentSlot": 4_050_210}),
        )]);
        assert_eq!(ledger.block_height(4_050_211).unwrap(), 3_870_112);
        let asked = node.asked.lock().unwrap();
        assert_eq!(asked[0].1[0], 4_050_211);
        assert_eq!(asked[0].1[1]["commitment"], "finalized");
        assert_eq!(asked[0].1[1]["transactionDetails"], "none");
        drop(asked);
        let unknown = Error::uncertain("").code;
        let (silent, _) = rpc(vec![("getBlock", json!({"blockTime": 1}))]);
        assert_eq!(silent.block_height(4_050_211).unwrap_err().code, unknown);
        let (refusing, _) = rpc(vec![]);
        assert_eq!(refusing.block_height(4_050_211).unwrap_err().code, unknown);
    }

    /// The dated account read: the account of one reply, and the block height of that reply's
    /// own slot. A reply without its slot, a slot without its block and a call without a reply
    /// date nothing: uncertain errors.
    #[test]
    fn a_dated_account_read_takes_the_height_of_its_own_slot() {
        let address = Address::new_from_array([4; 32]);
        let dated = |account: Value, block: Option<Value>| {
            let mut replies = vec![("getAccountInfo", account)];
            replies.extend(block.map(|block| ("getBlock", block)));
            let (ledger, node) = rpc(replies);
            (ledger.account_at(&address), node)
        };
        let (read, node) = dated(
            json!({"context":{"slot":21},"value":null}),
            Some(json!({"blockHeight":301,"blockhash":"x"})),
        );
        let (height, account) = read.unwrap();
        assert_eq!((height, account.is_none()), (301, true));
        // The height is asked for the reply's own slot.
        let asked = node.asked.lock().unwrap();
        assert_eq!(asked[1].0, "getBlock");
        assert_eq!(asked[1].1[0], json!(21));
        drop(asked);
        let unknown = Error::uncertain("").code;
        for (account, block) in [
            // No slot in the account reply.
            (json!({"value":null}), Some(json!({"blockHeight":301}))),
            (
                json!({"context":{},"value":null}),
                Some(json!({"blockHeight":301})),
            ),
            // The node gives no block for the slot, or a block without its height.
            (
                json!({"context":{"slot":21},"value":null}),
                Some(Value::Null),
            ),
            (json!({"context":{"slot":21},"value":null}), Some(json!({}))),
            // The call for the block gets no reply.
            (json!({"context":{"slot":21},"value":null}), None),
            // The account reply itself is unreadable.
            (
                json!({"context":{"slot":21}}),
                Some(json!({"blockHeight":301})),
            ),
        ] {
            let refused = dated(account.clone(), block.clone()).0.unwrap_err();
            assert_eq!(refused.code, unknown, "{account} {block:?}");
        }
    }

    #[test]
    fn an_account_is_read_from_the_finalized_bank() {
        let address = Address::new_from_array([4; 32]);
        let owner = Address::new_from_array([5; 32]);
        let (ledger, node) = rpc(vec![(
            "getAccountInfo",
            json!({"context":{"slot":9},"value":{"lamports":2_039_280,"owner":owner.to_string(),
                "data":[STANDARD.encode([1u8;165]),"base64"],"executable":false}}),
        )]);
        let account = ledger.account(&address).unwrap().unwrap();
        assert_eq!(
            (account.lamports, account.owner, account.data),
            (2_039_280, owner, vec![1u8; 165])
        );
        assert_eq!(
            node.asked.lock().unwrap()[0],
            (
                "getAccountInfo".into(),
                json!([address.to_string(), {"encoding":"base64","commitment":"finalized"}])
            )
        );
        let absent = rpc(vec![("getAccountInfo", json!({"value":null}))]).0;
        assert_eq!(absent.account(&address).unwrap(), None);
        for bad in [
            json!({}),
            json!({"value":{"lamports":1,"owner":owner.to_string(),"data":["AA==","base58"]}}),
            json!({"value":{"lamports":1,"owner":"not an address","data":["AA==","base64"]}}),
            json!({"value":{"lamports":"1","owner":owner.to_string(),"data":["AA==","base64"]}}),
            json!({"value":{"lamports":1,"owner":owner.to_string(),
                "data":[STANDARD.encode(vec![0u8;4_096]),"base64"]}}),
        ] {
            let ledger = rpc(vec![("getAccountInfo", bad.clone())]).0;
            assert!(ledger.account(&address).is_err(), "{bad}");
        }
    }

    /// SOL that arrived is on the confirmed bank before the finalized one, and the node checks a
    /// transaction on the confirmed bank.
    #[test]
    fn the_newest_accounts_are_of_the_confirmed_bank() {
        let at = Address::new_from_array([1; 32]);
        let row = json!({"lamports": 7, "owner": crate::native::SYSTEM_PROGRAM.to_string(), "data": ["", "base64"]});
        let (rpc, node) = rpc(vec![(
            "getMultipleAccounts",
            json!({"context": {"slot": 1}, "value": [row, null]}),
        )]);
        let held = rpc.newest_accounts(&[at, at]).unwrap();
        assert_eq!(held[0].as_ref().unwrap().lamports, 7);
        assert!(held[1].is_none());
        let asked = node.asked.lock().unwrap();
        assert_eq!(asked[0].1[1]["commitment"], "confirmed");
    }

    #[test]
    fn a_blockhash_comes_with_its_last_valid_height_and_a_deposit_is_the_nodes() {
        let hash = Hash::new_from_array([3; 32]);
        let (ledger, _) = rpc(vec![
            (
                "getLatestBlockhash",
                json!({"value":{"blockhash":hash.to_string(),"lastValidBlockHeight":250}}),
            ),
            ("getMinimumBalanceForRentExemption", json!(2_039_280)),
        ]);
        assert_eq!(
            ledger.recent().unwrap(),
            Recent {
                blockhash: hash,
                last_valid_height: 250
            }
        );
        assert_eq!(ledger.deposit(165).unwrap(), 2_039_280);
        let bad = rpc(vec![(
            "getLatestBlockhash",
            json!({"value":{"blockhash":"short","lastValidBlockHeight":250}}),
        )])
        .0;
        assert!(bad.recent().is_err());
        assert!(bad.deposit(165).is_err());
    }

    /// A finalized bank does not know a confirmed blockhash yet. So the blockhash, the check of
    /// the send and the cleanup probe name one commitment, and the proofs keep the finalized bank.
    #[test]
    fn a_confirmed_blockhash_is_sent_and_simulated_on_the_confirmed_bank() {
        let hash = Hash::new_from_array([3; 32]);
        let mut wire = vec![1];
        wire.extend([7; 64]);
        wire.push(1);
        let (ledger, node) = rpc(vec![
            (
                "getLatestBlockhash",
                json!({"value":{"blockhash":hash.to_string(),"lastValidBlockHeight":250}}),
            ),
            (
                "sendTransaction",
                json!(bs58::encode([7; 64]).into_string()),
            ),
            ("simulateTransaction", json!({"value":{"err":null}})),
            (
                "isBlockhashValid",
                json!({"context":{"slot":320},"value":true}),
            ),
            (
                "getEpochInfo",
                json!({"blockHeight":131,"absoluteSlot":320}),
            ),
        ]);
        let recent = ledger.recent().unwrap();
        ledger.submit(&wire).unwrap();
        let instruction = solana_instruction::Instruction::new_with_bytes(
            Address::new_from_array([6; 32]),
            &[4],
            vec![],
        );
        let payer = Address::new_from_array([5; 32]);
        let probe = crate::native::Prepared::new(&[instruction], &payer, recent.blockhash).unwrap();
        ledger.supports_check_cleanup(&probe).unwrap();
        assert!(ledger.blockhash_confirmed(&hash).unwrap().valid);
        assert!(ledger.blockhash_valid(&hash, 0).unwrap().valid);
        assert_eq!(ledger.tip().unwrap(), 131);
        let asked = node.asked.lock().unwrap();
        let commitments: Vec<_> = asked
            .iter()
            .map(|(method, params)| {
                let options = params.as_array().unwrap().last().unwrap();
                let name = if method == "sendTransaction" {
                    "preflightCommitment"
                } else {
                    "commitment"
                };
                (method.as_str(), options[name].as_str().unwrap())
            })
            .collect();
        assert_eq!(
            commitments,
            [
                ("getLatestBlockhash", "confirmed"),
                ("sendTransaction", "confirmed"),
                ("simulateTransaction", "confirmed"),
                ("isBlockhashValid", "confirmed"),
                ("isBlockhashValid", "finalized"),
                ("getEpochInfo", "processed"),
            ]
        );
    }

    #[test]
    fn a_node_without_usable_samples_gets_the_low_slot_time() {
        let slot = |replies| rpc(replies).0.slot_millis();
        let sample = |slots: u64| json!({"numSlots":slots,"samplePeriodSecs":60});
        let samples = |rows: Value| vec![(lifetime::SAMPLES_METHOD, rows)];
        assert_eq!(slot(samples(json!([sample(250), sample(240)]))), 240);
        for bad in [json!([]), json!("busy"), json!([sample(0)])] {
            assert_eq!(slot(samples(bad)), lifetime::FALLBACK_SLOT_MILLIS);
        }
        // The node refuses the method.
        assert_eq!(slot(vec![]), lifetime::FALLBACK_SLOT_MILLIS);
    }

    /// The finalized bank is behind the block that gave the blockhash. Its history holds no part
    /// of the validity window, so it is incomplete and proves nothing. No block is read.
    #[test]
    fn a_finalized_bank_behind_the_blockhash_gives_an_incomplete_history() {
        let (ledger, node) = rpc(vec![(
            "getEpochInfo",
            json!({"blockHeight":1_000,"absoluteSlot":1_200}),
        )]);
        let read = ledger
            .authorization_history(
                &Address::new_from_array([4; 32]),
                &[1],
                Hash::new_from_array([9; 32]),
                1_182,
                0,
            )
            .unwrap();
        assert!(!read.complete && read.signatures.is_empty());
        assert_eq!((read.slot, read.height), (1_200, 1_000));
        assert_eq!(node.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_submission_hands_the_exact_bytes_to_a_node_that_repeats_them() {
        // One signature, then the message.
        let mut wire = vec![1];
        wire.extend([7; 64]);
        wire.extend([1, 2, 3]);
        let signature = bs58::encode([7; 64]).into_string();
        let (ledger, node) = rpc(vec![("sendTransaction", json!(signature))]);
        ledger.submit(&wire).unwrap();
        // A transaction of two signatures is acknowledged by its first one.
        let mut two = vec![2];
        two.extend([7; 64]);
        two.extend([9; 64]);
        two.extend([1, 2, 3]);
        rpc(vec![("sendTransaction", json!(signature))])
            .0
            .submit(&two)
            .unwrap();
        // An answer that is not the transaction's signature acknowledges nothing.
        for answer in [
            json!(null),
            json!("other"),
            json!(bs58::encode([8; 64]).into_string()),
        ] {
            assert!(
                rpc(vec![("sendTransaction", answer)])
                    .0
                    .submit(&wire)
                    .is_err()
            );
        }
        let asked = node.asked.lock().unwrap();
        assert_eq!(asked[0].1[0], STANDARD.encode(&wire));
        // One call. A limit on the node's own retries would leave a dropped packet unsent.
        assert_eq!(asked.len(), 1);
        assert!(asked[0].1[1].get("maxRetries").is_none());
        assert_eq!(asked[0].1[1]["skipPreflight"], false);
        assert!(rpc(vec![]).0.submit(&[1]).is_err());
    }

    #[test]
    fn a_status_is_believed_only_from_a_node_at_the_finalized_bank() {
        let finalized = |err: Value| json!({"slot":18,"confirmationStatus":"finalized","err":err});
        assert_eq!(
            observed(300, 20, 20, Value::Null).unwrap(),
            Observation {
                status: Status::Unknown,
                finalized_height: 300
            }
        );
        assert_eq!(
            observed(300, 20, 25, finalized(Value::Null))
                .unwrap()
                .status,
            Status::Finalized { failed: false }
        );
        assert_eq!(
            observed(
                300,
                20,
                20,
                finalized(json!({"InstructionError":[0,"Custom"]}))
            )
            .unwrap()
            .status,
            Status::Finalized { failed: true }
        );
        assert_eq!(
            observed(
                300,
                20,
                20,
                json!({"confirmationStatus":"confirmed","err":null})
            )
            .unwrap()
            .status,
            Status::Pending
        );
        // A node behind the bank of the height proves no absence.
        assert!(observed(300, 20, 19, Value::Null).is_err());
        assert!(observed(300, 20, 20, json!({"slot":18})).is_err());
        assert!(observed(300, 20, 20, json!({"confirmationStatus":"finalized"})).is_err());
    }

    #[test]
    fn a_finalized_transaction_is_read_with_its_fee_time_and_token_balances() {
        let mint = Address::new_from_array([9; 32]);
        let row = |index: u64, amount: &str| {
            json!({"accountIndex":index,"mint":mint.to_string(),
                "uiTokenAmount":{"amount":amount,"decimals":6}})
        };
        let reply = json!({"slot":42,"blockTime":1_800_000_000u64,
            "transaction":[STANDARD.encode([5u8;300]),"base64"],
            "meta":{"err":null,"fee":10_001,
                "preTokenBalances":[row(1,"10000000"),row(4,"7")],
                "postTokenBalances":[row(1,"8000000"),row(2,"2000000")]}});
        let (ledger, node) = rpc(vec![("getTransaction", reply.clone())]);
        let read = ledger.transaction(&[7; 64]).unwrap().unwrap();
        assert_eq!(
            (read.failed, read.fee, read.slot, read.block_time),
            (false, 10_001, 42, Some(1_800_000_000))
        );
        assert_eq!(read.wire, vec![5u8; 300]);
        let balance = |index, before, after| TokenBalance {
            index,
            mint,
            before,
            after,
        };
        // An account that the transaction opened starts at zero; one that it closed ends there.
        assert_eq!(
            read.balances,
            [
                balance(1, 10_000_000, 8_000_000),
                balance(2, 0, 2_000_000),
                balance(4, 7, 0)
            ]
        );
        {
            let asked = node.asked.lock().unwrap();
            assert_eq!(asked[0].1[0], bs58::encode([7u8; 64]).into_string());
            assert_eq!(asked[0].1[1]["commitment"], "finalized");
        }
        let absent = rpc(vec![("getTransaction", Value::Null)]).0;
        assert_eq!(absent.transaction(&[7; 64]).unwrap(), None);
        let change = |path: &[&str], value: Value| {
            let mut reply = reply.clone();
            let mut at = &mut reply;
            for key in path {
                at = &mut at[*key];
            }
            *at = value;
            reply
        };
        let failed = change(
            &["meta", "err"],
            json!({"InstructionError":[2,{"Custom":1}]}),
        );
        assert!(
            rpc(vec![("getTransaction", failed)])
                .0
                .transaction(&[7; 64])
                .unwrap()
                .unwrap()
                .failed
        );
        for bad in [
            change(&["meta"], json!(null)),
            change(&["meta", "fee"], json!("10001")),
            change(&["slot"], json!(null)),
            change(&["transaction"], json!(["AAAA", "base58"])),
            change(&["meta", "preTokenBalances"], json!(null)),
            change(&["meta", "postTokenBalances"], json!([{"accountIndex":1}])),
            change(
                &["meta", "postTokenBalances"],
                json!([{"accountIndex":1,"mint":mint.to_string(),"uiTokenAmount":{"amount":8}}]),
            ),
        ] {
            let ledger = rpc(vec![("getTransaction", bad.clone())]).0;
            assert!(ledger.transaction(&[7; 64]).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_bank_is_the_finalized_height_with_its_blocks_time() {
        let epoch = json!({"blockHeight":300,"absoluteSlot":320});
        let (ledger, node) = rpc(vec![
            ("getEpochInfo", epoch.clone()),
            ("getBlockTime", json!(1_800_000_000u64)),
        ]);
        assert_eq!(
            ledger.bank().unwrap(),
            Bank {
                height: 300,
                time: Some(1_800_000_000)
            }
        );
        assert_eq!(node.asked.lock().unwrap()[1].1, json!([320]));
        // A node without the block's time still gives the height.
        let (ledger, _) = rpc(vec![("getEpochInfo", epoch)]);
        assert_eq!(
            ledger.bank().unwrap(),
            Bank {
                height: 300,
                time: None
            }
        );
        assert!(
            rpc(vec![("getEpochInfo", json!({"absoluteSlot":320}))])
                .0
                .bank()
                .is_err()
        );
    }

    #[test]
    fn a_history_is_complete_back_to_its_floor_or_it_is_an_error() {
        let address = Address::new_from_array([4; 32]);
        let row = |byte: u8, time: Value| {
            json!({"signature":bs58::encode([byte; 64]).into_string(),"slot":10,"err":null,
                "blockTime":time})
        };
        let epoch = (
            "getEpochInfo",
            json!({"blockHeight":300,"absoluteSlot":320}),
        );
        let (ledger, node) = rpc(vec![
            epoch.clone(),
            (
                "getSignaturesForAddress",
                json!([
                    row(1, json!(2_000)),
                    row(2, Value::Null),
                    row(3, json!(999)),
                    row(4, json!(2_000))
                ]),
            ),
        ]);
        // The read ends at the first row older than the floor; a row without a time is kept.
        // The history states the bank that it is of.
        assert_eq!(
            ledger
                .history(&address, HistoryStart::Time(1_000), 310)
                .unwrap(),
            History {
                signatures: vec![[1u8; 64], [2u8; 64]],
                complete: true,
                slot: 320,
                height: 300,
            }
        );
        let asked = node.asked.lock().unwrap().clone();
        assert_eq!(asked[0].1[0]["minContextSlot"], 310);
        assert_eq!(asked[1].1[0], address.to_string());
        assert_eq!(asked[1].1[1]["minContextSlot"], 320);
        assert_eq!(asked[1].1[1]["commitment"], "finalized");
        // A bank before the slot that the read needs dates nothing.
        assert!(
            ledger
                .history(&address, HistoryStart::Time(1_000), 321)
                .is_err()
        );
        // A full page of one slot leaves no cursor that every node orders alike: the rows read
        // are kept, and the history is not complete.
        let full: Vec<Value> = (0..HISTORY_PAGE).map(|_| row(1, json!(2_000))).collect();
        let (ledger, node) = rpc(vec![
            epoch.clone(),
            ("getSignaturesForAddress", json!(full)),
        ]);
        let partial = ledger
            .history(&address, HistoryStart::Time(1_000), 0)
            .unwrap();
        assert!(!partial.complete);
        assert_eq!(partial.signatures, [[1u8; 64]]);
        assert_eq!(node.asked.lock().unwrap().len(), 2);
        // Full pages without an end are not the whole history either.
        let numbered = |n: usize, slot: u64| {
            let mut signature = [0u8; 64];
            signature[..8].copy_from_slice(&(n as u64).to_le_bytes());
            json!({"signature":bs58::encode(signature).into_string(),"slot":slot,"err":null,
                "blockTime":2_000})
        };
        let pages: Vec<Value> = (0..4)
            .map(|page| {
                let top = 1_000 - 10 * page as u64;
                json!(
                    (0..HISTORY_PAGE)
                        .map(|n| numbered(page * HISTORY_PAGE + n, top - (n / 500) as u64))
                        .collect::<Vec<_>>()
                )
            })
            .collect();
        let partial = Rpc(Arc::new(Pages::new(epoch.1.clone(), pages)))
            .history(&address, HistoryStart::Time(1_000), 0)
            .unwrap();
        assert!(!partial.complete);
        assert_eq!(partial.signatures.len(), HISTORY_PAGE * 4);
        // A row without a slot or a valid signature names no transaction: the read passes
        // over it, keeps the other rows, and is not complete.
        for row_without in [
            json!({"slot":10}),
            json!({"slot":10,"signature":"short"}),
            json!({"signature":bs58::encode([1u8; 64]).into_string()}),
        ] {
            let page = json!([row(3, json!(2_000)), row_without, row(4, json!(2_000))]);
            let (ledger, _) = rpc(vec![epoch.clone(), ("getSignaturesForAddress", page)]);
            let read = ledger
                .history(&address, HistoryStart::Time(1_000), 0)
                .unwrap();
            assert!(!read.complete);
            assert_eq!(read.signatures, [[3u8; 64], [4u8; 64]]);
        }
        for bad in [
            json!(null),
            // Rows that are not newest first.
            json!([row(1, json!(2_000)), {"signature":bs58::encode([2u8; 64]).into_string(),
                "slot":11,"err":null,"blockTime":2_000}]),
        ] {
            let (ledger, _) = rpc(vec![epoch.clone(), ("getSignaturesForAddress", bad)]);
            assert!(
                ledger
                    .history(&address, HistoryStart::Time(1_000), 0)
                    .is_err()
            );
        }
    }

    #[test]
    fn authorization_history_requires_the_issuing_hash_and_linked_blocks() {
        let address = Address::new_from_array([42; 32]);
        let hash_at = |height| Hash::new_from_array([height; 32]).to_string();
        struct Blocks<F>(F);
        impl<F: Fn(u64) -> Value + Send + Sync> Transport for Blocks<F> {
            fn call(&self, method: &str, params: Value) -> Result<Value> {
                match method {
                    "getEpochInfo" => Ok(json!({"absoluteSlot":352,"blockHeight":202})),
                    "getBlock" => Ok(self.0(params[0].as_u64().unwrap())),
                    _ => panic!("unexpected RPC call {method}"),
                }
            }
        }
        for (broken_link, authentic_hash, complete) in [
            (false, true, true),
            (true, true, false),
            (false, false, false),
        ] {
            let ledger = Rpc(Arc::new(Blocks(move |slot| {
                // There are skipped slots between consecutive blocks.
                let height = u8::try_from(slot - if slot < 200 { 149 } else { 150 }).unwrap();
                if height == 0 {
                    return Value::Null;
                }
                let transactions = if height == 80 {
                    json!([{"transaction": {
                        "accountKeys": [{"pubkey": address.to_string()}],
                        "signatures": [bs58::encode([1; 64]).into_string()],
                    }}])
                } else {
                    json!([])
                };
                json!({
                    "blockHeight": height,
                    "blockhash": hash_at(height),
                    "parentSlot": if height == 50 { 198 } else { slot - 1 },
                    "previousBlockhash": hash_at(if broken_link && height == 80 { 1 } else { height - 1 }),
                    "transactions": transactions,
                    "blockTime": 1,
                })
            })));
            let hash = Hash::new_from_array([if authentic_hash { 51 } else { 0 }; 32]);
            let read = ledger
                .history(&address, HistoryStart::Blockhash(hash), 352)
                .unwrap();
            assert_eq!(read.complete, complete);
            assert_eq!(read.signatures, [[1; 64]]);
        }
    }

    /// A malformed row leaves its block uncovered, so no absence is proven through it, and
    /// the carrier in another row of that block is still found.
    #[test]
    fn a_malformed_block_row_proves_no_absence_and_hides_no_carrier() {
        let address = Address::new_from_array([42; 32]);
        let other = Address::new_from_array([9; 32]).to_string();
        let hash_at = |height| Hash::new_from_array([height; 32]).to_string();
        struct Blocks<F>(F);
        impl<F: Fn(u64) -> Value + Send + Sync> Transport for Blocks<F> {
            fn call(&self, method: &str, params: Value) -> Result<Value> {
                match method {
                    "getEpochInfo" => Ok(json!({"absoluteSlot":352,"blockHeight":202})),
                    "getBlock" => Ok(self.0(params[0].as_u64().unwrap())),
                    _ => panic!("unexpected RPC call {method}"),
                }
            }
        }
        let carrier = json!({"transaction": {
            "accountKeys": [{"pubkey": address.to_string()}],
            "signatures": [bs58::encode([1; 64]).into_string()],
        }});
        let unreadable_key = json!({"transaction": {
            "accountKeys": [{"pubkey": other}, {"pubkey": ""}],
            "signatures": [bs58::encode([2; 64]).into_string()],
        }});
        let no_keys = json!({"transaction": {
            "accountKeys": [],
            "signatures": [bs58::encode([3; 64]).into_string()],
        }});
        for (rows, found) in [
            (json!([carrier]), vec![[1; 64]]),
            // A key that is no address could be the wallet's token account.
            (json!([unreadable_key]), vec![]),
            // A malformed row before the carrier hides it from neither read.
            (json!([no_keys, carrier]), vec![[1; 64]]),
            (json!([unreadable_key, carrier]), vec![[1; 64]]),
        ] {
            let (malformed, shown) = (
                rows.as_array().unwrap().len() > 1 || found.is_empty(),
                rows.to_string(),
            );
            let ledger = Rpc(Arc::new(Blocks(move |slot| {
                let height = u8::try_from(slot - 150).unwrap();
                json!({
                    "blockHeight": height,
                    "blockhash": hash_at(height),
                    "parentSlot": slot - 1,
                    "previousBlockhash": hash_at(height - 1),
                    "transactions": if height == 80 { rows.clone() } else { json!([]) },
                    "blockTime": 1,
                })
            })));
            let hash = Hash::new_from_array([51; 32]);
            let read = ledger
                .history(&address, HistoryStart::Blockhash(hash), 352)
                .unwrap();
            assert_eq!(read.complete, !malformed, "{shown}");
            assert_eq!(read.signatures, found, "{shown}");
        }
    }

    /// A transport that answers `getEpochInfo` with `epoch` and each `getSignaturesForAddress`
    /// with the next of `pages`, as one node after another, and records the cursors asked for.
    struct Pages {
        epoch: Value,
        pages: Mutex<Vec<Value>>,
        cursors: Mutex<Vec<Value>>,
    }
    impl Pages {
        fn new(epoch: Value, pages: Vec<Value>) -> Self {
            Self {
                epoch,
                pages: Mutex::new(pages),
                cursors: Mutex::default(),
            }
        }
    }
    impl Transport for Pages {
        fn call(&self, method: &str, params: Value) -> Result<Value> {
            if method == "getEpochInfo" {
                return Ok(self.epoch.clone());
            }
            assert_eq!(method, "getSignaturesForAddress");
            self.cursors
                .lock()
                .unwrap()
                .push(params[1]["before"].clone());
            let mut pages = self.pages.lock().unwrap();
            if pages.is_empty() {
                return Err(Error::config("refused"));
            }
            Ok(pages.remove(0))
        }
    }

    /// The second page of a history may come from a node that orders the rows of one slot
    /// otherwise. The cursor is the last row of the first page whose slot is newer than the
    /// page's oldest slot, so a row of that oldest slot that the first node listed after the
    /// page's end is read on the second page, whatever order the second node gives it.
    #[test]
    fn a_later_page_from_another_node_misses_no_row_of_a_slot_that_the_cursor_shares() {
        let address = Address::new_from_array([4; 32]);
        let signature = |n: u64| {
            let mut bytes = [0u8; 64];
            bytes[..8].copy_from_slice(&n.to_le_bytes());
            bytes
        };
        let row = |n: u64, slot: u64| {
            json!({"signature":bs58::encode(signature(n)).into_string(),"slot":slot,"err":null,
                "blockTime":2_000})
        };
        // The first node: 998 rows of slot 50, then rows 1_000 and 1_001 of slot 40; it lists
        // the carrier, row 1_002 of slot 40, after them, past the end of the page.
        let mut first: Vec<Value> = (0..998).map(|n| row(n, 50)).collect();
        first.extend([row(1_000, 40), row(1_001, 40)]);
        // The second node orders slot 40 as the carrier, then 1_000 and 1_001, then one older
        // row: a cursor at row 1_001 would have passed over the carrier.
        let second = json!([
            row(1_002, 40),
            row(1_000, 40),
            row(1_001, 40),
            row(2_000, 30)
        ]);
        let pages = Arc::new(Pages::new(
            json!({"blockHeight":300,"absoluteSlot":320}),
            vec![json!(first), second],
        ));
        let read = Rpc(pages.clone())
            .history(&address, HistoryStart::Time(1_000), 0)
            .unwrap();
        assert!(read.complete);
        assert!(read.signatures.contains(&signature(1_002)));
        assert!(read.signatures.contains(&signature(2_000)));
        // Every row once, newest first as read.
        assert_eq!(read.signatures.len(), 1_002);
        assert_eq!(read.signatures[0], signature(0));
        // The second page starts after the last row of slot 50.
        assert_eq!(
            *pages.cursors.lock().unwrap(),
            [
                Value::Null,
                json!(bs58::encode(signature(997)).into_string())
            ]
        );
    }

    #[test]
    fn a_blockhash_is_read_at_a_bank_that_is_not_before_the_one_asked_for() {
        let hash = Hash::new_from_array([9; 32]);
        let (ledger, node) = rpc(vec![(
            "isBlockhashValid",
            json!({"context":{"slot":320},"value":false}),
        )]);
        assert_eq!(
            ledger.blockhash_valid(&hash, 300).unwrap(),
            BlockhashRead {
                slot: 320,
                valid: false,
            }
        );
        let asked = node.asked.lock().unwrap()[0].1.clone();
        assert_eq!(asked[0], hash.to_string());
        assert_eq!(asked[1]["commitment"], "finalized");
        assert_eq!(asked[1]["minContextSlot"], 300);
        assert!(ledger.blockhash_valid(&hash, 321).is_err());
        let (ledger, _) = rpc(vec![("isBlockhashValid", json!({"value":true}))]);
        assert!(ledger.blockhash_valid(&hash, 0).is_err());
        // The block time of the bank that answered, by its slot.
        let (ledger, node) = rpc(vec![("getBlockTime", json!(1_800_000_700u64))]);
        assert_eq!(Chain::block_time(&ledger, 320), Some(1_800_000_700));
        assert_eq!(node.asked.lock().unwrap()[0].1, json!([320]));
        let (ledger, _) = rpc(vec![("getBlockTime", Value::Null)]);
        assert_eq!(Chain::block_time(&ledger, 320), None);
    }

    /// A lapsed transaction is proven absent only by a history that reaches a transaction no
    /// later than the block of its blockhash and lists no row of its signature on the way.
    #[test]
    fn an_absence_is_proven_only_by_a_history_that_reaches_below_the_blockhash() {
        let address = Address::new_from_array([4; 32]);
        let wanted = [7u8; 64];
        let text = |byte: u8| bs58::encode([byte; 64]).into_string();
        // The finalized bank: height 1_000 at slot 1_300, so 300 slots were skipped so far. The
        // transaction was valid up to height 650: its blockhash is of the block of height 500.
        let epoch = |height: u64| {
            (
                "getEpochInfo",
                json!({"blockHeight":height,"absoluteSlot":height + 300}),
            )
        };
        let block = |height: Value| ("getBlock", json!({"blockHeight":height}));
        let proven = |rows: Value, height: Value| {
            let (ledger, node) = rpc(vec![
                epoch(1_000),
                ("getSignaturesForAddress", rows),
                block(height),
            ]);
            let answer = ledger.never_ran(&wanted, &address, 650).unwrap();
            (answer, node)
        };
        // A newer row, then a row in a block of height 480: the history covers the whole life.
        let rows = json!([{"signature":text(1),"slot":1_200},{"signature":text(2),"slot":700}]);
        let (answer, node) = proven(rows.clone(), json!(480));
        assert!(answer);
        let asked = node.asked.lock().unwrap();
        assert_eq!(asked[1].1[1]["minContextSlot"], 1_300);
        assert_eq!(asked[1].1[1]["commitment"], "finalized");
        // Only the row that can be at or below the floor has its block read: slot 700 is no
        // more than the floor's height, 500, plus the 300 skipped slots.
        assert_eq!(asked.len(), 3);
        assert_eq!(asked[2].1[0], 700);
        drop(asked);
        // The block of the blockhash itself is the floor; a block after it proves nothing, and
        // neither does a block whose height the node does not state.
        assert!(proven(rows.clone(), json!(500)).0);
        assert!(!proven(rows.clone(), json!(501)).0);
        assert!(!proven(rows.clone(), Value::Null).0);
        // The signature is in the history: the transaction ran.
        let ran = json!([{"signature":text(7),"slot":1_200},{"signature":text(2),"slot":700}]);
        assert!(!proven(ran, json!(480)).0);
        // A history that ends before an older transaction, and an empty one, prove nothing.
        assert!(!proven(json!([{"signature":text(1),"slot":1_200}]), json!(480)).0);
        assert!(!proven(json!([]), json!(480)).0);
        // The bank is not past the last valid block height: no lapse, and no history is read.
        let (ledger, node) = rpc(vec![epoch(650), ("getSignaturesForAddress", rows.clone())]);
        assert!(!ledger.never_ran(&wanted, &address, 650).unwrap());
        assert_eq!(node.asked.lock().unwrap().len(), 1);
        // A node that keeps no history refuses the read: an error, never an absence.
        let (ledger, _) = rpc(vec![epoch(1_000)]);
        assert!(ledger.never_ran(&wanted, &address, 650).is_err());
        // A full page of newer rows is no proof, and no second page is read: another node could
        // order a slot's rows otherwise and hide a row at the cursor.
        let full: Vec<Value> = (0..HISTORY_PAGE)
            .map(|_| json!({"signature":text(1),"slot":1_200}))
            .collect();
        let (answer, node) = proven(json!(full), json!(480));
        assert!(!answer);
        assert_eq!(node.asked.lock().unwrap().len(), 2);
        // Many rows of one slot above the floor cost one block read; the older row still proves.
        let mut crowded: Vec<Value> = (0..20)
            .map(|i| json!({"signature":text(20 + i),"slot":790}))
            .collect();
        crowded.push(json!({"signature":text(2),"slot":700}));
        let (ledger, node) = rpc(vec![
            epoch(1_000),
            ("getSignaturesForAddress", json!(crowded)),
            block(json!(480)),
        ]);
        assert!(ledger.never_ran(&wanted, &address, 650).unwrap());
        // The oldest row decides with one block read, however many newer rows precede it.
        let asked = node.asked.lock().unwrap();
        assert_eq!(asked.len(), 3);
        assert_eq!(asked[2].1[0], 700);
        drop(asked);
        // The signature after an older row is still the signature: the transaction ran.
        let late = json!([{"signature":text(2),"slot":1_200},{"signature":text(7),"slot":700}]);
        assert!(!proven(late, json!(480)).0);
        for bad in [json!(null), json!([{"slot":1}]), json!([{"signature":"x"}])] {
            let (ledger, _) = rpc(vec![epoch(1_000), ("getSignaturesForAddress", bad)]);
            assert!(ledger.never_ran(&wanted, &address, 650).is_err());
        }
    }

    /// A deployed program is read from its program account and its data account: whether an
    /// upgrade authority can still change it, and the hash of its code.
    #[test]
    fn a_program_is_read_with_its_authority_and_the_hash_of_its_code() {
        let at = Address::new_from_array([4; 32]);
        let data_at = Address::new_from_array([5; 32]);
        let loader = UPGRADEABLE_LOADER.to_string();
        let code = [7u8; 300];
        let account = |owner: &str, data: &[u8]| {
            json!({"context":{"slot":9},"value":{"lamports":1_000_000,"owner":owner,
                "data":[STANDARD.encode(data),"base64"],"executable":false}})
        };
        let program = |owner: &str, tag: u8| {
            let mut data = vec![tag, 0, 0, 0];
            data.extend(data_at.to_bytes());
            account(owner, &data)
        };
        // The data account: its state tag, the slot of its deployment, the optional upgrade
        // authority (padded to a fixed head), then the code.
        let program_data = |authority: Option<[u8; 32]>, tag: u8| {
            let mut data = vec![tag, 0, 0, 0];
            data.extend(77u64.to_le_bytes());
            data.push(u8::from(authority.is_some()));
            data.extend(authority.unwrap_or([0; 32]));
            data.extend(code);
            account(&loader, &data)
        };
        // The table answers one reply a method, so each read below names one account's reply:
        // the transport gives the program account first and the data account second.
        struct Two(Mutex<Vec<Value>>);
        impl Transport for Two {
            fn call(&self, method: &str, _: Value) -> Result<Value> {
                assert_eq!(method, "getAccountInfo");
                let mut replies = self.0.lock().unwrap();
                if replies.is_empty() {
                    return Err(Error::config("refused"));
                }
                Ok(replies.remove(0))
            }
        }
        let read = |replies: Vec<Value>| Rpc(Arc::new(Two(Mutex::new(replies)))).program(&at);
        let digest: [u8; 32] = Sha256::digest(code).into();
        assert_eq!(
            read(vec![program(&loader, 2), program_data(None, 3)]).unwrap(),
            Some(Program {
                immutable: true,
                digest
            })
        );
        // An upgrade authority can still change the code.
        assert_eq!(
            read(vec![program(&loader, 2), program_data(Some([8; 32]), 3)]).unwrap(),
            Some(Program {
                immutable: false,
                digest
            })
        );
        // No account, an account of another program, a buffer, and a data account that is none.
        let none = json!({"context":{"slot":9},"value":null});
        assert_eq!(read(vec![none.clone()]).unwrap(), None);
        assert_eq!(
            read(vec![program(
                &Address::new_from_array([1; 32]).to_string(),
                2
            )])
            .unwrap(),
            None
        );
        assert_eq!(read(vec![program(&loader, 1)]).unwrap(), None);
        assert_eq!(read(vec![program(&loader, 2), none]).unwrap(), None);
        assert_eq!(
            read(vec![program(&loader, 2), program_data(None, 1)]).unwrap(),
            None
        );
        // A node that does not answer the data account is an error, never an absence.
        assert!(read(vec![program(&loader, 2)]).is_err());
    }

    #[test]
    fn a_journal_record_keeps_the_bytes_and_refuses_what_the_rail_did_not_write() {
        let mut wire = vec![1u8];
        wire.extend([7u8; 64]);
        wire.extend([9u8; 100]);
        let kept = Retained {
            request: [3; 32],
            wire,
            signature: [7; 64],
            last_valid_height: 250,
        };
        let written = record(&kept);
        assert_eq!(retained(&written).unwrap(), kept);
        let change = |key: &str, value: Value| {
            let mut record = written.clone();
            record[key] = value;
            record
        };
        for bad in [
            json!(null),
            change("version", json!(2)),
            change("extra", json!(1)),
            change("request", json!("short")),
            change("signature", json!(bs58::encode([8u8; 64]).into_string())),
            change("wire", json!("not base64!")),
            change("wire", json!(STANDARD.encode([1u8; 10]))),
            change("lastValidBlockHeight", json!("250")),
        ] {
            assert!(retained(&bad).is_err(), "{bad}");
        }
    }
}
