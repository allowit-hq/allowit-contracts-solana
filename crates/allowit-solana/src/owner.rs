//! The owner's transactions of a Native wallet, sent so that a lost answer costs nothing: the
//! setup, and the steps that the owner takes alone (refill, stop, recover, close).
//!
//! - The signed bytes are retained under the request id before they are sent. A repeat of the
//!   request finds them and signs nothing while they can still settle.
//! - An unknown result sends the identical bytes again while their blockhash is valid.
//! - A replacement is prepared only after a lapse: a finalized block height past the blockhash's
//!   last valid block height, with no status for the signature at that height or later. A
//!   timeout, a refused submission or a missing status alone proves nothing.
//! - A step that a second transaction would repeat (a setup, an approval, a refill, a recovery)
//!   is replaced only with proof that the retained transaction never ran: a node that keeps a
//!   short history answers no status for a transaction that did run. The proof is a finalized
//!   history that the transaction would be in: the wallet's, or the owner's for a setup, whose
//!   wallet may not exist. Without it the request stays unresolved, its retained transaction is
//!   kept, and nothing is signed.
//! - A finalized result is final, a failure too: the request id then names that transaction.
//!
//! The [`Ledger`] and the [`Journal`] keep RPC and storage out of this layer; the rail plugin
//! wires them to its transport and to the caller's store.
use crate::native::{Found, MULTISIG_LEN, OwnerStep, Prepared, Seen, TOKEN_ACCOUNT_LEN, Wallet};
use allowit_core::vendor::{
    error::{Error, Result},
    runtime::Signer,
};
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_hash::Hash;
use std::time::Duration;

/// An account as the ledger holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub lamports: u64,
    pub owner: Address,
    pub data: Vec<u8>,
}

/// A recent blockhash and the last block height at which a transaction that names it is valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recent {
    pub blockhash: Hash,
    pub last_valid_height: u64,
}

/// What the ledger knows of a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// No status at the finalized bank, with the transaction history searched.
    Unknown,
    /// Processed or confirmed, not finalized: it may still settle or be dropped.
    Pending,
    /// Finalized. A failed transaction is final too: its signature cannot run again.
    Finalized { failed: bool },
}

/// One coherent read of a signature: its status, and the block height of a finalized bank that
/// is no newer than the bank that answered the status. With that order, a height past the last
/// valid block height and an unknown status together prove the lapse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub status: Status,
    pub finalized_height: u64,
}

/// The ledger that the owner's transactions read and write.
pub trait Ledger {
    /// The account at `address`, if any.
    fn account(&self, address: &Address) -> Result<Option<Account>>;
    /// The accounts at `addresses`, in one read of the confirmed bank: the bank on which the node
    /// checks a transaction before it takes it. SOL that arrived is there some 13 seconds before
    /// the finalized bank shows it. A ledger that cannot answer it gives an error.
    fn newest_accounts(&self, _addresses: &[Address]) -> Result<Vec<Option<Account>>> {
        Err(Error::uncertain(
            "The ledger does not read its confirmed bank",
        ))
    }
    /// The deposit that keeps an account of `len` bytes: its rent-exempt minimum, in lamports.
    fn deposit(&self, len: u64) -> Result<u64>;
    /// A recent blockhash for a new transaction, from the confirmed bank. A transaction lives
    /// from the block of its blockhash, and a finalized block is about 32 blocks old already.
    fn recent(&self) -> Result<Recent>;
    /// The block height of the newest bank that the node has processed. It bounds how long a
    /// transaction can still live. It proves nothing of a transaction. A ledger that cannot say
    /// it answers an error.
    fn tip(&self) -> Result<u64> {
        Err(Error::uncertain(
            "The ledger does not state its newest height",
        ))
    }
    /// A low estimate of the time of a slot, in milliseconds. It never fails: a ledger that
    /// cannot measure it answers a time below every measured one.
    fn slot_millis(&self) -> u64 {
        crate::lifetime::FALLBACK_SLOT_MILLIS
    }
    /// Submit the signed `wire`. An error means that the result is unknown, not that nothing
    /// was sent.
    fn submit(&self, wire: &[u8]) -> Result<()>;
    /// The status of the 64-byte `signature`, read as [`Observation`] states.
    fn observe(&self, signature: &[u8; 64]) -> Result<Observation>;
    /// Whether the finalized history of `account` proves that no transaction of `signature`
    /// ran: read at a finalized bank past `last_valid_height`, it lists no such signature back
    /// to a transaction in a block that is no later than the block of the transaction's
    /// blockhash. A history that ends before such a transaction, or that the node does not
    /// keep, proves nothing: `false`. So does a history that lists the signature: the
    /// transaction ran. A ledger that cannot read a history proves nothing.
    fn never_ran(
        &self,
        _signature: &[u8; 64],
        _account: &Address,
        _last_valid_height: u64,
    ) -> Result<bool> {
        Ok(false)
    }
    /// The genesis hash of the network that the ledger's endpoint serves, base58: what tells
    /// one network's endpoint from another's. A ledger that cannot say it serves no step: the
    /// answer is an uncertain error.
    fn network_genesis(&self) -> Result<String> {
        Err(Error::uncertain(
            "The ledger does not state which network it serves",
        ))
    }
}

/// The ledger's endpoint serves `network`: the network's id is the head of its genesis hash. An
/// endpoint of another network decides nothing of a step and gets no signed bytes. A read that
/// fails is an uncertain error.
pub fn endpoint_network(ledger: &dyn Ledger, network: &str) -> Result<()> {
    let genesis = ledger.network_genesis()?;
    if network
        .strip_prefix("solana:")
        .is_some_and(|head| !head.is_empty() && genesis.starts_with(head))
    {
        return Ok(());
    }
    Err(Error::config(format!(
        "The Solana RPC endpoint serves another network than {network}"
    )))
}

/// How many blocks after the block of its blockhash a transaction can run.
pub const BLOCKHASH_LIFE_BLOCKS: u64 = 150;

/// The signed transaction that a request id retains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retained {
    /// The identity of the request: the wallet and the step, not the blockhash.
    pub request: [u8; 32],
    /// The exact signed bytes that were, or are about to be, sent.
    pub wire: Vec<u8>,
    pub signature: [u8; 64],
    pub last_valid_height: u64,
}

/// The caller's journal of owner transactions, by request id.
pub trait Journal {
    fn load(&self, request_id: &str) -> Result<Option<Retained>>;
    /// Retain `retained` durably before this returns: the transaction is sent only afterwards.
    fn save(&self, request_id: &str, retained: &Retained) -> Result<()>;
}

/// What the owner asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Open whatever the wallet lacks and approve `allowance` to the delegate.
    Setup { allowance: u64, decimals: u8 },
    /// Steps that the owner takes alone, in one transaction.
    Steps(Vec<OwnerStep>),
    /// Move `units` from the owner's associated token account into the wallet and add them to
    /// what the wallet's delegate may still spend ([`refill_step`]). The request is the
    /// addition: the transaction approves the allowance that the ledger shows when it is
    /// prepared plus `units`, and a replacement after a lapse reads the ledger again. The
    /// approval asserts the allowance that it read, so a payment that settles between that read
    /// and the approval fails the transaction, and nothing moves.
    Refill { units: u64, decimals: u8 },
}

/// Where the request stands. Each carries the signature of the transaction that it names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Finalized without an error.
    Settled { signature: [u8; 64] },
    /// Finalized with an error: nothing of the request took effect, and the fee was paid.
    Failed { signature: [u8; 64] },
    /// The ledger holds it, or the RPC accepted its submission, and it is not finalized yet. Ask
    /// again with the same request id.
    Pending { signature: [u8; 64] },
    /// Sent, or sent again, and neither the ledger shows it nor did the RPC accept it: it can
    /// still settle, and nothing proves that it was submitted. Ask again with the same request id.
    Unconfirmed { signature: [u8; 64] },
    /// Its blockhash lapsed with no status, and the wallet's history does not prove that it
    /// never ran. The step would take effect twice if it did, so nothing is signed and the
    /// retained transaction stays the one that the request id names.
    Unresolved { signature: [u8; 64] },
}

impl Request {
    /// Whether a second transaction of the request leaves the wallet as one does: only a stop
    /// and a close. A refill adds to the allowance that it reads and a recovery moves its
    /// amount again; a setup and an approval state an allowance, which a second transaction
    /// restores after payments spent from it.
    fn repeats_safely(&self) -> bool {
        match self {
            Request::Steps(steps) => steps
                .iter()
                .all(|step| matches!(step, OwnerStep::Stop | OwnerStep::Close)),
            Request::Setup { .. } | Request::Refill { .. } => false,
        }
    }
}

/// Whether the ledger proves that the lapsed transaction of `retained` never ran: a finalized
/// history that would list it does not. Every step writes the wallet's token account, so the
/// wallet's history lists it. A setup is read in the owner's history, its fee payer: its
/// wallet may not exist, and a missing wallet proves nothing, since the owner may have closed
/// one that the setup opened. A history that cannot be read proves nothing.
fn proven_absent(
    ledger: &dyn Ledger,
    wallet: &Wallet,
    request: &Request,
    retained: &Retained,
) -> bool {
    let account = match request {
        Request::Setup { .. } => wallet.owner,
        _ => wallet.token_account(),
    };
    ledger
        .never_ran(&retained.signature, &account, retained.last_valid_height)
        .unwrap_or(false)
}

/// The outcome of a submission of `signature`: pending once the RPC accepted it, unconfirmed
/// otherwise. A refusal proves nothing: the retained bytes may still settle.
fn submitted(ledger: &dyn Ledger, wire: &[u8], signature: [u8; 64]) -> Outcome {
    match ledger.submit(wire) {
        Ok(()) => Outcome::Pending { signature },
        Err(_) => Outcome::Unconfirmed { signature },
    }
}

/// The identity of a request: a repeat of `request_id` must ask for the same thing.
fn identity(wallet: &Wallet, request: &Request) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"allowit-solana-owner-request-v1\0");
    for key in [&wallet.owner, &wallet.mint, &wallet.agent, &wallet.server] {
        hash.update(key.as_ref());
    }
    match request {
        Request::Setup {
            allowance,
            decimals,
        } => {
            hash.update([0]);
            hash.update(allowance.to_le_bytes());
            hash.update([*decimals]);
        }
        Request::Refill { units, decimals } => {
            hash.update([2]);
            hash.update(units.to_le_bytes());
            hash.update([*decimals]);
        }
        Request::Steps(steps) => {
            hash.update([1, steps.len() as u8]);
            for step in steps {
                match step {
                    OwnerStep::Approve {
                        allowance,
                        decimals,
                    } => {
                        hash.update([0]);
                        hash.update(allowance.to_le_bytes());
                        hash.update([*decimals]);
                    }
                    OwnerStep::Fund {
                        amount,
                        allowance,
                        decimals,
                        paused,
                    } => {
                        hash.update([8]);
                        hash.update(amount.to_le_bytes());
                        hash.update(allowance.to_le_bytes());
                        hash.update([*decimals, u8::from(*paused)]);
                    }
                    OwnerStep::Stop => hash.update([1]),
                    OwnerStep::Recover {
                        to,
                        amount,
                        decimals,
                    }
                    | OwnerStep::RecoverAll {
                        to,
                        amount,
                        decimals,
                    } => {
                        hash.update([if matches!(step, OwnerStep::RecoverAll { .. }) {
                            7
                        } else {
                            2
                        }]);
                        hash.update(to.as_ref());
                        hash.update(amount.to_le_bytes());
                        hash.update([*decimals]);
                    }
                    OwnerStep::Close => hash.update([3]),
                    OwnerStep::Pause {
                        allowance,
                        decimals,
                    } => {
                        hash.update([4]);
                        hash.update(allowance.to_le_bytes());
                        hash.update([*decimals]);
                    }
                    OwnerStep::OpenOwnerTokenAccount => hash.update([5]),
                    OwnerStep::Resume {
                        allowance,
                        decimals,
                    } => {
                        hash.update([6]);
                        hash.update(allowance.to_le_bytes());
                        hash.update([*decimals]);
                    }
                }
            }
        }
    }
    hash.finalize().into()
}

/// What the wallet's own delegate may still spend, as the ledger shows it now: 0 while the
/// wallet names another delegate, such as the address of a pause, whose kept allowance a refill
/// raises ([`refill_step`]).
pub fn remaining(ledger: &dyn Ledger, wallet: &Wallet) -> Result<u64> {
    let account = ledger
        .account(&wallet.token_account())?
        .ok_or_else(|| Error::usage("The wallet's token account is closed"))?;
    let data = &account.data;
    if account.owner != crate::native::TOKEN_PROGRAM || !wallet.is_token_account(data) {
        return Err(Error::config(
            "The wallet's address holds another account than its token account",
        ));
    }
    let delegated = data[72..76] == [1, 0, 0, 0] && data[76..108] == wallet.delegate().to_bytes();
    Ok(if delegated {
        u64::from_le_bytes(data[121..129].try_into().expect("8 bytes"))
    } else {
        0
    })
}

/// The refusal of an owner step whose owner holds less than it takes: less of the wallet's token
/// than a refill moves, or less SOL than the network fee and the deposits of the step.
pub const OWNER_BALANCE_LOW: &str = "owner_balance_low";

/// What the owner's associated token account of the wallet's mint holds, in base units: 0 when
/// it is not open, or holds another account than a token account of the owner and the mint.
pub fn owner_tokens(ledger: &dyn Ledger, wallet: &Wallet) -> Result<u64> {
    let address = crate::vault::associated_token_account(&wallet.owner, &wallet.mint);
    Ok(ledger
        .account(&address)?
        .filter(|account| {
            let data = &account.data;
            account.owner == crate::native::TOKEN_PROGRAM
                && data.len() == TOKEN_ACCOUNT_LEN as usize
                && data[0..32] == wallet.mint.to_bytes()
                && data[32..64] == wallet.owner.to_bytes()
                && data[108] == 1
        })
        .map_or(0, |account| {
            u64::from_le_bytes(account.data[64..72].try_into().expect("8 bytes"))
        }))
}

/// The refill of `units` of the wallet as the ledger holds it now ([`OwnerStep::Fund`]): the
/// tokens move from the owner's associated token account, and the allowance that the wallet's
/// delegate (its own multisig, or the address of a pause) may still spend rises by them. A wallet
/// that names no delegate of this installation takes no refill: it is set up again. An owner whose
/// associated token account holds less than `units` is refused with [`OWNER_BALANCE_LOW`] before
/// anything is signed.
pub fn refill_step(
    ledger: &dyn Ledger,
    wallet: &Wallet,
    units: u64,
    decimals: u8,
) -> Result<OwnerStep> {
    if units == 0 {
        return Err(Error::usage("A refill adds a positive amount"));
    }
    let account = ledger
        .account(&wallet.token_account())?
        .ok_or_else(|| Error::usage("The wallet's token account is closed"))?;
    let data = &account.data;
    if account.owner != crate::native::TOKEN_PROGRAM || !wallet.is_token_account(data) {
        return Err(Error::config(
            "The wallet's address holds another account than its token account",
        ));
    }
    let delegate = (data[72..76] == [1, 0, 0, 0]).then(|| &data[76..108]);
    let paused = if delegate == Some(&wallet.delegate().to_bytes()[..]) {
        false
    } else if delegate == Some(&wallet.paused_delegate().to_bytes()[..]) {
        true
    } else {
        return Err(Error::usage(
            "The wallet names no delegate of this installation: set it up again",
        ));
    };
    let allowance = u64::from_le_bytes(data[121..129].try_into().expect("8 bytes"));
    check_owner_tokens(ledger, wallet, units)?;
    Ok(OwnerStep::Fund {
        amount: units,
        allowance,
        decimals,
        paused,
    })
}

/// Refuse a refill of `units` with [`OWNER_BALANCE_LOW`] when the owner's associated token
/// account holds less: the transaction would fail as a whole and cost its fee.
pub fn check_owner_tokens(ledger: &dyn Ledger, wallet: &Wallet, units: u64) -> Result<()> {
    let held = owner_tokens(ledger, wallet)?;
    if held < units {
        return Err(Error::coded(
            OWNER_BALANCE_LOW,
            format!(
                "The owner's token account holds {held} base units, less than the {units} base units that the refill moves into the wallet. Add tokens to the owner's account and try again. Nothing was signed."
            ),
        ));
    }
    Ok(())
}

/// What the setup finds at `address`, for an account of `len` bytes.
fn find(
    ledger: &dyn Ledger,
    address: &Address,
    len: u64,
    found: impl Fn(Option<Seen<'_>>, u64) -> Result<Found>,
) -> Result<Found> {
    let deposit = ledger.deposit(len)?;
    let account = ledger.account(address)?;
    found(
        account.as_ref().map(|account| Seen {
            lamports: account.lamports,
            owner: account.owner,
            data: &account.data,
        }),
        deposit,
    )
}

/// The transaction of `request` for the owner to sign.
///
/// The blockhash is the last read, so the other reads do not use up its life. The answer names
/// the last block height at which the transaction is valid.
fn prepare(
    ledger: &dyn Ledger,
    wallet: &Wallet,
    request_id: &str,
    request: &Request,
) -> Result<(Prepared, u64)> {
    // The request id is the transaction's memo: two requests for the same step on one
    // blockhash would otherwise be one transaction, and one execution would settle both.
    let tag = format!("allowit:{request_id}");
    let recent;
    let prepared = match request {
        Request::Setup {
            allowance,
            decimals,
        } => {
            let token = find(
                ledger,
                &wallet.token_account(),
                TOKEN_ACCOUNT_LEN,
                |s, d| wallet.token_found(s, d),
            )?;
            let delegate = find(ledger, &wallet.delegate(), MULTISIG_LEN, |s, d| {
                wallet.delegate_found(s, d)
            })?;
            let ixs = wallet.setup_ixs(*allowance, *decimals, token, delegate, 0)?;
            crate::owner_sol::check(ledger, &wallet.owner, None, &ixs)?;
            recent = ledger.recent()?;
            wallet.setup_tagged(
                *allowance,
                *decimals,
                token,
                delegate,
                &tag,
                recent.blockhash,
            )
        }
        Request::Steps(steps) => {
            let ixs = wallet.owner_step_ixs(steps)?;
            crate::owner_sol::check(ledger, &wallet.owner, None, &ixs)?;
            recent = ledger.recent()?;
            wallet.owner_steps_tagged(steps, &tag, recent.blockhash)
        }
        Request::Refill { units, decimals } => {
            let step = refill_step(ledger, wallet, *units, *decimals)?;
            let ixs = wallet.owner_step_ixs(std::slice::from_ref(&step))?;
            crate::owner_sol::check(ledger, &wallet.owner, None, &ixs)?;
            recent = ledger.recent()?;
            wallet.owner_steps_tagged(&[step], &tag, recent.blockhash)
        }
    }?;
    Ok((prepared, recent.last_valid_height))
}

/// The network fee of every owner transaction: one signature, the owner's, and no
/// compute-budget price. The owner's transactions name no compute-budget instruction, so the fee
/// is known before the owner signs, and a replacement after a lapse costs the same.
pub const OWNER_FEE_LAMPORTS: u64 = crate::native::LAMPORTS_PER_SIGNATURE;

/// Refuse an owner transaction whose fee is above `limit`, in lamports, before anything is signed.
pub fn check_fee_limit(limit: &str) -> Result<()> {
    let limit: u64 = limit
        .parse()
        .map_err(|_| Error::usage("The fee limit is a whole number of lamports"))?;
    if OWNER_FEE_LAMPORTS > limit {
        return Err(Error::usage(format!(
            "The owner's transaction costs {OWNER_FEE_LAMPORTS} lamports in network fees, above the fee limit of {limit}: nothing was signed. Raise the fee limit to at least {OWNER_FEE_LAMPORTS}."
        )));
    }
    Ok(())
}

/// Where a retained transaction stands on the ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Finalized without an error.
    Settled,
    /// Finalized with an error.
    Failed,
    /// Known to the ledger and not finalized.
    Pending,
    /// No status while the blockhash is still valid: the identical bytes may be sent again.
    Unsent,
    /// No status at a finalized height past the last valid block height: the bytes never ran
    /// and can no longer run.
    Lapsed,
}

/// Resolve `retained` by one coherent read of the ledger.
pub fn resolve(ledger: &dyn Ledger, retained: &Retained) -> Result<Resolution> {
    let seen = ledger.observe(&retained.signature)?;
    Ok(match seen.status {
        Status::Finalized { failed: false } => Resolution::Settled,
        Status::Finalized { failed: true } => Resolution::Failed,
        Status::Pending => Resolution::Pending,
        Status::Unknown if seen.finalized_height <= retained.last_valid_height => {
            Resolution::Unsent
        }
        Status::Unknown => Resolution::Lapsed,
    })
}

/// How many times an owner step reads its sent transaction before it answers that the
/// transaction is not final yet, and the time between two reads. A Solana transaction is
/// finalized some 13 seconds after it lands, so the reads span a minute.
pub const FINALITY_READS: u32 = 30;
pub const FINALITY_INTERVAL: Duration = Duration::from_secs(2);

/// Wait for the transaction of `kept`, which a send answered with `outcome`, to be final: read
/// it up to [`FINALITY_READS`] times, with `sleep` of [`FINALITY_INTERVAL`] between two reads. The identical bytes are sent again while the ledger shows no status and their
/// blockhash is valid. Only a pending or unconfirmed outcome of the retained transaction
/// waits. The answer is the final outcome, or `outcome` itself when the transaction is not
/// final within the reads, when its blockhash lapsed, or when a read fails: the same request
/// then resolves it later, and nothing is signed here.
pub fn wait_final(
    ledger: &dyn Ledger,
    kept: Option<&Retained>,
    outcome: Outcome,
    sleep: &dyn Fn(Duration),
) -> Outcome {
    let (Outcome::Pending { signature } | Outcome::Unconfirmed { signature }) = outcome else {
        return outcome;
    };
    let Some(kept) = kept.filter(|kept| kept.signature == signature) else {
        return outcome;
    };
    for read in 0..FINALITY_READS {
        if read > 0 {
            sleep(FINALITY_INTERVAL);
        }
        match resolve(ledger, kept) {
            Ok(Resolution::Settled) => return Outcome::Settled { signature },
            Ok(Resolution::Failed) => return Outcome::Failed { signature },
            Ok(Resolution::Pending) => {}
            // The identical bytes may still land: a lost submission costs nothing.
            Ok(Resolution::Unsent) => {
                let _ = ledger.submit(&kept.wire);
            }
            Ok(Resolution::Lapsed) | Err(_) => break,
        }
    }
    outcome
}

/// Send the owner's `request` for `wallet` on `network` under `request_id`, or resolve the
/// transaction that the id already names. The owner's `signer` signs only when no retained
/// transaction can still settle.
///
/// The ledger's endpoint is asked for its network first. On an endpoint of another network the
/// bank's height is past every bound and the accounts have another history, so a retained
/// transaction that ran would read as lapsed and never run, and the step would be signed again;
/// a new step would be signed for, and sent to, that other network. Such an endpoint decides
/// nothing and gets no signed bytes.
pub fn send(
    network: &str,
    ledger: &dyn Ledger,
    journal: &dyn Journal,
    signer: &dyn Signer,
    wallet: &Wallet,
    request_id: &str,
    request: &Request,
) -> Result<Outcome> {
    wallet.check()?;
    check_request_id(request_id)?;
    if signer.identity() != wallet.owner.to_string() {
        return Err(Error::usage("Only the wallet's owner signs an owner step"));
    }
    endpoint_network(ledger, network)?;
    send_step(
        ledger,
        journal,
        request_id,
        identity(wallet, request),
        |retained| request.repeats_safely() || proven_absent(ledger, wallet, request, retained),
        || {
            let (prepared, last_valid_height) = prepare(ledger, wallet, request_id, request)?;
            sign_step(signer, prepared, last_valid_height)
        },
    )
}

pub(crate) fn check_request_id(request_id: &str) -> Result<()> {
    if request_id.is_empty()
        || request_id.len() > 128
        || !request_id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Error::usage(
            "A request id has 1 to 128 visible ASCII characters",
        ));
    }
    Ok(())
}

pub(crate) fn sign_step(
    signer: &dyn Signer,
    prepared: Prepared,
    height: u64,
) -> Result<(Vec<u8>, [u8; 64], u64)> {
    let (address, signed) = prepared.sign(signer)?;
    Ok((prepared.wire(&[(address, signed)])?, signed.into(), height))
}

pub(crate) fn send_step(
    ledger: &dyn Ledger,
    journal: &dyn Journal,
    request_id: &str,
    identity: [u8; 32],
    replace: impl FnOnce(&Retained) -> bool,
    sign: impl FnOnce() -> Result<(Vec<u8>, [u8; 64], u64)>,
) -> Result<Outcome> {
    if let Some(retained) = journal.load(request_id)? {
        if retained.request != identity {
            return Err(Error::usage(
                "This request id names another owner step; use a new id for a new step",
            ));
        }
        let signature = retained.signature;
        match resolve(ledger, &retained)? {
            Resolution::Settled => return Ok(Outcome::Settled { signature }),
            Resolution::Failed => return Ok(Outcome::Failed { signature }),
            Resolution::Pending => return Ok(Outcome::Pending { signature }),
            // The identical bytes may still settle. A refusal here proves nothing.
            Resolution::Unsent => return Ok(submitted(ledger, &retained.wire, signature)),
            // The retained bytes can no longer run. A step that would take effect twice is
            // prepared again only when the wallet's history proves that they never ran.
            Resolution::Lapsed => {
                if !replace(&retained) {
                    return Ok(Outcome::Unresolved { signature });
                }
            }
        }
    }
    let (wire, signature, last_valid_height) = sign()?;
    // The owner can take longer to sign than the transaction lives. These bytes are new: they
    // were never saved or sent, and an earlier transaction of this id is proven to never run.
    // So the refusal leaves nothing that could still settle, and the step can be signed again.
    if crate::lifetime::too_late(
        ledger,
        last_valid_height,
        crate::lifetime::SEND_MARGIN_BLOCKS,
    ) {
        return Err(Error::coded(
            allowit_core::vendor::runtime::OWNER_TRANSACTION_EXPIRED,
            "The owner step was signed too late: its blockhash is about to expire. Nothing was sent. Sign the step again.",
        ));
    }
    journal.save(
        request_id,
        &Retained {
            request: identity,
            wire: wire.clone(),
            signature,
            last_valid_height,
        },
    )?;
    // The bytes are retained: whatever the submission answers, the id resolves them later.
    Ok(submitted(ledger, &wire, signature))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::networks::DEVNET;
    use crate::{KEYS, KeySigner};
    use allowit_core::vendor::KeyProvider as _;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    fn signer(seed: u8) -> KeySigner {
        KeySigner(KEYS.derive(&[seed; 32]).unwrap())
    }
    fn address(signer: &KeySigner) -> Address {
        signer.identity().parse().unwrap()
    }
    fn wallet(owner: &KeySigner) -> Wallet {
        Wallet {
            owner: address(owner),
            mint: Address::new_from_array([9; 32]),
            agent: address(&signer(2)),
            server: address(&signer(3)),
        }
    }
    const SETUP: Request = Request::Setup {
        allowance: 5_000_000,
        decimals: 6,
    };

    #[derive(Default)]
    struct Book(RefCell<BTreeMap<String, Retained>>);
    impl Journal for Book {
        fn load(&self, id: &str) -> Result<Option<Retained>> {
            Ok(self.0.borrow().get(id).cloned())
        }
        fn save(&self, id: &str, retained: &Retained) -> Result<()> {
            self.0.borrow_mut().insert(id.into(), retained.clone());
            Ok(())
        }
    }

    /// A ledger whose answers the test sets. It records each submission with what the journal
    /// held at that moment.
    struct Chain<'a> {
        book: &'a Book,
        blockhash: Cell<u8>,
        height: Cell<u64>,
        status: Cell<Status>,
        refuse: Cell<bool>,
        /// Whether the wallet's history proves that a lapsed transaction never ran.
        absent: Cell<bool>,
        /// A node that keeps no history refuses the read.
        unreadable: Cell<bool>,
        /// The genesis hash that the endpoint states; empty for an endpoint that does not answer.
        genesis: Cell<&'static str>,
        sent: RefCell<Vec<(Vec<u8>, bool)>>,
    }
    impl<'a> Chain<'a> {
        fn new(book: &'a Book) -> Self {
            Self {
                book,
                blockhash: Cell::new(1),
                height: Cell::new(100),
                status: Cell::new(Status::Unknown),
                refuse: Cell::new(false),
                absent: Cell::new(false),
                unreadable: Cell::new(false),
                genesis: Cell::new("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"),
                sent: RefCell::default(),
            }
        }
    }
    impl Ledger for Chain<'_> {
        fn network_genesis(&self) -> Result<String> {
            match self.genesis.get() {
                "" => Err(Error::uncertain("The node did not answer")),
                genesis => Ok(genesis.into()),
            }
        }
        fn account(&self, _: &Address) -> Result<Option<Account>> {
            Ok(None)
        }
        fn deposit(&self, len: u64) -> Result<u64> {
            Ok(890_880 + len * 6_960)
        }
        fn recent(&self) -> Result<Recent> {
            Ok(Recent {
                blockhash: Hash::new_from_array([self.blockhash.get(); 32]),
                last_valid_height: self.height.get() + 150,
            })
        }
        fn submit(&self, wire: &[u8]) -> Result<()> {
            let retained = self
                .book
                .0
                .borrow()
                .values()
                .any(|retained| retained.wire == wire);
            self.sent.borrow_mut().push((wire.to_vec(), retained));
            if self.refuse.get() {
                return Err(Error::usage("The node refused the transaction"));
            }
            Ok(())
        }
        fn observe(&self, _: &[u8; 64]) -> Result<Observation> {
            Ok(Observation {
                status: self.status.get(),
                finalized_height: self.height.get(),
            })
        }
        fn never_ran(&self, _: &[u8; 64], account: &Address, _: u64) -> Result<bool> {
            // A setup is read in the owner's history, every other step in the wallet's.
            let wallet = wallet(&signer(1));
            assert!([wallet.owner, wallet.token_account()].contains(account));
            if self.unreadable.get() {
                return Err(Error::config("Transaction history is not available"));
            }
            Ok(self.absent.get())
        }
    }
    fn pending(outcome: Outcome) -> [u8; 64] {
        match outcome {
            Outcome::Pending { signature } => signature,
            other => panic!("not pending: {other:?}"),
        }
    }
    fn unconfirmed(outcome: Outcome) -> [u8; 64] {
        match outcome {
            Outcome::Unconfirmed { signature } => signature,
            other => panic!("not unconfirmed: {other:?}"),
        }
    }

    #[test]
    fn a_sent_step_answers_once_the_ledger_finalized_it() {
        let (book, owner) = (Book::default(), signer(1));
        let chain = Chain::new(&book);
        let sent = send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap();
        let signature = pending(sent);
        let kept = book.load("a").unwrap();
        // The ledger holds it, and finalizes it after the third wait.
        chain.status.set(Status::Pending);
        let waits = Cell::new(0);
        let finalize_after = |n: u32, failed: bool| {
            let waits = &waits;
            let chain = &chain;
            move |pause: Duration| {
                assert_eq!(pause, FINALITY_INTERVAL);
                waits.set(waits.get() + 1);
                if waits.get() == n {
                    chain.status.set(Status::Finalized { failed });
                }
            }
        };
        assert_eq!(
            wait_final(&chain, kept.as_ref(), sent, &finalize_after(3, false)),
            Outcome::Settled { signature }
        );
        assert_eq!(waits.get(), 3);
        waits.set(0);
        chain.status.set(Status::Pending);
        assert_eq!(
            wait_final(&chain, kept.as_ref(), sent, &finalize_after(1, true)),
            Outcome::Failed { signature }
        );
        // A step that is still pending after every read answers as it was sent.
        waits.set(0);
        chain.status.set(Status::Pending);
        assert_eq!(
            wait_final(&chain, kept.as_ref(), sent, &|_| waits.set(waits.get() + 1)),
            sent
        );
        assert_eq!(waits.get(), FINALITY_READS - 1);
        // Bytes that the ledger does not show are sent again, identical, while they are valid.
        let before = chain.sent.borrow().len();
        chain.status.set(Status::Unknown);
        assert_eq!(wait_final(&chain, kept.as_ref(), sent, &|_| {}), sent);
        let resent = chain.sent.borrow();
        assert_eq!(resent.len(), before + FINALITY_READS as usize);
        assert!(
            resent
                .iter()
                .all(|(wire, _)| *wire == kept.as_ref().unwrap().wire)
        );
        drop(resent);
        // A lapse ends the wait at once: the same request resolves it later.
        chain.height.set(10_000);
        let waits = Cell::new(0);
        assert_eq!(
            wait_final(&chain, kept.as_ref(), sent, &|_| waits.set(1)),
            sent
        );
        assert_eq!(waits.get(), 0);
        // Only a sent step of the retained transaction waits.
        chain.status.set(Status::Finalized { failed: false });
        chain.height.set(100);
        let settled = Outcome::Settled { signature };
        assert_eq!(
            wait_final(&chain, kept.as_ref(), settled, &|_| panic!()),
            settled
        );
        let other = Outcome::Pending { signature: [9; 64] };
        assert_eq!(
            wait_final(&chain, kept.as_ref(), other, &|_| panic!()),
            other
        );
        assert_eq!(wait_final(&chain, None, sent, &|_| panic!()), sent);
    }

    #[test]
    fn the_signed_bytes_are_retained_before_they_are_sent() {
        let (book, owner) = (Book::default(), signer(1));
        let chain = Chain::new(&book);
        let signature =
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap());
        let sent = chain.sent.borrow();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].1, "the journal held the bytes when they were sent");
        let retained = book.load("a").unwrap().unwrap();
        assert_eq!(retained.wire, sent[0].0);
        assert_eq!(retained.signature, signature);
        assert_eq!(retained.last_valid_height, 250);
        // One signature, the owner's, in front of the message.
        assert_eq!(retained.wire[0], 1);
        assert_eq!(retained.wire[1..65], signature);
    }

    /// Each owner transaction costs what the fee limit is checked against: the owner's one
    /// signature. It names a compute-unit price of zero as its first instruction and no other
    /// compute-budget instruction: a browser wallet adds a priority fee only to a transaction
    /// that names no price.
    #[test]
    fn an_owner_transaction_costs_one_signature_and_names_a_price_of_zero() {
        let budget = crate::native::COMPUTE_BUDGET_PROGRAM;
        // A refill is the transaction of one `Approve` step, which this ledger needs no account
        // to build.
        let refill = Request::Steps(vec![OwnerStep::Approve {
            allowance: 1,
            decimals: 6,
        }]);
        let steps = Request::Steps(vec![OwnerStep::Stop]);
        for (id, request) in [("setup", &SETUP), ("refill", &refill), ("stop", &steps)] {
            let (book, owner) = (Book::default(), signer(1));
            let chain = Chain::new(&book);
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), id, request).unwrap());
            let wire = book.load(id).unwrap().unwrap().wire;
            assert_eq!(wire[0], 1, "{id}: one signature");
            // The header, the keys, the blockhash and the instruction count come before the first
            // instruction: the budget program, no account and the nine bytes of the price.
            let message = &wire[65..];
            let keys = usize::from(message[3]);
            let first = 4 + 32 * keys + 32 + 1;
            let program = usize::from(message[first]);
            assert_eq!(message[4 + 32 * program..][..32], budget.to_bytes(), "{id}");
            assert_eq!(
                message[first + 1..][..11],
                [0, 9, 3, 0, 0, 0, 0, 0, 0, 0, 0],
                "{id}"
            );
        }
        assert_eq!(OWNER_FEE_LAMPORTS, 5_000);
        check_fee_limit("5000").unwrap();
        assert!(check_fee_limit("4999").is_err());
        assert!(check_fee_limit("-1").is_err());
        assert!(check_fee_limit("1.5").is_err());
    }

    #[test]
    fn a_refused_submission_keeps_the_bytes_and_the_identical_bytes_go_again() {
        let (book, owner) = (Book::default(), signer(1));
        let chain = Chain::new(&book);
        chain.refuse.set(true);
        // The RPC refused it and the ledger does not show it: unconfirmed, never pending.
        let first =
            unconfirmed(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap());
        // A newer blockhash is on offer; the retained bytes are still valid, so it is not used.
        chain.blockhash.set(2);
        chain.height.set(250);
        let again =
            unconfirmed(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap());
        assert_eq!(first, again);
        // Once the RPC accepts the identical bytes, they are pending.
        chain.refuse.set(false);
        assert_eq!(
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap()),
            first
        );
        // Three submissions of the identical bytes.
        let sent = chain.sent.borrow();
        assert_eq!(sent.len(), 3);
        assert!(sent.iter().all(|(wire, _)| *wire == sent[0].0));
    }

    #[test]
    fn a_result_on_the_ledger_is_final_and_sends_nothing() {
        for (status, settled) in [
            (Status::Finalized { failed: false }, Some(true)),
            (Status::Finalized { failed: true }, Some(false)),
            (Status::Pending, None),
        ] {
            let (book, owner) = (Book::default(), signer(1));
            let chain = Chain::new(&book);
            let signature =
                pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap());
            // Even past the last valid height, a known signature is never replaced.
            chain.status.set(status);
            chain.height.set(10_000);
            chain.blockhash.set(2);
            let outcome =
                send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap();
            assert_eq!(
                outcome,
                match settled {
                    Some(true) => Outcome::Settled { signature },
                    Some(false) => Outcome::Failed { signature },
                    None => Outcome::Pending { signature },
                }
            );
            assert_eq!(chain.sent.borrow().len(), 1);
            assert_eq!(book.load("a").unwrap().unwrap().signature, signature);
        }
    }

    #[test]
    fn only_a_lapse_prepares_a_replacement() {
        let (book, owner) = (Book::default(), signer(1));
        let chain = Chain::new(&book);
        let first =
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap());
        chain.blockhash.set(2);
        // The last valid height itself is not past it.
        chain.height.set(250);
        assert_eq!(
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap()),
            first
        );
        chain.height.set(251);
        // Past it, a setup is prepared again only with the proof of the owner's history that
        // the first one never ran: a second setup would restore an allowance that was spent.
        assert_eq!(
            send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap(),
            Outcome::Unresolved { signature: first }
        );
        chain.absent.set(true);
        let second =
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap());
        assert_ne!(first, second);
        let retained = book.load("a").unwrap().unwrap();
        assert_eq!(retained.signature, second);
        assert_eq!(retained.last_valid_height, 401);
        let sent = chain.sent.borrow();
        assert_eq!(sent.len(), 3);
        assert_ne!(sent[2].0, sent[0].0);
        assert!(sent[2].1);
    }

    /// An endpoint of another network decides nothing and gets no signed bytes. Its bank is past
    /// every bound and its history lists no transaction of this network, so without the question
    /// a recovery that ran would read as lapsed and never run, and would be signed again.
    #[test]
    fn an_endpoint_of_another_network_signs_sends_and_proves_nothing() {
        let (book, owner) = (Book::default(), signer(1));
        let chain = Chain::new(&book);
        let recover = Request::Steps(vec![OwnerStep::Recover {
            to: Address::new_from_array([8; 32]),
            amount: 2_500_000,
            decimals: 6,
        }]);
        let go = || {
            send(
                DEVNET,
                &chain,
                &book,
                &owner,
                &wallet(&owner),
                "a",
                &recover,
            )
        };
        // Mainnet's endpoint for a Devnet wallet: no step is signed or sent.
        chain
            .genesis
            .set("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d");
        let refused = go().unwrap_err();
        assert!(refused.config, "{}", refused.message);
        assert!(refused.message.contains("another network"));
        assert!(book.load("a").unwrap().is_none());
        assert!(chain.sent.borrow().is_empty());
        // An endpoint that does not state its network is an uncertain error, and signs nothing.
        chain.genesis.set("");
        let unread = go().unwrap_err();
        assert!(!unread.config, "{}", unread.message);
        assert!(unread.message.contains("did not answer"));
        assert!(book.load("a").unwrap().is_none());
        // On the wallet's network the step is sent. It then lapses there with no status.
        chain
            .genesis
            .set("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG");
        let first = pending(go().unwrap());
        let kept = book.load("a").unwrap().unwrap();
        chain.height.set(251);
        chain.blockhash.set(2);
        // The other network's history lists no such transaction. It proves nothing: the retained
        // transaction is neither replaced nor sent there.
        chain.absent.set(true);
        chain
            .genesis
            .set("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d");
        assert!(go().unwrap_err().message.contains("another network"));
        assert_eq!(book.load("a").unwrap().unwrap(), kept);
        assert_eq!(chain.sent.borrow().len(), 1);
        // The client's status reads nothing from it either: it would call the step lapsed.
        let status = |id| crate::owner_client::status_on(&chain, &book, DEVNET, id);
        assert!(status("a").unwrap_err().message.contains("another network"));
        assert!(
            status("none")
                .unwrap_err()
                .message
                .contains("No owner transaction")
        );
        // A network id that is no Solana id matches no endpoint.
        assert!(
            send(
                "solana:",
                &chain,
                &book,
                &owner,
                &wallet(&owner),
                "a",
                &recover
            )
            .is_err()
        );
        // The wallet's own network proves the absence, and the step is signed again.
        chain
            .genesis
            .set("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG");
        assert_eq!(status("a").unwrap()["resolution"], "lapsed");
        assert_ne!(pending(go().unwrap()), first);
    }

    /// A recovery moves its amount again when it runs twice. After a lapse with no status, it is
    /// prepared again only when the wallet's history proves that the first one never ran.
    #[test]
    fn a_step_that_would_act_twice_is_replaced_only_with_proof_that_it_never_ran() {
        let (book, owner) = (Book::default(), signer(1));
        let chain = Chain::new(&book);
        let recover = Request::Steps(vec![OwnerStep::Recover {
            to: Address::new_from_array([8; 32]),
            amount: 2_500_000,
            decimals: 6,
        }]);
        let go = || {
            send(
                DEVNET,
                &chain,
                &book,
                &owner,
                &wallet(&owner),
                "a",
                &recover,
            )
            .unwrap()
        };
        let first = pending(go());
        let kept = book.load("a").unwrap().unwrap();
        // The blockhash lapsed and the node answers no status. Its history proves nothing:
        // the request is unresolved, nothing is signed or sent, and the journal keeps the
        // transaction that the owner signed.
        chain.height.set(251);
        chain.blockhash.set(2);
        for _ in 0..2 {
            assert_eq!(go(), Outcome::Unresolved { signature: first });
        }
        assert_eq!(chain.sent.borrow().len(), 1);
        assert_eq!(book.load("a").unwrap().unwrap(), kept);
        // A node that refuses the history proves nothing either, and the request keeps its
        // transaction: no error replaces the unresolved answer.
        chain.unreadable.set(true);
        chain.absent.set(true);
        assert_eq!(go(), Outcome::Unresolved { signature: first });
        chain.unreadable.set(false);
        // The history proves that it never ran: a replacement is signed and retained.
        let second = pending(go());
        assert_ne!(second, first);
        assert_eq!(chain.sent.borrow().len(), 2);
        assert_eq!(book.load("a").unwrap().unwrap().signature, second);
        // A stop leaves the wallet as one stop does: its lapse needs no such proof.
        chain.absent.set(false);
        let stop = Request::Steps(vec![OwnerStep::Stop]);
        chain.height.set(300);
        let stopped =
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "b", &stop).unwrap());
        chain.height.set(451);
        chain.blockhash.set(3);
        let again =
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "b", &stop).unwrap());
        assert_ne!(again, stopped);
    }

    #[test]
    fn a_request_id_names_one_step_of_one_owner() {
        let (book, owner) = (Book::default(), signer(1));
        let chain = Chain::new(&book);
        send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &SETUP).unwrap();
        let other = Request::Setup {
            allowance: 5_000_001,
            decimals: 6,
        };
        assert!(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &other).is_err());
        let stop = Request::Steps(vec![OwnerStep::Stop]);
        assert!(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "a", &stop).is_err());
        let stopped =
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "b", &stop).unwrap());
        // The same step under another id is another transaction, on the same blockhash too.
        let again =
            pending(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "b2", &stop).unwrap());
        assert_ne!(stopped, again);
        assert!(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "b 3", &stop).is_err());
        // Another key signs no step of this wallet, and an id is bounded.
        assert!(
            send(
                DEVNET,
                &chain,
                &book,
                &signer(4),
                &wallet(&owner),
                "c",
                &SETUP
            )
            .is_err()
        );
        assert!(send(DEVNET, &chain, &book, &owner, &wallet(&owner), "", &SETUP).is_err());
        assert!(
            send(
                DEVNET,
                &chain,
                &book,
                &owner,
                &wallet(&owner),
                &"x".repeat(129),
                &SETUP
            )
            .is_err()
        );
        assert_eq!(chain.sent.borrow().len(), 3);
    }
}
