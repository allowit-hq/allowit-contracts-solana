//! The owner's transactions on a ledger: LiteSVM runs the SPL Token and System programs in
//! process, behind the `owner::Ledger` that the workflow reads and writes. The ledger here
//! finalizes at once; the test moves its block height and loses its submissions.
#[path = "common/lighthouse.rs"]
mod lighthouse;

use allowit_core::vendor::{
    KeyProvider,
    error::{Error, Result},
    runtime::Signer,
};
use allowit_solana::{
    KEYS, KeySigner,
    native::{Address, OwnerStep, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM, Wallet},
    owner::{self, Journal, Ledger, Observation, Outcome, Recent, Request, Retained, Status},
};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_signature::Signature;
use solana_transaction::Transaction;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

const DECIMALS: u8 = 6;

fn signer(seed: u8) -> KeySigner {
    KeySigner(KEYS.derive(&[seed; 32]).unwrap())
}
fn address(signer: &KeySigner) -> Address {
    signer.identity().parse().unwrap()
}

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

/// LiteSVM as the owner's ledger. `height` is the finalized block height that it reports;
/// `lose` drops submissions before they reach the programs.
struct Svm {
    svm: RefCell<LiteSVM>,
    height: Cell<u64>,
    /// How many blocks the newest bank is ahead of the finalized one.
    tip_lead: Cell<u64>,
    lose: Cell<bool>,
    submissions: Cell<usize>,
    /// A node that keeps a short history: it answers no status for a transaction that ran.
    forgets: Cell<bool>,
    /// Whether the wallet's history proves that a lapsed transaction never ran.
    absent: Cell<bool>,
    /// The node refuses every read of its confirmed bank.
    unread: Cell<bool>,
}
impl Ledger for Svm {
    fn newest_accounts(&self, addresses: &[Address]) -> Result<Vec<Option<owner::Account>>> {
        if self.unread.get() {
            return Err(Error::uncertain("rate limited (HTTP 429)"));
        }
        addresses.iter().map(|at| self.account(at)).collect()
    }
    fn network_genesis(&self) -> Result<String> {
        Ok("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG".into())
    }
    fn account(&self, at: &Address) -> Result<Option<owner::Account>> {
        Ok(self.svm.borrow().get_account(at).map(|a| owner::Account {
            lamports: a.lamports,
            owner: a.owner,
            data: a.data,
        }))
    }
    fn deposit(&self, len: u64) -> Result<u64> {
        Ok(self
            .svm
            .borrow()
            .minimum_balance_for_rent_exemption(len as usize))
    }
    fn recent(&self) -> Result<Recent> {
        Ok(Recent {
            blockhash: self.svm.borrow().latest_blockhash(),
            last_valid_height: self.height.get() + 150,
        })
    }
    fn tip(&self) -> Result<u64> {
        Ok(self.height.get() + self.tip_lead.get())
    }
    fn submit(&self, wire: &[u8]) -> Result<()> {
        self.submissions.set(self.submissions.get() + 1);
        if self.lose.get() {
            return Err(Error::usage("lost"));
        }
        let tx =
            wincode::deserialize::<Transaction>(wire).map_err(|_| Error::usage("undecodable"))?;
        self.svm
            .borrow_mut()
            .send_transaction(tx)
            .map(|_| ())
            .map_err(|e| Error::usage(format!("{:?}", e.err)))
    }
    fn observe(&self, signature: &[u8; 64]) -> Result<Observation> {
        let svm = self.svm.borrow();
        let status = match svm.get_transaction(&Signature::from(*signature)) {
            _ if self.forgets.get() => Status::Unknown,
            None => Status::Unknown,
            Some(result) => Status::Finalized {
                failed: result.is_err(),
            },
        };
        Ok(Observation {
            status,
            finalized_height: self.height.get(),
        })
    }
    fn never_ran(&self, _: &[u8; 64], _: &Address, _: u64) -> Result<bool> {
        Ok(self.absent.get())
    }
}

struct Fixture {
    ledger: Svm,
    book: Book,
    owner: KeySigner,
    wallet: Wallet,
}
/// What the owner's associated token account of the fixture's mint holds at the start: a
/// refill moves its tokens into the wallet.
const OWNER_TOKENS: u64 = 10_000_000;

fn fixture() -> Fixture {
    let mut svm = LiteSVM::new();
    lighthouse::install(&mut svm);
    let owner = signer(1);
    svm.airdrop(&address(&owner), 10_000_000_000).unwrap();
    let mint = Address::new_from_array([9; 32]);
    let mut data = vec![0u8; 82];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..36].copy_from_slice(address(&owner).as_ref());
    data[44] = DECIMALS;
    data[45] = 1;
    let lamports = svm.minimum_balance_for_rent_exemption(82);
    svm.set_account(
        mint,
        Account {
            lamports,
            data,
            owner: TOKEN_PROGRAM,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    let wallet = Wallet {
        owner: address(&owner),
        mint,
        agent: address(&signer(2)),
        server: address(&signer(3)),
    };
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(address(&owner).as_ref());
    data[64..72].copy_from_slice(&OWNER_TOKENS.to_le_bytes());
    data[108] = 1;
    let lamports = svm.minimum_balance_for_rent_exemption(165);
    svm.set_account(
        allowit_solana::vault::associated_token_account(&wallet.owner, &mint),
        Account {
            lamports,
            data,
            owner: TOKEN_PROGRAM,
            executable: false,
            rent_epoch: 0,
        },
    )
    .unwrap();
    Fixture {
        ledger: Svm {
            svm: RefCell::new(svm),
            height: Cell::new(1_000),
            tip_lead: Cell::new(0),
            lose: Cell::new(false),
            submissions: Cell::new(0),
            forgets: Cell::new(false),
            absent: Cell::new(false),
            unread: Cell::new(false),
        },
        book: Book::default(),
        owner,
        wallet,
    }
}
impl Fixture {
    fn send(&self, id: &str, request: &Request) -> Outcome {
        owner::send(
            allowit_solana::DEVNET,
            &self.ledger,
            &self.book,
            &self.owner,
            &self.wallet,
            id,
            request,
        )
        .unwrap()
    }
    /// The tokens that the account at `at` holds, 0 without one.
    fn tokens(&self, at: &Address) -> u64 {
        self.ledger
            .svm
            .borrow()
            .get_account(at)
            .filter(|account| account.data.len() == TOKEN_ACCOUNT_LEN as usize)
            .map_or(0, |account| {
                u64::from_le_bytes(account.data[64..72].try_into().unwrap())
            })
    }
    /// The delegate and the allowance of the wallet's token account, if it exists.
    fn approval(&self) -> Option<(Option<Address>, u64)> {
        let data = self
            .ledger
            .svm
            .borrow()
            .get_account(&self.wallet.token_account())?
            .data;
        if data.len() != TOKEN_ACCOUNT_LEN as usize {
            return None;
        }
        let delegate = (data[72..76] == [1, 0, 0, 0])
            .then(|| Address::new_from_array(data[76..108].try_into().unwrap()));
        Some((
            delegate,
            u64::from_le_bytes(data[121..129].try_into().unwrap()),
        ))
    }
}
const SETUP: Request = Request::Setup {
    allowance: 5_000_000,
    decimals: DECIMALS,
};

#[test]
fn a_setup_settles_once_and_its_repeat_signs_nothing() {
    let f = fixture();
    let Outcome::Pending { signature } = f.send("setup", &SETUP) else {
        panic!("a new setup is pending");
    };
    assert_eq!(
        f.approval(),
        Some((Some(f.wallet.delegate()), 5_000_000)),
        "the setup opened the account and approved the delegate"
    );
    // The repeat reads the ledger's result; a newer blockhash and height change nothing.
    f.ledger.svm.borrow_mut().expire_blockhash();
    f.ledger.height.set(5_000);
    assert_eq!(f.send("setup", &SETUP), Outcome::Settled { signature });
    assert_eq!(f.ledger.submissions.get(), 1);
}

#[test]
fn a_lost_setup_goes_again_as_the_same_bytes_and_settles() {
    let f = fixture();
    f.ledger.lose.set(true);
    // The RPC did not accept it: unconfirmed, never pending.
    let Outcome::Unconfirmed { signature } = f.send("setup", &SETUP) else {
        panic!("a lost setup is unconfirmed");
    };
    assert_eq!(f.approval(), None);
    f.ledger.lose.set(false);
    assert_eq!(f.send("setup", &SETUP), Outcome::Pending { signature });
    assert_eq!(f.send("setup", &SETUP), Outcome::Settled { signature });
    assert_eq!(f.approval(), Some((Some(f.wallet.delegate()), 5_000_000)));
    assert_eq!(f.ledger.submissions.get(), 2);
}

#[test]
fn a_lapsed_setup_is_prepared_again_and_the_old_bytes_cannot_run() {
    let f = fixture();
    f.ledger.lose.set(true);
    let Outcome::Unconfirmed { signature: first } = f.send("setup", &SETUP) else {
        panic!("a lost setup is unconfirmed");
    };
    let old = f.book.load("setup").unwrap().unwrap().wire;
    // The blockhash expires and the finalized height passes its last valid height.
    f.ledger.lose.set(false);
    f.ledger.svm.borrow_mut().expire_blockhash();
    f.ledger.height.set(1_151);
    // The owner's history proves that the lost setup never ran.
    assert_eq!(
        f.send("setup", &SETUP),
        Outcome::Unresolved { signature: first }
    );
    f.ledger.absent.set(true);
    let Outcome::Pending { signature: second } = f.send("setup", &SETUP) else {
        panic!("the replacement is pending");
    };
    assert_ne!(first, second);
    assert_eq!(
        f.send("setup", &SETUP),
        Outcome::Settled { signature: second }
    );
    assert_eq!(f.approval(), Some((Some(f.wallet.delegate()), 5_000_000)));
    // The ledger refuses the lapsed bytes.
    assert!(f.ledger.submit(&old).is_err());
}

/// The owner takes so long to sign that the blockhash is about to expire. The finalized bank is
/// behind and would still take the step. It is refused before it is saved or sent, so a new
/// step can be signed.
#[test]
fn a_step_that_is_signed_shortly_before_its_end_is_not_sent() {
    let f = fixture();
    f.ledger.tip_lead.set(142);
    let late = owner::send(
        allowit_solana::DEVNET,
        &f.ledger,
        &f.book,
        &f.owner,
        &f.wallet,
        "setup",
        &SETUP,
    )
    .unwrap_err();
    assert_eq!(late.api_code.as_deref(), Some("owner_transaction_expired"));
    assert_eq!(f.ledger.submissions.get(), 0);
    assert!(f.book.load("setup").unwrap().is_none());
    f.ledger.tip_lead.set(141);
    assert!(matches!(f.send("setup", &SETUP), Outcome::Pending { .. }));
    // The step was sent. The newest height now holds nothing back: the ledger decides.
    f.ledger.tip_lead.set(150);
    assert!(matches!(f.send("setup", &SETUP), Outcome::Settled { .. }));
}

#[test]
fn a_refill_adds_to_what_is_left_and_its_repeat_adds_nothing_more() {
    let f = fixture();
    f.send("setup", &SETUP);
    let refill = Request::Refill {
        units: 2_000_000,
        decimals: DECIMALS,
    };
    let ata = allowit_solana::vault::associated_token_account(&f.wallet.owner, &f.wallet.mint);
    let Outcome::Pending { signature } = f.send("refill", &refill) else {
        panic!("a new refill is pending");
    };
    assert_eq!(f.approval(), Some((Some(f.wallet.delegate()), 7_000_000)));
    // The refill moved its tokens from the owner's associated token account into the wallet.
    assert_eq!(f.tokens(&f.wallet.token_account()), 2_000_000);
    assert_eq!(f.tokens(&ata), OWNER_TOKENS - 2_000_000);
    // The repeat is the same request although the ledger's allowance has changed since.
    let submissions = f.ledger.submissions.get();
    assert_eq!(f.send("refill", &refill), Outcome::Settled { signature });
    assert_eq!(f.approval(), Some((Some(f.wallet.delegate()), 7_000_000)));
    assert_eq!(f.ledger.submissions.get(), submissions);
    // Another amount under the id is another request, and a refill of nothing is none.
    let other = Request::Refill {
        units: 2_000_001,
        decimals: DECIMALS,
    };
    assert!(
        owner::send(
            allowit_solana::DEVNET,
            &f.ledger,
            &f.book,
            &f.owner,
            &f.wallet,
            "refill",
            &other
        )
        .is_err()
    );
    let nothing = Request::Refill {
        units: 0,
        decimals: DECIMALS,
    };
    assert!(
        owner::send(
            allowit_solana::DEVNET,
            &f.ledger,
            &f.book,
            &f.owner,
            &f.wallet,
            "nothing",
            &nothing
        )
        .is_err()
    );
    // An owner whose associated token account holds less than the amount signs nothing.
    let more = Request::Refill {
        units: OWNER_TOKENS,
        decimals: DECIMALS,
    };
    let submissions = f.ledger.submissions.get();
    let error = owner::send(
        allowit_solana::DEVNET,
        &f.ledger,
        &f.book,
        &f.owner,
        &f.wallet,
        "more",
        &more,
    )
    .unwrap_err();
    assert_eq!(error.api_code.as_deref(), Some(owner::OWNER_BALANCE_LOW));
    assert!(f.book.load("more").unwrap().is_none());
    assert_eq!(f.ledger.submissions.get(), submissions);
    // A paused wallet: the refill adds to the kept allowance and resumes it.
    let pause = Request::Steps(vec![OwnerStep::Pause {
        allowance: 7_000_000,
        decimals: DECIMALS,
    }]);
    f.send("pause", &pause);
    assert_eq!(
        f.approval(),
        Some((Some(f.wallet.paused_delegate()), 7_000_000))
    );
    f.send("resume", &refill);
    assert_eq!(f.approval(), Some((Some(f.wallet.delegate()), 9_000_000)));
    assert_eq!(f.tokens(&f.wallet.token_account()), 4_000_000);
    // A stopped wallet names no delegate of its installation: it is set up again, and a refill
    // signs nothing.
    f.send("stop", &Request::Steps(vec![OwnerStep::Stop]));
    assert_eq!(f.approval(), Some((None, 0)));
    assert!(
        owner::send(
            allowit_solana::DEVNET,
            &f.ledger,
            &f.book,
            &f.owner,
            &f.wallet,
            "stopped",
            &refill
        )
        .is_err()
    );
    assert!(f.book.load("stopped").unwrap().is_none());
}

/// A refill asserts the allowance that it raises: a payment that spends from it between the
/// owner's signature and the refill's execution fails the refill, and nothing moves.
#[test]
fn a_refill_fails_whole_when_the_allowance_changed_before_it_runs() {
    let f = fixture();
    f.send("setup", &SETUP);
    let step = owner::refill_step(&f.ledger, &f.wallet, 2_000_000, DECIMALS).unwrap();
    assert_eq!(
        step,
        OwnerStep::Fund {
            amount: 2_000_000,
            allowance: 5_000_000,
            decimals: DECIMALS,
            paused: false,
        }
    );
    // The owner approves another allowance meanwhile, as a payment would spend from it.
    f.send(
        "other",
        &Request::Steps(vec![OwnerStep::Approve {
            allowance: 4_000_000,
            decimals: DECIMALS,
        }]),
    );
    let refill = Request::Steps(vec![step]);
    let Outcome::Unconfirmed { signature } = f.send("refill", &refill) else {
        panic!("the ledger refuses the refill");
    };
    assert_eq!(f.send("refill", &refill), Outcome::Failed { signature });
    assert_eq!(f.approval(), Some((Some(f.wallet.delegate()), 4_000_000)));
    assert_eq!(f.tokens(&f.wallet.token_account()), 0);
}

/// A refill that ran on a node that then forgot its status must not be approved a second time:
/// a second approval reads the raised allowance and adds the amount again.
#[test]
fn an_unresolved_refill_is_not_replaced_and_adds_its_amount_once() {
    let f = fixture();
    f.send("setup", &SETUP);
    let refill = Request::Refill {
        units: 2_000_000,
        decimals: DECIMALS,
    };
    let Outcome::Pending { signature } = f.send("refill", &refill) else {
        panic!("a new refill is pending");
    };
    assert_eq!(f.approval(), Some((Some(f.wallet.delegate()), 7_000_000)));
    let kept = f.book.load("refill").unwrap().unwrap();
    // Its blockhash lapsed, the node answers no status for it, and its history proves nothing.
    f.ledger.forgets.set(true);
    f.ledger.svm.borrow_mut().expire_blockhash();
    f.ledger.height.set(1_151);
    let submissions = f.ledger.submissions.get();
    for _ in 0..2 {
        assert_eq!(f.send("refill", &refill), Outcome::Unresolved { signature });
    }
    // Nothing was signed or sent, the allowance is what the owner approved, and the journal
    // keeps the transaction that the owner signed.
    assert_eq!(f.ledger.submissions.get(), submissions);
    assert_eq!(f.approval(), Some((Some(f.wallet.delegate()), 7_000_000)));
    assert_eq!(f.book.load("refill").unwrap().unwrap(), kept);
    // A node that keeps the history resolves the same request ID: the refill settled.
    f.ledger.forgets.set(false);
    assert_eq!(f.send("refill", &refill), Outcome::Settled { signature });

    // A refill that was lost before it reached the ledger: with the history's proof that it
    // never ran, its replacement adds the amount once.
    f.ledger.lose.set(true);
    let Outcome::Unconfirmed { signature: lost } = f.send("again", &refill) else {
        panic!("a lost refill is unconfirmed");
    };
    f.ledger.lose.set(false);
    f.ledger.svm.borrow_mut().expire_blockhash();
    f.ledger.height.set(1_500);
    assert_eq!(
        f.send("again", &refill),
        Outcome::Unresolved { signature: lost }
    );
    f.ledger.absent.set(true);
    let Outcome::Pending { signature: second } = f.send("again", &refill) else {
        panic!("the replacement is pending");
    };
    assert_ne!(second, lost);
    assert_eq!(f.approval(), Some((Some(f.wallet.delegate()), 9_000_000)));
}

#[test]
fn a_refill_of_a_wallet_that_was_never_set_up_signs_nothing() {
    let f = fixture();
    let refill = Request::Refill {
        units: 1,
        decimals: DECIMALS,
    };
    assert!(
        owner::send(
            allowit_solana::DEVNET,
            &f.ledger,
            &f.book,
            &f.owner,
            &f.wallet,
            "refill",
            &refill
        )
        .is_err()
    );
    assert!(f.book.load("refill").unwrap().is_none());
    assert_eq!(f.ledger.submissions.get(), 0);
}

#[test]
fn the_owner_stops_and_a_failed_step_is_final() {
    let f = fixture();
    f.send("setup", &SETUP);
    let stop = Request::Steps(vec![OwnerStep::Stop]);
    let Outcome::Pending { signature } = f.send("stop", &stop) else {
        panic!("a new stop is pending");
    };
    assert_eq!(f.send("stop", &stop), Outcome::Settled { signature });
    assert_eq!(f.approval(), Some((None, 0)));
    // Recovering more than the account holds fails on the ledger: the id keeps that result.
    let recover = Request::Steps(vec![OwnerStep::Recover {
        to: f.wallet.token_account(),
        amount: 1,
        decimals: DECIMALS,
    }]);
    assert!(
        owner::send(
            allowit_solana::DEVNET,
            &f.ledger,
            &f.book,
            &f.owner,
            &f.wallet,
            "recover",
            &recover
        )
        .is_err(),
        "a recovery into the wallet's own account is refused before signing"
    );
    let submissions = f.ledger.submissions.get();
    let close_twice = Request::Steps(vec![OwnerStep::Close, OwnerStep::Close]);
    // This ledger answers the submission of a failing transaction with an error and records it
    // as failed: the submission is unconfirmed, and the ledger's record then decides.
    let Outcome::Unconfirmed { signature } = f.send("close", &close_twice) else {
        panic!("a refused close is unconfirmed");
    };
    assert_eq!(f.send("close", &close_twice), Outcome::Failed { signature });
    assert_eq!(f.ledger.submissions.get(), submissions + 1);
    assert!(
        f.approval().is_some(),
        "a failed transaction closed nothing"
    );
}

/// The setup pays two deposits and its fee, and a refill pays its fee. An owner who holds less
/// SOL is refused before a signature: nothing is sent and nothing is kept.
#[test]
fn a_setup_and_a_refill_without_their_sol_are_refused_before_a_signature() {
    let f = fixture();
    let hold = |lamports: u64| {
        let account = Account {
            lamports,
            ..Account::default()
        };
        let mut svm = f.ledger.svm.borrow_mut();
        svm.set_account(f.wallet.owner, account).unwrap();
    };
    let send = |id: &str, request: &Request| {
        owner::send(
            allowit_solana::DEVNET,
            &f.ledger,
            &f.book,
            &f.owner,
            &f.wallet,
            id,
            request,
        )
    };
    let refused = |request: &Request| {
        let error = send("low", request).unwrap_err();
        assert_eq!(
            error.api_code.as_deref(),
            Some("owner_balance_low"),
            "{}",
            error.message
        );
        error.message
    };
    let deposit = |len| f.ledger.deposit(len).unwrap();
    let (opens, least) = (deposit(TOKEN_ACCOUNT_LEN) + deposit(355), deposit(0));
    // No account, the fee alone, and the deposits without what the account must keep.
    for lamports in [
        0,
        5_000,
        opens + 4_999,
        opens + 5_001,
        opens + 5_000 + least - 1,
    ] {
        hold(lamports);
        assert!(refused(&SETUP).contains(" SOL for account deposits, "));
    }
    assert_eq!(
        (f.ledger.submissions.get(), f.book.0.borrow().len()),
        (0, 0)
    );
    // Exactly enough, and the account keeps its minimum.
    hold(opens + 5_000 + least);
    assert!(matches!(send("setup", &SETUP), Ok(Outcome::Pending { .. })));
    let refill = Request::Refill {
        units: 1_000_000,
        decimals: DECIMALS,
    };
    for lamports in [0, 4_999, least + 4_999] {
        hold(lamports);
        refused(&refill);
    }
    // A balance that cannot be read refuses nothing: the node decides.
    hold(0);
    f.ledger.unread.set(true);
    let sent = f.ledger.submissions.get();
    assert!(send("unread", &refill).is_ok());
    assert_eq!(f.ledger.submissions.get(), sent + 1);
    f.ledger.unread.set(false);
    hold(least + 5_000);
    assert!(matches!(
        send("refill", &refill),
        Ok(Outcome::Pending { .. })
    ));
}
