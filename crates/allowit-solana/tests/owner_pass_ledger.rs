//! One pass of an owner-signed step through the caller's journal (Core's `run_owner_step`), on
//! a ledger: the record before the send, the receipt, the send cutoff and the proof of a lapse.
mod common;
use allowit_core::vendor::runtime::{
    OWNER_TRANSACTION_EXPIRED, OwnerSigned, OwnerStepJournal, OwnerStepState,
};
use common::*;

/// The journal of one step, as a host keeps it: the bytes of the last save, and how many
/// transactions the ledger had been handed at each save.
struct Kept<'a> {
    record: Option<Vec<u8>>,
    chain: &'a Svm,
    submissions_at_save: Vec<usize>,
    /// The save, by its number from zero, that the store refuses.
    refuse_save: Option<usize>,
    saves: usize,
}
impl<'a> Kept<'a> {
    fn new(f: &'a Fixture) -> Self {
        Self {
            record: None,
            chain: &f.chain,
            submissions_at_save: Vec::new(),
            refuse_save: None,
            saves: 0,
        }
    }
    fn text(&self) -> String {
        String::from_utf8(self.record.clone().expect("a record")).unwrap()
    }
}
impl OwnerStepJournal for Kept<'_> {
    fn load(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.record.clone())
    }
    fn save(&mut self, record: &[u8]) -> Result<()> {
        let number = self.saves;
        self.saves += 1;
        if self.refuse_save == Some(number) {
            return Err(Error::config("The store kept nothing"));
        }
        self.submissions_at_save
            .push(self.chain.0.lock().unwrap().submissions);
        self.record = Some(record.to_vec());
        Ok(())
    }
}

/// A pause that the owner signed at `NOW`. Its send cutoff is one blockhash later.
fn signed_pause(f: &Fixture, i: &Installation) -> (OwnerSigned, u64) {
    let step = f
        .runtime
        .prepare_owner(i, OwnerAction::SetPause { paused: true }, 5_000, NOW)
        .unwrap();
    let info = step.0.provider().owner_info(&step.0).unwrap();
    let message = STANDARD.decode(&info.signing_payload).unwrap();
    let mut wire = vec![1u8];
    wire.extend(f.owner.sign_bytes(&message).unwrap());
    wire.extend(message);
    let signed = f
        .runtime
        .read_owner_signed(&step, STANDARD.encode(wire).as_bytes())
        .unwrap();
    (signed, info.expires_at)
}
fn state(
    f: &Fixture,
    journal: &mut Kept<'_>,
    p: &OwnerSigned,
    on: &Installation,
    now: u64,
) -> OwnerStepState {
    f.runtime
        .run_owner_step(journal, p, Some(on), now)
        .unwrap()
        .state
}
fn submissions(f: &Fixture) -> usize {
    f.chain.0.lock().unwrap().submissions
}

/// The first pass records the step as possibly sent before the bytes leave, sends it and
/// answers that it is pending. The next pass reads its receipt and sends nothing. A wallet of
/// this rail gives no notice.
#[test]
fn a_pass_records_the_step_before_it_sends_and_the_next_pass_reads_its_receipt() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, _) = signed_pause(&f, &i);
    let before = submissions(&f);
    let mut journal = Kept::new(&f);
    let first = f
        .runtime
        .run_owner_step(&mut journal, &signed, Some(&i), NOW)
        .unwrap();
    assert!(matches!(first.state, OwnerStepState::Pending));
    assert!(first.warnings.is_empty());
    assert!(f.runtime.owner_warnings(&i).unwrap().is_empty());
    assert_eq!(submissions(&f), before + 1);
    // The first save came before the send, the second after it.
    assert_eq!(journal.submissions_at_save, [before, before + 1]);
    assert!(
        journal.text().contains("\"sent\":\"accepted\""),
        "{}",
        journal.text()
    );
    let settled = state(&f, &mut journal, &signed, &i, NOW + 1);
    assert!(matches!(settled, OwnerStepState::Settled(_)));
    assert_eq!(submissions(&f), before + 1);
    // The record keeps no receipt: a later pass reads it again.
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, NOW + 2),
        OwnerStepState::Settled(_)
    ));
}

/// A step that never left and is at its send cutoff is refused for good, with the typed code:
/// nothing is sent and nothing is recorded.
#[test]
fn a_step_that_never_left_is_refused_for_good_at_its_cutoff() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, expires_at) = signed_pause(&f, &i);
    let before = submissions(&f);
    let mut journal = Kept::new(&f);
    // The pass's clock is one second after the caller's: the second before the cutoff is late.
    for now in [expires_at - 1, expires_at, expires_at + 600] {
        let refused = f
            .runtime
            .run_owner_step(&mut journal, &signed, Some(&i), now)
            .map(|pass| pass.state)
            .unwrap_err();
        assert_eq!(
            refused.api_code.as_deref(),
            Some(OWNER_TRANSACTION_EXPIRED),
            "{now}"
        );
    }
    assert_eq!(submissions(&f), before);
    assert!(journal.record.is_none());
}

/// The clock is before the cutoff, but the network was faster than measured: the newest bank is
/// near the end of the blockhash, and the finalized bank is behind and would still take the step.
/// A step that never left is refused with the typed code, and nothing is recorded. A step that
/// possibly left keeps its recovery: the same bytes go again.
#[test]
fn a_first_send_near_the_end_of_the_blockhash_is_refused_and_a_repeat_is_not() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, _) = signed_pause(&f, &i);
    let before = submissions(&f);
    let mut journal = Kept::new(&f);
    f.chain.0.lock().unwrap().tip_lead = 142;
    let refused = f
        .runtime
        .run_owner_step(&mut journal, &signed, Some(&i), NOW)
        .map(|pass| pass.state)
        .unwrap_err();
    assert_eq!(refused.api_code.as_deref(), Some(OWNER_TRANSACTION_EXPIRED));
    assert_eq!(submissions(&f), before);
    assert!(journal.record.is_none());

    {
        let mut state = f.chain.0.lock().unwrap();
        state.tip_lead = 141;
        state.lose = true;
    }
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, NOW),
        OwnerStepState::Pending
    ));
    assert_eq!(submissions(&f), before + 1);
    f.chain.0.lock().unwrap().tip_lead = 149;
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, NOW + 1),
        OwnerStepState::Pending
    ));
    assert_eq!(submissions(&f), before + 2);
}

/// A send whose outcome is not known leaves the step possibly sent: the next pass sends the
/// same bytes again. At the cutoff the step closes and is never sent again. It stays pending
/// while the ledger's finalized height is within its blockhash. With a finalized height past
/// the blockhash and a history that lists other transactions of the owner and not this one,
/// the step lapsed, and the record keeps that.
#[test]
fn a_step_whose_send_is_uncertain_closes_at_its_cutoff_and_lapses_by_the_owners_history() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, expires_at) = signed_pause(&f, &i);
    let before = submissions(&f);
    let mut journal = Kept::new(&f);
    f.chain.0.lock().unwrap().lose = true;
    for sends in 1..=2 {
        assert!(matches!(
            state(&f, &mut journal, &signed, &i, NOW + sends as u64),
            OwnerStepState::Pending
        ));
        assert_eq!(submissions(&f), before + sends);
        assert!(journal.text().contains("\"sent\":\"possiblySent\""));
    }
    // At the cutoff: closed, and no send, also from a ledger that would take the step now.
    f.chain.0.lock().unwrap().lose = false;
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, expires_at),
        OwnerStepState::Pending
    ));
    assert_eq!(submissions(&f), before + 2);
    assert!(
        journal.text().contains("\"closed\":true"),
        "{}",
        journal.text()
    );
    // Past the blockhash, the owner's history decides: it lists other transactions of the
    // owner and not this one.
    f.chain.0.lock().unwrap().height += 151;
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, expires_at + 6),
        OwnerStepState::Lapsed
    ));
    assert!(journal.text().contains("\"sent\":\"lapsed\""));
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, expires_at + 7),
        OwnerStepState::Lapsed
    ));
    assert_eq!(submissions(&f), before + 2);
}

/// A step that possibly left and whose receipt the ledger holds is settled also past its
/// cutoff: the receipt is the step's result, whatever the clock says.
#[test]
fn a_receipt_ends_a_step_past_its_cutoff() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, expires_at) = signed_pause(&f, &i);
    let mut journal = Kept::new(&f);
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, NOW),
        OwnerStepState::Pending
    ));
    f.chain.0.lock().unwrap().height += 500;
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, expires_at + 600),
        OwnerStepState::Settled(_)
    ));
}

/// The record binds the signed bytes and the installation: a pass with the record of another
/// step, or of the same step on no installation, is refused and sends nothing.
#[test]
fn a_record_of_other_bytes_or_of_another_installation_is_refused() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, _) = signed_pause(&f, &i);
    let mut journal = Kept::new(&f);
    f.chain.0.lock().unwrap().lose = true;
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, NOW),
        OwnerStepState::Pending
    ));
    let sent = submissions(&f);
    let other_installation = f
        .runtime
        .run_owner_step(&mut journal, &signed, None, NOW)
        .map(|pass| pass.state)
        .unwrap_err();
    assert!(other_installation.message.contains("another installation"));
    // The same pause over a later blockhash is another transaction.
    f.chain.0.lock().unwrap().svm.expire_blockhash();
    let resume = f
        .runtime
        .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 5_000, NOW)
        .unwrap();
    let info = resume.0.provider().owner_info(&resume.0).unwrap();
    let message = STANDARD.decode(&info.signing_payload).unwrap();
    let mut wire = vec![1u8];
    wire.extend(f.owner.sign_bytes(&message).unwrap());
    wire.extend(message);
    let other = f
        .runtime
        .read_owner_signed(&resume, STANDARD.encode(wire).as_bytes())
        .unwrap();
    let other_bytes = f
        .runtime
        .run_owner_step(&mut journal, &other, Some(&i), NOW)
        .map(|pass| pass.state)
        .unwrap_err();
    assert!(other_bytes.message.contains("other signed bytes"));
    assert_eq!(submissions(&f), sent);
}

/// A closed step that can no longer run and whose history proves nothing ends without a
/// result: the rail claims no lapse of it. The record keeps that end, every later pass looks
/// the receipt up once more, and a receipt that answers late is the step's result.
#[test]
fn a_closed_step_whose_history_proves_nothing_ends_without_a_result() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, expires_at) = signed_pause(&f, &i);
    let mut journal = Kept::new(&f);
    f.chain.0.lock().unwrap().lose = true;
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, NOW),
        OwnerStepState::Pending
    ));
    let sent = submissions(&f);
    // Within its blockhash the closed step can still run: pending.
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, expires_at),
        OwnerStepState::Pending
    ));
    {
        let mut state = f.chain.0.lock().unwrap();
        state.height += 151;
        // A ledger that does not keep the owner's history.
        state.named.clear();
    }
    for now in [expires_at + 5, expires_at + 6] {
        assert!(matches!(
            state(&f, &mut journal, &signed, &i, now),
            OwnerStepState::Ended
        ));
    }
    assert!(
        journal.text().contains("\"sent\":\"ended\""),
        "{}",
        journal.text()
    );
    // The step ran after all, and a node holds its receipt now.
    {
        let mut state = f.chain.0.lock().unwrap();
        state.lose = false;
        state.height -= 151;
    }
    f.runtime.broadcast_owner(&signed, Some(&i), NOW).unwrap();
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, expires_at + 7),
        OwnerStepState::Settled(_)
    ));
    assert_eq!(submissions(&f), sent + 1);
}

/// A read that fails decides nothing and sends nothing. A call that got no answer keeps its
/// code, which says that nothing was observed; any other failure of a read is an uncertain
/// error.
#[test]
fn a_failed_read_is_an_uncertain_error_and_no_answer_keeps_its_code() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, expires_at) = signed_pause(&f, &i);
    let mut journal = Kept::new(&f);
    f.chain.0.lock().unwrap().lose = true;
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, NOW),
        OwnerStepState::Pending
    ));
    let sent = submissions(&f);
    let no_answer = allowit_solana::plugin::NETWORK_UNAVAILABLE;
    let uncertain = Error::uncertain("").code;
    // The lookup of the receipt before a send, and the reads of a closed step.
    for now in [NOW + 1, expires_at + 5] {
        for (stated, read) in [
            (no_answer, no_answer),
            (uncertain, uncertain),
            (2, uncertain),
        ] {
            f.chain.0.lock().unwrap().unread = Some(stated);
            let failed = f
                .runtime
                .run_owner_step(&mut journal, &signed, Some(&i), now)
                .map(|pass| pass.state)
                .unwrap_err();
            assert_eq!(failed.code, read, "{now}: a read that failed with {stated}");
        }
    }
    assert_eq!(submissions(&f), sent);
}

/// A store that keeps nothing of the first record stops the pass before anything leaves. One
/// that refuses the record after the send leaves the step as possibly sent: the next pass
/// reads its receipt.
#[test]
fn a_refused_save_sends_nothing_before_the_send_and_keeps_possibly_sent_after_it() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, _) = signed_pause(&f, &i);
    let before = submissions(&f);
    let mut journal = Kept::new(&f);
    journal.refuse_save = Some(0);
    assert!(
        f.runtime
            .run_owner_step(&mut journal, &signed, Some(&i), NOW)
            .is_err()
    );
    assert_eq!(submissions(&f), before);
    assert!(journal.record.is_none());
    // The second pass saves "possibly sent", sends, and its save of the answer is refused.
    journal.refuse_save = Some(2);
    assert!(
        f.runtime
            .run_owner_step(&mut journal, &signed, Some(&i), NOW + 1)
            .is_err()
    );
    assert_eq!(submissions(&f), before + 1);
    assert!(journal.text().contains("\"sent\":\"possiblySent\""));
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, NOW + 2),
        OwnerStepState::Settled(_)
    ));
    assert_eq!(submissions(&f), before + 1);
}

/// An endpoint of another network gets no signed bytes and decides nothing of a step: a pass
/// refuses before its first send, before the lookup of a step that possibly left, and before
/// the proof of a lapse, and so does the rail's own proof of a lapse.
#[test]
fn an_endpoint_of_another_network_gets_no_bytes_and_ends_no_step() {
    const MAINNET_GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let (signed, expires_at) = signed_pause(&f, &i);
    let before = submissions(&f);
    let mut journal = Kept::new(&f);
    let other = |f: &Fixture, journal: &mut Kept<'_>, now: u64| {
        f.chain.0.lock().unwrap().genesis = MAINNET_GENESIS.into();
        let refused = f
            .runtime
            .run_owner_step(journal, &signed, Some(&i), now)
            .map(|pass| pass.state)
            .unwrap_err();
        f.chain.0.lock().unwrap().genesis = DEVNET_GENESIS.into();
        assert!(refused.config, "{refused:?}");
        assert!(refused.message.contains("another network"), "{refused:?}");
    };
    // Before the first send: nothing leaves and nothing is recorded.
    other(&f, &mut journal, NOW);
    assert_eq!(submissions(&f), before);
    assert!(journal.record.is_none());
    // A step that possibly left, at a height where this network would prove its lapse.
    f.chain.0.lock().unwrap().lose = true;
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, NOW),
        OwnerStepState::Pending
    ));
    f.chain.0.lock().unwrap().height += 151;
    other(&f, &mut journal, expires_at + 5);
    assert!(!journal.text().contains("lapsed"), "{}", journal.text());
    f.chain.0.lock().unwrap().genesis = MAINNET_GENESIS.into();
    assert!(f.runtime.owner_step_lapsed(&signed, 0).unwrap_err().config);
    f.chain.0.lock().unwrap().genesis = DEVNET_GENESIS.into();
    assert!(f.runtime.owner_step_lapsed(&signed, 0).unwrap());
    assert!(matches!(
        state(&f, &mut journal, &signed, &i, expires_at + 6),
        OwnerStepState::Lapsed
    ));
    assert_eq!(submissions(&f), before + 1);
}
