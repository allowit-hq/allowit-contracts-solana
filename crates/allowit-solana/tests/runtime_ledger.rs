//! The rail's runtime on a ledger: LiteSVM runs the SPL Token, System, Compute Budget and Memo
//! programs in process behind the runtime's `Chain`. A server and an agent take a payment through
//! every step of `RuntimeProvider`, and the owner stops and closes the wallet.
mod common;
use allowit_core::vendor::error::Error;
use allowit_solana::native::{Address, SYSTEM_PROGRAM, TOKEN_PROGRAM};
use common::*;

fn owner_message(step: &allowit_core::vendor::runtime::OwnerPacket) -> Message {
    let info = step.0.provider().owner_info(&step.0).unwrap();
    wincode::deserialize(&STANDARD.decode(&info.signing_payload).unwrap()).unwrap()
}

fn token_instructions(message: &Message) -> Vec<(&[u8], Vec<Address>)> {
    let key = |index: u8| message.account_keys[usize::from(index)];
    message
        .instructions
        .iter()
        .filter(|ix| key(ix.program_id_index) == TOKEN_PROGRAM)
        .map(|ix| {
            (
                ix.data.as_slice(),
                ix.accounts.iter().map(|index| key(*index)).collect(),
            )
        })
        .collect()
}

/// A refusal of the rail with its catalogue code and the rule that it names.
fn refused_for(error: Error, reason: &str) {
    assert_eq!(
        error.api_code.as_deref(),
        Some("operation_refused"),
        "{}",
        error.message
    );
    assert_eq!(
        error.details.as_ref().expect("details")["reason"],
        reason,
        "{}",
        error.message
    );
}

/// A Native transfer names the payee's wallet address, as a vault transfer does, and credits
/// that address's associated token account of the wallet's mint. On Devnet the rail wanted a
/// token account there while the policy's destinations named wallet addresses, so no agent
/// payment passed.
#[test]
fn a_transfer_names_the_payees_wallet_address_and_credits_its_associated_token_account() {
    use allowit_solana::packets::PreparedDoc;
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    let request = f
        .runtime
        .request(&i, [30; 32], f.transfer(TOKEN), Some(&accounting))
        .unwrap();
    // The policy evaluates the wallet address that the request names.
    let Action::Transfer { recipient, .. } = f.runtime.action(&i, &request).unwrap() else {
        panic!("a transfer");
    };
    assert_eq!(recipient, f.payee_owner.to_string());
    let prepared = f
        .runtime
        .prepare(
            &i,
            &request,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    let doc: PreparedDoc = serde_json::from_str(prepared.0.document().get()).unwrap();
    let message: Message = wincode::deserialize(&STANDARD.decode(&doc.message).unwrap()).unwrap();
    let key = |index: u8| message.account_keys[usize::from(index)];
    // The transfer credits the associated token account of the payee's wallet address.
    let transfer = &message.instructions[2];
    assert_eq!(key(transfer.program_id_index), TOKEN_PROGRAM);
    assert_eq!(key(transfer.accounts[2]), f.payee);
    // The check that the address still owns that account when the payment runs.
    let guard = message
        .instructions
        .iter()
        .find(|ix| key(ix.program_id_index) == allowit_solana::native::LIGHTHOUSE_PROGRAM)
        .expect("the payee's owner check");
    assert_eq!(key(guard.accounts[0]), f.payee);
    assert_eq!(&guard.data[3..35], f.payee_owner.as_ref());
    // It runs on the ledger and credits the payee's account.
    let by_agent = f.runtime.sign(&i, &prepared, &f.agent, NOW).unwrap();
    let by_server = f.runtime.sign(&i, &prepared, &f.server, NOW).unwrap();
    let signed = f
        .runtime
        .authorize(&i, &prepared, &[by_agent, by_server], NOW)
        .unwrap();
    assert_eq!(
        f.runtime.broadcast(&signed, NOW).unwrap(),
        Status::Submitted
    );
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), TOKEN);
    let receipt = f.runtime.observe(&signed).unwrap().unwrap();
    receipt
        .0
        .provider()
        .verify_receipt(&receipt.0, &signed.0)
        .unwrap();
}

#[test]
fn a_payment_to_an_account_that_cannot_receive_the_token_is_refused_before_signing() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    let mint: Address = USDC_DEVNET.parse().unwrap();
    let token = |mint: &Address, holder: &Address, state: u8| {
        let mut data = vec![0u8; 165];
        data[0..32].copy_from_slice(mint.as_ref());
        data[32..64].copy_from_slice(holder.as_ref());
        data[108] = state;
        data
    };
    // The wallet address `seed`, whose associated token account of the mint holds `data`.
    let set = |seed: u8, owner: Address, data: Option<Vec<u8>>| {
        let holder = Address::new_from_array([seed; 32]);
        let at = allowit_solana::x402::associated_token_account(&holder, &mint);
        let data = data.unwrap_or_else(|| token(&mint, &holder, 1));
        let account = Account {
            lamports: 2_039_280,
            data,
            owner,
            executable: false,
            rent_epoch: 0,
        };
        f.chain
            .0
            .lock()
            .unwrap()
            .svm
            .set_account(at, account)
            .unwrap();
        holder
    };
    let other_mint = Address::new_from_array([6; 32]);
    let holder = |seed: u8| Address::new_from_array([seed; 32]);
    let cases = [
        (
            "no associated token account",
            Address::new_from_array([21; 32]),
        ),
        (
            "another mint",
            set(22, TOKEN_PROGRAM, Some(token(&other_mint, &holder(22), 1))),
        ),
        ("a system account", set(23, SYSTEM_PROGRAM, Some(vec![]))),
        (
            "a frozen account",
            set(24, TOKEN_PROGRAM, Some(token(&mint, &holder(24), 2))),
        ),
        (
            "an uninitialized account",
            set(25, TOKEN_PROGRAM, Some(token(&mint, &holder(25), 0))),
        ),
        (
            "an account of another owner",
            set(26, TOKEN_PROGRAM, Some(token(&mint, &holder(9), 1))),
        ),
        ("a wallet key", address(&signer(9))),
        // The payee's token account named in place of its wallet address.
        ("a token account", f.payee),
    ];
    for (what, recipient) in cases {
        let request = f
            .runtime
            .request(
                &i,
                [31; 32],
                Action::Transfer {
                    recipient: recipient.to_string(),
                    units: i128::from(TOKEN),
                },
                Some(&accounting),
            )
            .unwrap();
        let refused = f
            .runtime
            .prepare(
                &i,
                &request,
                &Terms::default(),
                Some(&accounting),
                f.validity(),
            )
            .expect_err(what);
        assert!(refused.message.contains("Nothing was signed"), "{what}");
        match what {
            "a token account" => assert!(
                refused.message.contains("is a token account. A payment from this wallet names the payee's wallet address"),
                "{}",
                refused.message
            ),
            "no associated token account" | "a wallet key" => assert!(
                refused
                    .message
                    .contains("the recipient opens its associated token account of mint"),
                "{}",
                refused.message
            ),
            _ => {}
        }
        refused_for(refused, "recipient_token_account");
    }
    assert_eq!(f.chain.0.lock().unwrap().submissions, 0);

    // A recipient whose account goes between the preparation and the signatures is refused too.
    let request = f
        .runtime
        .request(&i, [32; 32], f.transfer(TOKEN), Some(&accounting))
        .unwrap();
    let prepared = f
        .runtime
        .prepare(
            &i,
            &request,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    f.runtime.revalidate(&i, &prepared, NOW).unwrap();
    let payee = f.payee;
    f.chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(payee, Account::default())
        .unwrap();
    refused_for(
        f.runtime.revalidate(&i, &prepared, NOW).unwrap_err(),
        "recipient_token_account",
    );
}

/// SPL Token clears the delegate of an account whose allowance a transfer spends whole: the
/// wallet would then name no server, and nothing on the ledger would tell its server from an
/// earlier one. A payment leaves the last base unit of the allowance.
#[test]
fn a_payment_leaves_the_last_base_unit_of_the_allowance() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    let prepared = |seed: u8, units: u64| {
        let request = f
            .runtime
            .request(&i, [seed; 32], f.transfer(units), Some(&accounting))
            .unwrap();
        f.runtime
            .prepare(
                &i,
                &request,
                &Terms::default(),
                Some(&accounting),
                f.validity(),
            )
            .unwrap()
    };
    let whole = f
        .runtime
        .revalidate(&i, &prepared(41, 5 * TOKEN), NOW)
        .unwrap_err();
    assert!(
        whole.message.contains("leaves one base unit"),
        "{}",
        whole.message
    );
    f.runtime
        .revalidate(&i, &prepared(42, 5 * TOKEN - 1), NOW)
        .unwrap();

    // Two payments that each leave a unit pass the check before either lands, and together
    // spend the whole allowance. The ledger holds the rule too: the second fails and moves
    // nothing, and the wallet keeps its delegate.
    let (first, second) = (prepared(43, 5 * TOKEN / 2), prepared(44, 5 * TOKEN / 2));
    let signed = |p: &_| {
        f.runtime.revalidate(&i, p, NOW).unwrap();
        let signatures = [
            f.runtime.sign(&i, p, &f.agent, NOW).unwrap(),
            f.runtime.sign(&i, p, &f.server, NOW).unwrap(),
        ];
        f.runtime.authorize(&i, p, &signatures, NOW).unwrap()
    };
    let (first, second) = (signed(&first), signed(&second));
    for (payment, status) in [(&first, Status::Confirmed), (&second, Status::Failed)] {
        f.runtime.broadcast(payment, NOW).unwrap();
        assert_eq!(f.runtime.status(payment).unwrap(), status);
    }
    assert_eq!(f.balance(&f.payee), 5 * TOKEN / 2);
    let state = f.chain.0.lock().unwrap();
    let data = state
        .svm
        .get_account(&f.wallet.token_account())
        .unwrap()
        .data;
    assert_eq!(data[72..76], [1, 0, 0, 0], "the wallet names its delegate");
    assert_eq!(data[76..108], f.wallet.delegate().to_bytes());
    assert_eq!(
        u64::from_le_bytes(data[121..129].try_into().unwrap()),
        5 * TOKEN / 2
    );
}

#[test]
fn a_payment_of_the_earlier_form_settles_and_is_no_longer_signed() {
    use allowit_solana::packets::{
        self, DIRECT_PAYMENT_BUDGET, PLAIN_PAYMENT_BUDGET, PreparedDoc, SignedDoc,
    };
    // The rail's earlier Native transfers named the payee's token account and credited it: the
    // plain transfer and the memo, and after it the transfer that kept the delegate.
    for keeps_delegate in [false, true] {
        let f = fixture(5 * TOKEN, 10 * TOKEN);
        let i = f.installed();
        let accounting = Accounting::default();
        let request = f
            .runtime
            .request(&i, [45; 32], f.transfer(2 * TOKEN), Some(&accounting))
            .unwrap();
        let prepared = f
            .runtime
            .prepare(
                &i,
                &request,
                &Terms::default(),
                Some(&accounting),
                f.validity(),
            )
            .unwrap();
        // The same payment as the rail made it before, to the token account that its request
        // named, under the earlier compute limit, on the same blockhash. Its packet was
        // retained before the upgrade.
        let mut doc: PreparedDoc = serde_json::from_str(prepared.0.document().get()).unwrap();
        let current = STANDARD.decode(&doc.message).unwrap();
        let keys = usize::from(current[3]);
        let at = 4 + 32 * keys;
        let blockhash = solana_hash::Hash::new_from_array(current[at..at + 32].try_into().unwrap());
        let wallet = doc.config.roles().unwrap();
        let memo = format!(
            "allowit:{}",
            doc.request
                .nonce
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        doc.request.recipient = f.payee.to_string();
        doc.request_hash = packets::request_hash(&doc.request).unwrap();
        let earlier_form = if keeps_delegate {
            wallet.payment_keeping_delegate(
                &f.payee,
                doc.request.units,
                doc.config.decimals,
                DIRECT_PAYMENT_BUDGET,
                Some(&memo),
                &wallet.server,
                blockhash,
            )
        } else {
            wallet.payment(
                &f.payee,
                doc.request.units,
                doc.config.decimals,
                PLAIN_PAYMENT_BUDGET,
                Some(&memo),
                &wallet.server,
                blockhash,
            )
        }
        .unwrap();
        assert_ne!(earlier_form.message_bytes(), &current[..]);
        doc.message = STANDARD.encode(earlier_form.message_bytes());
        doc.transaction_hash = packets::message_hash(earlier_form.message_bytes());
        let earlier = packets::prepared(&doc).unwrap();
        // The rail no longer admits or signs it.
        assert!(f.runtime.revalidate(&i, &earlier, NOW).is_err());
        assert!(f.runtime.sign(&i, &earlier, &f.server, NOW).is_err());
        // Signed before the upgrade, it lands after it: its status, receipt and settlement
        // read.
        let wire = earlier_form
            .wire(&[
                earlier_form.sign(&f.server).unwrap(),
                earlier_form.sign(&f.agent).unwrap(),
            ])
            .unwrap();
        let signed = packets::signed(&SignedDoc {
            prepared: doc.clone(),
            wire: STANDARD.encode(wire),
        })
        .unwrap();
        assert_eq!(
            f.runtime.status(&signed).unwrap(),
            Status::SubmissionUnknown
        );
        assert_eq!(
            f.runtime.broadcast(&signed, NOW).unwrap(),
            Status::Submitted
        );
        assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
        assert_eq!(f.balance(&f.payee), 2 * TOKEN);
        let receipt = f.runtime.observe(&signed).unwrap().unwrap();
        let provider = receipt.0.provider();
        provider.verify_receipt(&receipt.0, &signed.0).unwrap();
        assert_eq!(
            provider.receipt_info(&receipt.0).unwrap().fee.native_units,
            10_001
        );
        let settlement = f
            .runtime
            .settle_receipt(&earlier, &signed, &receipt, Some(&accounting), 0)
            .unwrap();
        assert_eq!(settlement.outcome, OperationOutcome::Executed);
        // The same transfer under another limit is no payment of the rail, earlier or now.
        let other = wallet
            .payment(
                &f.payee,
                doc.request.units,
                doc.config.decimals,
                allowit_solana::native::Budget {
                    units: 41_000,
                    micro_lamports_per_unit: 1,
                },
                Some(&memo),
                &wallet.server,
                blockhash,
            )
            .unwrap();
        doc.message = STANDARD.encode(other.message_bytes());
        doc.transaction_hash = packets::message_hash(other.message_bytes());
        assert!(packets::prepared(&doc).is_err());
    }
}

#[test]
fn no_payment_is_prepared_admitted_or_signed_in_the_last_two_minutes_of_a_utc_day() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    let midnight = NOW - NOW % 86_400 + 86_400;
    // 23:57:59 UTC passes; 23:58:00 is the first refused second.
    let (before, at) = (midnight - 121, midnight - 120);
    let validity = |now| Validity {
        now,
        expires_at: now + 600,
    };
    let request = f
        .runtime
        .request(&i, [33; 32], f.transfer(TOKEN), Some(&accounting))
        .unwrap();
    let prepare = |now| {
        f.runtime.prepare(
            &i,
            &request,
            &Terms::default(),
            Some(&accounting),
            validity(now),
        )
    };
    refused_for(prepare(at).unwrap_err(), "utc_day_end");
    let prepared = prepare(before).unwrap();
    f.runtime
        .authorize_preparation(&i, &prepared, &f.server, None, before)
        .unwrap();
    refused_for(
        f.runtime
            .authorize_preparation(&i, &prepared, &f.server, None, at)
            .unwrap_err(),
        "utc_day_end",
    );
    f.runtime.revalidate(&i, &prepared, before).unwrap();
    refused_for(
        f.runtime.revalidate(&i, &prepared, at).unwrap_err(),
        "utc_day_end",
    );
    f.runtime.sign(&i, &prepared, &f.agent, before).unwrap();
    for signer in [&f.agent, &f.server] {
        refused_for(
            f.runtime.sign(&i, &prepared, signer, at).unwrap_err(),
            "utc_day_end",
        );
    }
    // The refusal says when to ask again, and the next day starts at once.
    let left = allowit_solana::runtime::day_end(midnight - 1).unwrap_err();
    assert_eq!(left.details.unwrap()["retryAfterSecs"], 1);
    allowit_solana::runtime::day_end(midnight).unwrap();
    assert_eq!(f.chain.0.lock().unwrap().submissions, 0);
}

/// The server's descriptor of a Native wallet, which the server imports for each payment and an
/// agent imports with `wallet import --policy`: the server's approval of the source holds the
/// owner's signature over the consent of the descriptor's own installation and policy.
#[test]
fn a_native_wallet_imports_from_the_servers_descriptor_with_its_owners_approval() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let mut config = f.config.clone();
    config.params = BTreeMap::from([(
        "payment_limit".into(),
        allowit_core::policy::PolicyValue(allowit_core::AllowitValue::Int(1_000_000)),
    )]);
    let descriptor = descriptor_of(&config, Some(&f.owner));
    let bytes = serde_json::to_vec(&descriptor).unwrap();
    let i = f.runtime.import(&f.authority, &bytes).unwrap();
    assert_eq!(i.description.policy_id, "policy-1");
    assert_eq!(i.description.wallet, f.config.wallet);
    assert_eq!(i.export.unwrap().get().as_bytes(), bytes.as_slice());
    let refused = |d: &Descriptor| {
        f.runtime
            .import(&f.authority, &serde_json::to_vec(d).unwrap())
            .is_err()
    };
    // A changed param, revision or IR hash is another consent than the owner signed.
    let mut changed = descriptor.clone();
    changed.portable.params.insert(
        "payment_limit".into(),
        serde_json::json!({"Int": "2000000"}),
    );
    assert!(refused(&changed));
    let mut changed = descriptor.clone();
    changed.source_approval.as_mut().unwrap().revision = 2;
    assert!(refused(&changed));
    let mut changed = descriptor.clone();
    changed.ir_hash = "ab".repeat(32);
    assert!(refused(&changed));
    // The agent's or the server's approval is none of the owner's, alone or beside it.
    assert!(refused(&descriptor_of(&config, Some(&f.agent))));
    assert!(refused(&descriptor_of(&config, Some(&f.server))));
    let mut both = descriptor.clone();
    both.source_approval
        .as_mut()
        .unwrap()
        .signatures
        .extend(approval_of(&descriptor, 1, &f.agent).signatures);
    assert!(refused(&both));
    // A Native wallet's descriptor without the approval is refused.
    let mut none = descriptor.clone();
    none.source_approval = None;
    assert!(refused(&none));
    // Fields that name another installation than the config.
    let mut other = descriptor.clone();
    other.wallet = f.payee.to_string();
    assert!(refused(&other));
    let mut other = descriptor.clone();
    other.route = serde_json::json!("vault");
    assert!(refused(&other));
    // Any other field is no descriptor.
    let mut extra = serde_json::to_value(&descriptor).unwrap();
    extra["extra"] = serde_json::json!(1);
    assert!(
        f.runtime
            .import(&f.authority, &serde_json::to_vec(&extra).unwrap())
            .is_err()
    );
}

#[test]
fn an_installation_is_imported_only_with_its_owners_consent_and_its_own_server() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    assert_eq!(i.description.wallet, f.config.wallet);
    assert_eq!(i.description.policy_id, "policy-1");
    assert_eq!(i.description.asset_symbol, "USDC");
    // The agent's or the server's signature is no consent of the owner.
    assert!(f.runtime.import(&f.authority, &f.bundle(&f.agent)).is_err());
    assert!(
        f.runtime
            .import(&f.authority, &f.bundle(&f.server))
            .is_err()
    );
    // Another server's authority does not import this wallet.
    let other = ServerAuthority::validated(DEVNET, "https://allowit.example", signer(9).identity())
        .unwrap();
    assert!(f.runtime.import(&other, &f.bundle(&f.owner)).is_err());
    // A consent for another installation: the same signature under a changed fee bound.
    let mut bundle: Bundle = serde_json::from_slice(&f.bundle(&f.owner)).unwrap();
    bundle.config.max_fee_lamports += 1;
    assert!(
        f.runtime
            .import(&f.authority, &serde_json::to_vec(&bundle).unwrap())
            .is_err()
    );
    let snapshot = f
        .runtime
        .snapshot(&i, Some(&Accounting::default()))
        .unwrap();
    assert!(!snapshot.paused);
    assert_eq!(snapshot.observed_height, 1_000);
    assert!(f.runtime.snapshot(&i, None).is_err());
    let resources = f.runtime.resources(&i).unwrap();
    assert!(resources.wallet_present && resources.lifetime.is_none());
}

#[test]
fn a_payment_passes_every_step_and_settles_what_the_ledger_moved() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    let request = f
        .runtime
        .request(&i, [4; 32], f.transfer(2 * TOKEN), Some(&accounting))
        .unwrap();
    assert_eq!(request.operation_id().unwrap(), [4; 32]);
    let read = f.runtime.read_request(&i, request.bytes()).unwrap();
    assert!(read == request);
    let Action::Transfer { units, .. } = f.runtime.action(&i, &read).unwrap() else {
        panic!("a transfer");
    };
    assert_eq!(units, i128::from(2 * TOKEN));

    let prepared = f
        .runtime
        .prepare(
            &i,
            &read,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    let metadata = prepared
        .0
        .provider()
        .prepared_metadata(&prepared.0)
        .unwrap();
    assert!(
        blockhash_end(metadata.expires_at),
        "one blockhash: {}",
        metadata.expires_at - NOW
    );
    assert_eq!(metadata.debit_units, i128::from(2 * TOKEN));
    f.runtime
        .authorize_preparation(&i, &prepared, &f.server, None, NOW)
        .unwrap();
    assert!(
        f.runtime
            .authorize_preparation(&i, &prepared, &f.agent, None, NOW)
            .is_err()
    );
    f.runtime.revalidate(&i, &prepared, NOW).unwrap();

    let by_agent = f.runtime.sign(&i, &prepared, &f.agent, NOW).unwrap();
    let by_server = f.runtime.sign(&i, &prepared, &f.server, NOW).unwrap();
    assert!(f.runtime.sign(&i, &prepared, &f.owner, NOW).is_err());
    // One signature, two of the same key, or a signature of another payment is no quorum.
    let authorize = |signatures: &[_]| f.runtime.authorize(&i, &prepared, signatures, NOW);
    assert!(authorize(std::slice::from_ref(&by_agent)).is_err());
    assert!(authorize(&[by_agent.clone(), by_agent.clone()]).is_err());
    let mut forged = by_server.clone();
    forged.bytes[0] ^= 1;
    assert!(authorize(&[by_agent.clone(), forged]).is_err());
    let signed = authorize(&[by_agent, by_server]).unwrap();
    f.runtime.validate_signed(&signed, NOW).unwrap();
    assert!(f.runtime.validate_signed(&signed, NOW + 60).is_err());

    assert_eq!(
        f.runtime.status(&signed).unwrap(),
        Status::SubmissionUnknown
    );
    assert_eq!(f.runtime.observe(&signed).unwrap().map(|_| ()), None);
    assert_eq!(
        f.runtime.broadcast(&signed, NOW).unwrap(),
        Status::Submitted
    );
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
    assert_eq!(f.balance(&f.payee), 2 * TOKEN);

    let settled_at = f.chain.0.lock().unwrap().height;
    let receipt = f.runtime.observe(&signed).unwrap().unwrap();
    let provider = receipt.0.provider();
    provider.verify_receipt(&receipt.0, &signed.0).unwrap();
    let info = provider.receipt_info(&receipt.0).unwrap();
    assert_eq!(info.status, Status::Confirmed);
    // The receipt's ledger is the block that holds the payment, as an owner's client reads it
    // from the signature: a read at a later bank names the same block.
    assert_eq!(info.observed_height, settled_at);
    f.chain.0.lock().unwrap().height = settled_at + 40;
    let later = f.runtime.observe(&signed).unwrap().unwrap();
    assert_eq!(
        provider.receipt_info(&later.0).unwrap().observed_height,
        settled_at
    );
    f.chain.0.lock().unwrap().height = settled_at;
    assert_eq!(info.fee.native_units, 10_001);
    assert_eq!(info.debits[0].units, i128::from(2 * TOKEN));
    assert_eq!(
        provider.receipt_settled_at(&receipt.0).unwrap(),
        Some(NOW + 5)
    );
    let settlement = f
        .runtime
        .settle_receipt(&prepared, &signed, &receipt, Some(&accounting), 0)
        .unwrap();
    assert_eq!(settlement.outcome, OperationOutcome::Executed);
    assert_eq!(settlement.next_nonce, Some(1));
    // The server's key paid the fee: the request is charged for it, and the wallet nothing.
    assert_eq!(settlement.fee_units, 0);
    assert_eq!(settlement.host_fee_units, Some(10_001));
    assert_eq!(settlement.counted_gas, None);
    assert!(
        f.runtime
            .settle_receipt(&prepared, &signed, &receipt, None, 0)
            .is_err()
    );
    // A payment that the ledger holds never lapses, however old its blockhash becomes.
    f.chain.0.lock().unwrap().height = 9_000;
    assert!(!f.runtime.lapsed(&prepared).unwrap());
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Confirmed);
    // The same bytes again move nothing more.
    assert_eq!(
        f.runtime.broadcast(&signed, NOW).unwrap(),
        Status::Submitted
    );
    assert_eq!(f.balance(&f.payee), 2 * TOKEN);
}

/// The end that a payment and an owner step state is the life that the blockhash has left. The
/// blockhash is the last read of each preparation, so the other reads do not use up its life.
#[test]
fn each_preparation_states_the_life_that_its_blockhash_has_left() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    let request = f
        .runtime
        .request(&i, [8; 32], f.transfer(TOKEN), Some(&accounting))
        .unwrap();
    let last_reads = |ends: u64| {
        let reads = std::mem::take(&mut f.chain.0.lock().unwrap().reads);
        assert!(reads.ends_with(&["slots", "tip", "blockhash"]), "{reads:?}");
        assert_eq!(reads.iter().filter(|read| **read == "blockhash").count(), 1);
        ends - NOW
    };
    let payment = || {
        f.chain.0.lock().unwrap().reads.clear();
        let prepared = f
            .runtime
            .prepare(
                &i,
                &request,
                &Terms::default(),
                Some(&accounting),
                f.validity(),
            )
            .unwrap();
        last_reads(
            prepared
                .0
                .provider()
                .prepared_metadata(&prepared.0)
                .unwrap()
                .expires_at,
        )
    };
    let owner_step = |step: allowit_core::vendor::runtime::OwnerPacket| {
        last_reads(step.0.provider().owner_info(&step.0).unwrap().expires_at)
    };
    let pause = || {
        f.chain.0.lock().unwrap().reads.clear();
        owner_step(
            f.runtime
                .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 5_000, NOW)
                .unwrap(),
        )
    };
    let close = || {
        f.chain.0.lock().unwrap().reads.clear();
        owner_step(f.runtime.prepare_close(&i, 5_000, NOW).unwrap())
    };
    // The test itself takes some seconds at most.
    let about = |seconds: u64, ends: u64| {
        assert!((seconds..seconds + 10).contains(&ends), "{ends}");
    };
    for prepare in [&payment as &dyn Fn() -> u64, &pause, &close] {
        about(34, prepare());
        // The bank that gave the blockhash is 50 blocks behind the newest one.
        f.chain.0.lock().unwrap().recent_lag = 50;
        about(22, prepare());
        // Slow slots never give more than the 60 seconds that clients accept.
        {
            let mut state = f.chain.0.lock().unwrap();
            state.recent_lag = 0;
            state.slot_millis = 1_000;
        }
        assert_eq!(prepare(), 60);
        f.chain.0.lock().unwrap().slot_millis = 240;
    }
}

/// The newest bank is past the end of the blockhash, and the finalized bank is behind and would
/// still take the payment. The check before the send refuses it. That is no lapse: the payment
/// stays unknown until the finalized bank proves its end.
#[test]
fn a_payment_that_no_later_block_can_take_is_not_sent_and_is_not_called_lapsed() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    let request = f
        .runtime
        .request(&i, [9; 32], f.transfer(TOKEN), Some(&accounting))
        .unwrap();
    let prepared = f
        .runtime
        .prepare(
            &i,
            &request,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    let by = |key| f.runtime.sign(&i, &prepared, key, NOW).unwrap();
    let signed = f
        .runtime
        .authorize(&i, &prepared, &[by(&f.agent), by(&f.server)], NOW)
        .unwrap();
    f.chain.0.lock().unwrap().tip_lead = 149;
    f.runtime.validate_signed(&signed, NOW).unwrap();
    f.chain.0.lock().unwrap().tip_lead = 150;
    let refused = f.runtime.validate_signed(&signed, NOW).unwrap_err();
    assert_eq!(refused.message, "The signed payment expired");
    assert_eq!(
        f.runtime.status(&signed).unwrap(),
        Status::SubmissionUnknown
    );
    assert!(!f.runtime.lapsed(&prepared).unwrap());
}

#[test]
fn a_lost_payment_stays_unknown_until_its_blockhash_lapses() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    let request = f
        .runtime
        .request(&i, [6; 32], f.transfer(TOKEN), Some(&accounting))
        .unwrap();
    let prepared = f
        .runtime
        .prepare(
            &i,
            &request,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    let signed = f
        .runtime
        .authorize(
            &i,
            &prepared,
            &[
                f.runtime.sign(&i, &prepared, &f.agent, NOW).unwrap(),
                f.runtime.sign(&i, &prepared, &f.server, NOW).unwrap(),
            ],
            NOW,
        )
        .unwrap();
    f.chain.0.lock().unwrap().lose = true;
    assert!(
        !f.runtime.lapsed(&prepared).unwrap(),
        "its blockhash is live"
    );
    assert_eq!(
        f.runtime.broadcast(&signed, NOW).unwrap(),
        Status::SubmissionUnknown
    );
    assert_eq!(
        f.runtime.status(&signed).unwrap(),
        Status::SubmissionUnknown
    );
    // The last valid height is not past it; one more is the lapse.
    f.chain.0.lock().unwrap().height = 1_150;
    assert_eq!(
        f.runtime.status(&signed).unwrap(),
        Status::SubmissionUnknown
    );
    f.chain.0.lock().unwrap().height = 1_151;
    // What an endpoint of another network lacks proves no lapse of the payment: its heights
    // are other heights, and the wallet has no history there.
    f.chain.0.lock().unwrap().genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    assert!(f.runtime.status(&signed).unwrap_err().config);
    assert!(f.runtime.lapsed(&prepared).unwrap_err().config);
    f.chain.0.lock().unwrap().genesis = DEVNET_GENESIS.into();
    assert_eq!(f.runtime.status(&signed).unwrap(), Status::Prepared);
    assert!(f.runtime.lapsed(&prepared).unwrap());
    assert_eq!(f.balance(&f.payee), 0);
    // A payment that the wallet can no longer cover is refused before anyone signs.
    assert!(f.runtime.revalidate(&i, &prepared, NOW).is_err());
    let over = f
        .runtime
        .request(&i, [7; 32], f.transfer(6 * TOKEN), Some(&accounting))
        .unwrap();
    f.chain.0.lock().unwrap().lose = false;
    let prepared = f
        .runtime
        .prepare(
            &i,
            &over,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    assert!(
        f.runtime.revalidate(&i, &prepared, NOW).is_err(),
        "above the allowance"
    );
}

#[test]
fn the_owner_stops_returns_and_closes_the_wallet_alone() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    // The owner's wallet signs the step's message and returns the signed transaction.
    let sign = |step: &allowit_core::vendor::runtime::OwnerPacket, key: &KeySigner| {
        let info = step.0.provider().owner_info(&step.0).unwrap();
        let message = STANDARD.decode(&info.signing_payload).unwrap();
        let mut wire = vec![1u8];
        wire.extend(key.sign_bytes(&message).unwrap());
        wire.extend(message);
        STANDARD.encode(wire)
    };
    let run = |action: OwnerAction, now: u64| {
        let step = f.runtime.prepare_owner(&i, action, 5_000, now)?;
        let signed = f
            .runtime
            .read_owner_signed(&step, sign(&step, &f.owner).as_bytes())?;
        f.runtime.validate_owner_signed(&signed, Some(&i), now)?;
        assert_eq!(f.runtime.owner_status(&signed)?, Status::SubmissionUnknown);
        assert_eq!(
            f.runtime.broadcast_owner(&signed, Some(&i), now)?,
            Status::Submitted
        );
        let receipt = f.runtime.observe_owner(&signed)?.unwrap();
        receipt.0.provider().verify_receipt(&receipt.0, &signed.0)?;
        assert!(!f.runtime.owner_step_lapsed(&signed, 0)?);
        Ok::<_, Error>(receipt.0.provider().receipt_info(&receipt.0)?.status)
    };
    // Another key's signature is not the owner's step.
    let step = f
        .runtime
        .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 5_000, NOW)
        .unwrap();
    assert!(
        f.runtime
            .read_owner_signed(&step, sign(&step, &f.agent).as_bytes())
            .is_err()
    );
    assert!(
        f.runtime
            .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 4_999, NOW)
            .is_err()
    );

    assert_eq!(
        run(OwnerAction::SetPause { paused: true }, NOW).unwrap(),
        Status::Confirmed
    );
    assert!(f.runtime.snapshot(&i, Some(&accounting)).unwrap().paused);
    assert!(
        f.runtime
            .request(&i, [4; 32], f.transfer(TOKEN), Some(&accounting))
            .is_err(),
        "a stopped wallet takes no request"
    );
    // Resume restores the allowance parked by Pause. A refill of a paused wallet also resumes
    // it: it moves the amount of the request from the owner's associated token account into the
    // wallet and approves the wallet's own delegate for the kept allowance and that amount, and
    // a second refill adds to what is left.
    let allowance = |f: &Fixture| {
        let state = f.chain.0.lock().unwrap();
        let data = state
            .svm
            .get_account(&f.wallet.token_account())
            .unwrap()
            .data;
        u64::from_le_bytes(data[121..129].try_into().unwrap())
    };
    assert_eq!(allowance(&f), 5 * TOKEN);
    assert_eq!(
        run(OwnerAction::SetPause { paused: false }, NOW + 1).unwrap(),
        Status::Confirmed
    );
    assert_eq!(
        owner::remaining(f.chain.as_ref(), &f.wallet).unwrap(),
        5 * TOKEN
    );
    assert_eq!(
        run(OwnerAction::SetPause { paused: true }, NOW + 2).unwrap(),
        Status::Confirmed
    );
    {
        // The paused wallet names the address of its pause, which names its agent and server.
        let state = f.chain.0.lock().unwrap();
        let data = state
            .svm
            .get_account(&f.wallet.token_account())
            .unwrap()
            .data;
        assert_eq!(
            data[72..76],
            [1, 0, 0, 0],
            "the paused wallet names a delegate"
        );
        assert_eq!(data[76..108], f.wallet.paused_delegate().to_bytes());
    }
    // An owner whose associated token account holds less than the amount is refused before
    // anything is signed: the account is not open, then holds 4 of the 5 tokens.
    let ata = allowit_solana::vault::associated_token_account(&f.wallet.owner, &f.wallet.mint);
    let low = |f: &Fixture| {
        let error = f
            .runtime
            .prepare_owner(
                &i,
                OwnerAction::Fund {
                    units: 5 * TOKEN as i128,
                },
                5_000,
                NOW,
            )
            .unwrap_err();
        assert_eq!(
            error.api_code.as_deref(),
            Some("owner_balance_low"),
            "{}",
            error.message
        );
    };
    low(&f);
    let owner_tokens = |f: &Fixture, units: u64| {
        let mut data = vec![0u8; 165];
        data[0..32].copy_from_slice(f.wallet.mint.as_ref());
        data[32..64].copy_from_slice(f.wallet.owner.as_ref());
        data[64..72].copy_from_slice(&units.to_le_bytes());
        data[108] = 1;
        let mut state = f.chain.0.lock().unwrap();
        let lamports = state.svm.minimum_balance_for_rent_exemption(165);
        state
            .svm
            .set_account(
                ata,
                solana_account::Account {
                    lamports,
                    data,
                    owner: TOKEN_PROGRAM,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    };
    owner_tokens(&f, 4 * TOKEN);
    low(&f);
    owner_tokens(&f, 5 * TOKEN);
    let before = f.balance(&f.wallet.token_account());
    let refill = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Fund {
                units: 3 * TOKEN as i128,
            },
            5_000,
            NOW + 4,
        )
        .unwrap();
    let message = owner_message(&refill);
    let token = token_instructions(&message);
    assert_eq!(
        token.iter().map(|(data, _)| data[0]).collect::<Vec<_>>(),
        [12, 13]
    );
    assert_eq!(token[0].1[0], ata);
    assert_eq!(token[0].1[2], f.wallet.token_account());
    assert_eq!(token[0].0[1..9], (3 * TOKEN).to_le_bytes());
    assert_eq!(token[1].1[0], f.wallet.token_account());
    assert_eq!(token[1].1[2], f.wallet.delegate());
    assert_eq!(token[1].0[1..9], (8 * TOKEN).to_le_bytes());
    assert_eq!(
        run(
            OwnerAction::Fund {
                units: 3 * TOKEN as i128
            },
            NOW + 4
        )
        .unwrap(),
        Status::Confirmed
    );
    assert!(!f.runtime.snapshot(&i, Some(&accounting)).unwrap().paused);
    assert_eq!(allowance(&f), 8 * TOKEN);
    assert_eq!(f.balance(&f.wallet.token_account()), before + 3 * TOKEN);
    assert_eq!(f.balance(&ata), 2 * TOKEN);
    assert_eq!(
        run(
            OwnerAction::Fund {
                units: 2 * TOKEN as i128
            },
            NOW + 5
        )
        .unwrap(),
        Status::Confirmed
    );
    assert_eq!(allowance(&f), 10 * TOKEN);
    assert_eq!(f.balance(&f.wallet.token_account()), before + 5 * TOKEN);
    assert_eq!(f.balance(&ata), 0);
    // A refill prepared before a payment fails as a whole once the payment changed the
    // allowance that it raises: nothing moves and nothing is approved again.
    owner_tokens(&f, TOKEN);
    let stale = f
        .runtime
        .prepare_owner(
            &i,
            OwnerAction::Fund {
                units: TOKEN as i128,
            },
            5_000,
            NOW + 6,
        )
        .unwrap();
    let message = owner_message(&stale);
    let token = token_instructions(&message);
    assert_eq!(
        token.iter().map(|(data, _)| data[0]).collect::<Vec<_>>(),
        [12, 13]
    );
    assert_eq!(token[0].1[0], ata);
    assert_eq!(token[0].1[2], f.wallet.token_account());
    assert_eq!(token[0].0[1..9], TOKEN.to_le_bytes());
    assert_eq!(token[1].1[0], f.wallet.token_account());
    assert_eq!(token[1].1[2], f.wallet.delegate());
    assert_eq!(token[1].0[1..9], (11 * TOKEN).to_le_bytes());
    let paid = f
        .runtime
        .request(&i, [9; 32], f.transfer(TOKEN), Some(&accounting))
        .unwrap();
    let prepared = f
        .runtime
        .prepare(
            &i,
            &paid,
            &Terms::default(),
            Some(&accounting),
            f.validity(),
        )
        .unwrap();
    let signed = f
        .runtime
        .authorize(
            &i,
            &prepared,
            &[
                f.runtime.sign(&i, &prepared, &f.agent, NOW).unwrap(),
                f.runtime.sign(&i, &prepared, &f.server, NOW).unwrap(),
            ],
            NOW,
        )
        .unwrap();
    f.runtime.broadcast(&signed, NOW).unwrap();
    assert_eq!(allowance(&f), 9 * TOKEN);
    let stale = f
        .runtime
        .read_owner_signed(&stale, sign(&stale, &f.owner).as_bytes())
        .unwrap();
    f.runtime
        .broadcast_owner(&stale, Some(&i), NOW + 6)
        .unwrap();
    let receipt = f.runtime.observe_owner(&stale).unwrap().unwrap();
    assert_ne!(
        receipt
            .0
            .provider()
            .receipt_info(&receipt.0)
            .unwrap()
            .status,
        Status::Confirmed
    );
    assert_eq!(allowance(&f), 9 * TOKEN);
    assert_eq!(f.balance(&ata), TOKEN);
    owner_tokens(&f, 0);
    assert!(
        f.runtime
            .prepare_owner(&i, OwnerAction::Fund { units: 0 }, 5_000, NOW)
            .is_err()
    );
    f.runtime
        .request(&i, [4; 32], f.transfer(TOKEN), Some(&accounting))
        .unwrap();
    assert_eq!(
        run(OwnerAction::SetPause { paused: true }, NOW + 6).unwrap(),
        Status::Confirmed
    );
    let home = paid::open_account(&f.chain, &address(&f.agent));
    paid::hand_over(&f.chain, &home, &f.wallet.owner);
    assert_eq!(
        run(
            OwnerAction::Recover {
                units: Some(4 * TOKEN as i128),
                recipient: Some(home.to_string())
            },
            NOW + 1
        )
        .unwrap(),
        Status::Confirmed
    );
    assert_eq!(
        run(
            OwnerAction::Recover {
                units: None,
                recipient: Some(f.wallet.owner.to_string())
            },
            NOW + 2
        )
        .unwrap(),
        Status::Confirmed
    );
    assert_eq!(f.balance(&home), 4 * TOKEN);
    assert_eq!(f.balance(&ata), 10 * TOKEN);
    // The wallet is present for a caller that knows it at the bank's height or before. A read
    // of a height before the one that the caller knows decides nothing.
    let height = f.chain.0.lock().unwrap().height;
    assert_eq!(f.runtime.wallet_closed(&i, height).unwrap(), None);
    assert!(f.runtime.wallet_closed(&i, height + 1).is_err());
    // A step that the owner signed and never sent, for the lapse below.
    let unsent = f
        .runtime
        .prepare_owner(&i, OwnerAction::SetPause { paused: false }, 5_000, NOW + 3)
        .unwrap();
    let unsent = f
        .runtime
        .read_owner_signed(&unsent, sign(&unsent, &f.owner).as_bytes())
        .unwrap();
    assert!(!f.runtime.owner_step_lapsed(&unsent, NOW + 3).unwrap());
    let close = f.runtime.prepare_close(&i, 5_000, NOW + 3).unwrap();
    let signed = f
        .runtime
        .read_owner_signed(&close, sign(&close, &f.owner).as_bytes())
        .unwrap();
    assert!(
        f.runtime
            .validate_owner_signed(&signed, Some(&i), NOW + 63)
            .is_err(),
        "past its send cutoff"
    );
    assert_eq!(
        f.runtime
            .broadcast_owner(&signed, Some(&i), NOW + 3)
            .unwrap(),
        Status::Submitted
    );
    // The wallet is closed at the height of the read, for a caller that knows it at that height
    // or before; a read of an earlier height than the caller knows is not a closure.
    let height = f.chain.0.lock().unwrap().height;
    // An account that another network's endpoint lacks is no closed wallet.
    f.chain.0.lock().unwrap().genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    assert!(f.runtime.wallet_closed(&i, 1).unwrap_err().config);
    f.chain.0.lock().unwrap().genesis = DEVNET_GENESIS.into();
    assert_eq!(f.runtime.wallet_closed(&i, 1).unwrap(), Some(height));
    assert_eq!(f.runtime.wallet_closed(&i, height).unwrap(), Some(height));
    assert!(f.runtime.wallet_closed(&i, height + 1).is_err());
    assert!(!f.runtime.resources(&i).unwrap().wallet_present);
    // A closed wallet takes no step, and a Native wallet has nothing to extend.
    for action in [OwnerAction::Fund { units: 1 }, OwnerAction::Extend] {
        assert!(f.runtime.prepare_owner(&i, action, 5_000, NOW).is_err());
    }
    // The finalized height passes both steps' blockhash. The unsent step lapsed: the owner's
    // history lists other transactions and not this one. The close ran; a node that forgot
    // its status answers none, and the history still lists it: no lapse, so no host
    // discards the step and prepares its effect again.
    {
        let mut state = f.chain.0.lock().unwrap();
        state.height = 9_000;
        let ran: Vec<[u8; 64]> = state.finalized.keys().copied().collect();
        let listed = state.named[&f.wallet.owner].clone();
        state
            .finalized
            .retain(|signature, _| !listed.contains(signature));
        assert!(state.finalized.len() < ran.len());
    }
    assert!(f.runtime.owner_step_lapsed(&unsent, NOW + 3).unwrap());
    assert!(!f.runtime.owner_step_lapsed(&signed, NOW + 3).unwrap());
}

#[test]
fn the_fee_that_the_server_pays_counts_against_no_limit_of_the_wallet() {
    use allowit_core::vendor::runtime::FeeCeiling;
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let ceiling = FeeCeiling {
        max_fee_units: 20_000,
        gas_units: 1_400,
        observed_height: 7,
        day: 3,
    };
    let bound = f
        .runtime
        .expense(&i, &f.transfer(2 * TOKEN), &ceiling)
        .unwrap();
    // The fee ceiling bounds what the payment may cost the server; the wallet spends its amount.
    assert_eq!(bound.gas_units, 0);
    assert_eq!(bound.spent_units, i128::from(2 * TOKEN));
    assert_eq!(bound.conversion_units, 0);
    assert_eq!(bound.max_fee_units, 20_000);
    assert_eq!((bound.observed_height, bound.day), (7, 3));
    // A ceiling over what the wallet's payments are signed with is still refused.
    let over = FeeCeiling {
        max_fee_units: 20_001,
        ..ceiling
    };
    assert!(
        f.runtime
            .expense(&i, &f.transfer(2 * TOKEN), &over)
            .is_err()
    );
}

#[test]
fn a_transaction_is_looked_up_by_its_signed_packet() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    let accounting = Accounting::default();
    let signed = |nonce: u8, units: u64| {
        let request = f
            .runtime
            .request(&i, [nonce; 32], f.transfer(units), Some(&accounting))
            .unwrap();
        let prepared = f
            .runtime
            .prepare(
                &i,
                &request,
                &Terms::default(),
                Some(&accounting),
                f.validity(),
            )
            .unwrap();
        let signatures = [
            f.runtime.sign(&i, &prepared, &f.agent, NOW).unwrap(),
            f.runtime.sign(&i, &prepared, &f.server, NOW).unwrap(),
        ];
        f.runtime
            .authorize(&i, &prepared, &signatures, NOW)
            .unwrap()
    };
    let (settled, failing, unknown) = (signed(4, 2 * TOKEN), signed(5, TOKEN), signed(6, TOKEN));
    let hash = settled.info().unwrap().transaction_hash;
    // A 32-byte hash names no transaction of this ledger; the signed packet does. Before the
    // ledger holds the transaction the answer is none.
    assert!(f.runtime.observe_hash(&hash).is_err());
    assert!(f.runtime.observe_transaction(&settled).unwrap().is_none());

    assert_eq!(
        f.runtime.broadcast(&settled, NOW).unwrap(),
        Status::Submitted
    );
    let receipt = f.runtime.observe_transaction(&settled).unwrap().unwrap();
    receipt.verify_operation(&settled).unwrap();
    let info = receipt.info().unwrap();
    assert_eq!(info.status, Status::Confirmed);
    assert_eq!(info.transaction_hash, hash);
    assert_eq!(info.debits[0].units, i128::from(2 * TOKEN));
    // It is the receipt that the checked read gives, and the receipt of no other packet.
    let checked = f.runtime.observe(&settled).unwrap().unwrap();
    assert_eq!(
        receipt.0.document().get(),
        checked.0.document().get(),
        "one transaction, one receipt"
    );
    assert!(receipt.verify_operation(&unknown).is_err());

    // The owner stops the wallet: the second payment then fails on the ledger, which keeps it
    // and its fee. Its receipt says so.
    let step = f
        .runtime
        .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 5_000, NOW)
        .unwrap();
    let message = STANDARD
        .decode(step.info().unwrap().signing_payload)
        .unwrap();
    let mut wire = vec![1u8];
    wire.extend(f.owner.sign_bytes(&message).unwrap());
    wire.extend(message);
    let stop = f
        .runtime
        .read_owner_signed(&step, STANDARD.encode(wire).as_bytes())
        .unwrap();
    assert_eq!(
        f.runtime.broadcast_owner(&stop, Some(&i), NOW).unwrap(),
        Status::Submitted
    );
    assert_eq!(
        f.runtime.broadcast(&failing, NOW).unwrap(),
        Status::Submitted
    );
    assert_eq!(f.runtime.status(&failing).unwrap(), Status::Failed);
    let failed = f.runtime.observe_transaction(&failing).unwrap().unwrap();
    failed.verify_operation(&failing).unwrap();
    let info = failed.info().unwrap();
    assert_eq!(info.status, Status::Failed);
    assert_eq!(info.fee.native_units, 10_001);
    assert!(info.debits.is_empty(), "a failed payment moved nothing");
    assert_eq!(f.balance(&f.payee), 2 * TOKEN);

    // A packet that never left has no transaction, also after its blockhash expired.
    assert!(f.runtime.observe_transaction(&unknown).unwrap().is_none());
    f.chain.0.lock().unwrap().height = 9_000;
    assert!(f.runtime.observe_transaction(&unknown).unwrap().is_none());

    // The receipt is the ledger's answer, not checked against the packet: where the ledger's
    // balances show another amount than the payment, the checked read refuses, this read
    // states what the ledger shows, and the caller's verification refuses that.
    {
        let mut state = f.chain.0.lock().unwrap();
        let signature: [u8; 64] =
            STANDARD
                .decode(
                    serde_json::from_str::<serde_json::Value>(settled.0.document().get()).unwrap()
                        ["wire"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap()[1..65]
                .try_into()
                .unwrap();
        for balance in &mut state.finalized.get_mut(&signature).unwrap().balances {
            if balance.after > balance.before {
                balance.after -= 1;
            } else {
                balance.before -= 1;
            }
        }
    }
    assert!(f.runtime.observe(&settled).unwrap_err().config);
    let other = f.runtime.observe_transaction(&settled).unwrap().unwrap();
    assert_eq!(
        other.info().unwrap().debits[0].units,
        i128::from(2 * TOKEN - 1)
    );
    assert!(other.verify_operation(&settled).is_err());

    // An endpoint of another network answers nothing of the transaction.
    f.chain.0.lock().unwrap().genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d".into();
    assert!(f.runtime.observe_transaction(&settled).unwrap_err().config);
    assert!(f.runtime.observe_transaction(&unknown).unwrap_err().config);
    f.chain.0.lock().unwrap().genesis = DEVNET_GENESIS.into();
    // The lookup by a hash still refuses.
    assert!(f.runtime.observe_hash(&hash).is_err());
}

#[test]
fn native_pause_preserves_only_unspent_allowance() {
    let f = fixture(3 * TOKEN, 5 * TOKEN);
    let installed = f.installed();
    let prepare = |paused, now| {
        f.runtime
            .prepare_owner(&installed, OwnerAction::SetPause { paused }, 5_000, now)
            .unwrap()
    };
    let run = |step: &allowit_core::vendor::runtime::OwnerPacket, now| {
        let message = STANDARD
            .decode(step.info().unwrap().signing_payload)
            .unwrap();
        let mut wire = vec![1u8];
        wire.extend(f.owner.sign_bytes(&message).unwrap());
        wire.extend(message);
        let signed = f
            .runtime
            .read_owner_signed(step, STANDARD.encode(wire).as_bytes())
            .unwrap();
        f.runtime
            .broadcast_owner(&signed, Some(&installed), now)
            .unwrap();
        f.runtime
            .observe_owner(&signed)
            .unwrap()
            .unwrap()
            .info()
            .unwrap()
            .status
    };
    let stale = prepare(true, NOW);
    // Model a payment that settled after the owner read the allowance.
    {
        let mut bank = f.chain.0.lock().unwrap();
        let at = f.wallet.token_account();
        let mut held = bank.svm.get_account(&at).unwrap();
        held.data[64..72].copy_from_slice(&(4 * TOKEN).to_le_bytes());
        held.data[121..129].copy_from_slice(&(2 * TOKEN).to_le_bytes());
        bank.svm.set_account(at, held).unwrap();
    }
    assert_eq!(run(&stale, NOW), Status::Failed);
    assert_eq!(
        owner::remaining(f.chain.as_ref(), &f.wallet).unwrap(),
        2 * TOKEN
    );
    assert_eq!(run(&prepare(true, NOW + 1), NOW + 1), Status::Confirmed);
    let stale_resume = prepare(false, NOW + 2);
    assert_eq!(run(&prepare(false, NOW + 3), NOW + 3), Status::Confirmed);
    assert_eq!(run(&stale_resume, NOW + 4), Status::Failed);
    assert_eq!(
        owner::remaining(f.chain.as_ref(), &f.wallet).unwrap(),
        2 * TOKEN
    );
}

#[test]
fn native_withdraw_refuses_changed_destination_authority() {
    let f = fixture(20 * TOKEN, 7 * TOKEN);
    let installed = f.installed();
    let destination = paid::open_account(&f.chain, &address(&f.agent));
    paid::hand_over(&f.chain, &destination, &f.wallet.owner);
    let packet = f
        .runtime
        .prepare_owner(
            &installed,
            OwnerAction::Recover {
                units: Some(7),
                recipient: Some(destination.to_string()),
            },
            5_000,
            NOW,
        )
        .unwrap();
    let message = STANDARD
        .decode(packet.info().unwrap().signing_payload)
        .unwrap();
    let mut wire = vec![1u8];
    wire.extend(f.owner.sign_bytes(&message).unwrap());
    wire.extend(message);
    let signed = f
        .runtime
        .read_owner_signed(&packet, STANDARD.encode(wire).as_bytes())
        .unwrap();
    paid::hand_over(&f.chain, &destination, &address(&f.agent));
    f.runtime
        .broadcast_owner(&signed, Some(&installed), NOW)
        .unwrap();
    assert_eq!(
        f.runtime
            .observe_owner(&signed)
            .unwrap()
            .unwrap()
            .info()
            .unwrap()
            .status,
        Status::Failed
    );
    let bank = f.chain.0.lock().unwrap();
    assert_eq!(amount_of(&bank.svm, &destination).unwrap().1, 0);
    assert_eq!(
        amount_of(&bank.svm, &f.wallet.token_account()).unwrap().1,
        7 * TOKEN
    );
}

#[test]
fn return_all_refuses_a_stale_balance() {
    let f = fixture(20 * TOKEN, 7 * TOKEN);
    let installed = f.installed();
    let prepare = |now| {
        f.runtime
            .prepare_owner(
                &installed,
                OwnerAction::Recover {
                    units: None,
                    recipient: None,
                },
                5_000,
                now,
            )
            .unwrap()
    };
    let run = |step: &allowit_core::vendor::runtime::OwnerPacket, now| {
        let message = STANDARD
            .decode(step.info().unwrap().signing_payload)
            .unwrap();
        let mut wire = vec![1u8];
        wire.extend(f.owner.sign_bytes(&message).unwrap());
        wire.extend(message);
        let signed = f
            .runtime
            .read_owner_signed(step, STANDARD.encode(wire).as_bytes())
            .unwrap();
        f.runtime
            .broadcast_owner(&signed, Some(&installed), now)
            .unwrap();
        f.runtime
            .observe_owner(&signed)
            .unwrap()
            .unwrap()
            .info()
            .unwrap()
            .status
    };
    let packet = prepare(NOW);
    let token_account = f.wallet.token_account();
    {
        let mut bank = f.chain.0.lock().unwrap();
        let mut held = bank.svm.get_account(&token_account).unwrap();
        held.data[64..72].copy_from_slice(&(10 * TOKEN).to_le_bytes());
        bank.svm.set_account(token_account, held).unwrap();
    }
    let owner_ata =
        allowit_solana::vault::associated_token_account(&f.wallet.owner, &f.wallet.mint);
    assert_eq!(run(&packet, NOW), Status::Failed);
    {
        let bank = f.chain.0.lock().unwrap();
        assert_eq!(amount_of(&bank.svm, &token_account).unwrap().1, 10 * TOKEN);
        assert!(bank.svm.get_account(&owner_ata).is_none());
    }
    assert_eq!(run(&prepare(NOW + 1), NOW + 1), Status::Confirmed);
    let bank = f.chain.0.lock().unwrap();
    assert_eq!(amount_of(&bank.svm, &token_account).unwrap().1, 0);
    assert_eq!(amount_of(&bank.svm, &owner_ata).unwrap().1, 10 * TOKEN);
}

#[test]
fn native_withdraw_refuses_another_server_installation() {
    use allowit_core::vendor::owner::{WalletStep, WalletStepAction::*};
    use allowit_solana::owner_client::steps::wallet_step_on;

    let f = fixture(3 * TOKEN, 5 * TOKEN);
    let mut stale = f.config.clone();
    stale.server = signer(9).identity().to_string();
    assert_eq!(
        stale.roles().unwrap().token_account(),
        f.wallet.token_account()
    );
    let book = Book::default();
    for (id, action) in [
        ("withdraw", Withdraw { amount: Some("1") }),
        ("close", Close),
    ] {
        let error = wallet_step_on(
            &f.runtime,
            &book,
            &f.owner,
            &stale,
            WalletStep {
                document: b"",
                request_id: id,
                fee_limit: "5000",
                action,
                confirm: &|_| panic!("a stale installation must not reach confirmation"),
            },
        )
        .unwrap_err();
        assert!(error.message.contains("different roles"));
        assert!(book.load(id).unwrap().is_none());
    }
}

#[test]
fn verify_accepts_the_installations_parked_allowance() {
    use allowit_core::vendor::owner::{WalletStep, WalletStepAction};
    use allowit_solana::owner_client::{params::verify_on, steps::wallet_step_on};
    use serde_json::json;

    let f = fixture(3 * TOKEN, 5 * TOKEN);
    let book = Book::default();
    let pause = || {
        wallet_step_on(
            &f.runtime,
            &book,
            &f.owner,
            &f.config,
            WalletStep {
                document: b"",
                request_id: "pause",
                fee_limit: "5000",
                action: WalletStepAction::Pause,
                confirm: &|_| Ok(()),
            },
        )
    };
    pause().unwrap_err();
    assert_eq!(pause().unwrap()["transactions"][0]["status"], "confirmed");
    let verify = |maximum: u64| {
        verify_on(
            &f.runtime,
            &f.config,
            &json!({"allowance": maximum.to_string()}),
        )
        .unwrap()
    };
    let verified = verify(5 * TOKEN);
    assert!(verified.state.paused);
    assert!(verified.matches);
    assert!(!verify(2 * TOKEN).matches);
}

#[test]
fn native_owner_steps_save_the_remaining_allowance_and_return_to_the_owners_ata() {
    use allowit_core::vendor::owner::{WalletStep, WalletStepAction::*};
    use allowit_solana::owner_client::steps::wallet_step_on;
    use std::cell::RefCell;

    let f = fixture(3 * TOKEN, 5 * TOKEN);
    let book = Book::default();
    let confirmations = RefCell::new(Vec::new());
    let confirm = |statement: &str| {
        confirmations.borrow_mut().push(statement.to_owned());
        f.chain.0.lock().unwrap().reads.push("confirm");
        Ok(())
    };
    let run = |request_id, action| {
        let r = || WalletStep {
            document: b"",
            request_id,
            fee_limit: "5000",
            action,
            confirm: &confirm,
        };
        let first = wallet_step_on(&f.runtime, &book, &f.owner, &f.config, r()).unwrap_err();
        // The time that the owner takes to confirm does not use up the life of the blockhash. The
        // newest height is read before the send.
        assert!(
            std::mem::take(&mut f.chain.0.lock().unwrap().reads)
                .windows(3)
                .any(|reads| reads == ["confirm", "blockhash", "tip"])
        );
        let sent = f.chain.0.lock().unwrap().submissions;
        let second = wallet_step_on(&f.runtime, &book, &f.owner, &f.config, r()).unwrap();
        assert_eq!(
            second["transactions"][0]["transactionHash"],
            first.details.unwrap()["transactions"][0]["transactionHash"]
        );
        assert_eq!(f.chain.0.lock().unwrap().submissions, sent);
    };
    run("pause", Pause);
    assert_eq!(owner::remaining(f.chain.as_ref(), &f.wallet).unwrap(), 0);
    let held = f.chain.account(&f.wallet.token_account()).unwrap().unwrap();
    assert_eq!(held.data[76..108], f.wallet.paused_delegate().to_bytes());
    run("resume", Resume);
    assert_eq!(
        owner::remaining(f.chain.as_ref(), &f.wallet).unwrap(),
        3 * TOKEN
    );

    let ata = allowit_solana::vault::associated_token_account(&f.wallet.owner, &f.wallet.mint);
    run("withdraw", Withdraw { amount: Some("1") });
    assert_eq!(
        amount_of(&f.chain.0.lock().unwrap().svm, &ata).unwrap().1,
        TOKEN
    );
    run("close", Close);
    let state = f.chain.0.lock().unwrap();
    assert!(state.svm.get_account(&f.wallet.token_account()).is_none());
    assert_eq!(amount_of(&state.svm, &ata).unwrap().1, 5 * TOKEN);
    assert_eq!(confirmations.borrow().len(), 4);
    assert!(confirmations.borrow()[1].contains("3000000 base units"));
}

/// The owner closes a Native wallet through `prepare_close` in one transaction: an empty wallet
/// after a pause and a return closes alone, and a wallet that still holds funds returns them to
/// the owner's associated token account and closes. A return of nothing is refused, so a close
/// prepared as a return would leave an empty wallet open.
#[test]
fn a_native_wallet_closes_with_and_without_funds_left() {
    let sign = |step: &allowit_core::vendor::runtime::OwnerPacket, key: &KeySigner| {
        let info = step.0.provider().owner_info(&step.0).unwrap();
        let message = STANDARD.decode(&info.signing_payload).unwrap();
        let mut wire = vec![1u8];
        wire.extend(key.sign_bytes(&message).unwrap());
        wire.extend(message);
        STANDARD.encode(wire)
    };
    let send = |f: &Fixture, i: &Installation, step: allowit_core::vendor::runtime::OwnerPacket| {
        let signed = f
            .runtime
            .read_owner_signed(&step, sign(&step, &f.owner).as_bytes())
            .unwrap();
        f.runtime.broadcast_owner(&signed, Some(i), NOW).unwrap();
        let receipt = f.runtime.observe_owner(&signed).unwrap().unwrap();
        receipt
            .0
            .provider()
            .receipt_info(&receipt.0)
            .unwrap()
            .status
    };
    let ata = |f: &Fixture| {
        allowit_solana::vault::associated_token_account(&f.wallet.owner, &f.wallet.mint)
    };
    for paused in [false, true] {
        // A wallet with 10 tokens left closes and returns them.
        let f = fixture(5 * TOKEN, 10 * TOKEN);
        let i = f.installed();
        if paused {
            let pause = f
                .runtime
                .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 5_000, NOW)
                .unwrap();
            assert_eq!(send(&f, &i, pause), Status::Confirmed);
        }
        let close = f.runtime.prepare_close(&i, 5_000, NOW + 1).unwrap();
        let message = owner_message(&close);
        let token = token_instructions(&message);
        assert_eq!(
            token.iter().map(|(data, _)| data[0]).collect::<Vec<_>>(),
            [12, 9]
        );
        assert_eq!(token[0].1[0], f.wallet.token_account());
        assert_eq!(token[0].1[2], ata(&f));
        assert_eq!(token[0].0[1..9], (10 * TOKEN).to_le_bytes());
        assert_eq!(token[1].1[..2], [f.wallet.token_account(), f.wallet.owner]);
        assert_eq!(send(&f, &i, close), Status::Confirmed);
        assert!(f.runtime.wallet_closed(&i, 1).unwrap().is_some());
        assert_eq!(f.balance(&ata(&f)), 10 * TOKEN);
    }
    // A paused wallet whose funds were returned holds nothing: the close closes it alone.
    {
        let f = fixture(5 * TOKEN, 10 * TOKEN);
        let i = f.installed();
        for (action, now) in [
            (OwnerAction::SetPause { paused: true }, NOW),
            (
                OwnerAction::Recover {
                    units: None,
                    recipient: None,
                },
                NOW + 1,
            ),
        ] {
            let step = f.runtime.prepare_owner(&i, action, 5_000, now).unwrap();
            assert_eq!(send(&f, &i, step), Status::Confirmed);
        }
        let error = f
            .runtime
            .prepare_owner(
                &i,
                OwnerAction::Recover {
                    units: None,
                    recipient: None,
                },
                5_000,
                NOW + 2,
            )
            .unwrap_err();
        assert_eq!(error.api_code.as_deref(), Some("nothing_to_return"));
        let close = f.runtime.prepare_close(&i, 5_000, NOW + 2).unwrap();
        let message = owner_message(&close);
        let token = token_instructions(&message);
        // The price of zero, one CloseAccount and the memo.
        assert_eq!(message.instructions.len(), 3);
        assert_eq!(message.instructions[1].data, [9]);
        assert_eq!(token.len(), 1);
        assert_eq!(token[0].1[..2], [f.wallet.token_account(), f.wallet.owner]);
        assert_eq!(send(&f, &i, close), Status::Confirmed);
        assert!(f.runtime.wallet_closed(&i, 1).unwrap().is_some());
        assert_eq!(f.balance(&ata(&f)), 10 * TOKEN);
    }
}

/// The owner's account had no SOL on Devnet on 2026-12-29. The close was signed, the node refused
/// it, and the owner read only that it expired. Each step says what is missing before a signature.
#[test]
fn an_owner_step_without_the_sol_that_it_needs_is_refused_before_a_signature() {
    let owner_action = |f: &Fixture, action: OwnerAction, exact: bool| {
        let i = f.installed();
        owner_sol_agrees(&f.chain, &f.owner, exact, &|| {
            f.runtime.prepare_owner(&i, action.clone(), 5_000, NOW)
        });
    };
    let set_pause = |paused| OwnerAction::SetPause { paused };
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    owner_action(&f, set_pause(true), true);
    // The owner's token account is not open yet: the return and the close pay its deposit.
    let back = OwnerAction::Recover {
        units: None,
        recipient: None,
    };
    owner_action(&f, back, true);
    // The close gives the deposit of the wallet back at its end, after the owner paid the other.
    let i = f.installed();
    owner_sol_agrees(&f.chain, &f.owner, false, &|| {
        f.runtime.prepare_close(&i, 5_000, NOW)
    });
    let empty = fixture(5 * TOKEN, 0);
    let i = empty.installed();
    owner_sol_agrees(&empty.chain, &empty.owner, false, &|| {
        empty.runtime.prepare_close(&i, 5_000, NOW)
    });
    // The text of the case that was seen: an account that does not exist.
    empty
        .chain
        .0
        .lock()
        .unwrap()
        .svm
        .set_account(empty.wallet.owner, Account::default())
        .unwrap();
    let refused = empty.runtime.prepare_close(&i, 5_000, NOW).unwrap_err();
    // This ledger asks 650,240 lamports of an account without data: the text has its figure.
    assert_eq!(empty.chain.deposit(0).unwrap(), 650_240);
    assert_eq!(
        refused.message,
        "The owner's account holds 0 SOL, and this step needs 0.00065524 SOL in it: 0.000005 SOL for the network fee and 0.00065024 SOL that the network requires an account to keep. Add SOL to the owner's account and try again. Nothing was signed."
    );
    // The server gives the owner that code and that text for every action.
    let problem = empty.runtime.problem(&refused);
    assert_eq!((problem.status, problem.code), (409, "owner_balance_low"));
    assert!(
        problem.message.contains("holds 0 SOL"),
        "{}",
        problem.message
    );
}

/// The SOL is read before the slot time, the height and the blockhash.
#[test]
fn the_owners_sol_is_read_once_and_before_the_blockhash() {
    let f = fixture(5 * TOKEN, 10 * TOKEN);
    let i = f.installed();
    f.chain.0.lock().unwrap().reads.clear();
    f.runtime
        .prepare_owner(&i, OwnerAction::SetPause { paused: true }, 5_000, NOW)
        .unwrap();
    let reads = std::mem::take(&mut f.chain.0.lock().unwrap().reads);
    assert_eq!(reads.iter().filter(|read| **read == "newest").count(), 1);
    let at = reads.iter().position(|read| *read == "newest").unwrap();
    let slots = reads.iter().position(|read| *read == "slots").unwrap();
    assert!(at < slots, "{reads:?}");
}

/// The owner's client asks nothing of an owner who cannot pay for the step: no confirmation, no
/// signature and no journal entry. A balance that cannot be read stops no pause.
#[test]
fn the_owners_client_refuses_a_step_without_its_sol_before_the_owner_confirms() {
    use allowit_core::vendor::owner::{WalletStep, WalletStepAction};
    use allowit_solana::owner_client::steps::wallet_step_on;
    let f = fixture(3 * TOKEN, 5 * TOKEN);
    let book = Book::default();
    let asked = std::cell::Cell::new(0);
    let confirm = |_: &str| {
        asked.set(asked.get() + 1);
        Err(Error::usage("not confirmed"))
    };
    let run = |action| {
        let step = WalletStep {
            document: b"",
            request_id: "step",
            fee_limit: "5000",
            action,
            confirm: &confirm,
        };
        wallet_step_on(&f.runtime, &book, &f.owner, &f.config, step).unwrap_err()
    };
    let hold = |lamports: u64| {
        let account = Account {
            lamports,
            ..Account::default()
        };
        let mut state = f.chain.0.lock().unwrap();
        state.svm.set_account(f.wallet.owner, account).unwrap();
    };
    for lamports in [0, 4_999] {
        hold(lamports);
        for action in [
            WalletStepAction::Pause,
            WalletStepAction::Withdraw { amount: None },
            WalletStepAction::Close,
        ] {
            let refused = run(action);
            assert_eq!(refused.api_code.as_deref(), Some("owner_balance_low"));
        }
    }
    assert_eq!(asked.get(), 0);
    f.chain.0.lock().unwrap().refuse_newest_reads = true;
    assert_eq!(run(WalletStepAction::Pause).message, "not confirmed");
    f.chain.0.lock().unwrap().refuse_newest_reads = false;
    hold(1_000_000);
    assert_eq!(run(WalletStepAction::Pause).message, "not confirmed");
    assert_eq!(asked.get(), 2);
    assert!(book.0.lock().unwrap().is_empty());
}
