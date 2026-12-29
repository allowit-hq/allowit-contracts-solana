//! The fixture of the ledger tests: LiteSVM behind the runtime's `Chain`, a wallet that its
//! owner set up, and the wallet's public profile.
#![allow(dead_code, unused_imports)]
pub use allowit_core::vendor::{
    KeyProvider, RuntimeProvider,
    config::ServerAuthority,
    error::{Error, Result},
    runtime::{
        Accounting, Action, Installation, OperationOutcome, OwnerAction, Signer, Status, Terms,
        Validity,
    },
};
pub use allowit_solana::{
    DEVNET, KEYS, KeySigner, USDC_DEVNET,
    config::{Route, WalletConfig, source_hash},
    native::{Address, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM, Wallet},
    owner::{self, Journal, Ledger, Observation, Recent, Request, Retained},
    payment::{Finalized, Receipts, TokenBalance},
    runtime::{
        Bank, Bundle, Chain, Consent, DESCRIPTOR_PROFILE, Descriptor, DetachedSignature, Endpoints,
        HistoryStart, Portable, PublicProfile, Runtime, SourceApproval, consent_message,
        consent_payload,
    },
};
pub use base64::{Engine as _, engine::general_purpose::STANDARD};
pub use litesvm::LiteSVM;
pub use solana_account::Account;
pub use solana_instruction::{AccountMeta, Instruction};
pub use solana_message::Message;
pub use solana_signature::Signature;
pub use solana_transaction::Transaction;
pub use std::collections::BTreeMap;
pub use std::sync::{Arc, Mutex};

pub mod lighthouse;
pub mod paid;

pub const DECIMALS: u8 = 6;
pub const TOKEN: u64 = 1_000_000;
pub const NOW: u64 = 1_800_000_000;
/// The genesis hash of Solana Devnet.
pub const DEVNET_GENESIS: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

pub fn signer(seed: u8) -> KeySigner {
    KeySigner(KEYS.derive(&[seed; 32]).unwrap())
}
pub fn address(signer: &KeySigner) -> Address {
    signer.identity().parse().unwrap()
}

#[derive(Default)]
pub struct Book(pub Mutex<BTreeMap<String, Retained>>);
impl Journal for Book {
    fn load(&self, id: &str) -> Result<Option<Retained>> {
        Ok(self.0.lock().unwrap().get(id).cloned())
    }
    fn save(&self, id: &str, retained: &Retained) -> Result<()> {
        self.0.lock().unwrap().insert(id.into(), retained.clone());
        Ok(())
    }
}

pub fn amount_of(svm: &LiteSVM, at: &Address) -> Option<(Address, u64)> {
    token_balance(svm, at).map(|balance| (balance.mint, balance.units))
}

pub struct TokenAccountBalance {
    pub mint: Address,
    pub owner: Address,
    pub units: u64,
}

fn token_balance(svm: &LiteSVM, at: &Address) -> Option<TokenAccountBalance> {
    let account = svm.get_account(at)?;
    if account.owner != TOKEN_PROGRAM || account.data.len() != TOKEN_ACCOUNT_LEN as usize {
        return None;
    }
    Some(TokenAccountBalance {
        mint: Address::new_from_array(account.data[0..32].try_into().unwrap()),
        owner: Address::new_from_array(account.data[32..64].try_into().unwrap()),
        units: u64::from_le_bytes(account.data[64..72].try_into().unwrap()),
    })
}

pub struct State {
    pub svm: LiteSVM,
    pub height: u64,
    pub lose: bool,
    /// The code of the error that every read of a transaction answers with, for a ledger that
    /// cannot be read.
    pub unread: Option<i32>,
    /// The genesis hash that the endpoint answers: Devnet's, unless a test states another.
    pub genesis: String,
    pub submissions: usize,
    pub finalized: BTreeMap<[u8; 64], Finalized>,
    pub token_balances: BTreeMap<[u8; 64], [Vec<Option<TokenAccountBalance>>; 2]>,
    /// The first seller challenge paid by each settled transaction.
    pub settled_proofs: BTreeMap<[u8; 64], &'static str>,
    /// Each account's finalized transactions, in the order the ledger took them.
    pub named: BTreeMap<Address, Vec<[u8; 64]>>,
    /// What a test states of a program in place of the ledger's own accounts: the program,
    /// or `None` for an address that holds none.
    pub programs: BTreeMap<Address, Option<allowit_solana::runtime::Program>>,
    /// The block height at which the ledger took each finalized transaction.
    pub heights: BTreeMap<[u8; 64], u64>,
    /// The last valid height of each blockhash that `recent` gave: past it, the ledger takes no
    /// transaction with that blockhash.
    pub issued: BTreeMap<[u8; 32], u64>,
    /// How many blocks the bank that gives a blockhash is behind the bank that `bank` reads.
    pub recent_lag: u64,
    /// The time of a slot, in milliseconds, as the ledger measures it.
    pub slot_millis: u64,
    /// How many blocks the newest bank is ahead of the finalized one, which `height` is of.
    pub tip_lead: u64,
    /// The reads of a preparation, in their order.
    pub reads: Vec<&'static str>,
    /// The history of every account is longer than the rail reads: a read lists at most this
    /// many of its newest rows, and says that it is not complete when there are more.
    pub history_bound: Option<usize>,
    /// The next reads of a history that come from a node behind every block of the test: they
    /// list nothing ([`Chain::history`] of [`Svm`]).
    pub stale_histories: usize,
    /// The ledger's clock: the block time of the bank now, in Unix seconds. A transaction that
    /// the ledger takes has the block time five seconds after it.
    pub clock: u64,
    /// How many reads of a history, and of a transaction, the ledger answered.
    pub history_reads: usize,
    pub transaction_reads: usize,
    /// Every read of a blockhash is refused, as the RPC answers a node's refusal other than
    /// one for a bank that it has not reached.
    pub refuse_blockhash_reads: bool,
    /// Every read of the confirmed bank's accounts is refused, as a node that limits its callers
    /// refuses it.
    pub refuse_newest_reads: bool,
}
impl State {
    /// The answer of a read of a transaction: the stated error of a ledger that cannot be read.
    fn read(&self) -> Result<()> {
        match self.unread {
            None => Ok(()),
            Some(code) => {
                let mut failed = Error::usage("The node gave no answer");
                failed.code = code;
                Err(failed)
            }
        }
    }
}
pub struct Svm(pub Mutex<State>);
impl Ledger for Svm {
    fn network_genesis(&self) -> Result<String> {
        let state = self.0.lock().unwrap();
        state.read()?;
        Ok(state.genesis.clone())
    }
    fn account(&self, at: &Address) -> Result<Option<owner::Account>> {
        let mut state = self.0.lock().unwrap();
        state.reads.push("account");
        Ok(state
            .svm
            .get_account(at)
            .filter(|a| a.lamports > 0)
            .map(|a| owner::Account {
                lamports: a.lamports,
                owner: a.owner,
                data: a.data,
            }))
    }
    fn newest_accounts(&self, addresses: &[Address]) -> Result<Vec<Option<owner::Account>>> {
        {
            let mut state = self.0.lock().unwrap();
            state.reads.push("newest");
            if state.refuse_newest_reads {
                return Err(Error::uncertain("rate limited (HTTP 429)"));
            }
        }
        addresses.iter().map(|at| self.account(at)).collect()
    }
    fn deposit(&self, len: u64) -> Result<u64> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .svm
            .minimum_balance_for_rent_exemption(len as usize))
    }
    fn recent(&self) -> Result<Recent> {
        let mut state = self.0.lock().unwrap();
        state.reads.push("blockhash");
        let blockhash = state.svm.latest_blockhash();
        let last_valid_height = state.height.saturating_sub(state.recent_lag) + 150;
        let kept = state.issued.entry(blockhash.to_bytes()).or_default();
        *kept = (*kept).max(last_valid_height);
        Ok(Recent {
            blockhash,
            last_valid_height,
        })
    }
    fn tip(&self) -> Result<u64> {
        let mut state = self.0.lock().unwrap();
        state.reads.push("tip");
        Ok(state.height + state.tip_lead)
    }
    fn slot_millis(&self) -> u64 {
        let mut state = self.0.lock().unwrap();
        state.reads.push("slots");
        state.slot_millis
    }
    fn submit(&self, wire: &[u8]) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.submissions += 1;
        if state.lose {
            return Err(Error::usage("lost"));
        }
        let tx =
            wincode::deserialize::<Transaction>(wire).map_err(|_| Error::usage("undecodable"))?;
        // A blockhash past its last valid height is unknown to the ledger.
        if state
            .issued
            .get(&tx.message.recent_blockhash.to_bytes())
            .is_some_and(|last_valid| *last_valid < state.height)
        {
            return Err(Error::usage("Blockhash not found"));
        }
        let id: [u8; 64] = tx.signatures[0].into();
        let keys = tx.message.account_keys.clone();
        if keys.contains(&allowit_solana::native::LIGHTHOUSE_PROGRAM) {
            let mut clock = state.svm.get_sysvar::<solana_clock::Clock>();
            clock.unix_timestamp = i64::try_from(state.clock).unwrap();
            state.svm.set_sysvar(&clock);
        }
        let before: Vec<_> = keys
            .iter()
            .map(|key| token_balance(&state.svm, key))
            .collect();
        let result = state.svm.send_transaction(tx);
        if state.svm.get_transaction(&Signature::from(id)).is_none() {
            return Err(Error::usage("refused"));
        }
        let (failed, fee) = match &result {
            Ok(meta) => (false, meta.fee),
            Err(failure) => (true, failure.meta.fee),
        };
        let after: Vec<_> = keys
            .iter()
            .map(|key| token_balance(&state.svm, key))
            .collect();
        let balances = after
            .iter()
            .enumerate()
            .filter_map(|(index, balance)| {
                let balance = balance.as_ref()?;
                Some(TokenBalance {
                    index,
                    mint: balance.mint,
                    before: before[index].as_ref().map_or(0, |balance| balance.units),
                    after: balance.units,
                })
            })
            .collect();
        for key in &keys {
            state.named.entry(*key).or_default().push(id);
        }
        let height = state.height;
        state.heights.insert(id, height);
        state.token_balances.insert(id, [before, after]);
        let block_time = state.clock + 5;
        state.finalized.insert(
            id,
            Finalized {
                wire: wire.to_vec(),
                failed,
                fee,
                // The ledger's slots are its block heights: the block of this slot is at `height`.
                slot: height,
                block_time: Some(block_time),
                balances,
            },
        );
        Ok(())
    }
    fn observe(&self, signature: &[u8; 64]) -> Result<Observation> {
        let state = self.0.lock().unwrap();
        state.read()?;
        Ok(Observation {
            status: match state.finalized.get(signature) {
                None => owner::Status::Unknown,
                Some(finalized) => owner::Status::Finalized {
                    failed: finalized.failed,
                },
            },
            finalized_height: state.height,
        })
    }
    /// The account's history proves an absence when it does not list this transaction and
    /// reaches back to the floor: its oldest row is in a block at or below the last valid height
    /// less the life of a blockhash, as the RPC's history proves it.
    fn never_ran(
        &self,
        signature: &[u8; 64],
        account: &Address,
        last_valid_height: u64,
    ) -> Result<bool> {
        let state = self.0.lock().unwrap();
        state.read()?;
        let floor = last_valid_height.saturating_sub(owner::BLOCKHASH_LIFE_BLOCKS);
        Ok(state.named.get(account).is_some_and(|listed| {
            !listed.contains(signature)
                && listed
                    .first()
                    .is_some_and(|oldest| state.heights[oldest] <= floor)
        }))
    }
}
impl Receipts for Svm {
    fn transaction(&self, signature: &[u8; 64]) -> Result<Option<Finalized>> {
        let mut state = self.0.lock().unwrap();
        state.read()?;
        state.transaction_reads += 1;
        Ok(state.finalized.get(signature).cloned())
    }
}
impl Chain for Svm {
    /// A program that a test states, or else the one that the ledger's own accounts hold.
    fn program(&self, at: &Address) -> Result<Option<allowit_solana::runtime::Program>> {
        use allowit_solana::{loader, vault::UPGRADEABLE_LOADER};
        let state = self.0.lock().unwrap();
        if let Some(stated) = state.programs.get(at) {
            return Ok(*stated);
        }
        let held = |at: &Address| {
            state
                .svm
                .get_account(at)
                .filter(|account| account.owner == UPGRADEABLE_LOADER)
        };
        Ok(held(at)
            .and_then(|program| loader::program_data_of(&program.data))
            .and_then(|data| held(&data))
            .and_then(|data| loader::program_code(&data.data))
            .map(|(immutable, digest)| allowit_solana::runtime::Program { immutable, digest }))
    }
    fn supports_check_cleanup(&self, probe: &allowit_solana::native::Prepared) -> Result<bool> {
        use solana_instruction_error::InstructionError;
        use solana_transaction::TransactionError;

        let svm = self.0.lock().unwrap().svm.clone().with_sigverify(false);
        match svm.simulate_transaction(probe.transaction(&[])?) {
            Ok(_) => Ok(true),
            #[allow(deprecated)]
            Err(result)
                if matches!(
                    result.err,
                    TransactionError::InstructionError(index, InstructionError::NotEnoughAccountKeys)
                        if usize::from(index) + 1 == probe.message().instructions.len()
                ) =>
            {
                Ok(false)
            }
            Err(result) => Err(Error::uncertain(format!(
                "Custom check cleanup could not be verified: {}",
                result.err
            ))),
        }
    }
    fn loader_account(&self, at: &Address) -> Result<Option<allowit_solana::loader::Held>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .svm
            .get_account(at)
            .filter(|account| account.owner == allowit_solana::vault::UPGRADEABLE_LOADER)
            .map(|account| allowit_solana::loader::Held {
                lamports: account.lamports,
                data: account.data,
            }))
    }
    /// The ledger's slots are its block heights. A slot past the bank has no finalized block.
    fn block_height(&self, slot: u64) -> Result<u64> {
        let state = self.0.lock().unwrap();
        state.read()?;
        if slot > state.height {
            return Err(Error::uncertain("The block of this slot is not finalized"));
        }
        Ok(slot)
    }
    fn bank(&self) -> Result<Bank> {
        let state = self.0.lock().unwrap();
        Ok(Bank {
            height: state.height,
            time: Some(state.clock),
        })
    }
    fn account_at(&self, address: &Address) -> Result<(u64, Option<owner::Account>)> {
        let height = self.0.lock().unwrap().height;
        Ok((height, Ledger::account(self, address)?))
    }
    /// The ledger's slots are its block heights. A stale read comes from a node that has
    /// finalized none of the test's blocks: it lists nothing, its bank is at height 0, and it
    /// cannot answer for a later slot, as the RPC answers a node's refusal (-32016). The read
    /// ends at the first transaction whose block time is before `since`: the history is
    /// complete there.
    fn history(
        &self,
        address: &Address,
        start: HistoryStart,
        min_slot: u64,
    ) -> Result<allowit_solana::runtime::History> {
        let mut state = self.0.lock().unwrap();
        state.history_reads += 1;
        if state.stale_histories > 0 {
            state.stale_histories -= 1;
            if min_slot > 0 {
                return Err(Error::uncertain(
                    "Minimum context slot has not been reached",
                ));
            }
            return Ok(allowit_solana::runtime::History {
                signatures: Vec::new(),
                complete: matches!(start, HistoryStart::Time(_)),
                slot: 0,
                height: 0,
            });
        }
        if min_slot > state.height {
            return Err(Error::uncertain(
                "Minimum context slot has not been reached",
            ));
        }
        let mut signatures: Vec<[u8; 64]> = state
            .named
            .get(address)
            .map(|ids| {
                ids.iter()
                    .rev()
                    .copied()
                    .take_while(|id| match start {
                        HistoryStart::Time(since) => state
                            .finalized
                            .get(id)
                            .and_then(|finalized| finalized.block_time)
                            .is_none_or(|time| time >= since),
                        HistoryStart::Blockhash(hash) => {
                            state.issued.get(&hash.to_bytes()).is_none_or(|last| {
                                state.heights[id]
                                    >= last.saturating_sub(owner::BLOCKHASH_LIFE_BLOCKS)
                            })
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let complete = state
            .history_bound
            .is_none_or(|bound| signatures.len() <= bound)
            && match start {
                HistoryStart::Time(_) => true,
                HistoryStart::Blockhash(hash) => state
                    .issued
                    .get(&hash.to_bytes())
                    .is_some_and(|last| state.height > *last),
            };
        signatures.truncate(state.history_bound.unwrap_or(usize::MAX));
        Ok(allowit_solana::runtime::History {
            signatures,
            complete,
            slot: state.height,
            height: state.height,
        })
    }
    /// A blockhash that `recent` gave is valid up to its last valid height.
    fn blockhash_valid(
        &self,
        blockhash: &solana_hash::Hash,
        min_slot: u64,
    ) -> Result<allowit_solana::runtime::BlockhashRead> {
        let state = self.0.lock().unwrap();
        state.read()?;
        if state.refuse_blockhash_reads {
            return Err(Error::config(
                "The Solana RPC refused isBlockhashValid: RPC request failed (Refused).",
            ));
        }
        if min_slot > state.height {
            return Err(Error::uncertain(
                "Minimum context slot has not been reached",
            ));
        }
        let valid = state
            .issued
            .get(&blockhash.to_bytes())
            .is_some_and(|last_valid| *last_valid >= state.height);
        Ok(allowit_solana::runtime::BlockhashRead {
            slot: state.height,
            valid,
        })
    }
    fn block_time(&self, slot: u64) -> Option<u64> {
        let state = self.0.lock().unwrap();
        (slot == state.height).then_some(state.clock)
    }
}

/// Whether `at` is the end of a transaction that was prepared at `NOW` on a fresh blockhash: 142
/// of its 150 blocks at 240 ms, and the seconds that the test itself took. It is never 60.
pub fn blockhash_end(at: u64) -> bool {
    (NOW + 34..NOW + 45).contains(&at)
}

pub struct Fixture {
    pub chain: Arc<Svm>,
    pub runtime: Runtime,
    pub owner: KeySigner,
    pub agent: KeySigner,
    pub server: KeySigner,
    pub wallet: Wallet,
    pub config: WalletConfig,
    pub authority: ServerAuthority,
    /// The payee's token account: the associated token account of [`Fixture::payee_owner`].
    pub payee: Address,
    /// The payee's wallet address, which a transfer names.
    pub payee_owner: Address,
}

/// A Devnet USDC wallet that its owner set up with `allowance` and that holds `balance`.
pub fn fixture(allowance: u64, balance: u64) -> Fixture {
    let mut svm = LiteSVM::new();
    lighthouse::install(&mut svm);
    let (owner, agent, server) = (signer(1), signer(2), signer(3));
    for s in [&owner, &server] {
        svm.airdrop(&address(s), 10_000_000_000).unwrap();
    }
    let mint: Address = USDC_DEVNET.parse().unwrap();
    let token_program_account = |data: Vec<u8>, svm: &LiteSVM| Account {
        lamports: svm.minimum_balance_for_rent_exemption(data.len()),
        data,
        owner: TOKEN_PROGRAM,
        executable: false,
        rent_epoch: 0,
    };
    let mut data = vec![0u8; 82];
    data[0..4].copy_from_slice(&1u32.to_le_bytes());
    data[4..36].copy_from_slice(address(&owner).as_ref());
    data[44] = DECIMALS;
    data[45] = 1;
    let account = token_program_account(data, &svm);
    svm.set_account(mint, account).unwrap();
    let payee_owner = Address::new_from_array([7; 32]);
    let payee = allowit_solana::x402::associated_token_account(&payee_owner, &mint);
    let mut data = vec![0u8; 165];
    data[0..32].copy_from_slice(mint.as_ref());
    data[32..64].copy_from_slice(payee_owner.as_ref());
    data[108] = 1;
    let account = token_program_account(data, &svm);
    svm.set_account(payee, account).unwrap();
    let wallet = Wallet {
        owner: address(&owner),
        mint,
        agent: address(&agent),
        server: address(&server),
    };
    let chain = Arc::new(Svm(Mutex::new(State {
        svm,
        height: 1_000,
        lose: false,
        unread: None,
        genesis: DEVNET_GENESIS.into(),
        submissions: 0,
        finalized: BTreeMap::new(),
        token_balances: BTreeMap::new(),
        settled_proofs: BTreeMap::new(),
        named: BTreeMap::new(),
        programs: BTreeMap::new(),
        heights: BTreeMap::new(),
        issued: BTreeMap::new(),
        recent_lag: 0,
        slot_millis: 240,
        tip_lead: 0,
        reads: Vec::new(),
        history_bound: None,
        stale_histories: 0,
        clock: NOW,
        history_reads: 0,
        transaction_reads: 0,
        refuse_blockhash_reads: false,
        refuse_newest_reads: false,
    })));
    let setup = Request::Setup {
        allowance,
        decimals: DECIMALS,
    };
    owner::send(
        DEVNET,
        &*chain,
        &Book::default(),
        &owner,
        &wallet,
        "setup",
        &setup,
    )
    .unwrap();
    // Fixture: the mint authority mints the balance, in a test-built transaction.
    {
        let mut state = chain.0.lock().unwrap();
        let mut data = vec![7u8];
        data.extend_from_slice(&balance.to_le_bytes());
        let ix = Instruction::new_with_bytes(
            TOKEN_PROGRAM,
            &data,
            vec![
                AccountMeta::new(mint, false),
                AccountMeta::new(wallet.token_account(), false),
                AccountMeta::new_readonly(address(&owner), true),
            ],
        );
        let message = Message::new_with_blockhash(
            &[ix],
            Some(&address(&owner)),
            &state.svm.latest_blockhash(),
        );
        let signature: [u8; 64] = owner
            .sign_bytes(&message.serialize())
            .unwrap()
            .try_into()
            .unwrap();
        state
            .svm
            .send_transaction(Transaction {
                signatures: vec![Signature::from(signature)],
                message,
            })
            .unwrap();
        state.submissions = 0;
    }
    let source = "pub async fn evaluate(ctx:&Context)->PolicyResult{Ok(())}";
    let config = WalletConfig {
        network: DEVNET.into(),
        policy_instance: [5; 32],
        wallet: wallet.token_account().to_string(),
        owner: wallet.owner.to_string(),
        agent: wallet.agent.to_string(),
        server: wallet.server.to_string(),
        route: Route::Native,
        tier: None,
        rules: Vec::new(),
        mint: USDC_DEVNET.into(),
        asset_symbol: "USDC".into(),
        decimals: DECIMALS,
        policy_source: source.into(),
        source_hash: source_hash(source),
        module_digest: [0; 32],
        params: BTreeMap::new(),
        max_fee_lamports: 20_000,
    };
    let authority =
        ServerAuthority::validated(DEVNET, "https://allowit.example", &config.server).unwrap();
    Fixture {
        runtime: Runtime::new(DEVNET, chain.clone()).unwrap(),
        chain,
        owner,
        agent,
        server,
        wallet,
        config,
        authority,
        payee,
        payee_owner,
    }
}

/// The server's descriptor (`allowit-wallet-v1`) of the installation `config`, as the server
/// exports it: its portable policy holds the installation's params, and a Native wallet's carries
/// the approval of its source that `approving` signed.
pub fn descriptor_of(config: &WalletConfig, approving: Option<&KeySigner>) -> Descriptor {
    let hash = |bytes: &[u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let params = match serde_json::to_value(&config.params).unwrap() {
        serde_json::Value::Object(params) => params,
        _ => unreachable!("params are a map"),
    };
    let mut descriptor = Descriptor {
        version: 1,
        profile: DESCRIPTOR_PROFILE.into(),
        network: config.network.clone(),
        policy_id: "policy-1".into(),
        source_hash: hash(&config.source_hash),
        ir_hash: String::new(),
        module_digest: hash(&config.module_digest),
        wallet: config.wallet.clone(),
        route: serde_json::json!(match config.route {
            Route::Native => "native",
            Route::Vault => "vault",
        }),
        config: config.clone(),
        endpoints: Endpoints {
            execute: "/api/native/execute".into(),
            status: "/api/native/execute/status".into(),
        },
        language: "allowit-portable-v1".into(),
        portable: Portable {
            language: "allowit-portable-v1".into(),
            source_hash: hash(&config.source_hash),
            tier: "standard".into(),
            rules: params.keys().cloned().collect(),
            params,
            params_hash: "3bae6d20839881872a3f8c84935e0fd38570958ef687c95d7ef97cd7c3e47481".into(),
            asset: serde_json::json!({"address": config.mint, "decimals": config.decimals,
                "symbol": config.asset_symbol}),
            unresolved: Vec::new(),
            build: serde_json::json!({"attempts": 1, "libraryRevision":
                "6965d415347d4088a6c6f524137ff2e8ca19924a", "prefix": [], "writesState": false}),
            kinds: BTreeMap::new(),
        },
        source_approval: None,
    };
    if let Some(signer) = approving {
        descriptor.source_approval = Some(approval_of(&descriptor, 1, signer));
    }
    descriptor
}

/// The approval of `descriptor`'s source at `revision` that `signer` signed, as the server keeps
/// it.
pub fn approval_of(descriptor: &Descriptor, revision: u32, signer: &KeySigner) -> SourceApproval {
    let portable = &descriptor.portable;
    let payload = consent_payload(
        &descriptor.config,
        &descriptor.policy_id,
        revision,
        &descriptor.ir_hash,
        &portable.language,
        &portable.rules,
        &serde_json::Value::Object(portable.params.clone()),
        &portable.params_hash,
    );
    let message = consent_message(&payload).unwrap();
    SourceApproval {
        revision,
        signatures: vec![DetachedSignature {
            signer: signer.identity().into(),
            signature: signer.sign_bytes(message.as_bytes()).unwrap(),
        }],
    }
}

impl Fixture {
    pub fn bundle(&self, consenting: &KeySigner) -> Vec<u8> {
        let payload = consent_payload(
            &self.config,
            "policy-1",
            1,
            "ir",
            "portable",
            &[],
            &serde_json::json!({}),
            "params",
        );
        let signature = consenting
            .sign_bytes(consent_message(&payload).unwrap().as_bytes())
            .unwrap();
        serde_json::to_vec(&Bundle {
            version: 1,
            policy_id: "policy-1".into(),
            config: self.config.clone(),
            consent: Consent {
                payload,
                signature: bs58::encode(signature).into_string(),
            },
        })
        .unwrap()
    }
    pub fn installed(&self) -> Installation {
        self.runtime
            .import(&self.authority, &self.bundle(&self.owner))
            .unwrap()
    }
    pub fn transfer(&self, units: u64) -> Action {
        Action::Transfer {
            recipient: self.payee_owner.to_string(),
            units: i128::from(units),
        }
    }
    pub fn balance(&self, at: &Address) -> u64 {
        amount_of(&self.chain.0.lock().unwrap().svm, at).unwrap().1
    }
    pub fn validity(&self) -> Validity {
        Validity {
            now: NOW,
            expires_at: NOW + 600,
        }
    }
}

/// Holds the rail's check of the owner's SOL against the network's own rules, for the step that
/// `prepare` makes. A step that the rail refuses fails on the ledger, and with `exact` a step that
/// it prepares runs there. A balance that cannot be read refuses nothing. The owner's account is
/// left as it was.
#[track_caller]
pub fn owner_sol_agrees(
    chain: &Svm,
    owner: &KeySigner,
    exact: bool,
    prepare: &dyn Fn() -> Result<allowit_core::vendor::runtime::OwnerPacket>,
) {
    let at = address(owner);
    let before = chain.0.lock().unwrap().svm.get_account(&at).unwrap();
    let packet = prepare().unwrap();
    let info = packet.0.provider().owner_info(&packet.0).unwrap();
    let bytes = STANDARD
        .decode(String::from_utf8(info.signing_payload).unwrap())
        .unwrap();
    let signature: [u8; 64] = owner.sign_bytes(&bytes).unwrap().try_into().unwrap();
    let mut wire = vec![1u8];
    wire.extend_from_slice(&signature);
    wire.extend_from_slice(&bytes);
    let hold = |svm: &mut LiteSVM, lamports: u64| {
        let account = Account {
            lamports,
            ..before.clone()
        };
        svm.set_account(at, account).unwrap();
    };
    let sent = |lamports: u64| {
        let mut svm = chain.0.lock().unwrap().svm.clone();
        hold(&mut svm, lamports);
        svm.send_transaction(wincode::deserialize::<Transaction>(&wire).unwrap())
            .map_err(|failed| failed.err)
    };
    let runs = |lamports: u64| sent(lamports).is_ok();
    let least = chain.deposit(0).unwrap();
    // The least balance above the minimum of an account with which the step runs.
    let (mut fails, mut works) = (least, before.lamports);
    sent(works).unwrap();
    assert!(!runs(fails));
    while works - fails > 1 {
        let middle = fails + (works - fails) / 2;
        if runs(middle) {
            works = middle;
        } else {
            fails = middle;
        }
    }
    let total = works - least;
    let mut balances = vec![0, 1, 4_999, 5_000, 5_001, least - 1, least, least + 4_999];
    balances.extend([
        least + 5_000,
        total - 1,
        total,
        total + 1,
        works - 1,
        works,
        works + 1,
    ]);
    for lamports in balances {
        hold(&mut chain.0.lock().unwrap().svm, lamports);
        let (answer, ran) = (prepare(), runs(lamports));
        match &answer {
            Ok(_) => assert!(
                // This ledger has SIMD-0392, under which a payer below the minimum pays nothing.
                ran || !exact || lamports < least,
                "prepared with {lamports} lamports, and it fails"
            ),
            Err(error) => {
                assert!(!ran, "refused with {lamports} lamports: {}", error.message);
                assert_eq!(error.api_code.as_deref(), Some(owner::OWNER_BALANCE_LOW));
                for part in [
                    "The owner's account holds 0",
                    " SOL in it: ",
                    " SOL for the network fee",
                ] {
                    assert!(error.message.contains(part), "{}", error.message);
                }
                assert!(error.message.ends_with(
                    "Add SOL to the owner's account and try again. Nothing was signed."
                ));
            }
        }
        // No account and less than the fee never pass.
        assert!(lamports >= 5_000 || answer.is_err(), "{lamports}");
        chain.0.lock().unwrap().refuse_newest_reads = true;
        let unread = prepare().map(|_| ());
        chain.0.lock().unwrap().refuse_newest_reads = false;
        assert!(unread.is_ok(), "{unread:?}");
    }
    chain.0.lock().unwrap().svm.set_account(at, before).unwrap();
}
