//! The runtime of a vault wallet (Simple, Standard): what differs from a Native wallet.
//!
//! The server evaluates the whole policy before it prepares, as for a Native wallet, and the
//! vault program runs the transfer: it checks the agent's and the server's signatures, the
//! pause, the state's nonce, version and creation slot, the expiry and, for Standard, the stored
//! standard rules again. A vault payment names the payee's wallet address, and that address is
//! the recipient that a policy evaluates: the vault's rules read the owner of the destination
//! token account on chain. The destination is the address's associated token account of the
//! wallet's mint, so the request alone fixes both, and no ledger read stands between what the
//! policy evaluated and what the payment credits.
//!
//! A prepared payment binds the vault's nonce. The vault takes one payment per nonce, so a second
//! payment prepared against the same state fails on chain as stale; it is refused before signing
//! when the state already moved.
use crate::config::{self, MIN_FEE_LAMPORTS, WalletConfig, hex32};
use crate::lifetime::Preparation;
use crate::loader;
use crate::native::{
    Address, MEMO_PROGRAM, Prepared as NativePrepared, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM,
};
use crate::packets::{
    self, OpKind, OwnerDoc, PreparedDoc, Request, SnapshotDoc, VaultBinding, VaultOp, VaultSeen,
    message_hash, packet, payment_message, request_hash,
};
use crate::price::TestVault;
use crate::runtime::{OPERATION_REFUSED, Runtime, day_end};
use crate::vault::{self, VaultState};
use allowit_core::vendor::kinds::WalletKind;
use allowit_core::vendor::{
    error::{Error, Result},
    runtime::{
        Accounting, OwnerAction, OwnerPacket, ParamsUpdate, Prepared, Resources, Snapshot, Terms,
        Validity,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use solana_instruction::Instruction;

/// The server's upload of a Custom wallet's check program as the ledger stands: the buffer and
/// the transactions that are left.
pub(crate) struct BufferUpload {
    pub server: Address,
    pub owner: Address,
    pub buffer_at: Address,
    pub seed: String,
    pub deposit: u64,
    pub code_len: u64,
    pub pieces: Vec<loader::Piece>,
}

impl BufferUpload {
    pub fn instructions(&self, piece: &loader::Piece) -> Vec<Instruction> {
        piece.instructions(
            &self.server,
            &self.owner,
            &self.buffer_at,
            &self.seed,
            self.deposit,
            self.code_len,
        )
    }
}

/// A vault as the finalized bank holds it: its state and its token account's balance.
pub(crate) struct Held {
    pub state: VaultState,
    pub balance: u64,
}

fn differs(what: &str) -> Error {
    Error::config(format!(
        "The vault on the ledger differs from the installation: {what}. The owner changed it; import the wallet again"
    ))
}

impl Runtime {
    /// The vault of `config` as the finalized bank holds it; `None` when it is closed. A state
    /// that names other roles, another mint, kind or policy than the installation is refused.
    pub(crate) fn vault_held(&self, config: &WalletConfig) -> Result<Option<Held>> {
        let vault = config
            .vault()?
            .ok_or_else(|| Error::config("A Native wallet has no vault"))?;
        let Some(account) = self.chain.account(&vault.state())? else {
            return Ok(None);
        };
        if account.owner != vault.program {
            return Err(Error::config(
                "The wallet's address holds an account of another program than the vault",
            ));
        }
        let state = VaultState::decode(&account.data)?;
        let roles = config.roles()?;
        let key = |address: &Address| address.to_bytes();
        if state.owner != key(&roles.owner) || state.mint != key(&roles.mint) {
            return Err(differs("its owner or mint"));
        }
        if state.instance_id != config.policy_instance {
            return Err(differs("its policy instance"));
        }
        if state.agent != key(&roles.agent) || state.server != key(&roles.server) {
            return Err(differs("its agent or server"));
        }
        let policy = config.stored_policy()?;
        if vault::kind_of(state.kind)? != config.kind()
            || state.source_hash != policy.source_hash
            || state.check_program != policy.check_program
            || state.rules != policy.rules
            || state.params != policy.params
        {
            return Err(differs("its kind or policy"));
        }
        let token = self
            .chain
            .account(&vault.token_account())?
            .ok_or_else(|| differs("its token account is closed"))?;
        let data = &token.data;
        if token.owner != TOKEN_PROGRAM
            || data.len() != TOKEN_ACCOUNT_LEN as usize
            || data[0..32] != roles.mint.to_bytes()
            || data[32..64] != vault.state().to_bytes()
        {
            return Err(differs("its token account"));
        }
        let balance = u64::from_le_bytes(data[64..72].try_into().expect("8 bytes"));
        Ok(Some(Held { state, balance }))
    }

    fn vault_live(&self, config: &WalletConfig) -> Result<Held> {
        self.vault_held(config)?
            .ok_or_else(|| Error::config("The wallet's vault is closed"))
    }

    /// The snapshot of a vault: the ledger's state and balance. With the server's own account
    /// of the wallet's usage, that account stays the accounting that it evaluates, unchanged.
    /// Without one, such as a read of the revision before an owner's update, the accounting is
    /// the vault's own: its version on the ledger as the configuration revision, which the next
    /// update names, its nonce and the figures that its rules keep.
    pub(crate) fn vault_observed(
        &self,
        config: &WalletConfig,
        accounting: Option<&Accounting>,
    ) -> Result<Snapshot> {
        Ok(self.vault_observed_bound(config, accounting)?.0)
    }

    /// The snapshot of a vault, with the nonce, version and creation slot of the one state that it
    /// was read from. The evidence names no creation slot: its stored form stays as it is.
    pub(crate) fn vault_observed_bound(
        &self,
        config: &WalletConfig,
        accounting: Option<&Accounting>,
    ) -> Result<(Snapshot, vault::Bound)> {
        let bank = self.chain.bank()?;
        let held = self.vault_live(config)?;
        let accounting = match accounting {
            // The server's journal keeps the revision that this rail reported when it
            // installed the vault, and the server compares the next reads with it.
            Some(server) => server.clone(),
            None => {
                let figures = &held.state.figures;
                Accounting {
                    nonce: held.state.nonce,
                    deployment_version: u64::from(held.state.version),
                    spent_daily: figures.day_spent,
                    spent_total: figures.spent,
                    spent_day: figures.day,
                    volume_daily: figures.day_total,
                    calls: figures.calls,
                    ..Accounting::default()
                }
            }
        };
        let evidence = SnapshotDoc {
            config: config.clone(),
            observed_height: bank.height,
            observed_at: bank.time,
            delegate: None,
            allowance: 0,
            balance: held.balance,
            vault: Some(VaultSeen {
                version: held.state.version,
                nonce: held.state.nonce,
                paused: held.state.paused,
            }),
        };
        let snapshot = Snapshot {
            accounting,
            observed_height: bank.height,
            paused: held.state.paused,
            params: config.params.clone(),
            // The policy's own state that the chain keeps, read as a statement reads it at the
            // time of this bank. A node that states no time dates nothing: no daily value is
            // read as open then.
            // The kept state of the same creation of the vault as the figures above.
            state: self.check_state_kept(
                config,
                held.state.created_slot,
                bank.time.unwrap_or(u64::MAX),
            )?,
            evidence: packet(self.network, &evidence)?,
        };
        Ok((snapshot, vault::Bound::from(&held.state)))
    }

    /// The token account that a vault payment to the wallet address `recipient` credits: the
    /// address's associated token account of the wallet's mint.
    pub(crate) fn vault_destination(config: &WalletConfig, recipient: &str) -> Result<Address> {
        let payee: Address = recipient
            .parse()
            .map_err(|_| Error::usage("The recipient is not a Solana address"))?;
        Ok(vault::associated_token_account(
            &payee,
            &config.roles()?.mint,
        ))
    }

    /// Whether the wallet address `recipient` owns its destination, which is what the vault's
    /// rules read on chain. The destination must be a ready token account of the mint: any
    /// other state is refused. The payee's own account is read only when its destination is
    /// not ready, to name a token account that stands in place of the wallet address.
    pub(crate) fn vault_recipient_owns(
        &self,
        config: &WalletConfig,
        recipient: &str,
    ) -> Result<bool> {
        let wallet = config.roles()?;
        let destination = Self::vault_destination(config, recipient)?;
        let payee: Address = recipient.parse().expect("parsed above");
        match self.recipient_ready(&wallet, &destination.to_string()) {
            Ok(owner) => Ok(owner == payee),
            Err(error) => {
                let token_account = self.chain.account(&payee).ok().flatten().is_some_and(|a| {
                    a.owner == TOKEN_PROGRAM && a.data.len() == TOKEN_ACCOUNT_LEN as usize
                });
                Err(if token_account {
                    Self::vault_recipient_refused(
                        recipient,
                        &destination,
                        "is a token account. A payment from this wallet names the payee's wallet address and goes to that address's associated token account",
                    )
                } else {
                    error
                })
            }
        }
    }

    fn vault_recipient_refused(recipient: &str, destination: &Address, what: &str) -> Error {
        Error::coded(
            OPERATION_REFUSED,
            format!("The recipient {recipient} {what}. Nothing was signed."),
        )
        .with_details(serde_json::json!({
            "reason": "recipient_token_account",
            "recipient": recipient,
            "destination": destination.to_string(),
        }))
    }

    /// The check program of a Custom vault as the installation names it: deployed at the
    /// address of the vault's owner and policy instance, immutable, and of the code whose hash
    /// the owner's build of the source gave. The vault calls whatever sits at that address, so
    /// a payment is prepared and signed only for that exact code. Other kinds have none.
    pub(crate) fn check_program_ready(&self, config: &WalletConfig) -> Result<()> {
        if config.kind() != WalletKind::Custom {
            return Ok(());
        }
        let vault = config.vault()?.expect("a vault document");
        if !self.verified_check_program(config, &vault)? {
            return Err(Error::usage(
                "The wallet's check program is not deployed on the ledger",
            ));
        }
        Ok(())
    }

    fn verified_check_program(&self, config: &WalletConfig, vault: &vault::Vault) -> Result<bool> {
        match self.chain.program(&vault.check_program())? {
            None => Ok(false),
            Some(program) if !program.immutable => Err(Error::config(
                "The wallet's check program can still be changed: it has an upgrade authority",
            )),
            Some(program) if program.digest != config.module_digest => Err(Error::config(
                "The wallet's check program on the ledger is not the code that the installation names",
            )),
            Some(_) => Ok(true),
        }
    }

    /// The owner's values of a Custom wallet as the ledger holds them in the wallet's check
    /// state, in their stored form ([`vault::check_values`]), or `None` while the owner has not
    /// written them for this vault: no vault, no account of the check program, or the check
    /// state of a vault at this address that its owner closed.
    pub(crate) fn check_values_held(&self, config: &WalletConfig) -> Result<Option<Vec<u8>>> {
        Ok(self.check_state_held(config)?.map(|(values, _)| values))
    }

    /// The stored values and the stored kept state of the check state that the check program
    /// wrote for the vault of `config` as the ledger holds it now. A check state names the slot
    /// of its vault's creation: one of an earlier vault at the same address is not this
    /// wallet's, and reads as none.
    fn check_state_held(&self, config: &WalletConfig) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let Some(held) = self.vault_held(config)? else {
            return Ok(None);
        };
        self.check_state_of(config, held.state.created_slot, false)
    }

    /// [`Self::check_state_held`] for the vault that was created in the slot `created`: a
    /// caller that read the vault states the creation that it read, so what it takes from the
    /// vault and from the check state is of one creation.
    pub(crate) fn check_state_of(
        &self,
        config: &WalletConfig,
        created: u64,
        writing: bool,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let vault = config.vault()?.expect("a vault document");
        let account = self.chain.account(&vault.check_state())?;
        Self::decode_check_state(
            &vault.state(),
            &vault.check_program(),
            created,
            account,
            writing,
        )
    }

    /// The check state `account` of the wallet `wallet` as [`Self::check_state_of`] reads it.
    /// `writing`: the caller writes the values next, which a check state of the earlier layout
    /// does not take.
    pub(crate) fn decode_check_state(
        wallet: &Address,
        program: &Address,
        created: u64,
        account: Option<crate::owner::Account>,
        writing: bool,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let Some(account) = account.filter(|account| account.owner == *program) else {
            return Ok(None);
        };
        let state =
            vault::check_state_parts(&account.data, wallet).ok_or_else(Self::check_state_unread)?;
        if writing && state.written_at.is_none() {
            return Err(Error::unsupported(
                "This wallet's immutable check program uses an earlier values layout. To change its values, close the wallet and create a new one",
            ));
        }
        Ok((state.created_slot == created).then(|| (state.values.to_vec(), state.kept.to_vec())))
    }

    /// Refuse the creation of a Custom vault at an address where a check program of an earlier
    /// build left its check state. That program is immutable and takes none of this build's
    /// instructions, so the vault would be created, with its deposit, and never get its values.
    /// The owner creates the wallet from a new policy instance, which has another address.
    pub(crate) fn check_state_served(&self, config: &WalletConfig) -> Result<()> {
        if config.kind() != WalletKind::Custom {
            return Ok(());
        }
        let vault = config.vault()?.expect("a vault document");
        if self.legacy_check_state(&vault)? {
            return Err(Error::config(
                "A wallet of an earlier build was at this address, and its check program is not served. Create the wallet from a new policy instance",
            ));
        }
        Ok(())
    }

    fn legacy_check_state(&self, vault: &vault::Vault) -> Result<bool> {
        Ok(self
            .chain
            .account(&vault.check_state())?
            .is_some_and(|account| {
                account.owner == vault.check_program()
                    && account.data.first() != Some(&vault::CHECK_STATE_LAYOUT)
            }))
    }

    fn check_state_unread() -> Error {
        Error::config(
            "The wallet's check state is unreadable. The owner can close the wallet and create one from a new policy instance",
        )
    }

    /// The policy's own state of a Custom wallet as the ledger holds it in the wallet's check
    /// state, as a statement of the policy reads it at the time `at`, in Unix seconds: the value
    /// of each state key that the check program keeps. A daily value whose window has ended
    /// reads as absent, as the check program reads it. Empty before the owner wrote the values,
    /// and for another kind. `created` is the slot of the creation of the vault that the caller
    /// read.
    pub(crate) fn check_state_kept(
        &self,
        config: &WalletConfig,
        created: u64,
        at: u64,
    ) -> Result<std::collections::BTreeMap<String, allowit_core::policy::PolicyValue>> {
        let mut state = std::collections::BTreeMap::new();
        if config.kind() != WalletKind::Custom {
            return Ok(state);
        }
        let Some((_, kept)) = self.check_state_of(config, created, false)? else {
            return Ok(state);
        };
        let kept = vault::kept_state(&kept).ok_or_else(Self::check_state_unread)?;
        for (key, daily) in vault::kept_keys(&config.policy_source)? {
            if let Some((end, value)) = kept.get(&key)
                && (!daily || allowit_core::daily_window_open(*end, at))
            {
                state.insert(key, allowit_core::policy::PolicyValue(value.clone()));
            }
        }
        Ok(state)
    }

    /// A Custom vault's check program reads the owner's values from the wallet's check state.
    /// A payment is prepared and signed only while the ledger holds there exactly the values
    /// of the installation and, for a shared rules wallet, the plan of its reviewed source.
    /// Before the owner wrote them the wallet pays nothing. Other kinds keep their values in the vault.
    pub(crate) fn check_values_ready(&self, config: &WalletConfig) -> Result<()> {
        if config.kind() != WalletKind::Custom {
            return Ok(());
        }
        Self::require_check_values(config, self.check_values_held(config)?)
    }

    fn require_check_values(config: &WalletConfig, values: Option<Vec<u8>>) -> Result<()> {
        let Some(held) = values else {
            return Err(Error::usage(
                "The owner has not written the wallet's values to the ledger yet: the wallet pays nothing before that",
            ));
        };
        if config.payment_check_values_hold(&held)? {
            Ok(())
        } else if config.rules_program().is_some() {
            Err(Error::config(
                "The wallet's rules plan or values on the ledger differ from the reviewed installation",
            ))
        } else {
            Err(Error::config(
                "The wallet's values on the ledger are not the values that the installation names",
            ))
        }
    }

    /// For a Custom wallet, the head and the values of its check state of the creation in the slot
    /// `created` as the ledger holds them ([`vault::check_state_prefix`]), once they are the
    /// installation's values; `None` for another kind. A deposit or a resume asserts exactly
    /// these bytes, in the layout that the wallet's check program wrote.
    fn require_installed_custom_values(
        &self,
        config: &WalletConfig,
        created: u64,
    ) -> Result<Option<Vec<u8>>> {
        if config.kind() != WalletKind::Custom {
            return Ok(None);
        }
        self.check_program_ready(config)?;
        let vault = config.vault()?.expect("a vault document");
        let account = self
            .chain
            .account(&vault.check_state())?
            .filter(|account| account.owner == vault.check_program());
        let values = Self::decode_check_state(
            &vault.state(),
            &vault.check_program(),
            created,
            account.clone(),
            false,
        )?
        .map(|(values, _)| values);
        Self::require_check_values(config, values)?;
        let account = account.expect("installed values are in an account of the check program");
        vault::check_state_prefix(&account.data, &vault.state())
            .map(|prefix| Some(prefix.to_vec()))
            .ok_or_else(Self::check_state_unread)
    }

    /// `config` is an installation of this runtime's network. The addresses of a wallet's buffer
    /// and check program are the same on every network, so what another network's ledger holds
    /// there says nothing of this wallet.
    fn on_this_network(&self, config: &WalletConfig) -> Result<()> {
        if config.network != self.network {
            return Err(Error::config(
                "The installation belongs to another network than this runtime",
            ));
        }
        Ok(())
    }

    /// The instructions that deploy a Custom vault's check program before its vault is created:
    /// none for another kind, and none where the ledger already holds the program as the
    /// installation names it. The code comes from the buffer of the wallet's server and
    /// instance. The owner signs for exactly the code that the installation names and that
    /// nobody but the owner can still change: the buffer's authority is the owner, and its
    /// bytes hash to the installation's code hash. The owner pays both deposits. The loader
    /// gives the buffer's lamports to the owner, who pays the deployment, so the transaction
    /// returns them to the server, which paid them to hold the code: the owner pays the
    /// program's deposit, and the server only the fees of its writes.
    pub fn check_program_deployment(&self, config: &WalletConfig) -> Result<Vec<Instruction>> {
        self.on_this_network(config)?;
        if config.kind() != WalletKind::Custom {
            return Ok(Vec::new());
        }
        // Values that the check state cannot hold are refused before the first transaction:
        // that one deploys the program and funds the vault, and the values come after it.
        config.validate_custom_param_reads(true)?;
        vault::check_state_len(&config.policy_source, config.check_values()?.len())?;
        let vault = config.vault()?.expect("a vault document");
        let program = vault.check_program();
        if self.chain.program(&program)?.is_some() {
            self.check_program_ready(config)?;
            return Ok(Vec::new());
        }
        // The creation makes the program account and the loader makes its data account: an
        // account that sits at either address already, such as lamports that someone sent
        // there, makes the transaction fail after the owner paid its fee.
        for (address, what) in [
            (program, "check program"),
            (loader::program_data(&program), "check program's code"),
        ] {
            if self.chain.account(&address)?.is_some() {
                return Err(Error::config(format!(
                    "The address of the wallet's {what} holds another account already, so the program cannot be deployed there: install the policy again for a new wallet"
                )));
            }
        }
        let roles = config.roles()?;
        let buffer_at = vault.check_buffer(&roles.server);
        let held = self.chain.loader_account(&buffer_at)?;
        let (buffer, lamports) = held
            .as_ref()
            .and_then(|held| Some((loader::buffer(&held.data)?, held.lamports)))
            .ok_or_else(|| {
                Error::usage(
                    "The server has not written the wallet's check program to its buffer yet",
                )
            })?;
        if buffer.authority != Some(roles.owner) {
            return Err(Error::config(
                "The buffer of the wallet's check program is not handed to the owner: its code could still change before the owner deploys it",
            ));
        }
        if buffer.digest != config.module_digest {
            return Err(Error::config(
                "The buffer of the wallet's check program does not hold the code that the installation names",
            ));
        }
        if buffer.code_len == 0 || buffer.code_len > loader::MAX_CODE_LEN {
            return Err(Error::usage(format!(
                "The wallet's check program has {} bytes of code; the rail deploys at most {}",
                buffer.code_len,
                loader::MAX_CODE_LEN
            )));
        }
        Ok(vec![
            loader::create_program_account(
                &roles.owner,
                &program,
                &vault.check_program_seed(),
                self.chain.deposit(loader::PROGRAM_LEN)?,
            ),
            loader::deploy(&roles.owner, &program, &buffer_at, buffer.code_len),
            loader::make_immutable(&roles.owner, &program),
            loader::transfer(&roles.owner, &roles.server, lamports),
        ])
    }

    /// What the server sends next so that the buffer of a Custom wallet holds `code` and
    /// belongs to the owner, as [`loader::upload`] orders it: the instructions of each
    /// transaction, which the server pays and signs alone. The caller sends them, waits until
    /// they are final or lapsed, and asks again until the answer is empty. It is empty when the
    /// owner holds the buffer with this code, and when the ledger holds the check program
    /// already. `code` must be the code that the installation names. The server's deposit for
    /// the buffer returns with the owner's creation. Before the hand-over the server can close
    /// the buffer and take the deposit back ([`Self::check_buffer_close`]); after it the buffer
    /// is the owner's.
    pub fn check_buffer_upload(
        &self,
        config: &WalletConfig,
        code: &[u8],
    ) -> Result<Vec<Vec<Instruction>>> {
        let upload = self.check_buffer_pieces(config, code)?;
        Ok(upload
            .pieces
            .iter()
            .map(|piece| upload.instructions(piece))
            .collect())
    }

    /// The transactions of [`Self::check_buffer_upload`], each as what it does, with the
    /// buffer's address and deposit.
    pub(crate) fn check_buffer_pieces(
        &self,
        config: &WalletConfig,
        code: &[u8],
    ) -> Result<BufferUpload> {
        self.on_this_network(config)?;
        if config.kind() != WalletKind::Custom {
            return Err(Error::usage("Only a Custom wallet has a check program"));
        }
        let vault = config.vault()?.expect("a vault document");
        let roles = config.roles()?;
        let buffer_at = vault.check_buffer(&roles.server);
        let mut upload = BufferUpload {
            server: roles.server,
            owner: roles.owner,
            buffer_at,
            seed: vault.check_buffer_seed(),
            deposit: 0,
            code_len: code.len() as u64,
            pieces: Vec::new(),
        };
        // A wallet of the shared rules program has the rules plan of its source as its code
        // (`custom_build::plan_code`), and the network's program runs it: nothing is uploaded,
        // once that program is the immutable code that the installation names.
        if vault.rules.is_some() {
            if crate::custom_build::plan_code(&config.policy_source)?.as_deref() != Some(code) {
                return Err(Error::usage(
                    "The code is not the rules plan of the installation's policy",
                ));
            }
            self.check_program_ready(config)?;
            return Ok(upload);
        }
        if <[u8; 32]>::from(Sha256::digest(code)) != config.module_digest {
            return Err(Error::usage(
                "The code is not the check program that the installation names",
            ));
        }
        if self.chain.program(&vault.check_program())?.is_some() {
            self.check_program_ready(config)?;
            return Ok(upload);
        }
        let held = self.chain.loader_account(&buffer_at)?;
        let at = match &held {
            Some(held) => loader::BufferAt::Loader(&held.data),
            // No account of the loader: the address is read once more for any other account.
            None => match self.chain.account(&buffer_at)? {
                None => loader::BufferAt::Nothing,
                // Lamports that someone sent to the derived address: the server takes the
                // account over. It cannot take over an account with data or of another program.
                Some(account)
                    if account.owner == crate::native::SYSTEM_PROGRAM
                        && account.data.is_empty() =>
                {
                    loader::BufferAt::Lamports(account.lamports)
                }
                Some(_) => {
                    return Err(Error::config(
                        "The address of the buffer of the wallet's check program holds another account already: install the policy again for a new wallet",
                    ));
                }
            },
        };
        upload.deposit = self
            .chain
            .deposit((loader::BUFFER_HEAD + code.len()) as u64)?;
        upload.pieces = loader::pieces(&roles.server, &roles.owner, upload.deposit, code, at)
            .map_err(|why| {
                Error::config(format!(
                    "The buffer of the wallet's check program cannot be written: {why}"
                ))
            })?;
        Ok(upload)
    }

    /// The transaction with which the server closes the buffer of a Custom wallet and takes its
    /// deposit back, while the buffer is still the server's: an upload that no owner's creation
    /// will follow, such as one whose owner left. `None` where the ledger holds no buffer of the
    /// server there: a buffer that the owner holds is the owner's to close. The server pays and
    /// signs alone. Every lamport of the buffer goes to the server, also lamports that someone
    /// else sent to the address before the server took the account over.
    pub fn check_buffer_close(&self, config: &WalletConfig) -> Result<Option<Vec<Instruction>>> {
        self.on_this_network(config)?;
        if config.kind() != WalletKind::Custom {
            return Err(Error::usage("Only a Custom wallet has a check program"));
        }
        let vault = config.vault()?.expect("a vault document");
        let roles = config.roles()?;
        let buffer_at = vault.check_buffer(&roles.server);
        let held = self.chain.loader_account(&buffer_at)?;
        Ok(held
            .and_then(|held| loader::buffer(&held.data))
            .filter(|buffer| buffer.authority == Some(roles.server))
            .map(|_| {
                vec![loader::close_buffer(
                    &buffer_at,
                    &roles.server,
                    &roles.server,
                )]
            }))
    }

    /// A vault is present while its state is, and a Custom vault once the ledger also holds the
    /// owner's values in its check state: the owner writes them in the transactions of the
    /// creation after the first, and the wallet pays nothing before that. Its code is the
    /// program, immutable, and for a Custom vault also its check program. Before a Custom vault
    /// is created, its code is also present while the owner holds the buffer with the code that the
    /// installation names: the creation deploys the program from it, so the server has nothing
    /// left to upload. A caller uploads while the code is not present, one code transaction at
    /// a time.
    pub(crate) fn vault_resources(&self, config: &WalletConfig) -> Result<Resources> {
        let vault = config.vault()?.expect("a vault document");
        let vault_held = self.vault_held(config)?.is_some();
        let wallet_present = vault_held
            && (config.kind() != WalletKind::Custom || self.check_values_held(config)?.is_some());
        let check_present = || -> Result<bool> {
            if config.kind() != WalletKind::Custom
                || self.chain.program(&vault.check_program())?.is_some()
            {
                return Ok(true);
            }
            if vault_held {
                return Ok(false);
            }
            let roles = config.roles()?;
            Ok(self
                .chain
                .buffer(&vault.check_buffer(&roles.server))?
                .is_some_and(|buffer| {
                    buffer.authority == Some(roles.owner) && buffer.digest == config.module_digest
                }))
        };
        let code_present = self
            .chain
            .account(&vault.program)?
            .is_some_and(|program| !program.data.is_empty())
            && check_present()?;
        Ok(Resources {
            code_present,
            wallet_present,
            lifetime: None,
        })
    }

    /// The tokenized vault at `vault` that a wallet of `config` may deposit into: a state of the
    /// program that the vault program pins, at the address that the program derives, of the
    /// wallet's asset.
    pub(crate) fn tokenized_vault(&self, config: &WalletConfig, vault: &str) -> Result<TestVault> {
        let at: Address = vault
            .parse()
            .map_err(|_| Error::usage("The vault is not a Solana address"))?;
        let refused = |what: String| {
            Error::coded(
                OPERATION_REFUSED,
                format!("The vault {vault} {what}. Nothing was signed."),
            )
            .with_details(serde_json::json!({"reason": "tokenized_vault", "vault": vault}))
        };
        let program = vault::TOKENIZED_VAULT_PROGRAM;
        let account = self
            .chain
            .account(&at)?
            .ok_or_else(|| refused("has no account on the ledger".into()))?;
        if account.owner != program {
            return Err(refused(format!(
                "is not a vault of the tokenized vault program {program}, the one that this wallet's vault program calls"
            )));
        }
        let state = TestVault::decode(&at, &program, &account.data).map_err(refused)?;
        if state.asset_mint != config.roles()?.mint {
            return Err(refused(format!(
                "holds another asset than {}, the wallet's token",
                config.mint
            )));
        }
        Ok(state)
    }

    /// The most that the vault operation `operation` of `units` into or out of the vault at
    /// `vault` may lose in the conversion, in units of the wallet's asset, as the vault values
    /// shares now: a deposit's assets less what its least shares redeem for, down to zero; a
    /// redeem's value less its least assets, down to zero.
    pub(crate) fn vault_op_conversion(
        &self,
        config: &WalletConfig,
        vault: &str,
        units: u64,
        operation: &VaultOp,
    ) -> Result<u64> {
        let state = self.tokenized_vault(config, vault)?;
        let value = |shares: u64| {
            state
                .preview_redeem(shares)
                .ok_or_else(|| Error::usage("The vault's value of the shares is out of range"))
        };
        Ok(match operation.kind {
            OpKind::Deposit => units - value(operation.min_out)?.min(units),
            OpKind::Redeem => value(units)?.saturating_sub(operation.min_out),
        })
    }

    /// The balance of the wallet's share account of the tokenized vault `state`: zero while it
    /// is not open.
    pub(crate) fn vault_shares(&self, config: &WalletConfig, state: &TestVault) -> Result<u64> {
        let vault = config.vault()?.expect("a vault document");
        let Some(account) = self
            .chain
            .account(&vault.share_account(&state.share_mint))?
        else {
            return Ok(0);
        };
        let data = &account.data;
        if account.owner != TOKEN_PROGRAM
            || data.len() != TOKEN_ACCOUNT_LEN as usize
            || data[0..32] != state.share_mint.to_bytes()
            || data[32..64] != vault.state().to_bytes()
        {
            return Err(differs("its share account"));
        }
        Ok(u64::from_le_bytes(
            data[64..72].try_into().expect("8 bytes"),
        ))
    }

    /// What a vault operation needs of the ledger before anyone signs it: the tokenized vault,
    /// the wallet's assets for a deposit or its shares for a redeem, and a vault that gives at
    /// least the minimum at its price now. A failure is the error that `refused` makes of its
    /// reason.
    fn vault_op_ready(
        &self,
        config: &WalletConfig,
        held: &Held,
        request: &Request,
        operation: &VaultOp,
        refused: &dyn Fn(String) -> Error,
    ) -> Result<()> {
        let state = self.tokenized_vault(config, &request.recipient)?;
        // The asset that the vault holds for its shares.
        let reserves = || -> Result<u64> {
            Ok(self
                .chain
                .account(&vault::Tokenized::of(&state.address, &state.asset_mint).assets)?
                .filter(|account| {
                    account.owner == TOKEN_PROGRAM
                        && account.data.len() == TOKEN_ACCOUNT_LEN as usize
                })
                .map_or(0, |account| {
                    u64::from_le_bytes(account.data[64..72].try_into().expect("8 bytes"))
                }))
        };
        let out = match operation.kind {
            OpKind::Deposit => {
                // A close recovers the shares of the vaults that the rail lists on the network,
                // and of no other: shares of another vault would stay with the closed wallet.
                if !known_vaults(self.network).contains(&state.address) {
                    return Err(refused(format!(
                        "The vault {} is not one whose shares the close of a wallet recovers",
                        state.address
                    )));
                }
                // A vault that holds less of its asset than its shares are worth at its price
                // takes a deposit at that price and could not pay it back: the shares would be
                // worth less than the deposit, whatever the conversion bound says.
                let supply = self
                    .chain
                    .account(&vault::Tokenized::of(&state.address, &state.asset_mint).share_mint)?
                    .filter(|mint| mint.owner == TOKEN_PROGRAM && mint.data.len() >= 44)
                    .map_or(0, |mint| {
                        u64::from_le_bytes(mint.data[36..44].try_into().expect("8 bytes"))
                    });
                let held_reserves = reserves()?;
                if state
                    .preview_redeem(supply)
                    .is_none_or(|owed| owed > held_reserves)
                {
                    return Err(refused(format!(
                        "The vault holds {held_reserves} base units of its asset, less than its {supply} shares are worth at its price: a deposit at that price could not be paid back"
                    )));
                }
                if held.balance < request.units {
                    return Err(refused(format!(
                        "The wallet holds {} base units, less than the deposit",
                        held.balance
                    )));
                }
                state.preview_deposit(request.units)
            }
            OpKind::Redeem => {
                let shares = self.vault_shares(config, &state)?;
                if shares < request.units {
                    return Err(refused(format!(
                        "The wallet holds {shares} shares of the vault, less than the redeem"
                    )));
                }
                state.preview_redeem(request.units)
            }
        }
        .unwrap_or(0);
        if out < operation.min_out {
            return Err(refused(format!(
                "At its price now the vault gives {out} base units for this {}, less than its minimum {}",
                operation.kind.name(),
                operation.min_out
            )));
        }
        if operation.kind == OpKind::Redeem {
            let reserves = reserves()?;
            if reserves < out {
                return Err(refused(format!(
                    "The vault holds {reserves} base units of its asset, less than the redeem pays"
                )));
            }
        }
        Ok(())
    }

    /// Build the vault's deposit or redeem of `request` against the vault's current state, with
    /// the conversion bound of `terms`' expense, which the server evaluated. Nothing is signed.
    fn vault_op_prepare(
        &self,
        config: &WalletConfig,
        request: Request,
        operation: VaultOp,
        terms: &Terms,
        accounting: Option<&Accounting>,
        v: Validity,
    ) -> Result<Prepared> {
        let preparation = Preparation::begin(v.now);
        let wallet = config.roles()?;
        if config.kind() == WalletKind::Custom {
            return Err(Error::unsupported(
                "A Custom wallet's check program reads transfers only: it makes no deposit or redeem",
            ));
        }
        if !config
            .vault()?
            .is_some_and(|vault| vault::runs_vault_ops(&vault.program))
        {
            return Err(vault::vault_ops_refused());
        }
        let expense = terms.expense.as_ref().ok_or_else(|| {
            Error::usage(format!(
                "A {} is prepared with its expense: the conversion bound that the server evaluated",
                operation.kind.name()
            ))
        })?;
        let conversion = u64::try_from(expense.conversion_units)
            .map_err(|_| Error::usage("The conversion bound is negative or out of range"))?;
        if operation.kind == OpKind::Deposit && conversion > request.units {
            return Err(Error::usage(
                "A deposit's conversion bound is at most the assets that it deposits",
            ));
        }
        let snapshot = self.vault_observed(config, accounting)?;
        if snapshot.paused {
            return Err(Error::usage("The owner paused this wallet"));
        }
        let held = self.vault_live(config)?;
        self.vault_op_ready(config, &held, &request, &operation, &|why| {
            Error::coded(OPERATION_REFUSED, format!("{why}. Nothing was signed."))
                .with_details(serde_json::json!({"reason": "vault_operation"}))
        })?;
        let (recent, ends_at) = preparation.blockhash(&*self.chain)?;
        let expires_at = v.expires_at.min(ends_at);
        let binding = VaultBinding {
            nonce: held.state.nonce,
            version: held.state.version,
            created_slot: held.state.created_slot,
            expires_at,
            recipient_owner: request.recipient.clone(),
            conversion,
        };
        let message = payment_message(&wallet, config, &request, recent.blockhash, Some(&binding))?;
        packets::prepared(&PreparedDoc {
            version: 1,
            request_hash: request_hash(&request)?,
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: message_hash(message.message_bytes()),
            last_valid_block_height: recent.last_valid_height,
            observed_height: snapshot.observed_height,
            created_at: v.now,
            expires_at,
            config: config.clone(),
            request,
            vault: Some(binding),
        })
    }

    /// Build the vault payment of `request` against the vault's current state. Nothing is
    /// signed. The vault refuses it from its expiry on, which is also the payment's.
    pub(crate) fn vault_prepare(
        &self,
        config: &WalletConfig,
        request: Request,
        terms: &Terms,
        accounting: Option<&Accounting>,
        v: Validity,
    ) -> Result<Prepared> {
        if let Some(operation) = request.operation {
            return self.vault_op_prepare(config, request, operation, terms, accounting, v);
        }
        let preparation = Preparation::begin(v.now);
        let expires_at = v
            .expires_at
            .min(request.purchase_deadline().unwrap_or(u64::MAX));
        if expires_at <= v.now {
            return Err(Error::usage("The seller's offer already expired"));
        }
        let wallet = config.roles()?;
        self.check_program_ready(config)?;
        self.check_values_ready(config)?;
        let snapshot = self.vault_observed(config, accounting)?;
        if snapshot.paused {
            return Err(Error::usage("The owner paused this wallet"));
        }
        let held = self.vault_live(config)?;
        if held.balance < request.units {
            return Err(Error::usage(format!(
                "The wallet holds {} base units, less than the payment",
                held.balance
            )));
        }
        if !self.vault_recipient_owns(config, &request.recipient)? {
            return Err(Self::vault_recipient_refused(
                &request.recipient,
                &Self::vault_destination(config, &request.recipient)?,
                "does not own its associated token account: the account has another owner",
            ));
        }
        let recipient_owner = request.recipient.clone();
        // The vault's program refuses the payment from this time on, so the message binds it.
        let (recent, ends_at) = preparation.blockhash(&*self.chain)?;
        let expires_at = expires_at.min(ends_at);
        let binding = VaultBinding {
            nonce: held.state.nonce,
            version: held.state.version,
            created_slot: held.state.created_slot,
            expires_at,
            recipient_owner,
            conversion: 0,
        };
        let message = payment_message(&wallet, config, &request, recent.blockhash, Some(&binding))?;
        packets::prepared(&PreparedDoc {
            version: 1,
            request_hash: request_hash(&request)?,
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: message_hash(message.message_bytes()),
            last_valid_block_height: recent.last_valid_height,
            observed_height: snapshot.observed_height,
            created_at: v.now,
            expires_at,
            config: config.clone(),
            request,
            vault: Some(binding),
        })
    }

    /// Before anyone signs a vault payment: in time, on a live blockhash, the vault still at
    /// the nonce, version and creation slot that the payment binds, not paused, with the balance
    /// for it, and the destination still ready and owned by the recipient that the request names.
    pub(crate) fn vault_revalidate(&self, doc: &PreparedDoc, now: u64) -> Result<()> {
        if now >= doc.expires_at || self.chain.bank()?.height > doc.last_valid_block_height {
            return Err(Error::usage("The prepared payment expired"));
        }
        day_end(now)?;
        let binding = doc
            .vault
            .as_ref()
            .ok_or_else(|| Error::config("A vault payment binds its vault"))?;
        let held = self
            .vault_held(&doc.config)?
            .ok_or_else(|| Error::uncertain("The wallet's vault closed before signing"))?;
        if vault::Bound::from(&held.state) != binding.bound() || held.state.paused {
            return Err(Error::uncertain(
                "The vault changed before signing: another payment or an owner step moved it, or the owner paused it",
            ));
        }
        if binding.recipient_owner != doc.request.recipient {
            return Err(Error::config(
                "The prepared payment binds another recipient than its request",
            ));
        }
        if let Some(operation) = &doc.request.operation {
            return self.vault_op_ready(&doc.config, &held, &doc.request, operation, &|why| {
                Error::uncertain(format!("The vault changed before signing: {why}"))
            });
        }
        if held.balance < doc.request.units {
            return Err(Error::uncertain(
                "The vault's balance no longer covers the payment",
            ));
        }
        if binding.recipient_owner != doc.request.recipient {
            return Err(Error::config(
                "The prepared payment binds another recipient than its request",
            ));
        }
        self.check_program_ready(&doc.config)?;
        self.check_values_ready(&doc.config)?;
        if !self.vault_recipient_owns(&doc.config, &doc.request.recipient)? {
            return Err(Error::uncertain(
                "The payee's token account changed its owner before signing",
            ));
        }
        Ok(())
    }
}

/// The action of the owner's step that recovers the wallet's shares of one tokenized vault.
pub const RECOVER_SHARES: &str = "recover_shares";
/// The actions of the owner's steps that update a vault's params, as Core names them: the
/// update (`update_params`), and before it, for a Custom vault whose new values do not fit the
/// update's transaction, the steps that stage a part of them (`stage_params`), which change
/// nothing that a payment reads.
pub use allowit_core::vendor::runtime::{STAGE_PARAMS, UPDATE_PARAMS};

impl Runtime {
    /// The owner's step `action` of instructions `ixs`: one transaction that the owner signs and
    /// pays alone, tagged so that the same step prepared twice on one blockhash differs.
    fn vault_owner_packet(
        &self,
        config: &WalletConfig,
        action: &str,
        mut ixs: Vec<Instruction>,
        preparation: Preparation,
    ) -> Result<OwnerPacket> {
        let owner: Address = config
            .owner
            .parse()
            .map_err(|_| Error::config("The owner is not an address"))?;
        self.check_vault_owner_sol(config, &owner, &ixs)?;
        let tag = format!(
            "allowit:owner:{}",
            hex32::encode(
                &Sha256::digest(format!("{action}:{}:{}", preparation.now, config.wallet)).into()
            )
        );
        ixs.push(Instruction::new_with_bytes(
            MEMO_PROGRAM,
            tag.as_bytes(),
            vec![],
        ));
        let (recent, expires_at) = preparation.blockhash(&*self.chain)?;
        let message = NativePrepared::owner_step(&ixs, &owner, recent.blockhash)?;
        packets::owner_packet(&OwnerDoc {
            network: self.network.into(),
            action: action.into(),
            owner: config.owner.clone(),
            message: STANDARD.encode(message.message_bytes()),
            transaction_hash: message_hash(message.message_bytes()),
            last_valid_block_height: recent.last_valid_height,
            expires_at,
        })
    }

    /// The owner holds the SOL that the instructions `ixs` need, or they are refused with
    /// `owner_balance_low` before a signature.
    pub(crate) fn check_vault_owner_sol(
        &self,
        config: &WalletConfig,
        owner: &Address,
        ixs: &[Instruction],
    ) -> Result<()> {
        let program = config.vault()?.map(|vault| vault.program);
        crate::owner_sol::check(&*self.chain, owner, program.as_ref(), ixs)
    }

    /// The owner's steps of a vault, each at the state's next version where the vault binds
    /// one: create (with its first deposit), fund, pause, resume, withdraw and close. The vault
    /// takes them from its owner alone; the agent and the server sign none.
    pub(crate) fn vault_prepare_owner(
        &self,
        config: &WalletConfig,
        a: OwnerAction,
        fee_limit: u64,
        preparation: Preparation,
    ) -> Result<OwnerPacket> {
        if fee_limit < MIN_FEE_LAMPORTS {
            return Err(Error::usage(
                "The fee limit is below the fee of one owner signature",
            ));
        }
        let vault = config.vault()?.expect("a vault document");
        if let OwnerAction::Create {
            wasm,
            units,
            fee_asset_units,
        } = &a
        {
            // The reviewed code's identity as the network records it: the shared rules program's
            // code for the code of a rules plan, and the code's own hash otherwise.
            let identity = |code: &[u8]| match code.starts_with(crate::custom_build::PLAN_CODE) {
                true => crate::custom_build::wallet_code_hash(&config.network, code),
                false => Ok(<[u8; 32]>::from(Sha256::digest(code))),
            };
            if !wasm.is_empty() && identity(wasm)? != config.module_digest {
                return Err(Error::usage(
                    "The reviewed code is not the vault program that the installation names",
                ));
            }
            // The code of a rules plan is the plan itself: it must be the plan of the
            // installation's source, which the owner then writes with the values. Every plan maps
            // to the same program, so the program's identity alone does not name it.
            if wasm.starts_with(crate::custom_build::PLAN_CODE)
                && crate::custom_build::plan_code(&config.policy_source)?.as_deref()
                    != Some(wasm.as_slice())
            {
                return Err(Error::usage(
                    "The reviewed code is the rules plan of another policy than the installation's",
                ));
            }
            if *fee_asset_units != 0 {
                return Err(Error::usage(
                    "A vault repays no network fee: the server pays its payments' fees",
                ));
            }
            if self.vault_held(config)?.is_some() {
                // The creation of a Custom vault is two or more transactions of the owner: a
                // program is not called in the slot of its deployment, so the check program
                // takes the owner's values only after the first one. While the ledger holds
                // the vault and not yet its values, the creation goes on with the next: the
                // write of the installation's values to the check state, or the staged part
                // or the commit that is due. The first transaction made the deposit, so these
                // move no tokens.
                if config.kind() == WalletKind::Custom {
                    self.check_program_ready(config)?;
                    if let Some(ixs) =
                        self.creation_values_due(config, &vault, vault::ValueSizes::CURRENT)?
                    {
                        return self.vault_owner_packet(config, "create_wallet", ixs, preparation);
                    }
                }
                return Err(Error::usage("The vault exists already"));
            }
            // A Custom vault pins its check program's address for good. Where the ledger holds
            // the program, it must be the code that the installation names. Where it does not,
            // this step deploys it first, from the buffer that the server wrote and handed
            // over, and removes its upgrade authority, all in the owner's one transaction.
            if config.rules_program().is_some_and(|rules| !rules.writes) {
                return Err(Error::unsupported(
                    "The earlier shared rules program cannot write the values of a new wallet",
                ));
            }
            vault.check_creation_program(self.network)?;
            self.check_state_served(config)?;
            let deployment = self.check_program_deployment(config)?;
            let roles = config.roles()?;
            let mut ixs = deployment;
            ixs.push(vault.initialize(
                config.kind(),
                &roles.agent,
                &roles.server,
                &config.stored_policy()?,
            )?);
            if *units != 0 {
                ixs.push(vault.deposit(positive(*units)?));
            }
            return self.vault_owner_packet(config, "create_wallet", ixs, preparation);
        }
        let (action, ixs, _) = self.vault_owner_steps(config, a, false)?;
        self.vault_owner_packet(config, action, ixs, preparation)
    }

    pub(crate) fn vault_prepare_close(
        &self,
        config: &WalletConfig,
        preparation: Preparation,
    ) -> Result<OwnerPacket> {
        let (_, ixs, _) = self.vault_owner_steps(
            config,
            OwnerAction::Recover {
                units: None,
                recipient: None,
            },
            true,
        )?;
        self.vault_owner_packet(config, "close", ixs, preparation)
    }

    pub(crate) fn vault_owner_steps(
        &self,
        config: &WalletConfig,
        action: OwnerAction,
        close: bool,
    ) -> Result<(&'static str, Vec<Instruction>, Option<u64>)> {
        let vault = config.vault()?.expect("a vault document");
        let held = self
            .vault_held(config)?
            .ok_or_else(|| Error::usage("The wallet's vault is closed"))?;
        let next = held
            .state
            .version
            .checked_add(1)
            .ok_or_else(|| Error::usage("The vault's version is out of range"))?;
        if close {
            let close_check = if config.kind() == WalletKind::Custom {
                if vault.rules.is_some() {
                    self.check_program_ready(config)?;
                    true
                } else if self.verified_check_program(config, &vault)? {
                    // Layout 3 predates cleanup. Older checks interpret this as a payment
                    // check and reject its four accounts. Simulate the cleanup instructions
                    // alone so failures opening token accounts cannot determine support.
                    let mut instructions = Vec::new();
                    if !held.state.paused {
                        instructions.push(vault.set_pause(true, next));
                    }
                    instructions.push(vault.close_check_values(held.state.created_slot));
                    let probe = NativePrepared::new(
                        &instructions,
                        &vault.owner,
                        self.chain.recent()?.blockhash,
                    )?;
                    self.chain.supports_check_cleanup(&probe)?
                } else {
                    false
                }
            } else {
                false
            };
            // With the shared rules program of the network deployed as the rail pins it, the
            // close recovers each listed vault's shares with its instruction `5`, which reads
            // the share accounts at execution; else with the idempotent openings.
            let helper = if vault::runs_vault_ops(&vault.program) {
                let rules = &vault::rules_programs(self.network)?[0];
                self.chain
                    .program(&rules.program)?
                    .filter(|program| program.immutable && program.digest == rules.sha256)
                    .map(|_| rules.program)
            } else {
                None
            };
            let ixs = vault.close_step_with_check(
                next,
                held.state.created_slot,
                held.state.paused,
                &known_vaults(self.network),
                helper,
                close_check,
            )?;
            return Ok(("close", ixs, None));
        }
        match action {
            OwnerAction::Fund { units } => {
                let amount = positive(units)?;
                let values =
                    self.require_installed_custom_values(config, held.state.created_slot)?;
                let instructions = vault.fund_step(&held.state, values.as_deref(), amount)?;
                Ok(("fund", instructions, Some(amount)))
            }
            OwnerAction::SetPause { paused } => {
                if held.state.paused == paused {
                    return Err(Error::usage(if paused {
                        "The wallet is paused already"
                    } else {
                        "The wallet is not paused"
                    }));
                }
                if paused {
                    // Bound to the creation that was read: a vault that was created again at
                    // the address, even at the same version, is not paused by this step.
                    return Ok((
                        "pause",
                        vec![
                            vault.creation_guard(held.state.created_slot),
                            vault.set_pause(true, next),
                        ],
                        None,
                    ));
                }
                let values =
                    self.require_installed_custom_values(config, held.state.created_slot)?;
                Ok((
                    "resume",
                    vault.resume_step(&held.state, values.as_deref(), next)?,
                    None,
                ))
            }
            OwnerAction::Recover { units, recipient } => {
                let all = units.is_none();
                let amount = match units {
                    Some(units) => positive(units)?,
                    None if held.balance == 0 => {
                        return Err(Error::coded(
                            "nothing_to_return",
                            "The wallet holds nothing to return",
                        ));
                    }
                    None => held.balance,
                };
                if amount > held.balance {
                    return Err(Error::usage("The withdrawal exceeds the vault's balance"));
                }
                let owner_ata = vault.owner_token_account();
                let to = match recipient.as_deref() {
                    None => owner_ata,
                    Some(text) => text.parse().map_err(|_| {
                        Error::usage("The recipient is not a token account address")
                    })?,
                };
                if all && to != owner_ata {
                    return Err(Error::usage(
                        "The full balance must return to the owner's associated token account",
                    ));
                }
                // Bound to the creation that was read: nothing moves out of a vault that was
                // created again at the address with the same version and balance.
                let mut ixs = vec![vault.creation_guard(held.state.created_slot)];
                if to == owner_ata {
                    ixs.push(vault.open_owner_token_account());
                }
                if all {
                    ixs.push(crate::native::token_balance_guard(
                        vault.token_account(),
                        amount,
                    ));
                }
                ixs.push(vault.recover(amount, &to));
                Ok(("withdraw", ixs, Some(amount)))
            }
            OwnerAction::Extend => Err(Error::unsupported(
                "A Solana vault has no lifetime to extend: its accounts stay while they hold their deposits",
            )),
            OwnerAction::Create { .. } => {
                unreachable!("handled before building installed owner steps")
            }
        }
    }

    /// The owner's instructions that recover every share of the wallet's share account of the
    /// tokenized vault at `state`, and close that account: the owner's share account opened, at
    /// the owner's cost, when there are shares to move, then the vault's `RecoverShares`.
    /// `None` when the wallet has no share account of that vault.
    pub(crate) fn share_recovery(
        &self,
        vault: &vault::Vault,
        state: &Address,
    ) -> Result<Option<Vec<Instruction>>> {
        let share_mint = vault::Tokenized::of(state, &vault.mint).share_mint;
        let Some(account) = self.chain.account(&vault.share_account(&share_mint))? else {
            return Ok(None);
        };
        let data = &account.data;
        if account.owner != TOKEN_PROGRAM
            || data.len() != TOKEN_ACCOUNT_LEN as usize
            || data[0..32] != share_mint.to_bytes()
            || data[32..64] != vault.state().to_bytes()
        {
            return Err(differs("its share account"));
        }
        let shares = u64::from_le_bytes(data[64..72].try_into().expect("8 bytes"));
        // The whole balance at execution: shares that a deposit added after this read move
        // too. If there were none here and some arrive before the step runs, the owner's share
        // account is missing and the step fails, so nothing is left behind.
        let ixs = vault.recover_shares_step(&share_mint, shares != 0);
        Ok(Some(ixs))
    }

    /// The owner's step that recovers the wallet's shares of the tokenized vault whose state is
    /// `vault` to the owner's own share account, and closes the wallet's share account. The
    /// close of a wallet does this itself for the vaults that the rail knows on the network
    /// ([`crate::networks::test_vault_states`]); this step serves any other vault of the program
    /// that the vault program pins, before the close.
    pub fn vault_prepare_recover_shares(
        &self,
        i: &allowit_core::vendor::runtime::Installation,
        vault: &str,
        fee_limit: u64,
        now: u64,
    ) -> Result<OwnerPacket> {
        let preparation = Preparation::begin(now);
        let config = WalletConfig::decode(i.config.get().as_bytes())?;
        self.on_this_network(&config)?;
        if fee_limit < MIN_FEE_LAMPORTS {
            return Err(Error::usage(
                "The fee limit is below the fee of one owner signature",
            ));
        }
        let wallet = config
            .vault()?
            .ok_or_else(|| Error::usage("A Native wallet holds no vault shares"))?;
        if !vault::runs_vault_ops(&wallet.program) {
            return Err(vault::vault_ops_refused());
        }
        self.vault_live(&config)?;
        let state: Address = vault
            .parse()
            .map_err(|_| Error::usage("The vault is not a Solana address"))?;
        let ixs = self
            .share_recovery(&wallet, &state)?
            .ok_or_else(|| Error::usage("The wallet holds no share account of this vault"))?;
        self.vault_owner_packet(&config, RECOVER_SHARES, ixs, preparation)
    }

    /// The owner's instructions of the next transaction that writes the values of the Custom
    /// installation `config` to the check state of `vault`.
    ///
    /// Values of at most [`vault::DIRECT_VALUES`] stored bytes take one transaction: the
    /// deposit of the check state for its new size, which the owner pays, when the account
    /// holds less, and then the write. The size holds the room of the state keys that the
    /// policy keeps on chain.
    ///
    /// Larger values do not fit one transaction. The owner stages them in the wallet's staging
    /// account, at most [`vault::STAGED_PART`] bytes a transaction, and the last transaction
    /// commits them: the deposit of the check state, then the commit, which writes the whole
    /// values at once and returns the staging account's deposit. The ledger says what is
    /// next: the part after the bytes that the staging account holds of exactly these values,
    /// from the start when it holds none or holds others. A check reads the check state
    /// only, so the wallet's values change by the commit alone.
    ///
    /// The write or the commit is the last instruction of its transaction.
    pub(crate) fn check_values_write(
        &self,
        config: &WalletConfig,
        vault: &vault::Vault,
        sizes: vault::ValueSizes,
    ) -> Result<Vec<Instruction>> {
        let held = self
            .vault_held(config)?
            .ok_or_else(|| Error::usage("The wallet is not on the ledger yet"))?
            .state;
        self.check_values_write_of(config, vault, held.created_slot, held.version, true, sizes)
    }

    /// The owner's instructions of the creation's next transaction that writes the values of
    /// `config` to the check state of `vault`, or `None` when the ledger holds them already.
    /// One read of the vault gives both the answer and the creation that the instructions
    /// name: a write that is due for a vault that its owner closed never names the creation of
    /// a vault that is there now and has its values.
    pub(crate) fn creation_values_due(
        &self,
        config: &WalletConfig,
        vault: &vault::Vault,
        sizes: vault::ValueSizes,
    ) -> Result<Option<Vec<Instruction>>> {
        let held = self
            .vault_held(config)?
            .ok_or_else(|| Error::usage("The wallet is not on the ledger yet"))?
            .state;
        if self
            .check_state_of(config, held.created_slot, false)?
            .is_some()
        {
            return Ok(None);
        }
        self.check_values_write_of(config, vault, held.created_slot, held.version, true, sizes)
            .map(Some)
    }

    /// [`Self::check_values_write`] for the vault that was created in the slot `created`, at
    /// the vault's version `version` when the write runs. Every instruction names that
    /// creation: one that the owner signs for this wallet writes nothing to a wallet that is
    /// created again at its address, and a staging of a closed wallet is not continued. The
    /// write or the commit names the version: the check program writes the values once at a
    /// version, and only at the version that the write names.
    ///
    /// The creation's own write (`first`) is also bound to the check state as it is read now,
    /// which holds no values of this creation: a data assertion first, before the write or the
    /// commit, that the check state is no account of the check program, or that it still
    /// names the earlier creation that it names now. Values that were written for this
    /// creation after this read make the transaction fail: they change only by an update,
    /// which moves the version.
    fn check_values_write_of(
        &self,
        config: &WalletConfig,
        vault: &vault::Vault,
        created: u64,
        version: u32,
        first: bool,
        sizes: vault::ValueSizes,
    ) -> Result<Vec<Instruction>> {
        if config.rules_program().is_some_and(|rules| !rules.writes) {
            return Err(Error::unsupported(
                "This wallet is of the earlier shared rules program, which takes no write of the values that this rail makes: the owner closes the wallet and creates a new one for other values",
            ));
        }
        config.validate_custom_param_reads(first)?;
        let values = config.check_values()?;
        let roles = config.roles()?;
        let check_state = vault.check_state();
        // Refused before anything is staged: values that the check state cannot hold.
        vault::check_state_len(&config.policy_source, values.len())?;
        if values.len() > sizes.direct {
            let total = u16::try_from(values.len())
                .map_err(|_| Error::usage("The wallet's values are too long"))?;
            let staging = vault.check_staging();
            let held = self
                .chain
                .account(&staging)?
                .filter(|account| account.owner == vault.check_program());
            let id = vault::staging_id(&values);
            let written = held
                .as_ref()
                .and_then(|account| vault::staged(&account.data))
                .filter(|(slot, of, len, part)| {
                    *slot == created
                        && *of == id
                        && *len == values.len()
                        && values.starts_with(part)
                })
                .map_or(0, |(_, _, _, part)| part.len());
            if written < values.len() {
                // The creation's first part, which locks the staging account's deposit, is
                // bound as the creation's own write is: to a check state that holds no values
                // of this creation. Values installed after this read make it fail, so no
                // deposit is locked for a staging that no commit can take. The assertion takes
                // room in the transaction, so this part is shorter.
                let guarded = first && written == 0;
                let room = if guarded {
                    sizes.first_part()
                } else {
                    sizes.part
                };
                let end = values.len().min(written + room);
                let mut ixs = Vec::new();
                if guarded {
                    ixs.push(self.first_values_guard(vault, created)?);
                }
                if written == 0 {
                    let deposit = self
                        .chain
                        .deposit((vault::CHECK_STAGING_HEAD + values.len()) as u64)?;
                    let lamports = self
                        .chain
                        .account(&staging)?
                        .map_or(0, |account| account.lamports);
                    if deposit > lamports {
                        ixs.push(loader::transfer(&roles.owner, &staging, deposit - lamports));
                    }
                }
                ixs.push(vault.stage_check_values(
                    created,
                    &id,
                    total,
                    u16::try_from(written).expect("less than the whole length"),
                    &values[written..end],
                ));
                return Ok(ixs);
            }
        }
        let deposit = self
            .chain
            .deposit(vault::check_state_len(&config.policy_source, values.len())? as u64)?;
        let lamports = self
            .chain
            .account(&check_state)?
            .map_or(0, |account| account.lamports);
        let mut ixs = Vec::new();
        if first {
            ixs.push(self.first_values_guard(vault, created)?);
        }
        if deposit > lamports {
            ixs.push(loader::transfer(
                &roles.owner,
                &check_state,
                deposit - lamports,
            ));
        }
        ixs.push(if values.len() > sizes.direct {
            vault.commit_check_values(created, version, &vault::staging_id(&values))
        } else {
            vault.set_check_values(created, version, &values)
        });
        Ok(ixs)
    }

    /// The data assertion of the creation's own write of its values to the check state of
    /// `vault`, created in the slot `created` ([`Self::check_values_write_of`]): the check state
    /// is no account of the check program, as the ledger holds none now; or it names the
    /// earlier creation that a check state of a closed vault at this address names now. A check
    /// state that names this creation has its values already, and no write is prepared.
    fn first_values_guard(&self, vault: &vault::Vault, created: u64) -> Result<Instruction> {
        let program = vault.check_program();
        let Some(account) = self
            .chain
            .account(&vault.check_state())?
            .filter(|account| account.owner == program)
        else {
            return Ok(vault.first_values_guard(None));
        };
        let slot = account
            .data
            .get(33..41)
            .and_then(|slot| slot.try_into().ok())
            .map(u64::from_le_bytes)
            .ok_or_else(Self::check_state_unread)?;
        if slot == created {
            return Err(Error::usage(
                "The wallet has its values already: they change only by an update",
            ));
        }
        Ok(vault.first_values_guard(Some(slot)))
    }

    /// The owner's step that writes `update` into the vault at its next version. The roles,
    /// the source and the recorded usage stay; the vault refuses the update when another step
    /// moved its version first. The values of a Custom vault go to its check state in the same
    /// transaction. Where they do not fit one transaction, the step is first a transaction that
    /// stages a part of them, with the action [`STAGE_PARAMS`], once for each part: it moves no
    /// version, and the wallet pays on with its earlier values. The step after the last part
    /// is the update, [`UPDATE_PARAMS`]: it moves the version and commits the staged values.
    pub(crate) fn vault_prepare_params_update(
        &self,
        config: &WalletConfig,
        update: &ParamsUpdate,
        fee_limit: u64,
        preparation: Preparation,
    ) -> Result<OwnerPacket> {
        if fee_limit < MIN_FEE_LAMPORTS {
            return Err(Error::usage(
                "The fee limit is below the fee of one owner signature",
            ));
        }
        let held = self
            .vault_held(config)?
            .ok_or_else(|| Error::usage("The wallet's vault is closed"))?;
        if update
            .expected_revision
            .is_some_and(|revision| revision != u64::from(held.state.version))
        {
            return Err(Error::usage(
                "The vault is at another revision than the one that the owner reviewed",
            ));
        }
        let updated = config::with_params_of(config, update)?;
        let ixs = self.params_update_instructions(
            config,
            &updated,
            &held.state,
            vault::ValueSizes::CURRENT,
        )?;
        // A transaction that only stages a part of the new values updates nothing yet: it has
        // an action of its own, so that a host does not take it for the update. The host
        // prepares the update again after it, until the step is the update itself.
        let check_program = updated.vault()?.expect("a vault document").check_program();
        let action = if Self::stages_a_part(&ixs, &check_program) {
            STAGE_PARAMS
        } else {
            UPDATE_PARAMS
        };
        self.vault_owner_packet(config, action, ixs, preparation)
    }

    /// The owner's instructions that move the vault of `config`, as one read of it gave `held`,
    /// to the version after `held`'s with the params of `updated`, the same installation with other values. A Standard vault stores
    /// them itself. A Custom vault stores no values: its check program reads them from the
    /// wallet's check state, which only the owner writes, through the check program. The same
    /// transaction moves the vault to its next version, as the update of another vault does,
    /// so a payment that was prepared with the earlier values does not run with the new ones.
    pub(crate) fn params_update_instructions(
        &self,
        config: &WalletConfig,
        updated: &WalletConfig,
        held: &VaultState,
        sizes: vault::ValueSizes,
    ) -> Result<Vec<Instruction>> {
        let next = held
            .version
            .checked_add(1)
            .ok_or_else(|| Error::usage("The vault's version is out of range"))?;
        let vault = updated.vault()?.expect("a vault document");
        let roles = updated.roles()?;
        let ix = vault.update_policy(next, &roles.agent, &roles.server, &updated.stored_policy()?);
        if config.kind() != WalletKind::Custom {
            // The update replaces every rule and value, the ones that the owner did not edit
            // too: a data assertion binds it to the creation that was read, so it never
            // writes the earlier values to a vault that was created again at the address at
            // the same version.
            return Ok(vec![vault.creation_guard(held.created_slot), ix]);
        }
        self.check_program_ready(config)?;
        updated.validate_inferred_update(&config.params)?;
        // The one read of the vault gives the version that this update follows and the
        // creation that its write names: an update never pairs the version of a vault that its
        // owner closed with the creation of the vault that is there now.
        let created = held.created_slot;
        let Some((live, _)) = self.check_state_of(config, created, true)? else {
            return Err(Error::usage(
                "The wallet's creation is not complete: the owner has not written its values to the ledger yet",
            ));
        };
        // The update replaces every value: the ones that it does not change are the
        // installation's. Where the ledger holds other values, such as a lower limit that a
        // later update wrote, an installation that did not see that update would write its
        // own earlier values back. The owner reads the wallet again before the update.
        if live != config.check_values()? {
            return Err(Error::usage(
                "The wallet's values on the ledger are not the ones that this installation holds: another update changed them. Read the wallet again before this update; nothing was signed",
            ));
        }
        let mut ixs = self.check_values_write_of(updated, &vault, created, next, false, sizes)?;
        // Values that do not fit one transaction are staged first. A staged part changes
        // nothing that a payment reads, so its transaction leaves the vault's version. The
        // last transaction moves the version and commits the staged values together.
        if Self::stages_a_part(&ixs, &vault.check_program()) {
            return Ok(ixs);
        }
        let write = ixs.pop().expect("a values write");
        ixs.extend([ix, vault::bind_check_values_update(write)]);
        Ok(ixs)
    }

    /// Whether the transaction of the instructions `ixs` stages a part of a wallet's values:
    /// its last instruction is the stage, not the write or the commit.
    pub(crate) fn stages_a_part(ixs: &[Instruction], check_program: &Address) -> bool {
        ixs.last().is_some_and(|ix| {
            ix.program_id == *check_program && ix.data.first() == Some(&vault::STAGE_CHECK_VALUES)
        })
    }
}

/// The tokenized vaults that the rail knows on `network`, whose shares a close recovers.
pub(crate) fn known_vaults(network: &str) -> Vec<Address> {
    crate::networks::test_vault_states(network)
        .iter()
        .map(|state| state.parse().expect("a known vault's address"))
        .collect()
}

/// A positive amount in base units.
fn positive(units: i128) -> Result<u64> {
    u64::try_from(units)
        .ok()
        .filter(|units| *units > 0)
        .ok_or_else(|| Error::usage("An amount is a positive count of base units"))
}
