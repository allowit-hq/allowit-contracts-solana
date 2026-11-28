//! The runtime of a vault wallet (Simple, Standard): what differs from a Native wallet.
//!
//! The server evaluates the whole policy before it prepares, as for a Native wallet, and the
//! vault program runs the transfer: it checks the agent's and the server's signatures, the
//! pause, the state's nonce, version and creation slot, the expiry and, for Standard, the stored
//! standard rules again. The recipient that a policy evaluates is the owner of the destination
//! token account, because that is what the vault's rules read on chain; the payment still names
//! the token account that it credits.
//!
//! A prepared payment binds the vault's nonce. The vault takes one payment per nonce, so a second
//! payment prepared against the same state fails on chain as stale; it is refused before signing
//! when the state already moved.
use crate::config::WalletConfig;
use crate::native::{Address, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM};
use crate::packets::{
    self, PreparedDoc, Request, SnapshotDoc, VaultBinding, VaultSeen, message_hash, packet,
    payment_message, request_hash,
};
use crate::runtime::{MAX_VALIDITY_SECS, Runtime, day_end};
use crate::vault::{self, VaultState};
use allowit_core::vendor::{
    error::{Error, Result},
    runtime::{Accounting, Prepared, Resources, Snapshot, Validity},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};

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

    /// The snapshot of a vault: the ledger's state and balance. The server's own account of
    /// the wallet's usage stays the accounting that it evaluates; the vault keeps its own
    /// figures for its rules.
    pub(crate) fn vault_observed(
        &self,
        config: &WalletConfig,
        accounting: Option<&Accounting>,
    ) -> Result<Snapshot> {
        let accounting = accounting.cloned().ok_or_else(|| {
            Error::config("A vault wallet requires the server's own account of its usage")
        })?;
        let bank = self.chain.bank()?;
        let held = self.vault_live(config)?;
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
        Ok(Snapshot {
            accounting,
            observed_height: bank.height,
            paused: held.state.paused,
            params: config.params.clone(),
            state: Default::default(),
            evidence: packet(self.network, &evidence)?,
        })
    }

    /// The recipient that a policy evaluates for a payment to the token account `destination`:
    /// its owner, as the vault reads it.
    pub(crate) fn vault_recipient(
        &self,
        config: &WalletConfig,
        destination: &str,
    ) -> Result<String> {
        let wallet = config.roles()?;
        Ok(self.recipient_ready(&wallet, destination)?.to_string())
    }

    /// A vault is present while its state is; its code is the program, immutable.
    pub(crate) fn vault_resources(&self, config: &WalletConfig) -> Result<Resources> {
        let vault = config.vault()?.expect("a vault document");
        let code_present = self
            .chain
            .account(&vault.program)?
            .is_some_and(|program| !program.data.is_empty());
        Ok(Resources {
            code_present,
            wallet_present: self.vault_held(config)?.is_some(),
            lifetime: None,
        })
    }

    /// Build the vault payment of `request` against the vault's current state. Nothing is
    /// signed. The vault refuses it from its expiry on, which is also the payment's.
    pub(crate) fn vault_prepare(
        &self,
        config: &WalletConfig,
        request: Request,
        accounting: Option<&Accounting>,
        v: Validity,
    ) -> Result<Prepared> {
        let wallet = config.roles()?;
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
        let recipient_owner = self.vault_recipient(config, &request.recipient)?;
        let recent = self.chain.recent()?;
        let expires_at = v.expires_at.min(v.now + MAX_VALIDITY_SECS);
        let binding = VaultBinding {
            nonce: held.state.nonce,
            version: held.state.version,
            created_slot: held.state.created_slot,
            expires_at,
            recipient_owner,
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
    /// for it, and the destination still owned by the recipient that the policy evaluated.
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
        if held.balance < doc.request.units {
            return Err(Error::uncertain(
                "The vault's balance no longer covers the payment",
            ));
        }
        if self.vault_recipient(&doc.config, &doc.request.recipient)? != binding.recipient_owner {
            return Err(Error::uncertain(
                "The destination token account changed its owner before signing",
            ));
        }
        Ok(())
    }
}
