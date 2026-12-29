//! Ledger-only owner transactions. The request is retained before any signed bytes are sent.
use super::{OwnerKey, installation_of, network, transaction, transport};
use crate::config::{Route, WalletConfig, hex32};
use crate::native::{MEMO_PROGRAM, OwnerStep, Prepared};
use crate::owner::{self, Journal, Outcome};
use crate::rpc::Rpc;
use crate::runtime::Runtime;
use allowit_core::vendor::{
    error::{Error, Result},
    input::asset::decimal_units,
    owner::{Context, WalletStep, WalletStepAction},
    runtime::{OwnerAction, Signer, Status},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use solana_instruction::Instruction;
use std::sync::Arc;

pub(super) fn checked_installation(cx: &Context<'_>, document: &[u8]) -> Result<WalletConfig> {
    let config = installation_of(document)?;
    check(cx, &config)?;
    Ok(config)
}

fn check(cx: &Context<'_>, config: &WalletConfig) -> Result<()> {
    if config.network != network(cx)? {
        return Err(Error::config("The installation belongs to another network"));
    }
    if config.owner != cx.signer.address() {
        return Err(Error::usage("Only the wallet's owner takes this step"));
    }
    if config.server != cx.authority.public_key() {
        return Err(Error::config(
            "The installation names another server authority",
        ));
    }
    Ok(())
}

fn runtime(cx: &Context<'_>) -> Result<Runtime> {
    let network = network(cx)?;
    Runtime::new(network, Arc::new(Rpc(transport(network, cx.rpc_url)?)))
}

#[derive(Clone, Copy)]
enum Action {
    Pause,
    Resume,
    Withdraw(Option<u64>),
    Close,
    Fund(u64),
}

impl Action {
    fn from_wallet_step(action: WalletStepAction<'_>, decimals: u8) -> Result<Self> {
        Ok(match action {
            WalletStepAction::Pause => Self::Pause,
            WalletStepAction::Resume => Self::Resume,
            WalletStepAction::Withdraw { amount } => Self::Withdraw(
                amount
                    .map(|amount| positive(amount, decimals))
                    .transpose()?,
            ),
            WalletStepAction::Close => Self::Close,
        })
    }

    fn label(self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Withdraw(_) => "withdraw",
            Self::Close => "close",
            Self::Fund(_) => "fund",
        }
    }

    fn runtime_action(self) -> OwnerAction {
        match self {
            Self::Pause | Self::Resume => OwnerAction::SetPause {
                paused: matches!(self, Self::Pause),
            },
            Self::Withdraw(units) => OwnerAction::Recover {
                units: units.map(i128::from),
                recipient: None,
            },
            Self::Close => OwnerAction::Recover {
                units: None,
                recipient: None,
            },
            Self::Fund(units) => OwnerAction::Fund {
                units: i128::from(units),
            },
        }
    }

    fn units(self) -> Option<u64> {
        match self {
            Self::Withdraw(units) => units,
            Self::Fund(units) => Some(units),
            _ => None,
        }
    }
}

fn positive(amount: &str, decimals: u8) -> Result<u64> {
    u64::try_from(decimal_units(amount, decimals)?)
        .ok()
        .filter(|units| *units != 0)
        .ok_or_else(|| Error::usage("The amount must be positive and within range"))
}

pub fn wallet_step(cx: &Context<'_>, r: WalletStep<'_>) -> Result<Value> {
    let config = checked_installation(cx, r.document)?;
    owner::check_fee_limit(r.fee_limit)?;
    let action = Action::from_wallet_step(r.action, config.decimals)?;
    let runtime = runtime(cx)?;
    let journal = (cx.store)()?;
    let mut result = Step {
        runtime: &runtime,
        journal: &journal,
        signer: &OwnerKey(cx.signer),
        config: &config,
    }
    .run(r.request_id, action, r.confirm, true)?;
    let document: Value = serde_json::from_slice(r.document).expect("the installation is JSON");
    for field in ["policyId", "policy"] {
        if let Some(value) = document.get(field) {
            result[field] = value.clone();
        }
    }
    Ok(result)
}

/// The same owner step on an injected ledger and journal.
pub fn wallet_step_on(
    runtime: &Runtime,
    journal: &dyn Journal,
    signer: &dyn Signer,
    config: &WalletConfig,
    r: WalletStep<'_>,
) -> Result<Value> {
    owner::check_fee_limit(r.fee_limit)?;
    Step {
        runtime,
        journal,
        signer,
        config,
    }
    .run(
        r.request_id,
        Action::from_wallet_step(r.action, config.decimals)?,
        r.confirm,
        false,
    )
}

pub(super) fn fund(
    cx: &Context<'_>,
    config: WalletConfig,
    id: &str,
    amount: &str,
    fee_limit: &str,
) -> Result<Value> {
    check(cx, &config)?;
    owner::check_fee_limit(fee_limit)?;
    let units = positive(amount, config.decimals)?;
    let runtime = runtime(cx)?;
    let journal = (cx.store)()?;
    Step {
        runtime: &runtime,
        journal: &journal,
        signer: &OwnerKey(cx.signer),
        config: &config,
    }
    .run(id, Action::Fund(units), &|_| Ok(()), true)
}

/// A vault deposit on an injected ledger and journal.
pub fn fund_on(
    runtime: &Runtime,
    journal: &dyn Journal,
    signer: &dyn Signer,
    config: &WalletConfig,
    id: &str,
    units: u64,
) -> Result<Value> {
    if config.route != Route::Vault {
        return Err(Error::usage("This deposit requires a vault"));
    }
    Step {
        runtime,
        journal,
        signer,
        config,
    }
    .run(id, Action::Fund(units), &|_| Ok(()), false)
}

struct Step<'a> {
    runtime: &'a Runtime,
    journal: &'a dyn Journal,
    signer: &'a dyn Signer,
    config: &'a WalletConfig,
}

/// What the owner's transaction does, before it names a blockhash.
enum OwnerSteps {
    Native(Vec<OwnerStep>),
    Vault(Vec<Instruction>),
}

impl Step<'_> {
    fn run(
        &self,
        id: &str,
        action: Action,
        confirm: &dyn Fn(&str) -> Result<()>,
        wait: bool,
    ) -> Result<Value> {
        let config = self.config;
        let chain = self.runtime.chain.as_ref();
        let network = self.runtime.network;
        config.validate()?;
        owner::check_request_id(id)?;
        if config.network != network || config.owner != self.signer.identity() {
            return Err(Error::config(
                "The installation differs from the owner or network",
            ));
        }
        owner::endpoint_network(chain, network)?;
        let label = action.label();
        let request: [u8; 32] = Sha256::digest(
            serde_json::to_vec(&json!([
                "allowit-solana-wallet-step-v1",
                config,
                label,
                action.units().map(|n| n.to_string()),
            ]))
            .expect("a wallet step is JSON"),
        )
        .into();
        let wallet = config.roles()?;
        let to = crate::vault::associated_token_account(&wallet.owner, &wallet.mint);
        let mut outcome = owner::send_step(
            chain,
            self.journal,
            id,
            request,
            |kept| {
                chain
                    .never_ran(&kept.signature, &wallet.owner, kept.last_valid_height)
                    .unwrap_or(false)
            },
            || {
                let tag = format!(
                    "allowit:owner:{}",
                    hex32::encode(&Sha256::digest(id.as_bytes()).into())
                );
                let close = matches!(action, Action::Close);
                let (owner_step, amount) = if config.route == Route::Native {
                    let (_, steps) = self.runtime.native_owner_steps(
                        config,
                        &wallet,
                        action.runtime_action(),
                        close,
                    )?;
                    self.runtime.check_native_owner_sol(&wallet, &steps)?;
                    let amount = steps.iter().find_map(|step| match step {
                        OwnerStep::Approve { allowance, .. }
                        | OwnerStep::Pause { allowance, .. }
                        | OwnerStep::Resume { allowance, .. } => Some(*allowance),
                        OwnerStep::Recover { amount, .. }
                        | OwnerStep::RecoverAll { amount, .. }
                        | OwnerStep::Fund { amount, .. } => Some(*amount),
                        _ => None,
                    });
                    (OwnerSteps::Native(steps), amount)
                } else {
                    let (_, mut instructions, amount) =
                        self.runtime
                            .vault_owner_steps(config, action.runtime_action(), close)?;
                    self.runtime
                        .check_vault_owner_sol(config, &wallet.owner, &instructions)?;
                    instructions.push(Instruction::new_with_bytes(
                        MEMO_PROGRAM,
                        tag.as_bytes(),
                        vec![],
                    ));
                    (OwnerSteps::Vault(instructions), amount)
                };
                let amount =
                    amount.map(|units| format!("{units} base units of {}", config.asset_symbol));
                let statement = match action {
                    Action::Pause if config.route == Route::Native => format!(
                        "Remove spending authority from the delegate of {} and reserve {} with owner {}.",
                        wallet.delegate(),
                        amount.as_deref().unwrap_or("the remaining allowance"),
                        wallet.owner
                    ),
                    Action::Pause => format!(
                        "Disable payments by agent {} and server {}.",
                        wallet.agent, wallet.server
                    ),
                    Action::Resume if config.route == Route::Native => format!(
                        "Approve {} for delegate {} (agent {} and server {}).",
                        amount.as_deref().unwrap_or("the saved allowance"),
                        wallet.delegate(),
                        wallet.agent,
                        wallet.server
                    ),
                    Action::Resume => format!(
                        "Enable payments by agent {} and server {}.",
                        wallet.agent, wallet.server
                    ),
                    Action::Withdraw(_) => format!(
                        "Transfer {} to {}. If it needs to be opened, the owner pays the account deposit.",
                        amount.as_deref().unwrap_or("the wallet balance"),
                        to
                    ),
                    Action::Close if config.route == Route::Native => format!(
                        "End spending authority and close the wallet. Transfer {} to {}. Return the wallet account deposit to {}.",
                        amount.as_deref().unwrap_or("the remaining balance, if any"),
                        to,
                        wallet.owner
                    ),
                    Action::Close => format!(
                        "End spending authority and close the vault. Transfer its whole balance to {}. Recover its shares to {}'s associated share accounts for the supported vaults and return closed account deposits to {}. The owner pays the deposits of accounts opened to receive tokens.",
                        to, wallet.owner, wallet.owner
                    ),
                    Action::Fund(_) => format!(
                        "Deposit {} from {}.",
                        amount.as_deref().unwrap_or("the requested amount"),
                        to
                    ),
                };
                confirm(&format!(
                    "On {network}, {label} wallet {}. {statement} The owner pays {} lamports in network fees.",
                    config.wallet,
                    owner::OWNER_FEE_LAMPORTS
                ))?;
                // The blockhash is read after the other reads and after the owner confirmed: both
                // can take long, and the transaction lives only about half a minute.
                let recent = chain.recent()?;
                let prepared = match owner_step {
                    OwnerSteps::Native(steps) => {
                        wallet.owner_steps_tagged(&steps, &tag, recent.blockhash)?
                    }
                    OwnerSteps::Vault(instructions) => {
                        Prepared::owner_step(&instructions, &wallet.owner, recent.blockhash)?
                    }
                };
                owner::sign_step(self.signer, prepared, recent.last_valid_height)
            },
        )?;
        if wait
            && matches!(
                outcome,
                Outcome::Pending { .. } | Outcome::Unconfirmed { .. }
            )
        {
            let kept = self.journal.load(id)?;
            outcome = owner::wait_final(chain, kept.as_ref(), outcome, &std::thread::sleep);
        }
        match outcome {
            Outcome::Settled { signature } => Ok(json!({
                "requestId": id, "network": network, "action": label, "wallet": config.wallet,
                "policyId": hex32::encode(&config.policy_instance), "configuration": config,
                "transactions": [transaction(network, label, &signature, Status::Confirmed)],
            })),
            Outcome::Failed { signature } => Err(super::failed(
                network,
                id,
                label,
                &signature,
                "The owner transaction failed. Use a new request ID to try again.",
            )),
            _ => Err(super::unfinished(
                network,
                id,
                label,
                &outcome,
                "The ledger has not confirmed this owner step. Run it again with the same request ID.",
            )),
        }
    }
}
