//! Whether the owner's account holds the SOL that an owner step needs, before the owner signs.
//!
//! The owner pays the network fee of each owner step and the deposits of the accounts that the
//! step opens. Without that SOL the node refuses the signed step, and the owner would only learn
//! that it expired. [`check`] refuses such a step before the signature and says what is missing.
//!
//! The check refuses only a step that cannot run. Three rules of Solana decide:
//!
//! - The fee payer must exist and hold the fee.
//! - A rent-exempt fee payer keeps its rent-exempt minimum, or it ends at exactly 0 lamports. The
//!   network checks this when it takes the fee, and again at the end of the transaction
//!   (<https://solana.com/docs/core/transactions/transaction-structure>).
//! - Each deposit must be there when its instruction runs.
//!
//! What an instruction can return to the owner is never counted as missing: the count of the
//! deposits stops before the first instruction that can return SOL. A read that fails refuses
//! nothing.
use crate::native::{
    Address, COMPUTE_BUDGET_PROGRAM, LIGHTHOUSE_PROGRAM, MEMO_PROGRAM, SYSTEM_PROGRAM,
    TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM,
};
use crate::owner::{Account, Ledger, OWNER_BALANCE_LOW, OWNER_FEE_LAMPORTS};
use crate::vault::{
    ASSOCIATED_TOKEN_PROGRAM, RULES_DEVNET, SET_CHECK_VALUES, STAGE_CHECK_VALUES,
    UPGRADEABLE_LOADER, Vault, VaultInstruction, VaultState,
};
use allowit_core::vendor::error::{Error, Result};
use solana_instruction::Instruction;
use std::collections::BTreeMap;

/// The rent-exempt minimum of an account of `len` bytes at the rate that Solana started with. The
/// network can lower the rate, so this is only the bound above which nothing more is read.
const fn full_deposit(len: u64) -> u64 {
    (128 + len).saturating_mul(6_960)
}

/// What the instructions of an owner step take from the owner's account, besides the fee.
#[derive(Debug, Default, PartialEq, Eq)]
struct Costs {
    /// The lamports that the owner's own transfers and creations name.
    lamports: u64,
    /// Accounts that must hold the deposit of this many bytes: the owner pays what is missing.
    opens: Vec<(Address, u64)>,
    /// Whether the step can return SOL to the owner.
    returns: bool,
}

/// Whether `ix` is the recovery of a close that runs only when the wallet has a share account
/// (`programs/check/src/share_recovery.rs`). Its accounts 2, 3 and 4 are the share mint, the
/// wallet's share account and the owner's.
fn recovers_shares(ix: &Instruction) -> bool {
    ix.program_id == RULES_DEVNET && ix.data == [5] && ix.accounts.len() > 4
}

/// The costs of `ixs` with the accounts that the ledger holds, as `held` gives them.
fn costs<'a>(
    owner: &Address,
    vault: Option<&Vault>,
    ixs: &[Instruction],
    held: &dyn Fn(&Address) -> Option<&'a Account>,
) -> Costs {
    let mut costs = Costs::default();
    let mut deployed = false;
    for ix in ixs {
        let data = &ix.data;
        let account = |at: usize| ix.accounts.get(at).map(|meta| meta.pubkey);
        let number = |at: usize| {
            data.get(at..at + 8)
                .map(|bytes| u64::from_le_bytes(bytes.try_into().expect("8 bytes")))
        };
        let tag = data
            .get(..4)
            .map(|tag| u32::from_le_bytes(tag.try_into().expect("4 bytes")));
        let owner_pays = account(0) == Some(*owner);
        match ix.program_id {
            SYSTEM_PROGRAM if owner_pays => {
                let lamports = match tag {
                    // CreateAccount and Transfer.
                    Some(0 | 2) => number(4),
                    // CreateAccountWithSeed: the base and the seed come first.
                    Some(3) => number(36)
                        .and_then(|len| usize::try_from(len).ok())
                        .and_then(|len| number(44 + len)),
                    _ => None,
                };
                // After a deployment the owner passes on the deposit of the buffer, which the
                // deployment returned: it costs the owner nothing.
                if !deployed {
                    costs.lamports = costs.lamports.saturating_add(lamports.unwrap_or(0));
                }
            }
            ASSOCIATED_TOKEN_PROGRAM if owner_pays => {
                costs
                    .opens
                    .extend(account(1).map(|at| (at, TOKEN_ACCOUNT_LEN)));
            }
            // DeployWithMaxDataLen: the owner pays the deposit of the code.
            UPGRADEABLE_LOADER if owner_pays && tag == Some(2) => {
                let head = crate::loader::PROGRAM_DATA_HEAD as u64;
                costs
                    .opens
                    .extend(account(1).zip(number(4).map(|len| head.saturating_add(len))));
                deployed = true;
                costs.returns = true;
            }
            // CloseAccount returns the deposit.
            TOKEN_PROGRAM if data.first() == Some(&9) => {
                costs.returns = true;
                break;
            }
            SYSTEM_PROGRAM
            | COMPUTE_BUDGET_PROGRAM
            | MEMO_PROGRAM
            | LIGHTHOUSE_PROGRAM
            | TOKEN_PROGRAM
            | UPGRADEABLE_LOADER => {}
            program if vault.is_some_and(|vault| vault.program == program) => {
                match borsh::from_slice::<VaultInstruction>(data) {
                    Ok(VaultInstruction::Initialize { rules, params, .. }) => {
                        costs.opens.extend(
                            account(0).map(|at| (at, VaultState::stored_len(rules, params))),
                        );
                        costs
                            .opens
                            .extend(account(3).map(|at| (at, TOKEN_ACCOUNT_LEN)));
                    }
                    Ok(VaultInstruction::UpdatePolicy { rules, params, .. }) => {
                        let len = VaultState::stored_len(rules, params);
                        costs.opens.extend(account(0).map(|at| (at, len)));
                        // Only a smaller state returns a part of its deposit.
                        if account(0)
                            .and_then(|at| held(&at))
                            .is_some_and(|state| state.data.len() as u64 > len)
                        {
                            costs.returns = true;
                            break;
                        }
                    }
                    Ok(VaultInstruction::SetPause { .. } | VaultInstruction::Recover { .. }) => {}
                    _ => {
                        costs.returns = true;
                        break;
                    }
                }
            }
            // Without a share account the recovery does nothing. With shares it opens the owner's
            // share account first, and then the wallet's one returns its deposit.
            _ if recovers_shares(ix) => {
                let shares = account(3).and_then(|at| held(&at));
                if account(2) == vault.map(|vault| vault.mint)
                    || shares.is_none_or(|shares| shares.data.is_empty())
                {
                    continue;
                }
                if shares.is_some_and(|shares| shares.data.get(64..72) != Some(&[0; 8])) {
                    costs
                        .opens
                        .extend(account(4).map(|at| (at, TOKEN_ACCOUNT_LEN)));
                }
                costs.returns = true;
                break;
            }
            // The write and the staging of a Custom wallet's values keep every lamport.
            program
                if matches!(data.first(), Some(&(SET_CHECK_VALUES | STAGE_CHECK_VALUES)))
                    && vault.is_some_and(|vault| vault.check_program() == program) => {}
            // Another program can return SOL to the owner.
            _ => {
                costs.returns = true;
                break;
            }
        }
    }
    costs
}

/// Whether an account that holds `balance` cannot pay `spent`, because it would keep less than
/// the rent-exempt minimum `least` and more than nothing. An account that is below the minimum
/// already may keep less under the rule before SIMD-0392, so the node decides that case.
fn leaves_too_little(balance: u64, spent: u64, least: u64) -> bool {
    balance >= least && balance > spent && balance - spent < least
}

/// `lamports` in SOL, as a plain decimal.
fn sol(lamports: u64) -> String {
    let text = format!(
        "{}.{:09}",
        lamports / 1_000_000_000,
        lamports % 1_000_000_000
    );
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// Refuse the owner step `ixs` with [`OWNER_BALANCE_LOW`] when `owner` holds less SOL than it
/// needs. `vault` is the step's vault, if it has one. Nothing is refused when a read fails.
pub(crate) fn check(
    ledger: &dyn Ledger,
    owner: &Address,
    vault: Option<&Vault>,
    ixs: &[Instruction],
) -> Result<()> {
    // With nothing on the ledger the count goes the furthest, so this names every account that the
    // costs can depend on, besides the share accounts.
    let mut named = vec![*owner];
    let all = costs(owner, vault, ixs, &|_| None);
    named.extend(all.opens.iter().map(|(at, _)| *at));
    for ix in ixs.iter().filter(|ix| recovers_shares(ix)) {
        named.extend(ix.accounts[3..5].iter().map(|meta| meta.pubkey));
    }
    let Some(held) = ledger
        .newest_accounts(&named)
        .ok()
        .filter(|held| held.len() == named.len())
    else {
        return Ok(());
    };
    let held: BTreeMap<Address, Account> = named
        .into_iter()
        .zip(held)
        .filter_map(|(at, account)| Some((at, account?)))
        .collect();
    let costs = costs(owner, vault, ixs, &|at| held.get(at));
    let balance = held.get(owner).map_or(0, |account| account.lamports);
    let missing: Vec<(u64, u64)> = costs
        .opens
        .iter()
        .map(|(at, len)| (*len, held.get(at)))
        .filter(|(len, held)| held.is_none_or(|account| (account.data.len() as u64) < *len))
        .map(|(len, held)| (len, held.map_or(0, |account| account.lamports)))
        .collect();
    // The deposits at the rate `of`, less what the accounts hold already.
    let deposits = |of: &dyn Fn(u64) -> Result<u64>| {
        missing
            .iter()
            .try_fold(costs.lamports, |sum, (len, lamports)| {
                Ok::<_, Error>(sum.saturating_add(of(*len)?.saturating_sub(*lamports)))
            })
    };
    let most = deposits(&|len| Ok(full_deposit(len)))?;
    if balance
        >= OWNER_FEE_LAMPORTS
            .saturating_add(most)
            .saturating_add(full_deposit(0))
    {
        return Ok(());
    }
    // Close to the bound, or below it: the network's own figures decide.
    let exact = deposits(&|len| ledger.deposit(len)).ok();
    let least = ledger.deposit(0).ok();
    let spent = exact.map(|deposits| OWNER_FEE_LAMPORTS.saturating_add(deposits));
    let too_little =
        |spent: u64| least.is_some_and(|least| leaves_too_little(balance, spent, least));
    let refused = balance < OWNER_FEE_LAMPORTS
        || too_little(OWNER_FEE_LAMPORTS)
        || spent.is_some_and(|spent| balance < spent || (!costs.returns && too_little(spent)));
    if !refused {
        return Ok(());
    }
    let deposits = exact.unwrap_or(most);
    let least = least.unwrap_or(full_deposit(0));
    let opened = if deposits == 0 {
        String::new()
    } else {
        format!("{} SOL for account deposits, ", sol(deposits))
    };
    Err(Error::coded(
        OWNER_BALANCE_LOW,
        format!(
            "The owner's account holds {} SOL, and this step needs {} SOL in it: {opened}{} SOL for the network fee and {} SOL that the network requires an account to keep. Add SOL to the owner's account and try again. Nothing was signed.",
            sol(balance),
            sol(OWNER_FEE_LAMPORTS
                .saturating_add(deposits)
                .saturating_add(least)),
            sol(OWNER_FEE_LAMPORTS),
            sol(least),
        ),
    ))
}
