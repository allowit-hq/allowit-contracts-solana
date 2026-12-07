//! A Custom wallet's check program built from an authored policy source.
//!
//! The policy in [`policy`] is written as an owner writes it: against the crate `allowit`, with
//! the canonical rules, a param read by key and a typed read through `ok`. Here `allowit` is
//! the rail's on-chain binding (`crates/policy`), which stops natively on a failed read, so the
//! source links for SBF. The typed fixtures of `custom-policy` call Core's host binding and
//! cannot use these reads.
//!
//! The program runs Core's whole evaluation (`evaluate`): the request's args, the policy and
//! the next state from the counters that the vault passes. The next state is not stored: a
//! policy's own `set_state` has no effect on the ledger. Core's bound on the call counter
//! applies one call earlier than the vault's own.
//!
//! The owner's values are not in the program: the code is built from the source alone. They are
//! in the wallet's check state, the account of this program at the address that the vault
//! derives from its state account and passes on every payment. Only this program writes that
//! account, and only by the instruction of the wallet's owner ([`set_values`]). A program is
//! not called in the slot of its deployment, so the owner writes the values in a transaction
//! after the wallet's creation. Until then the wallet pays nothing: a check without the values
//! of this wallet is refused.
use allowit::{
    Address, AllowitArgs, AllowitContext, AllowitEnv, AllowitMap, AllowitOperation, AllowitParams,
    AllowitRequest, AllowitStandardState, AllowitTier,
};
use borsh::BorshDeserialize;
use solana_account_info::AccountInfo;
use solana_cpi::invoke_signed;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

const ABI: u8 = 3;
/// The first byte of the owner's instruction that writes the values. A check starts with the
/// vault's ABI byte, which is another one.
const SET_VALUES: u8 = 0;
/// The first byte of a check state that this program wrote.
const VALUES_LAYOUT: u8 = 1;
/// A check state: its layout byte and the vault state's address, then the stored values.
const VALUES_HEAD: usize = 33;
const CUSTOM: u8 = 3;
const SYSTEM_PROGRAM: Pubkey = Pubkey::new_from_array([0; 32]);
const VAULT_SEED: &[u8] = b"allowit-vault-v3";
const TEST_VAULT: Pubkey = Pubkey::new_from_array([10; 32]);
const DEVNET_VAULT: Pubkey = Pubkey::from_str_const("4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc");
const POLICY_DENIED: u32 = 3001;

/// The authored policy source, unchanged from what the owner reviews.
mod policy {
    use allowit::prelude::*;

    /// Let my agent pay within a daily budget, and never more than my cap in one payment.
    pub fn execute(ctx: &AllowitContext) -> allowit::Result {
        // "within a daily budget"
        allowit::daily_spending_limit(ctx, &ctx.params[allowit::DAILY_SPENDING_LIMIT])?;
        allowit::daily_volume_limit(ctx, &ctx.params[allowit::DAILY_VOLUME_LIMIT])?;
        // "never more than my cap in one payment"
        let cap: i128 = ctx.params["payment_cap"].ok();
        if ctx.request.amount > cap {
            return Err(AllowitError::PaymentLimitExceeded);
        }
        Ok(())
    }
}

#[derive(BorshDeserialize)]
struct CheckInput {
    abi: u8,
    amount: u64,
    recipient: [u8; 32],
    mint: [u8; 32],
    now: i64,
    day: u64,
    calls: u64,
    spent: i128,
    day_spent: i128,
    day_total: i128,
}

solana_program_entrypoint::entrypoint!(process_instruction);

fn process_instruction(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    match data.split_first() {
        Some((&SET_VALUES, values)) => set_values(program, accounts, values),
        _ => check(program, accounts, data),
    }
}

/// The ABI 3 header of the state account `vault`: the state of a Custom vault of a known vault
/// program, at the address of its owner and instance, that pins this program as its check.
fn vault_header(program: &Pubkey, vault: &AccountInfo) -> Result<[u8; 240], ProgramError> {
    if ![TEST_VAULT, DEVNET_VAULT].contains(vault.owner) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    let state = vault.try_borrow_data()?;
    // Owner at 8..40, mint at 104..136, instance at 136..168, check program at 208..240.
    let header: [u8; 240] = state
        .get(..240)
        .and_then(|header| header.try_into().ok())
        .ok_or(ProgramError::InvalidAccountData)?;
    let expected = Pubkey::create_program_address(
        &[VAULT_SEED, &header[8..40], &header[136..168], &[header[1]]],
        vault.owner,
    )
    .map_err(|_| ProgramError::InvalidSeeds)?;
    if header[0] != ABI
        || header[2] != CUSTOM
        || expected != *vault.key
        || &header[208..240] != program.as_ref()
    {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(header)
}

/// The owner writes the values of the wallet `vault` to its check state.
///
/// Accounts: the vault's state, the owner (signer), the check state (writable) and the System
/// program. The data after the first byte is the stored form of the values
/// (`allowit::values`); other bytes are refused and nothing is written. The owner funds the
/// check state for its size in the same transaction, before this instruction: the ledger
/// refuses a transaction that leaves the account below its rent-exempt balance. A later write
/// replaces the values; the account keeps the lamports of a larger earlier write.
fn set_values(program: &Pubkey, accounts: &[AccountInfo], values: &[u8]) -> ProgramResult {
    let [vault, owner, check_state, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let header = vault_header(program, vault)?;
    if !owner.is_signer || owner.key.as_ref() != &header[8..40] {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let (expected, bump) = Pubkey::find_program_address(&[vault.key.as_ref()], program);
    if *check_state.key != expected || !check_state.is_writable {
        return Err(ProgramError::InvalidSeeds);
    }
    if allowit::values::decode(values).is_none() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let len = VALUES_HEAD + values.len();
    if check_state.owner == program {
        if check_state.data_len() != len {
            check_state.resize(len)?;
        }
    } else if *check_state.owner == SYSTEM_PROGRAM
        && check_state.data_is_empty()
        && *system.key == SYSTEM_PROGRAM
    {
        // The System program's Allocate (8) and Assign (1), signed by the check state's address.
        let mut allocate = 8u32.to_le_bytes().to_vec();
        allocate.extend_from_slice(&(len as u64).to_le_bytes());
        let mut assign = 1u32.to_le_bytes().to_vec();
        assign.extend_from_slice(program.as_ref());
        for data in [allocate, assign] {
            invoke_signed(
                &Instruction {
                    program_id: SYSTEM_PROGRAM,
                    accounts: vec![AccountMeta::new(*check_state.key, true)],
                    data,
                },
                &[check_state.clone(), system.clone()],
                &[&[vault.key.as_ref(), &[bump]]],
            )?;
        }
    } else {
        return Err(ProgramError::InvalidAccountOwner);
    }
    let mut stored = check_state.try_borrow_mut_data()?;
    stored[0] = VALUES_LAYOUT;
    stored[1..VALUES_HEAD].copy_from_slice(vault.key.as_ref());
    stored[VALUES_HEAD..].copy_from_slice(values);
    Ok(())
}

/// The owner's values of the wallet `vault`, from its check state: an account that this program
/// owns and wrote for this vault. Any other account is refused.
fn owner_values(
    program: &Pubkey,
    vault: &AccountInfo,
    check_state: &AccountInfo,
) -> Result<AllowitMap, ProgramError> {
    if check_state.owner != program {
        return Err(ProgramError::UninitializedAccount);
    }
    let stored = check_state.try_borrow_data()?;
    if stored.len() < VALUES_HEAD
        || stored[0] != VALUES_LAYOUT
        || &stored[1..VALUES_HEAD] != vault.key.as_ref()
    {
        return Err(ProgramError::InvalidAccountData);
    }
    allowit::values::decode(&stored[VALUES_HEAD..]).ok_or(ProgramError::InvalidAccountData)
}

/// The vault's call on a payment: run the policy on the request with the owner's values.
fn check(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [vault, check_state] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !vault.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if vault.is_writable {
        return Err(ProgramError::InvalidAccountOwner);
    }
    let header = vault_header(program, vault)?;
    let params = owner_values(program, vault, check_state)?;
    let input =
        CheckInput::try_from_slice(data).map_err(|_| ProgramError::InvalidInstructionData)?;
    let now = u64::try_from(input.now).map_err(|_| ProgramError::InvalidInstructionData)?;
    if input.abi != ABI || input.mint != header[104..136] || input.day != now / 86_400 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut policy_state = AllowitMap::new();
    AllowitStandardState {
        calls: input.calls,
        spent: input.spent,
        day: input.day,
        day_spent: input.day_spent,
        day_total: input.day_total,
        unpriced: false,
        day_unpriced: false,
    }
    .write(&mut policy_state)
    .map_err(|_| ProgramError::InvalidAccountData)?;

    let mint = address(Pubkey::new_from_array(input.mint));
    let amount = i128::from(input.amount);
    let ctx = AllowitContext {
        env: AllowitEnv::new(),
        params: AllowitParams::from(params),
        state: policy_state,
        request: AllowitRequest {
            operation: AllowitOperation::transfer,
            asset: mint.clone(),
            recipient: address(Pubkey::new_from_array(input.recipient)),
            amount,
            token_in: mint,
            amount_in: amount,
            token_out: None,
            min_out: 0,
            now,
            // ABI 3 already enforces the transaction's deadline before making this call.
            expires_at: now + 1,
            spent_units: amount,
            gas_units: 0,
            unpriced: false,
            args: AllowitArgs::from(AllowitMap::new()),
        },
    };
    // The evaluation of a Custom wallet: the request's args and the policy run. A denial that
    // the policy returns is the wallet's refusal; a failed read or an overflow stops the program.
    allowit::evaluate(&ctx, policy::execute, AllowitTier::Custom)
        .map(|_| ())
        .map_err(|_| ProgramError::Custom(POLICY_DENIED))
}

fn address(key: Pubkey) -> Address {
    Address::new(key.to_string())
}
