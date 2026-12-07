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
//! Custom wallet has no check state yet, so a policy's own `set_state` has no effect on the
//! ledger. Core's bound on the call counter applies one call earlier than the vault's own.
//!
//! The owner's values are fixed in the program, as in the typed fixtures: binding them to the
//! deployed code or to authenticated check state is still open for T14.
use allowit::{
    Address, AllowitArgs, AllowitContext, AllowitEnv, AllowitMap, AllowitOperation, AllowitParams,
    AllowitRequest, AllowitStandardState, AllowitTier, AllowitValue,
};
use borsh::BorshDeserialize;
use solana_account_info::AccountInfo;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

const ABI: u8 = 3;
const USDC: i128 = 1_000_000;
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
    let [vault] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !vault.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if vault.is_writable || ![TEST_VAULT, DEVNET_VAULT].contains(vault.owner) {
        return Err(ProgramError::InvalidAccountOwner);
    }
    let state = vault.try_borrow_data()?;
    // ABI 3 header: owner, mint, instance and pinned check program.
    let header = state.get(..240).ok_or(ProgramError::InvalidAccountData)?;
    let expected = Pubkey::create_program_address(
        &[VAULT_SEED, &header[8..40], &header[136..168], &[header[1]]],
        vault.owner,
    )
    .map_err(|_| ProgramError::InvalidSeeds)?;
    if header[0] != ABI
        || header[2] != 3
        || expected != *vault.key
        || &header[208..240] != program.as_ref()
    {
        return Err(ProgramError::InvalidAccountData);
    }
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
        params: AllowitParams::from(owner_params()),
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

fn owner_params() -> AllowitMap {
    let mut params = AllowitMap::new();
    params.insert("daily_spending_limit".into(), AllowitValue::Int(5 * USDC));
    params.insert("daily_volume_limit".into(), AllowitValue::Int(6 * USDC));
    params.insert("payment_cap".into(), AllowitValue::Int(3 * USDC));
    params
}
