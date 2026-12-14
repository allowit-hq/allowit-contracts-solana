//! Runs ledger tests with the deployed assertion program when provided, or a local stand-in.

use allowit_solana::native::{LIGHTHOUSE_PROGRAM, TOKEN_PROGRAM};
use litesvm::LiteSVM;
use solana_instruction_error::InstructionError;
use solana_program_runtime::declare_process_instruction;
use solana_program_runtime::solana_sbpf::program::BuiltinFunctionDefinition;

pub fn install(svm: &mut LiteSVM) {
    if let Some(path) = std::env::var_os("ALLOWIT_TEST_LIGHTHOUSE_SO") {
        svm.add_program_from_file(LIGHTHOUSE_PROGRAM, path).unwrap();
    } else {
        svm.add_builtin(LIGHTHOUSE_PROGRAM, Assertion::register);
    }
}

declare_process_instruction!(Assertion, 2_000, |invoke_context| {
    let instruction = invoke_context
        .transaction_context
        .get_current_instruction_context()?;
    let valid = match instruction.get_instruction_data() {
        [9, 0, 1, owner @ .., 0] if owner.len() == 32 => {
            let account = instruction.try_borrow_instruction_account(0)?;
            account.get_owner() == &TOKEN_PROGRAM && account.get_data().get(32..64) == Some(owner)
        }
        [9, 0, 2, amount @ .., 0] if amount.len() == 8 => {
            let account = instruction.try_borrow_instruction_account(0)?;
            account.get_owner() == &TOKEN_PROGRAM && account.get_data().get(64..72) == Some(amount)
        }
        [9, 0, 3, 1, delegate @ .., 0] if delegate.len() == 32 => {
            let account = instruction.try_borrow_instruction_account(0)?;
            account.get_owner() == &TOKEN_PROGRAM
                && account.get_data().get(72..76) == Some(&[1, 0, 0, 0])
                && account.get_data().get(76..108) == Some(delegate)
        }
        [9, 0, 6, allowance @ .., 0] if allowance.len() == 8 => {
            let account = instruction.try_borrow_instruction_account(0)?;
            account.get_owner() == &TOKEN_PROGRAM
                && account.get_data().get(121..129) == Some(allowance)
        }
        [15, 0, 4, time @ .., 3] if time.len() == 8 => {
            let expires_at = i64::from_le_bytes(time.try_into().unwrap());
            invoke_context
                .environment_config
                .sysvar_cache()
                .get_clock()?
                .unix_timestamp
                < expires_at
        }
        _ => return Err(InstructionError::InvalidInstructionData),
    };
    valid
        .then_some(())
        .ok_or(InstructionError::InvalidAccountData)
});
