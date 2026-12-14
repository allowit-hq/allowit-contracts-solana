//! Conditional share recovery for closes of the deployed vault. It requires a share account
//! for RecoverShares, so a close uses this instruction to skip an absent account atomically.
use solana_account_info::AccountInfo;
use solana_cpi::invoke;
use solana_instruction::{AccountMeta, Instruction};
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

const ASSOCIATED_TOKEN: Pubkey =
    Pubkey::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
const TOKEN: Pubkey = Pubkey::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
const VAULT: Pubkey = super::VAULT_PROGRAMS[1];

pub(super) fn recover(accounts: &[AccountInfo]) -> ProgramResult {
    let [state, owner, mint, shares, destination, token, associated, system, vault] = accounts
    else {
        return Err(ProgramError::InvalidInstructionData);
    };
    if !owner.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *token.key != TOKEN
        || *associated.key != ASSOCIATED_TOKEN
        || *system.key != super::SYSTEM_PROGRAM
        || *vault.key != VAULT
        || *state.owner != VAULT
    {
        return Err(ProgramError::IncorrectProgramId);
    }
    let ata = |holder: &Pubkey| {
        Pubkey::find_program_address(
            &[holder.as_ref(), TOKEN.as_ref(), mint.key.as_ref()],
            &ASSOCIATED_TOKEN,
        )
        .0
    };
    if ata(state.key) != *shares.key || ata(owner.key) != *destination.key {
        return Err(ProgramError::InvalidSeeds);
    }
    {
        let data = state.try_borrow_data()?;
        let asset = data
            .get(super::ASSET_MINT)
            .ok_or(ProgramError::InvalidAccountData)?;
        if data[0] != super::ABI || data[8..40] != owner.key.to_bytes() {
            return Err(ProgramError::InvalidAccountData);
        }
        // The vault's Close returns the asset balance and closes its token account.
        if asset == mint.key.as_ref() {
            return Ok(());
        }
    }
    if shares.data_is_empty() && *shares.owner == super::SYSTEM_PROGRAM {
        return Ok(());
    }
    let holding = shares.try_borrow_data()?;
    if *shares.owner != TOKEN || holding.len() != 165 {
        return Err(ProgramError::InvalidAccountData);
    }
    let moves_shares = holding[64..72] != [0; 8];
    drop(holding);

    let read = |account: &AccountInfo| AccountMeta::new_readonly(*account.key, false);
    let write = |account: &AccountInfo| AccountMeta::new(*account.key, false);
    let signer = AccountMeta::new(*owner.key, true);
    if moves_shares {
        invoke(
            &Instruction {
                program_id: ASSOCIATED_TOKEN,
                accounts: vec![
                    signer.clone(),
                    write(destination),
                    read(owner),
                    read(mint),
                    read(system),
                    read(token),
                ],
                data: vec![1],
            },
            accounts,
        )?;
    }
    // The vault verifies the owner and the share account, moves the whole balance, and
    // returns the share account's rent, including when its balance was already zero.
    invoke(
        &Instruction {
            program_id: VAULT,
            accounts: vec![
                write(state),
                signer,
                read(mint),
                write(shares),
                write(destination),
                read(token),
            ],
            data: [8, 255, 255, 255, 255, 255, 255, 255, 255].to_vec(),
        },
        accounts,
    )
}
