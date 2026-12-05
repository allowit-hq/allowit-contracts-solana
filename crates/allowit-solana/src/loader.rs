//! The upgradeable BPF loader as the rail speaks it, for the check program of a Custom wallet.
//!
//! The server writes the code into a buffer account and hands the buffer to the owner. The
//! owner's one creation transaction then makes the program account, deploys the code from the
//! buffer, removes the upgrade authority, and creates the vault that pins the program. Only the
//! owner signs it. The program account is an account of the owner's key and a seed, so the
//! owner and the policy instance name the program before anything is deployed.
//!
//! The rail does not link the loader. It holds the few instructions and the two account
//! layouts here; a ledger test runs them against the loader itself.
use crate::native::{Address, SYSTEM_PROGRAM};
use crate::vault::UPGRADEABLE_LOADER;
use sha2::{Digest as _, Sha256};
use solana_address::address;
use solana_instruction::{AccountMeta, Instruction};

/// The size of a program account: its state tag and the address of its data account.
pub const PROGRAM_LEN: u64 = 36;
/// The bytes of a buffer account before its code: the state tag and the optional authority.
pub const BUFFER_HEAD: usize = 37;
/// The bytes of a program data account before its code: the state tag, the slot of its
/// deployment and the optional upgrade authority.
pub const PROGRAM_DATA_HEAD: usize = 45;
/// The most code bytes of a check program that the rail deploys: the rail reads the whole
/// program data account, head and code, to compare its hash before every payment.
pub const MAX_CODE_LEN: u64 = 390_000;
const RENT_SYSVAR: Address = address!("SysvarRent111111111111111111111111111111111");
const CLOCK_SYSVAR: Address = address!("SysvarC1ock11111111111111111111111111111111");

/// The data account of `program`: the loader's own address for it.
pub fn program_data(program: &Address) -> Address {
    Address::find_program_address(&[program.as_ref()], &UPGRADEABLE_LOADER).0
}

/// System `CreateAccountWithSeed`: the program account at the address of `owner` and `seed`,
/// owned by the loader, with `deposit` lamports. The owner pays and, as the base of the
/// address, is the only signer.
pub fn create_program_account(
    owner: &Address,
    program: &Address,
    seed: &str,
    deposit: u64,
) -> Instruction {
    let mut data = 3u32.to_le_bytes().to_vec();
    data.extend_from_slice(owner.as_ref());
    data.extend_from_slice(&(seed.len() as u64).to_le_bytes());
    data.extend_from_slice(seed.as_bytes());
    data.extend_from_slice(&deposit.to_le_bytes());
    data.extend_from_slice(&PROGRAM_LEN.to_le_bytes());
    data.extend_from_slice(UPGRADEABLE_LOADER.as_ref());
    Instruction::new_with_bytes(
        SYSTEM_PROGRAM,
        &data,
        vec![
            AccountMeta::new(*owner, true),
            AccountMeta::new(*program, false),
            AccountMeta::new_readonly(*owner, true),
        ],
    )
}

/// Loader `DeployWithMaxDataLen`: deploy the code of `buffer` as `program`, with room for
/// exactly `code_len` bytes. `owner` pays the deposit of the data account and is the buffer's
/// authority; it becomes the upgrade authority until [`make_immutable`] removes it.
pub fn deploy(owner: &Address, program: &Address, buffer: &Address, code_len: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&code_len.to_le_bytes());
    Instruction::new_with_bytes(
        UPGRADEABLE_LOADER,
        &data,
        vec![
            AccountMeta::new(*owner, true),
            AccountMeta::new(program_data(program), false),
            AccountMeta::new(*program, false),
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(RENT_SYSVAR, false),
            AccountMeta::new_readonly(CLOCK_SYSVAR, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            AccountMeta::new_readonly(*owner, true),
        ],
    )
}

/// Loader `SetAuthority` with no new authority: nobody can change the program's code again.
pub fn make_immutable(owner: &Address, program: &Address) -> Instruction {
    Instruction::new_with_bytes(
        UPGRADEABLE_LOADER,
        &4u32.to_le_bytes(),
        vec![
            AccountMeta::new(program_data(program), false),
            AccountMeta::new_readonly(*owner, true),
        ],
    )
}

/// A buffer account as the ledger holds it: who may still write it, and its code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeBuffer {
    pub authority: Option<Address>,
    pub code_len: u64,
    pub digest: [u8; 32],
}

/// The buffer that `data` of a loader-owned account holds, or `None` for any other state.
pub fn buffer(data: &[u8]) -> Option<CodeBuffer> {
    if data.len() < BUFFER_HEAD || data[..4] != [1, 0, 0, 0] || data[4] > 1 {
        return None;
    }
    let authority =
        (data[4] == 1).then(|| Address::new_from_array(data[5..37].try_into().expect("32")));
    let code = &data[BUFFER_HEAD..];
    Some(CodeBuffer {
        authority,
        code_len: code.len() as u64,
        digest: Sha256::digest(code).into(),
    })
}

/// The data account that a program account's `data` names, or `None` for any other state.
pub fn program_data_of(data: &[u8]) -> Option<Address> {
    (data.len() == PROGRAM_LEN as usize && data[..4] == [2, 0, 0, 0])
        .then(|| Address::new_from_array(data[4..36].try_into().expect("32")))
}

/// Whether the program data account of `data` has no upgrade authority, and the SHA-256 of its
/// code; `None` for any other state. The code is every byte after the head: the creation of
/// this rail deploys with room for exactly the code, so the hash is the hash of the code that
/// the owner built. A program that was deployed with more room hashes its padding too and is
/// then not the code of any installation.
pub fn program_code(data: &[u8]) -> Option<(bool, [u8; 32])> {
    if data.len() < PROGRAM_DATA_HEAD || data[..4] != [3, 0, 0, 0] || data[12] > 1 {
        return None;
    }
    Some((
        data[12] == 0,
        Sha256::digest(&data[PROGRAM_DATA_HEAD..]).into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_layouts_are_read_and_other_states_are_none() {
        let key = Address::new_from_array([8; 32]);
        let code = [7u8; 64];
        let mut held = vec![1, 0, 0, 0, 1];
        held.extend(key.to_bytes());
        held.extend(code);
        assert_eq!(
            buffer(&held),
            Some(CodeBuffer {
                authority: Some(key),
                code_len: 64,
                digest: Sha256::digest(code).into()
            })
        );
        // No authority: the option's tag is zero and its bytes stay.
        let mut free = held.clone();
        free[4] = 0;
        assert_eq!(buffer(&free).unwrap().authority, None);
        // A program account and a short account are no buffer.
        let mut program = vec![2, 0, 0, 0];
        program.extend(key.to_bytes());
        assert_eq!(buffer(&program), None);
        assert_eq!(buffer(&held[..36]), None);
        assert_eq!(program_data_of(&program), Some(key));
        assert_eq!(program_data_of(&held), None);
        // A data account: slot, authority option, code.
        let mut data = vec![3, 0, 0, 0];
        data.extend(9u64.to_le_bytes());
        data.push(0);
        data.extend([0u8; 32]);
        data.extend(code);
        assert_eq!(
            program_code(&data),
            Some((true, Sha256::digest(code).into()))
        );
        data[12] = 1;
        assert!(!program_code(&data).unwrap().0);
        assert_eq!(program_code(&held), None);
    }

    #[test]
    fn the_creation_instructions_name_the_owner_as_their_only_signer() {
        let owner = Address::new_from_array([1; 32]);
        let program = Address::new_from_array([2; 32]);
        let buffer_at = Address::new_from_array([3; 32]);
        let ixs = [
            create_program_account(&owner, &program, &"s".repeat(32), 1_141_440),
            deploy(&owner, &program, &buffer_at, 95_608),
            make_immutable(&owner, &program),
        ];
        for ix in &ixs {
            for meta in &ix.accounts {
                assert_eq!(meta.is_signer, meta.pubkey == owner);
            }
        }
        assert_eq!(ixs[1].accounts[1].pubkey, program_data(&program));
        assert_eq!(ixs[2].accounts.len(), 2, "no new authority");
        assert_eq!(&ixs[1].data[..4], &[2, 0, 0, 0]);
        assert_eq!(&ixs[1].data[4..], &95_608u64.to_le_bytes());
    }
}
