//! The upgradeable BPF loader as the rail speaks it, for the check program of a Custom wallet.
//!
//! The server writes the code into a buffer account and hands the buffer to the owner
//! ([`upload`]). The owner's one creation transaction then makes the program account, deploys
//! the code from the buffer, removes the upgrade authority, returns the buffer's deposit to the
//! server, and creates the vault that pins the program. Only the owner signs it. The program
//! account is an account of the owner's key and a seed, so the owner and the policy instance
//! name the program before anything is deployed.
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

/// The most code bytes of one loader `Write`: with one signature, the three accounts and the
/// instruction's head, the transaction is then exactly the 1,232 bytes of a packet.
pub const WRITE_LEN: usize = 1_012;

/// System `CreateAccountWithSeed`: the buffer account at the address of `server` and `seed`,
/// owned by the loader, with room for `code_len` bytes of code and `deposit` lamports. The
/// server pays and, as the base of the address, is the only signer.
pub fn create_buffer_account(
    server: &Address,
    buffer: &Address,
    seed: &str,
    deposit: u64,
    code_len: u64,
) -> Instruction {
    let mut data = 3u32.to_le_bytes().to_vec();
    data.extend_from_slice(server.as_ref());
    data.extend_from_slice(&(seed.len() as u64).to_le_bytes());
    data.extend_from_slice(seed.as_bytes());
    data.extend_from_slice(&deposit.to_le_bytes());
    data.extend_from_slice(&(BUFFER_HEAD as u64 + code_len).to_le_bytes());
    data.extend_from_slice(UPGRADEABLE_LOADER.as_ref());
    Instruction::new_with_bytes(
        SYSTEM_PROGRAM,
        &data,
        vec![
            AccountMeta::new(*server, true),
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(*server, true),
        ],
    )
}

/// Loader `InitializeBuffer`: `buffer` becomes a code buffer that only `authority` writes.
pub fn initialize_buffer(buffer: &Address, authority: &Address) -> Instruction {
    Instruction::new_with_bytes(
        UPGRADEABLE_LOADER,
        &0u32.to_le_bytes(),
        vec![
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(*authority, false),
        ],
    )
}

/// Loader `Write`: `bytes` of code at `offset` of the code of `buffer`, signed by its
/// authority.
pub fn write(buffer: &Address, authority: &Address, offset: u32, bytes: &[u8]) -> Instruction {
    let mut data = 1u32.to_le_bytes().to_vec();
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    data.extend_from_slice(bytes);
    Instruction::new_with_bytes(
        UPGRADEABLE_LOADER,
        &data,
        vec![
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(*authority, true),
        ],
    )
}

/// Loader `SetAuthority` of a buffer: `authority` hands `buffer` to `next`, which alone can
/// write or deploy it from then on.
pub fn hand_over(buffer: &Address, authority: &Address, next: &Address) -> Instruction {
    Instruction::new_with_bytes(
        UPGRADEABLE_LOADER,
        &4u32.to_le_bytes(),
        vec![
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(*authority, true),
            AccountMeta::new_readonly(*next, false),
        ],
    )
}

/// System `Transfer` of `lamports` from `from`, which signs, to `to`.
pub fn transfer(from: &Address, to: &Address, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction::new_with_bytes(
        SYSTEM_PROGRAM,
        &data,
        vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
    )
}

/// System `AllocateWithSeed`: the account at the address of `server` and `seed`, which holds
/// lamports and nothing else, gets room for `code_len` bytes of code and the loader as its
/// owner. The server, as the base of the address, is the only signer.
pub fn allocate_buffer_account(
    server: &Address,
    buffer: &Address,
    seed: &str,
    code_len: u64,
) -> Instruction {
    let mut data = 9u32.to_le_bytes().to_vec();
    data.extend_from_slice(server.as_ref());
    data.extend_from_slice(&(seed.len() as u64).to_le_bytes());
    data.extend_from_slice(seed.as_bytes());
    data.extend_from_slice(&(BUFFER_HEAD as u64 + code_len).to_le_bytes());
    data.extend_from_slice(UPGRADEABLE_LOADER.as_ref());
    Instruction::new_with_bytes(
        SYSTEM_PROGRAM,
        &data,
        vec![
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(*server, true),
        ],
    )
}

/// What the ledger holds at the address of a buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferAt<'a> {
    /// No account.
    Nothing,
    /// An account of the System program with these lamports and no data: anyone can send
    /// lamports to the address before the server creates the buffer, since the address is
    /// derived.
    Lamports(u64),
    /// An account of the loader with this data.
    Loader(&'a [u8]),
}

/// Loader `Close` of a buffer: `authority` closes `buffer` and its lamports go to `recipient`.
/// The server takes the deposit of a buffer back with it while the buffer is still its own.
pub fn close_buffer(buffer: &Address, recipient: &Address, authority: &Address) -> Instruction {
    Instruction::new_with_bytes(
        UPGRADEABLE_LOADER,
        &5u32.to_le_bytes(),
        vec![
            AccountMeta::new(*buffer, false),
            AccountMeta::new(*recipient, false),
            AccountMeta::new_readonly(*authority, true),
        ],
    )
}

/// One transaction of the server's upload: what it does to the buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// Create the account with the deposit and make it a buffer of the server.
    Create,
    /// Take over an account that only holds lamports: add `missing` lamports of the deposit,
    /// allocate it and make it a buffer of the server.
    TakeOver { missing: u64 },
    /// Write `bytes` of the code at `offset`.
    Write { offset: u32, bytes: Vec<u8> },
    /// Hand the buffer to the owner.
    HandOver,
}

impl Piece {
    /// The instructions of this transaction for the buffer of `code_len` bytes of code.
    pub fn instructions(
        &self,
        server: &Address,
        owner: &Address,
        buffer_at: &Address,
        seed: &str,
        deposit: u64,
        code_len: u64,
    ) -> Vec<Instruction> {
        match self {
            Piece::Create => vec![
                create_buffer_account(server, buffer_at, seed, deposit, code_len),
                initialize_buffer(buffer_at, server),
            ],
            Piece::TakeOver { missing } => {
                let mut ixs = Vec::new();
                if *missing != 0 {
                    ixs.push(transfer(server, buffer_at, *missing));
                }
                ixs.push(allocate_buffer_account(server, buffer_at, seed, code_len));
                ixs.push(initialize_buffer(buffer_at, server));
                ixs
            }
            Piece::Write { offset, bytes } => vec![write(buffer_at, server, *offset, bytes)],
            Piece::HandOver => vec![hand_over(buffer_at, server, owner)],
        }
    }
}

/// What the server sends next so that `buffer_at` holds `code` and belongs to `owner`: the
/// instructions of each transaction. The server is the fee payer and the only signer of each.
/// The transactions of one answer can land in any order. The caller sends them, waits until
/// they are final or lapsed, and asks again with what the ledger then holds, until the answer
/// is empty. So a run that stopped goes on where the ledger stands.
///
/// - No account: one transaction creates it with `deposit` lamports and makes it a buffer of
///   the server. An account that only holds lamports is taken over: the server adds what is
///   missing of the deposit, allocates the account and gives it to the loader.
/// - A buffer of the server: one transaction for each piece of [`WRITE_LEN`] bytes that
///   differs from the code.
/// - A buffer of the server with the whole code: one transaction hands it to the owner. It is
///   never in an answer with a write, because the server cannot write after it.
/// - A buffer that the owner holds with this code: nothing.
///
/// It refuses an account that is no buffer of this code's length, and a buffer of another
/// authority than the server or the owner: the server cannot make either the buffer of this
/// code. It also refuses a buffer that the owner holds with other code.
pub fn upload(
    server: &Address,
    owner: &Address,
    buffer_at: &Address,
    seed: &str,
    deposit: u64,
    code: &[u8],
    held: BufferAt,
) -> Result<Vec<Vec<Instruction>>, &'static str> {
    Ok(pieces(server, owner, deposit, code, held)?
        .iter()
        .map(|piece| piece.instructions(server, owner, buffer_at, seed, deposit, code.len() as u64))
        .collect())
}

/// The transactions of [`upload`], each as what it does.
pub fn pieces(
    server: &Address,
    owner: &Address,
    deposit: u64,
    code: &[u8],
    held: BufferAt,
) -> Result<Vec<Piece>, &'static str> {
    if code.is_empty() || code.len() as u64 > MAX_CODE_LEN {
        return Err("the code is empty or longer than the rail deploys");
    }
    let data = match held {
        BufferAt::Nothing => return Ok(vec![Piece::Create]),
        BufferAt::Lamports(lamports) => {
            return Ok(vec![Piece::TakeOver {
                missing: deposit.saturating_sub(lamports),
            }]);
        }
        BufferAt::Loader(data) => data,
    };
    let state = buffer(data).ok_or("the account at the buffer's address is no buffer")?;
    if state.code_len != code.len() as u64 {
        return Err("the buffer has room for another length of code");
    }
    let written = &data[BUFFER_HEAD..];
    if state.authority == Some(*owner) {
        return if written == code {
            Ok(Vec::new())
        } else {
            Err("the owner holds the buffer with other code")
        };
    }
    if state.authority != Some(*server) {
        return Err("the buffer belongs to neither the server nor the owner");
    }
    let mut steps = Vec::new();
    for (index, piece) in code.chunks(WRITE_LEN).enumerate() {
        let offset = index * WRITE_LEN;
        if written[offset..offset + piece.len()] != *piece {
            steps.push(Piece::Write {
                offset: offset as u32,
                bytes: piece.to_vec(),
            });
        }
    }
    if steps.is_empty() {
        steps.push(Piece::HandOver);
    }
    Ok(steps)
}

/// An account of the loader as the ledger holds it: its lamports and its data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    pub lamports: u64,
    pub data: Vec<u8>,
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

    /// The order of the server's upload against each state of the buffer's address, and what
    /// the server cannot make the buffer of the code.
    #[test]
    fn the_upload_follows_what_the_ledger_holds_and_refuses_what_it_cannot_write() {
        let key = |n| Address::new_from_array([n; 32]);
        let (server, owner, at) = (key(1), key(2), key(3));
        let code: Vec<u8> = (0..2 * WRITE_LEN + 5).map(|i| i as u8).collect();
        let held = |authority: Option<Address>, code: &[u8]| {
            let mut data = vec![1, 0, 0, 0, u8::from(authority.is_some())];
            data.extend(authority.unwrap_or_default().to_bytes());
            data.extend_from_slice(code);
            data
        };
        let plan =
            |at_address: BufferAt| upload(&server, &owner, &at, "seed", 900, &code, at_address);
        // No account: one transaction creates the buffer and makes it the server's.
        let create = plan(BufferAt::Nothing).unwrap();
        assert_eq!(create.len(), 1);
        assert_eq!(create[0].len(), 2);
        assert_eq!(&create[0][0].data[..4], &[3, 0, 0, 0]);
        // Lamports at the address: the server adds what is missing of the deposit, or nothing.
        let poor = plan(BufferAt::Lamports(400)).unwrap();
        assert_eq!(poor[0].len(), 3);
        assert_eq!(poor[0][0], transfer(&server, &at, 500));
        assert_eq!(&poor[0][1].data[..4], &[9, 0, 0, 0]);
        assert_eq!(plan(BufferAt::Lamports(900)).unwrap()[0].len(), 2);
        assert_eq!(plan(BufferAt::Lamports(5_000)).unwrap()[0].len(), 2);
        // An empty buffer of the server: one write a piece, the last one short, no hand-over.
        let empty = held(Some(server), &vec![0; code.len()]);
        let writes = plan(BufferAt::Loader(&empty)).unwrap();
        assert_eq!(writes.len(), 3);
        assert_eq!(
            writes[2][0],
            write(&at, &server, 2 * WRITE_LEN as u32, &code[2 * WRITE_LEN..])
        );
        // One piece differs: only that piece is written.
        let mut partly = held(Some(server), &code);
        partly[BUFFER_HEAD + WRITE_LEN] ^= 1;
        assert_eq!(
            plan(BufferAt::Loader(&partly)).unwrap(),
            vec![vec![write(
                &at,
                &server,
                WRITE_LEN as u32,
                &code[WRITE_LEN..2 * WRITE_LEN]
            )]]
        );
        // The whole code: the hand-over alone. Then nothing.
        assert_eq!(
            plan(BufferAt::Loader(&held(Some(server), &code))).unwrap(),
            vec![vec![hand_over(&at, &server, &owner)]]
        );
        assert!(
            plan(BufferAt::Loader(&held(Some(owner), &code)))
                .unwrap()
                .is_empty()
        );
        // What the server cannot make the buffer of this code.
        let refused = |data: &[u8], what: &str| {
            let error = plan(BufferAt::Loader(data)).unwrap_err();
            assert!(error.contains(what), "{error}");
        };
        refused(&partly[..BUFFER_HEAD - 1], "no buffer");
        refused(&held(Some(server), &code[1..]), "another length");
        refused(&held(Some(owner), &empty[BUFFER_HEAD..]), "other code");
        refused(
            &held(Some(key(9)), &code),
            "neither the server nor the owner",
        );
        refused(&held(None, &code), "neither the server nor the owner");
        assert!(upload(&server, &owner, &at, "seed", 900, &[], BufferAt::Nothing).is_err());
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
