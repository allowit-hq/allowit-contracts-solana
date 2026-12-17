//! The check program of a custom-policy wallet (the Custom kind).
//!
//! It builds in two forms from this one source:
//!
//! - **The shared rules program** (feature `rules`): one program for every custom-policy wallet
//!   of a network, which Allowit deploys once. The wallet's check state holds, before the
//!   owner's values, the rules plan of the policy (`allowit::plan`): the on-chain part of the
//!   owner's source as an ordered list of canonical rules, each on the owner's param of its key.
//!   A check runs that plan with Core's rules. The plan's stored form opens the values blob:
//!   `plan length: u16`, the plan, then the stored values. A write takes a plan of at most
//!   768 bytes whose keys the values hold, and within one life of the wallet only the plan that
//!   its check state holds: a plan is the wallet's code, and only the values change. The owner
//!   closes the check state only while the wallet is paused, so a payment that was signed
//!   under one plan never runs under another: a resume moves the vault's version.
//! - **A wallet's own check program** (no feature): the on-chain part of a source that no plan
//!   expresses, compiled from `policy/policy.rs`. The rest of this text describes both forms.
//!
//! The policy in `policy/policy.rs` is written as an owner writes it: against the crate
//! `allowit`, with the canonical rules, a param read by key and a typed read through `ok`. Here
//! `allowit` is the rail's on-chain binding (`crates/policy`), which stops natively on a failed
//! read, so the source links for SBF. The build of a wallet (`custom_wallet_build` of the rail)
//! puts the on-chain part of the owner's source in that file and compiles this crate; the file
//! in the repository is a sample, which the tests build.
//!
//! The program runs Core's whole evaluation (`evaluate`): the request's args, the policy and
//! the next state from the counters that the vault passes. Core's bound on the call counter
//! applies one call earlier than the vault's own.
//!
//! The policy's own state is kept in the wallet's check state, after the owner's values: the
//! state keys that Core gives the chain for this source (`policy/state.rs`), each with its
//! value and, for a daily key, the end of its window. A payment that the policy allows writes
//! what the policy wrote; a payment that the ledger refuses later leaves nothing, since the
//! ledger discards the whole transaction. The check state has room for every key from the
//! owner's first write on: a payment cannot pay for more room.
//!
//! The owner's values are not in the program: the code is built from the source alone. They are
//! in the wallet's check state, the account of this program at the address that the vault
//! derives from its state account and passes on every payment. Only this program writes that
//! account, and only by the wallet owner's [`set_values`] or [`commit_values`]. A program is
//! not called in the slot of its deployment, so the owner writes the values in a transaction
//! after the wallet's creation. Until then the wallet pays nothing: a check without the values
//! of this wallet is refused.
//!
//! Values that do not fit one transaction are written in parts. The owner stages the parts in
//! the wallet's staging account ([`stage_values`]), an account of this program that no check
//! reads, and then commits them ([`commit_values`]): the commit writes the staged values to the
//! check state as [`set_values`] writes its data, in one instruction, and closes the staging
//! account. The values that a check reads change only by a whole write. Every part and the
//! commit name one id of 32 bytes, which the owner's client derives from the whole values: a
//! commit takes only a staging of its own id, so a part that the owner signed for other values
//! never reaches the check state through it.
//!
//! A write of the values, [`set_values`] or [`commit_values`], names the vault's version, and
//! takes effect only at that version, once: the check state keeps the version of its last
//! write. The first write of a wallet's life is at the version that the vault has then. Every
//! later one is the owner's update, which moves the vault to its next version in the same
//! transaction before the write. A write that the owner signed earlier and that lands late,
//! such as a second attempt of the creation's write after an update, names a version that is
//! gone, and changes nothing: the values that a payment runs with change only with the
//! vault's version, which every payment names.
use allowit::{
    Address, AllowitArgs, AllowitContext, AllowitEnv, AllowitMap, AllowitOperation, AllowitParams,
    AllowitRequest, AllowitStandardState, AllowitTier,
};
use borsh::BorshDeserialize;
use solana_account_info::AccountInfo;
use solana_cpi::invoke_signed;
use solana_instruction::{AccountMeta, Instruction};
use solana_instructions_sysvar::{load_current_index_checked, load_instruction_at_checked};
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

const ABI: u8 = 3;
/// The first byte of the owner's instruction that writes the values. A check starts with the
/// vault's ABI byte, which is another one.
const SET_VALUES: u8 = 0;
/// The first byte of the owner's instruction that stages a part of the values.
const STAGE_VALUES: u8 = 1;
/// The first byte of the owner's instruction that commits the staged values.
const COMMIT_VALUES: u8 = 2;
/// The first byte of the owner's instruction that closes the check state and the staging
/// account. Not 3: a check starts with the vault's ABI byte, 3.
const CLOSE_VALUES: u8 = 4;
/// The vault's UpdatePolicy instruction tag in ABI 3.
const UPDATE_POLICY: u8 = 5;
/// The seed of the wallet's staging account, after the vault state's address.
const STAGING_SEED: &[u8] = b"staging";
/// The bytes that every part of one staging and its commit name first: the slot of the
/// vault's creation (`u64`), then the id of the staging, of 32 bytes.
const STAGING_ID: usize = 8 + 32;
/// A staging account: the slot of the vault's creation and the id of the staging; the length
/// of the whole values and the bytes written so far, each as `u16`; then the values.
const STAGING_HEAD: usize = STAGING_ID + 4;
/// The first byte of a check state that this program wrote.
const VALUES_LAYOUT: u8 = 4;
/// A check state: its layout byte, the vault state's address, the slot in which that vault was
/// created (`u64`), the vault's version at the last write of the values (`u32`) and the length
/// of the stored values as `u16`; then the stored values; then the kept state, its length as
/// `u16` first, in the room of [`kept_room`].
///
/// The slot ties the check state to one life of the wallet. A vault that its owner closed and
/// created again is at the same address, with another creation slot: the check state of the
/// closed one is not its own. A check refuses it, and the owner's next write starts it again
/// without the closed wallet's kept state.
///
/// Every instruction of the owner names that slot first, and is refused for a vault of
/// another creation: a transaction that the owner signed for a wallet and that did not land
/// before the owner closed it writes nothing to the wallet that was created again.
const VALUES_HEAD: usize = 47;
/// The bytes of a check state that hold the vault's version at the last write of the values.
const WRITTEN_AT: core::ops::Range<usize> = 41..45;
/// The bytes of a vault's state that hold the slot of its creation.
const CREATED_SLOT: core::ops::Range<usize> = 168..176;
/// The bytes of a vault's state that hold its version (`u32`).
const VERSION: core::ops::Range<usize> = 4..8;
/// The bytes of a vault's state that hold its asset mint.
const ASSET_MINT: core::ops::Range<usize> = 104..136;
/// The byte of a vault's state that is 1 while the owner has paused the vault.
const PAUSED: usize = 3;
/// The seconds of the window of a daily state key.
const DAY: u64 = 86_400;
const CUSTOM: u8 = 3;
const SYSTEM_PROGRAM: Pubkey = Pubkey::new_from_array([0; 32]);
const VAULT_SEED: &[u8] = b"allowit-vault-v3";
/// The id of the vault program in the program tests.
const TEST_VAULT: Pubkey = Pubkey::new_from_array([10; 32]);
/// The vault programs whose Custom states this program takes: the id of the program tests,
/// the vault program of new wallets on Solana Devnet, and the earlier vault program of that
/// network, whose wallets keep working. Both keep the same state layout (ABI 3). A state's
/// address is derived under the program that owns it, so a state of each program is the
/// wallet of the owner and the instance that it names.
const VAULT_PROGRAMS: [Pubkey; 3] = [
    TEST_VAULT,
    Pubkey::from_str_const("49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC"),
    Pubkey::from_str_const("4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc"),
];
const POLICY_DENIED: u32 = 3001;
/// The most bytes of a check state: what the rail reads of an account.
const MAX_CHECK_STATE: usize = 2_048;
/// The most bytes of a rules plan's stored form, as the rail makes it.
#[cfg(feature = "rules")]
const MAX_PLAN: usize = 768;

/// The on-chain part of the owner's policy source, as Core derives it. The build of a wallet
/// writes it to this file; the repository holds a sample.
#[cfg(not(feature = "rules"))]
#[path = "../policy/policy.rs"]
mod policy;
/// The state keys that the policy keeps on chain, in key order, each with whether it is daily.
/// The build of a wallet writes the file from Core's derivation of the source.
#[cfg(not(feature = "rules"))]
#[path = "../policy/state.rs"]
mod state;

#[cfg(feature = "rules")]
mod share_recovery;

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
        Some((&STAGE_VALUES, part)) => stage_values(program, accounts, part),
        Some((&COMMIT_VALUES, id)) => commit_values(program, accounts, id),
        Some((&CLOSE_VALUES, rest)) => close_values(program, accounts, rest),
        #[cfg(feature = "rules")]
        Some((&5, [])) => share_recovery::recover(accounts),
        _ => check(program, accounts, data),
    }
}

/// The ABI 3 header of the state account `vault`: the state of a Custom vault of a known vault
/// program, at the address of its owner and instance, that pins this program as its check.
fn vault_header(program: &Pubkey, vault: &AccountInfo) -> Result<[u8; 240], ProgramError> {
    if !VAULT_PROGRAMS.contains(vault.owner) {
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

/// The state keys that the policy keeps, each with whether it is daily. The shared rules
/// program keeps none: a plan runs canonical rules only, which read the vault's figures.
fn state_keys() -> impl Iterator<Item = (&'static str, bool)> {
    #[cfg(not(feature = "rules"))]
    let keys: &[(&str, bool)] = state::STATE_KEYS;
    #[cfg(feature = "rules")]
    let keys: &[(&str, bool)] = &[];
    keys.iter().copied()
}

/// The rules plan and the stored values of the values blob `blob` that the owner wrote, each
/// decoded, or `None` when the blob is not exactly them. A wallet's own program has no plan.
/// A plan is at most [`MAX_PLAN`] bytes, and the values hold every key that it reads.
fn blob_parts(blob: &[u8]) -> Option<(Plan, allowit::AllowitMap)> {
    #[cfg(feature = "rules")]
    {
        let plan = plan_bytes(blob)?;
        let values = blob.get(2 + plan.len()..)?;
        let (plan, values) = (
            allowit::plan::decode(plan)?,
            allowit::values::decode(values)?,
        );
        allowit::plan::reads_held(&plan, &values).then_some((plan, values))
    }
    #[cfg(not(feature = "rules"))]
    {
        Some(((), allowit::values::decode(blob)?))
    }
}

/// The stored form of the rules plan that opens the values blob `blob`, at most [`MAX_PLAN`]
/// bytes.
#[cfg(feature = "rules")]
fn plan_bytes(blob: &[u8]) -> Option<&[u8]> {
    let (len, rest) = blob.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_le_bytes(*len));
    if len > MAX_PLAN {
        return None;
    }
    rest.get(..len)
}

/// The policy that a check runs: the decoded rules plan, or the compiled source.
#[cfg(feature = "rules")]
type Plan = Vec<allowit::plan::Step>;
#[cfg(not(feature = "rules"))]
type Plan = ();

/// Run the policy of this program on `ctx`.
fn run(ctx: &AllowitContext, plan: &Plan) -> allowit::Result {
    #[cfg(feature = "rules")]
    return allowit::plan::run(ctx, plan);
    #[cfg(not(feature = "rules"))]
    {
        let () = plan;
        policy::execute(ctx)
    }
}

/// The bytes of the check state after the stored values: the length of the kept state and the
/// room of every key at its bound.
fn kept_room() -> usize {
    2 + allowit::values::kept_room(state_keys().map(|(key, _)| key))
}

/// The stored values and the kept state of the check state bytes `stored`, which this program
/// wrote for the vault at `vault` that was created in the slot `created`.
fn parts<'a>(
    stored: &'a [u8],
    vault: &Pubkey,
    created: &[u8],
) -> Result<(&'a [u8], &'a [u8]), ProgramError> {
    let bad = ProgramError::InvalidAccountData;
    let head = stored.get(..VALUES_HEAD).ok_or(bad.clone())?;
    if head[0] != VALUES_LAYOUT || &head[1..33] != vault.as_ref() || &head[33..41] != created {
        return Err(bad);
    }
    let values_end = VALUES_HEAD + usize::from(u16::from_le_bytes([head[45], head[46]]));
    let values = stored.get(VALUES_HEAD..values_end).ok_or(bad.clone())?;
    let len = stored.get(values_end..values_end + 2).ok_or(bad.clone())?;
    let kept_at = values_end + 2;
    let kept = stored
        .get(kept_at..kept_at + usize::from(u16::from_le_bytes([len[0], len[1]])))
        .ok_or(bad)?;
    Ok((values, kept))
}

/// The owner writes the values of the wallet `vault` to its check state.
///
/// Accounts: the vault's state, the owner (signer), the check state (writable) and the System
/// program. The data after the first byte is the slot of the vault's creation (`u64`), the
/// vault's version (`u32`) and the stored form of the values (`allowit::values`); another
/// slot, another version and other bytes are refused, and nothing is written. A write at a
/// version where the values were written already is refused too ([`write_values`]). The owner
/// funds the
/// check state for its size in the same transaction, before this instruction: the ledger
/// refuses a transaction that leaves the account below its rent-exempt balance. The size is
/// the head, the values and the room of the policy's kept state. A later write replaces the
/// values and keeps the kept state; the account keeps the lamports of a larger earlier write.
fn set_values(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [vault, owner, check_state, system_or_instructions] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let header = owner_of(program, vault, owner)?;
    let values = of_version(&header, of_creation(&header, data)?)?;
    write_values(
        program,
        vault,
        &header,
        check_state,
        system_or_instructions,
        values,
    )
}

/// `owner` signs, and it is the owner of the Custom vault `vault` that pins this program. The
/// vault's header.
fn owner_of(
    program: &Pubkey,
    vault: &AccountInfo,
    owner: &AccountInfo,
) -> Result<[u8; 240], ProgramError> {
    let header = vault_header(program, vault)?;
    if !owner.is_signer || owner.key.as_ref() != &header[8..40] {
        return Err(ProgramError::MissingRequiredSignature);
    }
    Ok(header)
}

/// The data of an owner's instruction after the slot that it names first, which is the slot of
/// the creation of the vault with the header `header`.
fn of_creation<'a>(header: &[u8; 240], data: &'a [u8]) -> Result<&'a [u8], ProgramError> {
    if data.len() < 8 || data[..8] != header[CREATED_SLOT] {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(&data[8..])
}

/// The data of a write of the values after the version that it names, which is the version of
/// the vault with the header `header` now.
fn of_version<'a>(header: &[u8; 240], data: &'a [u8]) -> Result<&'a [u8], ProgramError> {
    if data.len() < 4 || data[..4] != header[VERSION] {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(&data[4..])
}

/// Make the account `account` of the System program, which holds no data, an account of this
/// program with `len` bytes of zeros: the System program's Allocate (8) and Assign (1), signed
/// by the account's address of `seeds`.
fn allocate<'a>(
    program: &Pubkey,
    account: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    len: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    let mut allocate = 8u32.to_le_bytes().to_vec();
    allocate.extend_from_slice(&(len as u64).to_le_bytes());
    let mut assign = 1u32.to_le_bytes().to_vec();
    assign.extend_from_slice(program.as_ref());
    for data in [allocate, assign] {
        invoke_signed(
            &Instruction {
                program_id: SYSTEM_PROGRAM,
                accounts: vec![AccountMeta::new(*account.key, true)],
                data,
            },
            &[account.clone(), system.clone()],
            &[seeds],
        )?;
    }
    Ok(())
}

/// The owner closes the check state and the staging account of the wallet `vault`: their
/// lamports return to the owner, and the ledger removes accounts without lamports. A check of
/// the wallet is refused after, until the owner writes values again. The owner closes them
/// before the vault's own close, in the same transaction: the program reads the vault's owner
/// from the vault's state.
///
/// The wallet must be paused. A write after the close starts the check state again, with
/// any plan and without the kept state: the vault pays nothing while it is paused, and its
/// resume moves its version, so no payment that the agent and the server signed before the
/// close runs with what the owner writes after it.
///
/// Accounts: the vault's state, the owner (signer, writable), the check state and the staging
/// account (both writable). The data after the first byte is the slot of the vault's creation:
/// a close that the owner signed for a wallet never closes the accounts of one created again at
/// its address. An account that this program does not hold is left as it is.
fn close_values(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [vault, owner, check_state, staging] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let header = owner_of(program, vault, owner)?;
    if !of_creation(&header, data)?.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    if header[PAUSED] != 1 {
        return Err(ProgramError::InvalidAccountData);
    }
    if !owner.is_writable {
        return Err(ProgramError::InvalidArgument);
    }
    for (account, seeds) in [
        (check_state, &[vault.key.as_ref()][..]),
        (staging, &[vault.key.as_ref(), STAGING_SEED][..]),
    ] {
        let (expected, _) = Pubkey::find_program_address(seeds, program);
        if *account.key != expected || !account.is_writable {
            return Err(ProgramError::InvalidSeeds);
        }
        if account.owner != program {
            continue;
        }
        let lamports = account.lamports();
        **owner.try_borrow_mut_lamports()? += lamports;
        **account.try_borrow_mut_lamports()? = 0;
        account.resize(0)?;
        account.assign(&SYSTEM_PROGRAM);
    }
    Ok(())
}

/// The owner stages a part of the values of the wallet `vault`.
///
/// Accounts: the vault's state, the owner (signer), the staging account (writable) and the
/// System program. The data after the first byte is the slot of the vault's creation, the id
/// of the staging, the length of the whole values and the offset of this part, each as `u16`,
/// and the part. A part at offset 0 starts the staging again under its slot and id, whatever
/// the account held; another part continues exactly where the last one of the same slot and
/// id ended. A staging of a vault that its owner closed names another slot, so no part
/// continues it. The owner funds the staging account for
/// the whole values before the first part, in the same transaction. Values that would make a
/// check state of more than [`MAX_CHECK_STATE`] bytes are refused. Nothing here is read by
/// a check.
fn stage_values(program: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [vault, owner, staging, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let header = owner_of(program, vault, owner)?;
    of_creation(&header, data)?;
    let bad = ProgramError::InvalidInstructionData;
    if data.len() < STAGING_HEAD {
        return Err(bad);
    }
    let (head, part) = data.split_at(STAGING_HEAD);
    // The slot, the id and the whole length, as the account keeps them, and the offset of
    // this part.
    let (kept, at) = head.split_at(STAGING_ID + 2);
    let total = usize::from(u16::from_le_bytes([kept[STAGING_ID], kept[STAGING_ID + 1]]));
    let offset = usize::from(u16::from_le_bytes([at[0], at[1]]));
    let end = offset + part.len();
    // Values that no check state holds are never committed: nothing of them is staged.
    if part.is_empty() || end > total || VALUES_HEAD + total + kept_room() > MAX_CHECK_STATE {
        return Err(bad);
    }
    let (expected, bump) =
        Pubkey::find_program_address(&[vault.key.as_ref(), STAGING_SEED], program);
    if *staging.key != expected || !staging.is_writable {
        return Err(ProgramError::InvalidSeeds);
    }
    let len = STAGING_HEAD + total;
    if offset == 0 {
        if staging.owner == program {
            if staging.data_len() != len {
                staging.resize(len)?;
            }
        } else if *staging.owner == SYSTEM_PROGRAM
            && staging.data_is_empty()
            && *system.key == SYSTEM_PROGRAM
        {
            allocate(
                program,
                staging,
                system,
                len,
                &[vault.key.as_ref(), STAGING_SEED, &[bump]],
            )?;
        } else {
            return Err(ProgramError::InvalidAccountOwner);
        }
        let mut staged = staging.try_borrow_mut_data()?;
        staged.fill(0);
        staged[..kept.len()].copy_from_slice(kept);
    } else if staging.owner != program {
        return Err(ProgramError::UninitializedAccount);
    }
    let mut staged = staging.try_borrow_mut_data()?;
    let written = STAGING_ID + 2;
    if staged.len() != len
        || staged[..written] != *kept
        || usize::from(u16::from_le_bytes([staged[written], staged[written + 1]])) != offset
    {
        return Err(ProgramError::InvalidAccountData);
    }
    staged[STAGING_HEAD + offset..STAGING_HEAD + end].copy_from_slice(part);
    staged[written..STAGING_HEAD].copy_from_slice(&(end as u16).to_le_bytes());
    Ok(())
}

/// The owner commits the staged values of the wallet `vault`: they are written to the check
/// state as [`set_values`] writes its data, and the staging account closes.
///
/// Accounts: the vault's state, the owner (signer, writable), the check state (writable), the
/// System program and the staging account (writable). The data after the first byte is the
/// slot of the vault's creation, the vault's version and the id of the staging, as a write of
/// [`set_values`] names the slot and the version. The staging must be of that slot and id and
/// hold the whole values.
/// The owner funds the check state for its size before this instruction in the same
/// transaction, and takes the lamports of the staging account.
fn commit_values(program: &Pubkey, accounts: &[AccountInfo], id: &[u8]) -> ProgramResult {
    let [vault, owner, check_state, system_or_instructions, staging] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let header = owner_of(program, vault, owner)?;
    let named = of_creation(&header, id)?;
    of_version(&header, named)?;
    // The staging names the slot and its id, without the version.
    let id = [&id[..8], &named[4..]].concat();
    let (expected, _) = Pubkey::find_program_address(&[vault.key.as_ref(), STAGING_SEED], program);
    if *staging.key != expected || staging.owner != program || !staging.is_writable {
        return Err(ProgramError::InvalidSeeds);
    }
    let values = {
        let staged = staging.try_borrow_data()?;
        let bad = ProgramError::InvalidAccountData;
        let head = staged.get(..STAGING_HEAD).ok_or(bad.clone())?;
        // The staging is the one that this commit names, and every part of it is written: the
        // bytes written are the whole values.
        let (of, lengths) = head.split_at(STAGING_ID);
        if of != id.as_slice() || lengths[..2] != lengths[2..] {
            return Err(bad);
        }
        staged[STAGING_HEAD..].to_vec()
    };
    write_values(
        program,
        vault,
        &header,
        check_state,
        system_or_instructions,
        &values,
    )?;
    // The staging account closes: its lamports go to the owner, and the ledger removes an
    // account without lamports.
    if !owner.is_writable {
        return Err(ProgramError::InvalidAccountData);
    }
    let lamports = staging.lamports();
    **owner.try_borrow_mut_lamports()? += lamports;
    **staging.try_borrow_mut_lamports()? = 0;
    staging.resize(0)?;
    staging.assign(&SYSTEM_PROGRAM);
    Ok(())
}

/// Write `values`, the stored form of the owner's values, to the check state of the wallet
/// `vault` with the header `header`, whose owner signed, at the vault's version now.
///
/// The values of one life of the wallet are written at most once at each version of the
/// vault: a check state that holds values written at this version or a later one refuses the
/// write (`AccountAlreadyInitialized`). The first write starts the check state. A replacement
/// must run directly after an UpdatePolicy that advanced this vault to the named version.
fn write_values<'a>(
    program: &Pubkey,
    vault: &AccountInfo,
    header: &[u8; 240],
    check_state: &AccountInfo<'a>,
    system_or_instructions: &AccountInfo<'a>,
    values: &[u8],
) -> ProgramResult {
    let created = &header[CREATED_SLOT];
    let version = u32::from_le_bytes(header[VERSION].try_into().expect("4 bytes"));
    let (expected, bump) = Pubkey::find_program_address(&[vault.key.as_ref()], program);
    if *check_state.key != expected || !check_state.is_writable {
        return Err(ProgramError::InvalidSeeds);
    }
    if blob_parts(values).is_none() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let values_len =
        u16::try_from(values.len()).map_err(|_| ProgramError::InvalidInstructionData)?;
    let len = VALUES_HEAD + values.len() + kept_room();
    // The rail reads a check state of at most this size: a larger one is a wallet that it could
    // not serve.
    if len > MAX_CHECK_STATE {
        return Err(ProgramError::InvalidInstructionData);
    }
    // No value of the policy's own at the first write, and what the wallet kept at a later one.
    // A check state of another life of the wallet, which its owner closed, is not this
    // wallet's: the write starts it again, as the first write does.
    let kept = if check_state.owner == program {
        let kept = {
            let stored = check_state.try_borrow_data()?;
            let held = parts(&stored, vault.key, created).ok();
            // `parts` read the head, so the version of the last write is there.
            let written_at = || u32::from_le_bytes(stored[WRITTEN_AT].try_into().expect("4 bytes"));
            if held.is_some() && written_at() >= version {
                return Err(ProgramError::AccountAlreadyInitialized);
            }
            if held.is_some() {
                require_policy_update(program, vault, &header[VERSION], system_or_instructions)?;
            }
            // The plan is the wallet's code: within one life of the wallet a write keeps it, and
            // only the values change. A payment that the agent and the server signed runs the
            // rules that they signed it under.
            #[cfg(feature = "rules")]
            if held.is_some_and(|(held, _)| plan_bytes(held) != plan_bytes(values)) {
                return Err(ProgramError::InvalidInstructionData);
            }
            held.map_or_else(|| vec![0, 0], |(_, kept)| kept.to_vec())
        };
        if check_state.data_len() != len {
            check_state.resize(len)?;
        }
        kept
    } else if *check_state.owner == SYSTEM_PROGRAM
        && check_state.data_is_empty()
        && *system_or_instructions.key == SYSTEM_PROGRAM
    {
        allocate(
            program,
            check_state,
            system_or_instructions,
            len,
            &[vault.key.as_ref(), &[bump]],
        )?;
        vec![0, 0]
    } else {
        return Err(ProgramError::InvalidAccountOwner);
    };
    let mut stored = check_state.try_borrow_mut_data()?;
    stored.fill(0);
    stored[0] = VALUES_LAYOUT;
    stored[1..33].copy_from_slice(vault.key.as_ref());
    stored[33..41].copy_from_slice(created);
    stored[WRITTEN_AT].copy_from_slice(&version.to_le_bytes());
    stored[45..VALUES_HEAD].copy_from_slice(&values_len.to_le_bytes());
    let values_end = VALUES_HEAD + values.len();
    stored[VALUES_HEAD..values_end].copy_from_slice(values);
    write_kept(&mut stored[values_end..], &kept)
}

/// Only a top-level write immediately after this vault's version advance can replace values.
/// Checking the current instruction also excludes a CPI after an intervening payment.
fn require_policy_update(
    program: &Pubkey,
    vault: &AccountInfo,
    version: &[u8],
    instructions: &AccountInfo,
) -> ProgramResult {
    let bad = ProgramError::InvalidInstructionData;
    let current = usize::from(load_current_index_checked(instructions)?);
    let previous = current.checked_sub(1).ok_or(bad.clone())?;
    let write = load_instruction_at_checked(current, instructions)?;
    let update = load_instruction_at_checked(previous, instructions)?;
    if write.program_id.as_ref() != program.as_ref()
        || update.program_id.as_ref() != vault.owner.as_ref()
        || !update
            .accounts
            .first()
            .is_some_and(|account| account.pubkey.as_ref() == vault.key.as_ref())
        || update.data.first() != Some(&UPDATE_POLICY)
        || update.data.get(1..5) != Some(version)
    {
        return Err(bad);
    }
    Ok(())
}

/// Write the stored form `kept` of the kept state, with its length first, to the room `room`.
fn write_kept(room: &mut [u8], kept: &[u8]) -> ProgramResult {
    let len = u16::try_from(kept.len()).map_err(|_| ProgramError::InvalidAccountData)?;
    let end = 2 + kept.len();
    if end > room.len() {
        return Err(ProgramError::AccountDataTooSmall);
    }
    room[..2].copy_from_slice(&len.to_le_bytes());
    room[2..end].copy_from_slice(kept);
    room[end..].fill(0);
    Ok(())
}

/// The vault's call on a payment: run the policy on the request with the owner's values and the
/// policy's kept state, and keep what the policy wrote. The check state is an account that this
/// program owns and wrote for this vault: any other account is refused.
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
    if check_state.owner != program {
        return Err(ProgramError::UninitializedAccount);
    }
    let bad = ProgramError::InvalidAccountData;
    let (plan, params, kept, kept_at) = {
        let stored = check_state.try_borrow_data()?;
        // The check state of a wallet that its owner closed is not this wallet's.
        let (values, kept) = parts(&stored, vault.key, &header[CREATED_SLOT])?;
        let (plan, params) = blob_parts(values).ok_or(bad.clone())?;
        (
            plan,
            params,
            allowit::values::decode_kept(kept).ok_or(bad.clone())?,
            VALUES_HEAD + values.len(),
        )
    };
    let input =
        CheckInput::try_from_slice(data).map_err(|_| ProgramError::InvalidInstructionData)?;
    let now = u64::try_from(input.now).map_err(|_| ProgramError::InvalidInstructionData)?;
    if input.abi != ABI || input.mint != header[ASSET_MINT] || input.day != now / DAY {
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
    .map_err(|_| bad.clone())?;
    // The policy reads its kept values. A daily value whose window ended reads as absent.
    for (key, daily) in state_keys() {
        if let Some((end, value)) = allowit::values::kept_value(&kept, key) {
            if !daily || allowit::daily_window_open(end, now) {
                policy_state.insert(key.into(), value.clone());
            }
        }
    }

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
            // The vault enforces the signed deadline but omits it from the check ABI.
            // Use the earliest deadline of a request the vault could still execute, so a
            // policy expiry at or before the ledger time still refuses the payment.
            expires_at: now + 1,
            spent_units: amount,
            gas_units: 0,
            unpriced: false,
            args: AllowitArgs::from(AllowitMap::new()),
        },
    };
    // The evaluation of a Custom wallet: the request's args and the policy run. A denial that
    // the policy returns is the wallet's refusal; a failed read or an overflow stops the program.
    let next = allowit::evaluate(&ctx, |ctx| run(ctx, &plan), AllowitTier::Custom)
        .map_err(|_| ProgramError::Custom(POLICY_DENIED))?;
    // The wallet keeps the values of its state keys as the evaluation leaves them. The window
    // of a daily value is Core's rule: an unchanged value keeps its end, a changed value keeps
    // a window that is still open, and a write after the window ended opens one from now.
    let mut after = allowit::values::Kept::new();
    for (key, daily) in state_keys() {
        let Some(value) = next.get(key) else {
            continue;
        };
        let end = if daily {
            let before = ctx.state.get(key).and_then(|read| {
                allowit::values::kept_value(&kept, key).map(|(end, _)| (read, end))
            });
            allowit::daily_window_end(before, value, now, DAY).map_err(|_| bad.clone())?
        } else {
            0
        };
        after.push((key.into(), end, value.clone()));
    }
    if after == kept {
        return Ok(());
    }
    // A value over the room of its key has no stored form: the payment is refused.
    let after = allowit::values::encode_kept(&after).ok_or(ProgramError::Custom(POLICY_DENIED))?;
    if !check_state.is_writable {
        return Err(ProgramError::InvalidAccountData);
    }
    write_kept(&mut check_state.try_borrow_mut_data()?[kept_at..], &after)
}

fn address(key: Pubkey) -> Address {
    Address::new(key.to_string())
}

#[cfg(all(test, feature = "rules"))]
mod heap;
#[cfg(all(test, feature = "rules"))]
mod writes;
