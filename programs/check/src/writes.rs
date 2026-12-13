//! The owner's writes of the values take effect once at each version of the vault, and only at
//! the version that they name: a write signed earlier that lands after an update or after
//! another write of the same version changes nothing.
use super::{
    process_instruction, ABI, CREATED_SLOT, CUSTOM, SET_VALUES, SYSTEM_PROGRAM, TEST_VAULT,
    UPDATE_POLICY, VALUES_HEAD, VAULT_SEED, VERSION, WRITTEN_AT,
};
use allowit::plan::{self, Step};
use allowit::{values, AllowitMap, AllowitValue};
use solana_account_info::AccountInfo;
use solana_instruction::{BorrowedAccountMeta, BorrowedInstruction};
use solana_instructions_sysvar::{
    construct_instructions_data, store_current_index_checked, ID as INSTRUCTIONS,
};
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

const PROGRAM: Pubkey = Pubkey::new_from_array([7; 32]);
const OWNER: Pubkey = Pubkey::new_from_array([8; 32]);
const INSTANCE: [u8; 32] = [9; 32];
const CREATED: u64 = 77;

/// The values blob of a plan of one `payment_limit` on `cap`, with the cap `cap`.
fn blob(cap: i128) -> Vec<u8> {
    let steps = [Step::Rule {
        rule: plan::rule_index("payment_limit").unwrap(),
        key: "cap".into(),
    }];
    let mut held = AllowitMap::new();
    held.insert("cap".into(), AllowitValue::Int(cap));
    let plan = plan::encode(&steps).unwrap();
    let mut blob = (plan.len() as u16).to_le_bytes().to_vec();
    blob.extend(plan);
    blob.extend(values::encode(&held).unwrap());
    blob
}

/// A Custom wallet of the test vault program at the version `version`, and its check state.
struct Wallet {
    vault: Pubkey,
    header: Vec<u8>,
    check_state: Pubkey,
    stored: Vec<u8>,
}

impl Wallet {
    fn new() -> Self {
        let (vault, bump) =
            Pubkey::find_program_address(&[VAULT_SEED, OWNER.as_ref(), &INSTANCE], &TEST_VAULT);
        let mut header = vec![0; 240];
        header[0] = ABI;
        header[1] = bump;
        header[2] = CUSTOM;
        header[8..40].copy_from_slice(OWNER.as_ref());
        header[136..168].copy_from_slice(&INSTANCE);
        header[CREATED_SLOT].copy_from_slice(&CREATED.to_le_bytes());
        header[208..240].copy_from_slice(PROGRAM.as_ref());
        let (check_state, _) = Pubkey::find_program_address(&[vault.as_ref()], &PROGRAM);
        Self {
            vault,
            header,
            check_state,
            stored: vec![0; VALUES_HEAD + blob(0).len() + 4],
        }
    }

    /// The vault moves to `version`, as an update, a pause or a resume moves it.
    fn at(&mut self, version: u32) {
        self.header[VERSION].copy_from_slice(&version.to_le_bytes());
    }

    /// The owner's write of `blob` that names the version `named`.
    fn write(&mut self, named: u32, blob: &[u8]) -> ProgramResult {
        let mut data = vec![SET_VALUES];
        data.extend_from_slice(&CREATED.to_le_bytes());
        data.extend_from_slice(&named.to_le_bytes());
        data.extend_from_slice(blob);
        let mut update = vec![UPDATE_POLICY];
        update.extend_from_slice(&self.header[VERSION]);
        let mut instructions = construct_instructions_data(&[
            BorrowedInstruction {
                program_id: &TEST_VAULT,
                accounts: vec![BorrowedAccountMeta {
                    pubkey: &self.vault,
                    is_signer: false,
                    is_writable: true,
                }],
                data: &update,
            },
            BorrowedInstruction {
                program_id: &PROGRAM,
                accounts: vec![],
                data: &data,
            },
        ])
        .unwrap();
        store_current_index_checked(&mut instructions, 1).unwrap();
        let mut lamports = [0u64; 4];
        let [vault, owner, check_state, sysvar] = &mut lamports;
        let accounts = vec![
            AccountInfo::new(
                &self.vault,
                false,
                false,
                vault,
                &mut self.header,
                &TEST_VAULT,
                false,
            ),
            AccountInfo::new(&OWNER, true, true, owner, &mut [], &SYSTEM_PROGRAM, false),
            AccountInfo::new(
                &self.check_state,
                false,
                true,
                check_state,
                &mut self.stored,
                &PROGRAM,
                false,
            ),
            AccountInfo::new(
                &INSTRUCTIONS,
                false,
                false,
                sysvar,
                &mut instructions,
                &SYSTEM_PROGRAM,
                false,
            ),
        ];
        process_instruction(&PROGRAM, &accounts, &data)
    }

    /// The values that the check state holds, and the version of their write.
    fn held(&self) -> (&[u8], u32) {
        let len = usize::from(u16::from_le_bytes([self.stored[45], self.stored[46]]));
        (
            &self.stored[VALUES_HEAD..VALUES_HEAD + len],
            u32::from_le_bytes(self.stored[WRITTEN_AT].try_into().unwrap()),
        )
    }
}

/// The creation's write, then an update that lowers the cap at the next version: a second
/// attempt of the creation's write that lands after the update changes nothing, at that
/// version or after a pause and a resume.
#[test]
fn a_late_write_of_the_creation_never_undoes_an_update() {
    let mut wallet = Wallet::new();
    let (first, lower) = (blob(100_000_000), blob(1_000_000));
    assert_eq!(wallet.write(0, &first), Ok(()));
    assert_eq!(wallet.held(), (first.as_slice(), 0));
    // The update: UpdatePolicy moves the vault to version 1, then the write of version 1.
    wallet.at(1);
    assert_eq!(wallet.write(1, &lower), Ok(()));
    assert_eq!(wallet.held(), (lower.as_slice(), 1));
    // The creation's second attempt names the creation's version.
    assert_eq!(
        wallet.write(0, &first),
        Err(ProgramError::InvalidInstructionData)
    );
    // A pause and a resume move the version on: the late write still names a version that is gone.
    wallet.at(3);
    assert_eq!(
        wallet.write(0, &first),
        Err(ProgramError::InvalidInstructionData)
    );
    assert_eq!(wallet.held(), (lower.as_slice(), 1));
}

/// Two writes at one version: the second is refused, whatever its values, so a payment that the
/// agent and the server signed at that version runs with the values of the first.
#[test]
fn the_values_are_written_once_at_a_version() {
    let mut wallet = Wallet::new();
    let (first, other) = (blob(100_000_000), blob(5));
    assert_eq!(wallet.write(0, &first), Ok(()));
    for again in [&first, &other] {
        assert_eq!(
            wallet.write(0, again),
            Err(ProgramError::AccountAlreadyInitialized)
        );
    }
    assert_eq!(wallet.held(), (first.as_slice(), 0));
    // A write that names a version that the vault has not reached is refused as well.
    assert_eq!(
        wallet.write(1, &other),
        Err(ProgramError::InvalidInstructionData)
    );
    wallet.at(1);
    assert_eq!(wallet.write(1, &other), Ok(()));
    assert_eq!(wallet.held(), (other.as_slice(), 1));
}
