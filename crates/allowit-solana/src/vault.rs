//! The vault program ABI 3 as the rail speaks it: the wallets of the Simple, Standard and Custom
//! kinds (`docs/vault-abi3.md`).
//!
//! The rail does not link the program. It holds the program's instruction and state encoding
//! (borsh) here, and a test keeps every byte equal to the program crate's own encoding. One state
//! PDA per owner and instance owns the wallet's token account, the associated token account of
//! the PDA for the mint. The agent and the server sign an `Execute` together; the owner signs
//! every other instruction alone.
use crate::native::{Address, SYSTEM_PROGRAM, TOKEN_PROGRAM};
use allowit_core::{
    AllowitValue,
    policy::PolicyValue,
    vendor::{
        error::{Error, Result},
        kinds::{STANDARD_PARAMS, WalletKind},
    },
};
use borsh::{BorshDeserialize, BorshSerialize};
use solana_address::address;
use solana_instruction::{AccountMeta, Instruction};
use std::collections::BTreeMap;

/// The ABI byte that every state and Custom check input begins with.
pub const ABI: u8 = 3;
/// The first seed of a state PDA.
pub const VAULT_SEED: &[u8] = b"allowit-vault-v3";
/// The kind bytes of the state.
pub const SIMPLE: u8 = 1;
pub const STANDARD: u8 = 2;
pub const CUSTOM: u8 = 3;
/// The decimals of every mint that a vault holds.
pub const DECIMALS: u8 = 6;
/// The longest validity that the program accepts for a request, in seconds.
pub const MAX_LIFETIME_SECS: u64 = 600;
/// The Associated Token Account program.
pub const ASSOCIATED_TOKEN_PROGRAM: Address =
    address!("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");
/// The upgradeable BPF loader: the program that owns every deployed check program.
pub const UPGRADEABLE_LOADER: Address = address!("BPFLoaderUpgradeab1e11111111111111111111111");
/// The immutable vault program on Solana Devnet (`docs/vault-abi3.md`, "Devnet deployment").
pub const DEVNET_PROGRAM: Address = address!("49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC");
/// The SHA-256 of the Devnet program's ELF: the code that a vault installation names.
pub const DEVNET_PROGRAM_SHA256: [u8; 32] = [
    0x23, 0xe5, 0x38, 0xce, 0x9c, 0xb1, 0x3d, 0xa0, 0xaa, 0xda, 0xdc, 0x3c, 0xfe, 0x92, 0x01, 0x96,
    0xbd, 0x8f, 0x74, 0x2a, 0x03, 0x49, 0xd0, 0xd5, 0x66, 0xa8, 0x41, 0x86, 0x79, 0x1b, 0x57, 0xe1,
];

/// The earlier immutable vault program on Solana Devnet: ABI 3 with transfers only, without
/// VaultOp and RecoverShares. The rail creates no wallet of it, and serves the wallets that exist:
/// their payments and their owner steps.
pub const DEVNET_EARLIER_PROGRAM: Address =
    address!("4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc");
/// The SHA-256 of the earlier Devnet program's ELF.
pub const DEVNET_EARLIER_PROGRAM_SHA256: [u8; 32] = [
    0x4d, 0x3d, 0xd6, 0x1d, 0xad, 0x87, 0x51, 0x31, 0xf3, 0x93, 0x29, 0xc9, 0x4e, 0x7e, 0x31, 0x65,
    0xac, 0x48, 0x7b, 0xe5, 0xc2, 0x32, 0x2a, 0x40, 0xe8, 0x2a, 0x4f, 0x14, 0x61, 0xee, 0xea, 0x7b,
];
static DEVNET_PROGRAMS: [(Address, [u8; 32]); 2] = [
    (DEVNET_PROGRAM, DEVNET_PROGRAM_SHA256),
    (DEVNET_EARLIER_PROGRAM, DEVNET_EARLIER_PROGRAM_SHA256),
];

/// The vault programs that the rail serves on a network, each with the SHA-256 of its ELF: the
/// program of new wallets first, then the earlier ones, whose wallets keep working.
pub fn programs(network: &str) -> Result<&'static [(Address, [u8; 32])]> {
    match crate::networks::network(network)?.id {
        crate::networks::DEVNET => Ok(&DEVNET_PROGRAMS),
        _ => Err(Error::unsupported(
            "The Solana rail serves no vault program on this network",
        )),
    }
}

/// The SHA-256 of the ELF of the vault program `program` of `network`.
pub fn digest_of(network: &str, program: &Address) -> Result<[u8; 32]> {
    programs(network)?
        .iter()
        .find(|(known, _)| known == program)
        .map(|(_, digest)| *digest)
        .ok_or_else(|| Error::config("The vault program is not one that the rail serves"))
}

/// Whether the vault program `program` runs a deposit, a redeem and a share recovery
/// (`VaultOp`, `RecoverShares`): the program of new wallets does; an earlier one makes transfers
/// only.
pub fn runs_vault_ops(program: &Address) -> bool {
    *program == DEVNET_PROGRAM
}

/// The refusal of a vault operation or a share recovery on a wallet of an earlier program.
pub fn vault_ops_refused() -> Error {
    Error::unsupported(
        "This wallet is of the earlier vault program, which makes transfers only: a deposit, a redeem or a share recovery needs a wallet of the current program",
    )
}

/// The SHA-256 of the ELF of the vault program of new wallets on a network of the rail.
pub fn program_digest(network: &str) -> Result<[u8; 32]> {
    match crate::networks::network(network)?.id {
        crate::networks::DEVNET => Ok(DEVNET_PROGRAM_SHA256),
        _ => Err(Error::unsupported(
            "The Solana rail serves no vault program on this network",
        )),
    }
}

/// The shared rules program of custom-policy wallets on Solana Devnet (`programs/check` built
/// with the feature `rules`, `scripts/build-sbf.sh`): one immutable program for every
/// custom-policy wallet whose policy has a rules plan.
///
/// Deployed on Devnet at this address, immutable (no upgrade authority), with the code of
/// [`RULES_DEVNET_SHA256`] (136,600 bytes), in the transaction
/// `3ohp4gX6F1qBiHmMPGHcihqRNX3qPpgTsVki2VTX9Vg81GHjBDHnS64WsngURqz13XbSBK975iB6bTFqKNAoAbEb`
/// (slot 533,693,697). The rail still compares the code on the ledger with the installation's
/// module digest before it prepares a creation, a write of the values or a payment.
pub const RULES_DEVNET: Address = address!("D13ekNBrmZGGUg6aSccmEamdfxCHbpL2wVXkshumSLZ6");

/// The SHA-256 of the shared rules program's code on Solana Devnet: an installation that names
/// it as its module digest is a wallet of the shared rules program ([`Vault::rules`]).
///
/// It is the hash of `target/deploy/allowit_rules.so` as `scripts/build-sbf.sh` builds this
/// revision (`610db86c…1ae6`, 136,600 bytes), the code that the deployment at [`RULES_DEVNET`]
/// holds (`.github/workflows/vault.yml` keeps the build equal to it). A change to
/// `programs/check` or `crates/policy` is another code and a new deployment: this hash and
/// [`RULES_DEVNET`] change with it.
pub const RULES_DEVNET_SHA256: [u8; 32] = [
    0x61, 0x0d, 0xb8, 0x6c, 0x01, 0xbd, 0xbd, 0xb9, 0x9c, 0xf2, 0xa1, 0xfa, 0x85, 0xf7, 0xf0, 0x39,
    0x6b, 0xb7, 0x34, 0xfe, 0x82, 0x8d, 0xd3, 0xc1, 0x8a, 0xd8, 0x44, 0xdb, 0x93, 0x17, 0x1a, 0xe6,
];

/// The vault programs whose Custom states the shared rules program of Solana Devnet takes: the
/// list in `programs/check` (`VAULT_PROGRAMS` without the test id). The program refuses every
/// instruction for a vault state that another program owns.
static RULES_DEVNET_VAULTS: [Address; 2] = [DEVNET_PROGRAM, DEVNET_EARLIER_PROGRAM];

/// The shared rules program of an earlier revision on Solana Devnet: immutable at this address,
/// with the code [`RULES_DEVNET_EARLIER_SHA256`]. It takes a Custom state of the earlier vault
/// program only, writes a check state of the earlier layout ([`EARLIER_CHECK_STATE_LAYOUT`])
/// and takes no write of the values that this rail makes, which names the vault's version. The
/// rail creates no wallet of it and serves the wallets that exist, as installations that name
/// its code: their payments, their pause and resume, their withdrawals and their close. An
/// update of their values is refused: the owner closes such a wallet and creates a new one.
pub const RULES_DEVNET_EARLIER: Address = address!("35sfAzdJE4nxHBL3Ev4aHX9Nxf3s61GNbrXHvq4mLZBx");
/// The SHA-256 of the code of [`RULES_DEVNET_EARLIER`].
pub const RULES_DEVNET_EARLIER_SHA256: [u8; 32] = [
    0x4d, 0x23, 0x01, 0xe9, 0x16, 0x88, 0xf2, 0x61, 0x6e, 0xd1, 0x9c, 0xdc, 0x94, 0x69, 0xaf, 0x75,
    0x03, 0x85, 0x46, 0x50, 0xa6, 0xd8, 0x5e, 0x8a, 0x95, 0xc6, 0xec, 0x59, 0x91, 0x6e, 0x20, 0xb4,
];
static RULES_DEVNET_EARLIER_VAULTS: [Address; 1] = [DEVNET_EARLIER_PROGRAM];

/// The interim deployment of the shared rules program on Solana Devnet: immutable at this
/// address, with the code [`RULES_DEVNET_INTERIM_SHA256`], the build of an earlier commit of
/// this revision. Its share recovery refuses a close whose asset is a listed share mint, so it
/// is not the program of new wallets. It takes the Custom states of both vault programs and
/// reads the plan and the values as this revision does. The rail creates no wallet of it and
/// writes no values to it; a wallet that pins it is served like one of the earlier build, and
/// its close closes the check state with the program's instruction `4`.
pub const RULES_DEVNET_INTERIM: Address = address!("9hCQb3sFXYyQUijNVgDFSwoQtYs7QVMSzjmDdVciWtDy");
/// The SHA-256 of the code of [`RULES_DEVNET_INTERIM`] (135,840 bytes).
pub const RULES_DEVNET_INTERIM_SHA256: [u8; 32] = [
    0x98, 0xaf, 0x0a, 0xe5, 0xe4, 0x0e, 0x14, 0x25, 0x24, 0x77, 0xca, 0xbd, 0x8f, 0x9a, 0xb2, 0xf9,
    0x52, 0x68, 0x88, 0x15, 0xe4, 0x28, 0x04, 0xe2, 0x41, 0x97, 0x05, 0x42, 0xc1, 0xf8, 0x82, 0x26,
];

/// A shared rules program of a network, as an installation names it by its code.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RulesProgram {
    /// The program's address.
    pub program: Address,
    /// The SHA-256 of its code: the module digest of its wallets' installations.
    pub sha256: [u8; 32],
    /// The vault programs whose Custom states it takes.
    pub vaults: &'static [Address],
    /// Whether it takes this rail's writes of the values: the program of new wallets does; an
    /// earlier one serves its wallets' payments and owner steps, and no update of their values.
    pub writes: bool,
}

static DEVNET_RULES: [RulesProgram; 3] = [
    RulesProgram {
        program: RULES_DEVNET,
        sha256: RULES_DEVNET_SHA256,
        vaults: &RULES_DEVNET_VAULTS,
        writes: true,
    },
    RulesProgram {
        program: RULES_DEVNET_EARLIER,
        sha256: RULES_DEVNET_EARLIER_SHA256,
        vaults: &RULES_DEVNET_EARLIER_VAULTS,
        writes: false,
    },
    RulesProgram {
        program: RULES_DEVNET_INTERIM,
        sha256: RULES_DEVNET_INTERIM_SHA256,
        vaults: &RULES_DEVNET_VAULTS,
        writes: false,
    },
];

/// The shared rules programs of `network`: the program of new wallets first, then the earlier
/// ones, whose wallets keep working.
pub fn rules_programs(network: &str) -> Result<&'static [RulesProgram]> {
    rules_program(network).map(|_| DEVNET_RULES.as_slice())
}

/// The shared rules program whose code is `digest` on `network`, for an installation that names
/// that digest as its module digest; `None` for any other code.
pub fn rules_of_code(network: &str, digest: &[u8; 32]) -> Option<&'static RulesProgram> {
    rules_programs(network)
        .ok()?
        .iter()
        .find(|rules| rules.sha256 == *digest)
}

/// The SHA-256 of the shared rules program's code on `network`.
pub fn rules_program_sha256(network: &str) -> Result<[u8; 32]> {
    rules_program(network).map(|_| RULES_DEVNET_SHA256)
}

/// The shared rules program of custom-policy wallets on `network`.
pub fn rules_program(network: &str) -> Result<Address> {
    match crate::networks::network(network)?.id {
        crate::networks::DEVNET => Ok(RULES_DEVNET),
        _ => Err(Error::unsupported(
            "The Solana rail serves no rules program on this network",
        )),
    }
}

/// Whether `program` is a shared rules deployment of `network`: the program of new wallets or
/// an earlier one whose wallets keep working ([`rules_programs`]). Each keeps the wallet's rules
/// plan before its values in the check state.
pub fn is_rules_program(network: &str, program: &Address) -> bool {
    rules_programs(network).is_ok_and(|all| all.iter().any(|rules| rules.program == *program))
}

/// The vault programs whose Custom states the shared rules program of `network` takes.
pub fn rules_vault_programs(network: &str) -> Result<&'static [Address]> {
    rules_program(network).map(|_| RULES_DEVNET_VAULTS.as_slice())
}

/// Refuse a wallet of the shared rules program under the vault program `program`, when the
/// rules program of `network` does not take that program's states: the vault would be created,
/// and the rules program would take neither its values nor a check of its payments.
pub fn rules_serve(network: &str, program: &Address) -> Result<()> {
    rules_serve_of(&rules_programs(network)?[0], program)
}

/// Refuse a wallet of the shared rules program `rules` under the vault program `program`, when
/// `rules` does not take that program's states.
pub fn rules_serve_of(rules: &RulesProgram, program: &Address) -> Result<()> {
    if rules.vaults.contains(program) {
        return Ok(());
    }
    Err(Error::unsupported(
        "The shared rules program of the network takes no wallet of this vault program",
    ))
}

/// The vault program of new wallets on a network of the rail.
pub fn program(network: &str) -> Result<Address> {
    match crate::networks::network(network)?.id {
        crate::networks::DEVNET => Ok(DEVNET_PROGRAM),
        _ => Err(Error::unsupported(
            "The Solana rail serves no vault program on this network",
        )),
    }
}

/// The kind byte of a contract wallet kind; Native has none.
pub fn kind_byte(kind: WalletKind) -> Result<u8> {
    match kind {
        WalletKind::Simple => Ok(SIMPLE),
        WalletKind::Standard => Ok(STANDARD),
        WalletKind::Custom => Ok(CUSTOM),
        _ => Err(Error::usage("A Native wallet has no vault")),
    }
}

/// The contract wallet kind of a state's kind byte.
pub fn kind_of(byte: u8) -> Result<WalletKind> {
    match byte {
        SIMPLE => Ok(WalletKind::Simple),
        STANDARD => Ok(WalletKind::Standard),
        CUSTOM => Ok(WalletKind::Custom),
        _ => Err(Error::config("The vault state names an unknown kind")),
    }
}

#[derive(BorshDeserialize, BorshSerialize, Clone, Debug, Eq, PartialEq)]
pub enum Operations {
    Any,
    Names(Vec<String>),
}

/// One typed value per stored rule, in the order of the rule indices.
#[derive(BorshDeserialize, BorshSerialize, Clone, Debug, Eq, PartialEq)]
pub enum Param {
    Amount(i128),
    Count(u64),
    Expiry(i64),
    Addresses(Vec<[u8; 32]>),
    Operations(Operations),
}

/// The figures that the vault keeps: Core's standard state.
#[derive(BorshDeserialize, BorshSerialize, Clone, Debug, Default, Eq, PartialEq)]
pub struct Figures {
    pub calls: u64,
    pub spent: i128,
    pub day: u64,
    pub day_spent: i128,
    pub day_total: i128,
}

/// The state account of a vault.
#[derive(BorshDeserialize, BorshSerialize, Clone, Debug, Eq, PartialEq)]
pub struct VaultState {
    pub abi: u8,
    pub bump: u8,
    pub kind: u8,
    pub paused: bool,
    pub version: u32,
    pub owner: [u8; 32],
    pub agent: [u8; 32],
    pub server: [u8; 32],
    pub mint: [u8; 32],
    pub instance_id: [u8; 32],
    pub created_slot: u64,
    pub source_hash: [u8; 32],
    pub check_program: [u8; 32],
    pub nonce: u64,
    pub figures: Figures,
    pub rules: Vec<u8>,
    pub params: Vec<Param>,
}

impl VaultState {
    /// The bytes of a state that stores `rules` and `params`: every other field has one size.
    pub(crate) fn stored_len(rules: Vec<u8>, params: Vec<Param>) -> u64 {
        let state = Self {
            abi: ABI,
            bump: 0,
            kind: 0,
            paused: false,
            version: 0,
            owner: [0; 32],
            agent: [0; 32],
            server: [0; 32],
            mint: [0; 32],
            instance_id: [0; 32],
            created_slot: 0,
            source_hash: [0; 32],
            check_program: [0; 32],
            nonce: 0,
            figures: Figures::default(),
            rules,
            params,
        };
        borsh::to_vec(&state).expect("a state is encoded").len() as u64
    }

    /// The state that `data` holds: exactly one ABI 3 state, nothing before or after it.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let state = Self::try_from_slice(data)
            .map_err(|_| Error::config("The account does not hold a vault state"))?;
        if state.abi != ABI {
            return Err(Error::config("The vault state has another ABI than 3"));
        }
        kind_of(state.kind)?;
        Ok(state)
    }
}

#[derive(BorshDeserialize, BorshSerialize, Clone, Debug, Eq, PartialEq)]
pub enum VaultInstruction {
    Initialize {
        instance_id: [u8; 32],
        kind: u8,
        agent: [u8; 32],
        server: [u8; 32],
        source_hash: [u8; 32],
        check_program: [u8; 32],
        rules: Vec<u8>,
        params: Vec<Param>,
    },
    Execute {
        amount: u64,
        nonce: u64,
        version: u32,
        created_slot: u64,
        expires_at: i64,
    },
    SetPause {
        paused: bool,
        version: u32,
    },
    Stop {
        version: u32,
    },
    Recover {
        amount: u64,
    },
    UpdatePolicy {
        version: u32,
        agent: [u8; 32],
        server: [u8; 32],
        source_hash: [u8; 32],
        check_program: [u8; 32],
        rules: Vec<u8>,
        params: Vec<Param>,
    },
    Close {
        version: u32,
    },
    VaultOp {
        op: u8,
        amount: u64,
        min_out: u64,
        conversion: u64,
        nonce: u64,
        version: u32,
        created_slot: u64,
        expires_at: i64,
    },
    RecoverShares {
        shares: u64,
    },
}

/// The operation byte of a vault operation: a deposit of the wallet's asset.
pub const DEPOSIT: u8 = 1;
/// The operation byte of a vault operation: a redeem of the wallet's shares.
pub const REDEEM: u8 = 2;
/// The tokenized vault program that the vault program calls for a deposit or a redeem: the
/// Devnet test vault (`programs/test-vault`). The program pins it; another one is another
/// deployment of the vault program.
pub const TOKENIZED_VAULT_PROGRAM: Address =
    address!("EStHV2iCsSeajcHiXcb6Pt93VuJc93Jy183FHcKVkb4H");

/// A tokenized vault that a wallet deposits into and redeems from: its state, its share mint
/// and its account of the wallet's asset, under [`TOKENIZED_VAULT_PROGRAM`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tokenized {
    pub state: Address,
    pub share_mint: Address,
    pub assets: Address,
}

impl Tokenized {
    /// The tokenized vault at `state` for the asset `mint`: the share mint and the asset account
    /// that its program derives.
    pub fn of(state: &Address, mint: &Address) -> Self {
        Self {
            state: *state,
            share_mint: Address::find_program_address(
                &[crate::price::SHARES_SEED, state.as_ref()],
                &TOKENIZED_VAULT_PROGRAM,
            )
            .0,
            assets: associated_token_account(state, mint),
        }
    }
}

/// The policy that a vault stores: its source hash, its standard rules and their values, and,
/// for Custom, its check program.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredPolicy {
    pub source_hash: [u8; 32],
    pub check_program: [u8; 32],
    pub rules: Vec<u8>,
    pub params: Vec<Param>,
}

/// The addresses of one vault: its program, owner, instance and mint name it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vault {
    pub program: Address,
    pub owner: Address,
    pub instance: [u8; 32],
    pub mint: Address,
    /// The shared rules program that a Custom wallet calls when its policy has a rules plan
    /// ([`crate::custom_plan`]): one program of the network for every such wallet. `None` for a
    /// Custom wallet whose policy has none, which calls a check program of its own, and for the
    /// other kinds.
    pub rules: Option<Address>,
}

fn w(address: Address) -> AccountMeta {
    AccountMeta::new(address, false)
}
fn r(address: Address) -> AccountMeta {
    AccountMeta::new_readonly(address, false)
}
fn ws(address: Address) -> AccountMeta {
    AccountMeta::new(address, true)
}
fn rs(address: Address) -> AccountMeta {
    AccountMeta::new_readonly(address, true)
}

/// The associated token account of `holder` for `mint` under SPL Token.
pub fn associated_token_account(holder: &Address, mint: &Address) -> Address {
    Address::find_program_address(
        &[holder.as_ref(), TOKEN_PROGRAM.as_ref(), mint.as_ref()],
        &ASSOCIATED_TOKEN_PROGRAM,
    )
    .0
}

pub(crate) fn check_state_address(state: &Address, program: &Address) -> Address {
    Address::find_program_address(&[state.as_ref()], program).0
}

/// The idempotent opening of the associated token account of `owner` for `mint`, which the owner
/// pays.
pub fn open_associated_token_account(owner: &Address, mint: &Address) -> Instruction {
    Instruction::new_with_bytes(
        ASSOCIATED_TOKEN_PROGRAM,
        &[1],
        vec![
            ws(*owner),
            w(associated_token_account(owner, mint)),
            r(*owner),
            r(*mint),
            r(SYSTEM_PROGRAM),
            r(TOKEN_PROGRAM),
        ],
    )
}

impl Vault {
    /// First creation is available only on the current vault program of the network.
    pub(crate) fn check_creation_program(&self, network: &str) -> Result<()> {
        if self.program != programs(network)?[0].0 {
            return Err(Error::unsupported(
                "A new wallet needs the current vault program",
            ));
        }
        Ok(())
    }

    /// The state PDA and its bump.
    pub fn state_and_bump(&self) -> (Address, u8) {
        Address::find_program_address(
            &[VAULT_SEED, self.owner.as_ref(), &self.instance],
            &self.program,
        )
    }
    /// The state PDA: the wallet's address.
    pub fn state(&self) -> Address {
        self.state_and_bump().0
    }
    /// The vault's token account: the associated token account of the state PDA.
    pub fn token_account(&self) -> Address {
        associated_token_account(&self.state(), &self.mint)
    }
    /// The seed of the check program's address: 32 characters that bind the policy instance.
    pub fn check_program_seed(&self) -> String {
        use sha2::{Digest as _, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"allowit-check-v1\0");
        hash.update(self.instance);
        let digest = hash.finalize();
        digest[..16].iter().map(|b| format!("{b:02x}")).collect()
    }
    /// The check program of a Custom wallet: the shared rules program of the network when its
    /// policy has a rules plan ([`Self::rules`]), and otherwise its own program
    /// ([`Self::own_check_program`]), the account that the owner creates from its own key with
    /// [`Self::check_program_seed`] under the upgradeable loader. The owner and the policy
    /// instance name it, as they name the vault, so an installation names its check program
    /// before anything is deployed, and nobody else can create an account there.
    pub fn check_program(&self) -> Address {
        self.rules.unwrap_or_else(|| self.own_check_program())
    }
    /// The check program of the wallet's own: the account that the owner creates from its own
    /// key with [`Self::check_program_seed`] under the upgradeable loader.
    pub fn own_check_program(&self) -> Address {
        Address::create_with_seed(&self.owner, &self.check_program_seed(), &UPGRADEABLE_LOADER)
            .expect("a 32-character seed and the loader are valid")
    }
    /// The buffer that holds the check program's code before the owner deploys it: an account
    /// of the server's key and the policy instance under the upgradeable loader. The server
    /// creates and writes it, then hands its authority to the owner.
    pub fn check_buffer(&self, server: &Address) -> Address {
        Address::create_with_seed(server, &self.check_buffer_seed(), &UPGRADEABLE_LOADER)
            .expect("a 32-character seed and the loader are valid")
    }
    /// The seed of the buffer's address: 32 characters that bind the owner and the policy
    /// instance.
    pub fn check_buffer_seed(&self) -> String {
        use sha2::{Digest as _, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"allowit-check-buffer-v1\0");
        hash.update(self.owner);
        hash.update(self.instance);
        hash.finalize()[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    /// The check state of a Custom wallet: the account of its check program at the address
    /// that the vault program derives from the vault's state. It holds the owner's values. Only
    /// the check program writes it, by the owner's instruction.
    pub fn check_state(&self) -> Address {
        check_state_address(&self.state(), &self.check_program())
    }
    /// The owner writes `values`, the stored form of the owner's values ([`check_values`]), to
    /// the check state of a Custom wallet. The check program takes the instruction only from
    /// the vault's owner, and only once the ledger holds the vault and the program: not in the
    /// transaction that deploys the program. The owner funds the check state for its size
    /// before this instruction in the same transaction. `created` is the slot of the vault's
    /// creation: the check program refuses the instruction for a vault of another creation,
    /// so what the owner signed for a wallet never writes to one that was created again at
    /// its address. `version` is the vault's version when the write runs: the program writes
    /// the values of a wallet once at each version, and only at the version that the write
    /// names, so a write that lands after an update or after another write of its version
    /// changes nothing. The creation's write names the vault's version then; an update's,
    /// the version that the update moves the vault to, in the same transaction before it.
    pub fn set_check_values(&self, created: u64, version: u32, values: &[u8]) -> Instruction {
        let mut data = Vec::with_capacity(13 + values.len());
        data.push(SET_CHECK_VALUES);
        data.extend_from_slice(&created.to_le_bytes());
        data.extend_from_slice(&version.to_le_bytes());
        data.extend_from_slice(values);
        Instruction::new_with_bytes(
            self.check_program(),
            &data,
            vec![
                r(self.state()),
                ws(self.owner),
                w(self.check_state()),
                r(SYSTEM_PROGRAM),
            ],
        )
    }
    /// The staging account of a Custom wallet: the account of its check program where the
    /// owner stages values that do not fit one transaction, part by part. No check reads it.
    pub fn check_staging(&self) -> Address {
        Address::find_program_address(
            &[self.state().as_ref(), CHECK_STAGING_SEED],
            &self.check_program(),
        )
        .0
    }
    /// The owner stages `part` of the stored values of `total` bytes at `offset`, under the id
    /// `id` of the whole values ([`staging_id`]). A part at offset 0 starts the staging again
    /// under its id; another part continues where the last one of the same id ended. The
    /// owner funds the staging account for the whole values before the first part, in the
    /// same transaction. `created` is the slot of the vault's creation: a staging of another
    /// creation is not continued.
    pub fn stage_check_values(
        &self,
        created: u64,
        id: &[u8; 32],
        total: u16,
        offset: u16,
        part: &[u8],
    ) -> Instruction {
        let mut data = Vec::with_capacity(1 + CHECK_STAGING_HEAD + part.len());
        data.push(STAGE_CHECK_VALUES);
        data.extend_from_slice(&created.to_le_bytes());
        data.extend_from_slice(id);
        data.extend_from_slice(&total.to_le_bytes());
        data.extend_from_slice(&offset.to_le_bytes());
        data.extend_from_slice(part);
        Instruction::new_with_bytes(
            self.check_program(),
            &data,
            vec![
                r(self.state()),
                ws(self.owner),
                w(self.check_staging()),
                r(SYSTEM_PROGRAM),
            ],
        )
    }
    /// The owner closes the check state and the staging account of a Custom wallet: their
    /// deposits return to the owner. The program reads the owner from the vault's state, so the
    /// close comes before the vault's own close, in the same transaction. A wallet's check is
    /// refused after it, until the owner writes values again. `created` is the slot of the
    /// vault's creation: the close never reaches a wallet created again at the address.
    /// The program takes the close only while the vault is paused: a write after it starts the
    /// check state again, and the vault's resume moves its version, so no payment that was
    /// signed before the close runs with what is written after it.
    pub fn close_check_values(&self, created: u64) -> Instruction {
        let mut data = vec![CLOSE_CHECK_VALUES];
        data.extend_from_slice(&created.to_le_bytes());
        Instruction::new_with_bytes(
            self.check_program(),
            &data,
            vec![
                r(self.state()),
                ws(self.owner),
                w(self.check_state()),
                w(self.check_staging()),
            ],
        )
    }
    /// The data assertion that binds an owner step to the vault's creation in the slot
    /// `created`: a vault that was created again at the address, even at the same version,
    /// fails it.
    pub fn creation_guard(&self, created: u64) -> Instruction {
        crate::native::account_data_guard(self.state(), 168, &created.to_le_bytes())
    }

    /// The data assertion of the creation's own write of the values to the check state: the
    /// check state is no account of the check program (`earlier` is `None`), or it names the
    /// earlier creation `earlier`, as the check state of a closed vault at the address does.
    /// A write of values of the vault's creation after the assertion was prepared fails it.
    pub fn first_values_guard(&self, earlier: Option<u64>) -> Instruction {
        match earlier {
            None => {
                crate::native::account_not_owned_guard(self.check_state(), &self.check_program())
            }
            Some(slot) => {
                crate::native::account_data_guard(self.check_state(), 33, &slot.to_le_bytes())
            }
        }
    }

    /// The owner commits the staged values of the id `id`: the check program writes them to
    /// the check state as [`Self::set_check_values`] writes its data, at the version `version`,
    /// closes the staging account and gives its lamports to the owner. It takes only a staging
    /// of that id, so the owner's signature of the commit is for exactly the values of the id.
    /// The owner funds the check state for its size before this instruction in the same
    /// transaction. `created` is the slot of the vault's creation: only a staging of that
    /// creation commits.
    pub fn commit_check_values(&self, created: u64, version: u32, id: &[u8; 32]) -> Instruction {
        let mut data = vec![COMMIT_CHECK_VALUES];
        data.extend_from_slice(&created.to_le_bytes());
        data.extend_from_slice(&version.to_le_bytes());
        data.extend_from_slice(id);
        Instruction::new_with_bytes(
            self.check_program(),
            &data,
            vec![
                r(self.state()),
                ws(self.owner),
                w(self.check_state()),
                r(SYSTEM_PROGRAM),
                w(self.check_staging()),
            ],
        )
    }
    /// The owner's associated token account of the mint: where owner steps move tokens.
    pub fn owner_token_account(&self) -> Address {
        associated_token_account(&self.owner, &self.mint)
    }

    fn instruction(&self, data: &VaultInstruction, accounts: Vec<AccountMeta>) -> Instruction {
        Instruction::new_with_borsh(self.program, data, accounts)
    }

    /// Create the state and the token account of a new vault. The owner signs and pays every
    /// deposit.
    pub fn initialize(
        &self,
        kind: WalletKind,
        agent: &Address,
        server: &Address,
        policy: &StoredPolicy,
    ) -> Result<Instruction> {
        Ok(self.instruction(
            &VaultInstruction::Initialize {
                instance_id: self.instance,
                kind: kind_byte(kind)?,
                agent: agent.to_bytes(),
                server: server.to_bytes(),
                source_hash: policy.source_hash,
                check_program: policy.check_program,
                rules: policy.rules.clone(),
                params: policy.params.clone(),
            },
            vec![
                w(self.state()),
                ws(self.owner),
                r(self.mint),
                w(self.token_account()),
                r(SYSTEM_PROGRAM),
                r(TOKEN_PROGRAM),
                r(ASSOCIATED_TOKEN_PROGRAM),
            ],
        ))
    }

    /// The agent's and the server's transfer of `amount` to `destination`, a token account of
    /// the mint, bound to the state's nonce, version and creation slot.
    #[allow(clippy::too_many_arguments)]
    pub fn execute(
        &self,
        agent: &Address,
        server: &Address,
        destination: &Address,
        amount: u64,
        bound: Bound,
        expires_at: i64,
        check: Option<(&Address, Option<&Address>)>,
    ) -> Instruction {
        let mut accounts = vec![
            w(self.state()),
            rs(*agent),
            rs(*server),
            r(self.mint),
            w(self.token_account()),
            w(*destination),
            r(TOKEN_PROGRAM),
        ];
        if let Some((program, state)) = check {
            accounts.push(r(*program));
            if let Some(state) = state {
                accounts.push(w(*state));
            }
        }
        self.instruction(
            &VaultInstruction::Execute {
                amount,
                nonce: bound.nonce,
                version: bound.version,
                created_slot: bound.created_slot,
                expires_at,
            },
            accounts,
        )
    }

    /// Pause or resume at the next version.
    pub fn set_pause(&self, paused: bool, version: u32) -> Instruction {
        self.instruction(
            &VaultInstruction::SetPause { paused, version },
            vec![w(self.state()), rs(self.owner)],
        )
    }

    fn owner_transfer_accounts(&self) -> Vec<AccountMeta> {
        vec![
            w(self.state()),
            ws(self.owner),
            r(self.mint),
            w(self.token_account()),
            w(self.owner_token_account()),
            r(TOKEN_PROGRAM),
        ]
    }

    /// Pause at the next version and move the whole balance to the owner's token account.
    pub fn stop(&self, version: u32) -> Instruction {
        self.instruction(
            &VaultInstruction::Stop { version },
            self.owner_transfer_accounts(),
        )
    }

    /// Move `amount` to `to`, a token account of the mint that the owner owns.
    pub fn recover(&self, amount: u64, to: &Address) -> Instruction {
        let mut accounts = self.owner_transfer_accounts();
        accounts[4] = w(*to);
        self.instruction(&VaultInstruction::Recover { amount }, accounts)
    }

    /// The owner's transfer of `amount` from the owner's token account into the vault.
    pub fn deposit(&self, amount: u64) -> Instruction {
        let mut data = vec![12u8];
        data.extend_from_slice(&amount.to_le_bytes());
        data.push(DECIMALS);
        Instruction::new_with_bytes(
            TOKEN_PROGRAM,
            &data,
            vec![
                w(self.owner_token_account()),
                r(self.mint),
                w(self.token_account()),
                rs(self.owner),
            ],
        )
    }

    /// Reconstruct the ATA creation instruction in historical vault payment packets.
    pub(crate) fn legacy_payee_guard(&self, funder: &Address, payee: &Address) -> Instruction {
        Instruction::new_with_bytes(
            ASSOCIATED_TOKEN_PROGRAM,
            &[1],
            vec![
                ws(*funder),
                w(associated_token_account(payee, &self.mint)),
                r(*payee),
                r(self.mint),
                r(SYSTEM_PROGRAM),
                r(TOKEN_PROGRAM),
            ],
        )
    }

    /// The check that ties a deposit to a vault that exists: the vault's `Recover` of nothing
    /// to the owner's token account. The program loads the state at this owner's and
    /// instance's address, takes the owner's signature, reads the vault's token account and
    /// moves nothing. It fails when the state is closed, so a deposit in the same transaction
    /// never lands in a token account that no vault controls. [`Self::fund_step`] adds the
    /// assertions of the reviewed creation and settings.
    pub fn holds_state(&self) -> Instruction {
        self.recover(0, &self.owner_token_account())
    }

    /// Bind an owner action to the prepared creation and settings. The assertions skip the
    /// payment nonce, spending figures and kept Custom state, which change during use.
    /// `check_prefix`, for a Custom wallet, is the head and the values of its check state as the
    /// ledger holds them ([`check_state_prefix`]): the creation, the version of the last write
    /// and the values, in the layout that the check program wrote.
    fn settings_guards(
        &self,
        state: &VaultState,
        check_prefix: Option<&[u8]>,
    ) -> Result<Vec<Instruction>> {
        use crate::native::account_data_guard;

        let data = borsh::to_vec(state)
            .map_err(|_| Error::config("The vault's settings could not be encoded"))?;
        let wallet = self.state();
        // ABI 3 stores the nonce and figures between its fixed head and policy.
        let mut instructions = vec![
            account_data_guard(wallet, 0, &data[..240]),
            account_data_guard(wallet, 312, &data[312..]),
        ];
        if let Some(prefix) = check_prefix {
            let created = check_state_prefix(prefix, &wallet)
                .filter(|held| held.len() == prefix.len())
                .and_then(|held| held.get(33..41))
                .map(|slot| u64::from_le_bytes(slot.try_into().expect("8 bytes")))
                .ok_or_else(|| Error::config("The wallet's check state is unreadable"))?;
            if created != state.created_slot {
                return Err(Error::config(
                    "The wallet's check state is of another creation of the wallet",
                ));
            }
            instructions.push(account_data_guard(self.check_state(), 0, prefix));
        }
        Ok(instructions)
    }

    /// Fund the vault only while its settings match the prepared state.
    pub fn fund_step(
        &self,
        state: &VaultState,
        check_prefix: Option<&[u8]>,
        amount: u64,
    ) -> Result<Vec<Instruction>> {
        let mut instructions = vec![self.holds_state()];
        instructions.extend(self.settings_guards(state, check_prefix)?);
        instructions.push(self.deposit(amount));
        Ok(instructions)
    }

    /// Restore spending authority only for the reviewed vault creation and settings.
    pub fn resume_step(
        &self,
        state: &VaultState,
        check_prefix: Option<&[u8]>,
        version: u32,
    ) -> Result<Vec<Instruction>> {
        let mut instructions = self.settings_guards(state, check_prefix)?;
        instructions.push(self.set_pause(false, version));
        Ok(instructions)
    }

    /// Open the owner's associated token account of the mint if it is not open: the account
    /// that `stop` and `close` move the balance to. The owner pays its deposit.
    pub fn open_owner_token_account(&self) -> Instruction {
        open_associated_token_account(&self.owner, &self.mint)
    }

    /// The vault's share account of `share_mint`: the associated token account of the state.
    pub fn share_account(&self, share_mint: &Address) -> Address {
        associated_token_account(&self.state(), share_mint)
    }

    /// The agent's and the server's deposit into, or redeem from, the tokenized vault
    /// `tokenized`: `op` is [`DEPOSIT`] or [`REDEEM`], `amount` the assets or the shares,
    /// `min_out` the fewest shares or assets back, `conversion` the most that the conversion
    /// may lose in asset units. Bound to the state's nonce, version and creation slot.
    #[allow(clippy::too_many_arguments)]
    pub fn vault_op(
        &self,
        agent: &Address,
        server: &Address,
        tokenized: &Tokenized,
        op: u8,
        amount: u64,
        min_out: u64,
        conversion: u64,
        bound: Bound,
        expires_at: i64,
    ) -> Instruction {
        self.instruction(
            &VaultInstruction::VaultOp {
                op,
                amount,
                min_out,
                conversion,
                nonce: bound.nonce,
                version: bound.version,
                created_slot: bound.created_slot,
                expires_at,
            },
            vec![
                w(self.state()),
                rs(*agent),
                rs(*server),
                r(self.mint),
                w(self.token_account()),
                w(tokenized.share_mint),
                w(self.share_account(&tokenized.share_mint)),
                r(TOKENIZED_VAULT_PROGRAM),
                r(tokenized.state),
                w(tokenized.assets),
                r(TOKEN_PROGRAM),
            ],
        )
    }

    /// Open the vault's share account of `share_mint` if it is not open; `funder` pays its
    /// deposit. The Associated Token Account program's idempotent creation.
    pub fn open_share_account(&self, funder: &Address, share_mint: &Address) -> Instruction {
        Instruction::new_with_bytes(
            ASSOCIATED_TOKEN_PROGRAM,
            &[1],
            vec![
                ws(*funder),
                w(self.share_account(share_mint)),
                r(self.state()),
                r(*share_mint),
                r(SYSTEM_PROGRAM),
                r(TOKEN_PROGRAM),
            ],
        )
    }

    /// The owner's associated token account of `share_mint`: where the owner's share recovery
    /// moves shares.
    pub fn owner_share_account(&self, share_mint: &Address) -> Address {
        associated_token_account(&self.owner, share_mint)
    }

    /// Open the owner's associated token account of `share_mint` if it is not open. The owner
    /// pays its deposit.
    pub fn open_owner_share_account(&self, share_mint: &Address) -> Instruction {
        Instruction::new_with_bytes(
            ASSOCIATED_TOKEN_PROGRAM,
            &[1],
            vec![
                ws(self.owner),
                w(self.owner_share_account(share_mint)),
                r(self.owner),
                r(*share_mint),
                r(SYSTEM_PROGRAM),
                r(TOKEN_PROGRAM),
            ],
        )
    }

    /// The owner moves `shares` of the vault's share account of `share_mint` to the owner's
    /// associated token account of that mint. The program closes an emptied share account and
    /// gives its lamports to the owner; it reads the owner's account only when shares move.
    pub fn recover_shares(&self, share_mint: &Address, shares: u64) -> Instruction {
        self.instruction(
            &VaultInstruction::RecoverShares { shares },
            vec![
                w(self.state()),
                ws(self.owner),
                r(*share_mint),
                w(self.share_account(share_mint)),
                w(self.owner_share_account(share_mint)),
                r(TOKEN_PROGRAM),
            ],
        )
    }

    /// Replace the roles and the policy at the next version. The owner pays a larger state or
    /// is refunded a smaller one.
    pub fn update_policy(
        &self,
        version: u32,
        agent: &Address,
        server: &Address,
        policy: &StoredPolicy,
    ) -> Instruction {
        self.instruction(
            &VaultInstruction::UpdatePolicy {
                version,
                agent: agent.to_bytes(),
                server: server.to_bytes(),
                source_hash: policy.source_hash,
                check_program: policy.check_program,
                rules: policy.rules.clone(),
                params: policy.params.clone(),
            },
            vec![w(self.state()), ws(self.owner), r(SYSTEM_PROGRAM)],
        )
    }

    /// The owner's recovery of every share of the vault's share account of `share_mint`, as one
    /// transaction carries it before its memo: the owner's share account opened, at the owner's
    /// cost, when `opens` (the wallet holds shares), then `RecoverShares` of the whole balance at
    /// execution, which closes the emptied share account.
    pub fn recover_shares_step(&self, share_mint: &Address, opens: bool) -> Vec<Instruction> {
        let mut ixs = Vec::new();
        if opens {
            ixs.push(self.open_owner_share_account(share_mint));
        }
        ixs.push(self.recover_shares(share_mint, u64::MAX));
        ixs
    }

    /// Conditionally recover a listed vault's shares using the immutable shared rules program.
    fn recover_shares_if_present(&self, helper: Address, share_mint: &Address) -> Instruction {
        let mut accounts = self.recover_shares(share_mint, u64::MAX).accounts;
        accounts.extend([
            r(ASSOCIATED_TOKEN_PROGRAM),
            r(SYSTEM_PROGRAM),
            r(self.program),
        ]);
        Instruction::new_with_bytes(helper, &[5], accounts)
    }

    /// The owner's close of the vault whose next version is `version`, as one transaction carries
    /// it before its memo. A data assertion binds the vault's creation slot `created`. A vault
    /// of a program that runs vault operations then recovers every share of each tokenized
    /// vault of `known` except for the wallet's asset mint, in order, whatever the ledger holds
    /// when the step is prepared: the idempotent creation of the wallet's share account and of
    /// the owner's, both
    /// at the owner's cost, then `RecoverShares` of the whole balance at execution. An empty share
    /// account closes and its deposit returns to the owner; the owner's share account stays, as
    /// the owner's own. A vault of an earlier program has no shares, and its close has no
    /// recovery. Then the owner's token account is opened if it is not.
    ///
    /// A wallet of the shared rules program ([`Self::rules`]) closes its check state and its
    /// staging account next ([`Self::close_check_values`] of the creation slot `created`): their
    /// deposits return to the owner with the vault's own. The rules program reads the owner from
    /// the vault's state, which the vault's close removes, and takes the close only of a paused
    /// wallet: a wallet that is not paused (`paused`) is paused first, at `version`, and the
    /// vault's close is then one version later. Last, the vault closes.
    pub fn close_step(
        &self,
        version: u32,
        created: u64,
        paused: bool,
        known: &[Address],
    ) -> Result<Vec<Instruction>> {
        self.close_step_with_recovery(version, created, paused, known, None)
    }

    /// The close with conditional recovery when the network has the immutable helper: with
    /// `helper`, each listed vault's shares are recovered by the helper's instruction `5`,
    /// which reads the wallet's share account at execution, in place of the idempotent
    /// openings and `RecoverShares`.
    pub fn close_step_with_recovery(
        &self,
        version: u32,
        created: u64,
        paused: bool,
        known: &[Address],
        helper: Option<Address>,
    ) -> Result<Vec<Instruction>> {
        self.close_step_with_check(
            version,
            created,
            paused,
            known,
            helper,
            self.rules.is_some(),
        )
    }

    /// [`Self::close_step_with_recovery`] that closes the check state of a Custom wallet when
    /// `close_check`: a wallet of the shared rules program always, one of a check program of
    /// its own where that program takes the close.
    pub(crate) fn close_step_with_check(
        &self,
        version: u32,
        created: u64,
        paused: bool,
        known: &[Address],
        helper: Option<Address>,
        close_check: bool,
    ) -> Result<Vec<Instruction>> {
        let mut ixs = vec![self.creation_guard(created)];
        if runs_vault_ops(&self.program) {
            for state in known {
                let share_mint = Tokenized::of(state, &self.mint).share_mint;
                if share_mint == self.mint {
                    continue;
                }
                if let Some(helper) = helper {
                    ixs.push(self.recover_shares_if_present(helper, &share_mint));
                } else {
                    ixs.push(self.open_share_account(&self.owner, &share_mint));
                    ixs.push(self.open_owner_share_account(&share_mint));
                    ixs.push(self.recover_shares(&share_mint, u64::MAX));
                }
            }
        }
        ixs.push(self.open_owner_token_account());
        let mut version = version;
        if close_check {
            if !paused {
                ixs.push(self.set_pause(true, version));
                version = version
                    .checked_add(1)
                    .ok_or_else(|| Error::usage("The vault's version is out of range"))?;
            }
            ixs.push(self.close_check_values(created));
        }
        ixs.push(self.close(version));
        Ok(ixs)
    }

    /// Move the balance to the owner, close the token account and the state at the next
    /// version; every lamport returns to the owner.
    pub fn close(&self, version: u32) -> Instruction {
        self.instruction(
            &VaultInstruction::Close { version },
            self.owner_transfer_accounts(),
        )
    }
}

/// What an `Execute` binds of the state it was built against.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Bound {
    pub nonce: u64,
    pub version: u32,
    pub created_slot: u64,
}

impl From<&VaultState> for Bound {
    fn from(state: &VaultState) -> Self {
        Self {
            nonce: state.nonce,
            version: state.version,
            created_slot: state.created_slot,
        }
    }
}

/// The first byte of the instruction that writes a Custom wallet's values to its check state.
pub const SET_CHECK_VALUES: u8 = 0;
/// The first byte of the owner's instruction that stages a part of the values.
pub const STAGE_CHECK_VALUES: u8 = 1;
/// The first byte of the owner's instruction that commits the staged values.
pub const COMMIT_CHECK_VALUES: u8 = 2;

/// Bind a values write or commit to the UpdatePolicy immediately before it. Updating an
/// existing check state needs the Instructions sysvar in place of System, which allocates
/// the account on its first write.
pub fn bind_check_values_update(mut write: Instruction) -> Instruction {
    write.accounts[3] = r(address!("Sysvar1nstructions1111111111111111111111111"));
    write
}
/// The first byte of the owner's instruction that closes a check state and its staging account.
/// Not 3: a check starts with the vault's ABI byte, 3.
pub const CLOSE_CHECK_VALUES: u8 = 4;
/// The seed of a wallet's staging account, after the vault state's address.
pub const CHECK_STAGING_SEED: &[u8] = b"staging";
/// The bytes of a staging account before the values: the slot of the vault's creation as
/// `u64`, the id of the staging, then the length of the whole values and the bytes written so
/// far, each as `u16`.
pub const CHECK_STAGING_HEAD: usize = 44;
/// The most stored bytes of values that the owner writes with one instruction
/// ([`Vault::set_check_values`]): they fit the creation's transaction and an update's, beside
/// the compute-unit price of zero that every owner's step names. More are staged in parts and
/// committed.
pub const DIRECT_VALUES: usize = 556;
/// The most bytes of one staged part: a part, its deposit, the owner's tag and the step's
/// compute-unit price of zero fit one packet.
pub const STAGED_PART: usize = 716;
/// The most bytes of the first staged part of a creation: the part, its deposit, the
/// assertion that the check state holds no values of the creation and the owner's tag fit one
/// packet.
pub const FIRST_STAGED_PART: usize = STAGED_PART - 128;

/// How a rail splits the stored bytes of a Custom wallet's values over the owner's steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ValueSizes {
    /// The most bytes that one instruction writes.
    pub direct: usize,
    /// The most bytes of one staged part.
    pub part: usize,
}
impl ValueSizes {
    /// The sizes of the steps that this rail prepares.
    pub const CURRENT: Self = Self {
        direct: DIRECT_VALUES,
        part: STAGED_PART,
    };
    /// The sizes of an earlier release, whose steps name no compute-unit price. The owner's
    /// client still takes the steps of such a server; this rail prepares none.
    pub const EARLIER: Self = Self {
        direct: 600,
        part: 760,
    };

    /// The most bytes of the first staged part of a creation ([`FIRST_STAGED_PART`]).
    pub const fn first_part(self) -> usize {
        self.part - (STAGED_PART - FIRST_STAGED_PART)
    }
}

/// The id of the staging of the stored values `values`: their SHA-256. Every part and the
/// commit name it, and the check program commits only a staging of the id that the commit
/// names. The owner's client signs a part or a commit only with the id of the installation's
/// own values, so no part that the owner signed for other values is committed with them.
pub fn staging_id(values: &[u8]) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(values).into()
}

/// The staged values of the staging account bytes `data`: the slot of the vault's creation
/// that the staging names, the id of the staging, the length of the whole values and the part
/// that is written so far.
pub fn staged(data: &[u8]) -> Option<(u64, [u8; 32], usize, &[u8])> {
    let head = data.get(..CHECK_STAGING_HEAD)?;
    let created = u64::from_le_bytes(head[..8].try_into().ok()?);
    let id: [u8; 32] = head[8..40].try_into().ok()?;
    let total = usize::from(u16::from_le_bytes([head[40], head[41]]));
    let written = usize::from(u16::from_le_bytes([head[42], head[43]]));
    if written > total || data.len() != CHECK_STAGING_HEAD + total {
        return None;
    }
    Some((
        created,
        id,
        total,
        &data[CHECK_STAGING_HEAD..CHECK_STAGING_HEAD + written],
    ))
}
/// The first byte of a check state that a check program of this revision wrote.
pub const CHECK_STATE_LAYOUT: u8 = 4;
/// The bytes of a check state before the stored values: its layout byte, the vault state's
/// address, the slot of that vault's creation as `u64`, the vault's version at the last write
/// of the values as `u32` and the length of the stored values as `u16`. After the values comes
/// the policy's kept state, its length as `u16` first, in a room for every state key at its
/// bound.
pub const CHECK_STATE_HEAD: usize = 47;
/// The first byte of a check state that the earlier shared rules program and earlier authored
/// check programs write: the head of this layout has no version, and is
/// [`EARLIER_CHECK_STATE_HEAD`] bytes.
pub const EARLIER_CHECK_STATE_LAYOUT: u8 = 3;
/// The bytes of the head of a check state of the earlier layout.
pub const EARLIER_CHECK_STATE_HEAD: usize = 43;
/// The most bytes of the stored form of one state value that a check program keeps.
pub const MAX_STATE_VALUE: usize = 64;
/// The most state keys that a check program keeps.
pub const MAX_KEPT_KEYS: usize = 8;
/// The most bytes of a check state that the rail writes and reads. The head, the kept state's
/// two lengths and the room of eight keys of 32 bytes are 893 bytes, so the values of one
/// transaction fit beside them; [`check_state_len`] refuses what does not.
pub const MAX_CHECK_STATE: usize = 2_048;

/// The state keys that the check program of the policy `source` keeps on chain, in key order,
/// each with whether its value lives one daily window: the keys that Core's derivation gives
/// the chain. A source with more of them than a check program keeps is refused.
pub fn kept_keys(source: &str) -> Result<Vec<(String, bool)>> {
    let derived = allowit_core::policy_source::derive(source)
        .map_err(|error| Error::usage(format!("The policy source cannot be derived: {error}")))?;
    let keys: Vec<(String, bool)> = derived
        .state
        .into_iter()
        .filter(|entry| entry.keeper == allowit_core::policy_source::Keeper::Chain)
        .map(|entry| (entry.key, entry.daily))
        .collect();
    if keys.len() > MAX_KEPT_KEYS {
        return Err(Error::usage(format!(
            "The policy keeps {} state keys on chain, and a Custom wallet on Solana keeps at most {MAX_KEPT_KEYS}",
            keys.len()
        )));
    }
    Ok(keys)
}

/// The bytes of the check state of a wallet of the policy `source` that holds `values` stored
/// bytes of the owner's values: the head, the values, and the room of the policy's kept state.
pub fn check_state_len(source: &str, values: usize) -> Result<usize> {
    let keys = kept_keys(source)?;
    let len = CHECK_STATE_HEAD + values + 2 + kept_room(keys.iter().map(|(key, _)| key.as_str()));
    if len > MAX_CHECK_STATE {
        return Err(Error::usage(format!(
            "The wallet's values and state need {len} bytes of check state; the rail holds at most {MAX_CHECK_STATE}"
        )));
    }
    Ok(len)
}

/// The bytes of the stored form of the kept state of the state keys `keys` with every key
/// present and every value at its bound: the room that a check program allocates for it, after
/// the kept state's length.
pub fn kept_room<'a>(keys: impl IntoIterator<Item = &'a str>) -> usize {
    2 + keys
        .into_iter()
        .map(|key| 1 + key.len() + 8 + MAX_STATE_VALUE)
        .sum::<usize>()
}

/// A check state as a check program wrote it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckState<'a> {
    /// The slot in which the vault of this check state was created. A vault that its owner
    /// closed and created again is at the same address with another creation slot, and the
    /// check state of the closed one is not its own: the check program refuses it, and the
    /// owner's next write starts it again.
    pub created_slot: u64,
    /// The vault's version at the last write of the values; `None` in the earlier layout,
    /// which does not record it.
    pub written_at: Option<u32>,
    /// The owner's values in their stored form.
    pub values: &'a [u8],
    /// The policy's kept state in its stored form.
    pub kept: &'a [u8],
}

/// The check state bytes `data` of the vault at `state`, or `None` when the bytes are not what
/// a check program writes for a vault at that address. The caller compares
/// [`CheckState::created_slot`] with the vault's own.
/// A check state of the earlier layout is read without a write version.
pub fn check_state_parts<'a>(data: &'a [u8], state: &Address) -> Option<CheckState<'a>> {
    let (head_len, written_at) = match *data.first()? {
        CHECK_STATE_LAYOUT => (
            CHECK_STATE_HEAD,
            Some(u32::from_le_bytes(data.get(41..45)?.try_into().ok()?)),
        ),
        EARLIER_CHECK_STATE_LAYOUT => (EARLIER_CHECK_STATE_HEAD, None),
        _ => return None,
    };
    let head = data.get(..head_len)?;
    if head[1..33] != *state.as_ref() {
        return None;
    }
    let created_slot = u64::from_le_bytes(head[33..41].try_into().ok()?);
    let values_end =
        head_len + usize::from(u16::from_le_bytes([head[head_len - 2], head[head_len - 1]]));
    let values = data.get(head_len..values_end)?;
    let len = data.get(values_end..values_end + 2)?;
    let kept_at = values_end + 2;
    let kept = data.get(kept_at..kept_at + usize::from(u16::from_le_bytes([len[0], len[1]])))?;
    Some(CheckState {
        created_slot,
        written_at,
        values,
        kept,
    })
}

/// The head and the stored values of the check state bytes `data` of the vault at `state`, in
/// the layout that the check program wrote: what an owner's deposit or resume asserts of a
/// Custom wallet's check state. `None` when the bytes are not a check state of that vault.
pub fn check_state_prefix<'a>(data: &'a [u8], state: &Address) -> Option<&'a [u8]> {
    let head_len = match *data.first()? {
        CHECK_STATE_LAYOUT => CHECK_STATE_HEAD,
        EARLIER_CHECK_STATE_LAYOUT => EARLIER_CHECK_STATE_HEAD,
        _ => return None,
    };
    let head = data.get(..head_len)?;
    if head[1..33] != *state.as_ref() {
        return None;
    }
    let end = head_len + usize::from(u16::from_le_bytes([head[head_len - 2], head[head_len - 1]]));
    data.get(..end)
}

/// The kept state of its stored form `kept`: each state key with the last second of its window
/// (0 for a lasting key) and its value. The form is the check program's: `count: u16`, then the
/// entries in ascending key order, each `key length: u8`, the key, the end as `u64` and a
/// stored value ([`check_values`]) of at most [`MAX_STATE_VALUE`] bytes. As the check program,
/// it reads nothing from bytes that are not that form.
pub fn kept_state(kept: &[u8]) -> Option<BTreeMap<String, (u64, AllowitValue)>> {
    let mut rest = kept;
    let count = u16::from_le_bytes(take(&mut rest, 2)?.try_into().ok()?);
    if usize::from(count) > MAX_KEPT_KEYS {
        return None;
    }
    let mut out = BTreeMap::new();
    for _ in 0..count {
        let len = usize::from(take(&mut rest, 1)?[0]);
        let key = std::str::from_utf8(take(&mut rest, len)?).ok()?.to_owned();
        let symbol = (1..=32).contains(&key.len())
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !symbol || out.last_key_value().is_some_and(|(last, _)| *last >= key) {
            return None;
        }
        let end = u64::from_le_bytes(take(&mut rest, 8)?.try_into().ok()?);
        let before = rest.len();
        let value = get_check_value(&mut rest, 0)?;
        if before - rest.len() > MAX_STATE_VALUE || allowit_core::check_value(&value).is_err() {
            return None;
        }
        out.insert(key, (end, value));
    }
    rest.is_empty().then_some(out)
}

/// The next `len` bytes of `rest`.
fn take<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if rest.len() < len {
        return None;
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Some(head)
}

/// One stored value, as [`put_check_value`] writes it.
fn get_check_value(rest: &mut &[u8], depth: u8) -> Option<AllowitValue> {
    Some(match take(rest, 1)?[0] {
        0 => AllowitValue::Int(i128::from_le_bytes(take(rest, 16)?.try_into().ok()?)),
        1 => AllowitValue::Bool(match take(rest, 1)?[0] {
            0 => false,
            1 => true,
            _ => return None,
        }),
        2 => {
            let len = usize::from(u16::from_le_bytes(take(rest, 2)?.try_into().ok()?));
            AllowitValue::Str(std::str::from_utf8(take(rest, len)?).ok()?.into())
        }
        3 => {
            let len = usize::from(take(rest, 1)?[0]);
            AllowitValue::Addr(allowit_core::Address::new(
                std::str::from_utf8(take(rest, len)?).ok()?,
            ))
        }
        4 if depth < 4 => {
            let count = u16::from_le_bytes(take(rest, 2)?.try_into().ok()?);
            let mut items = Vec::new();
            for _ in 0..count {
                items.push(get_check_value(rest, depth + 1)?);
            }
            AllowitValue::List(items.into_iter().collect())
        }
        _ => return None,
    })
}

/// The stored form of the owner's values of a Custom wallet, as its check program reads them
/// from the check state: canonical, so one set of values has one form. All integers are
/// little-endian. `count: u16`, then the entries in ascending key order, each `key length: u8`,
/// the key and a value. A value is a tag and its body: `0` an `i128`, `1` a flag byte, `2` a
/// text (`length: u16` and UTF-8 bytes), `3` an address (`length: u8` and its base58 text), `4`
/// a list (`count: u16` and its values, at most four lists deep).
///
/// Core checks the values first, as the check program's evaluation does: values that the
/// program would refuse are refused here, before an owner signs for them.
pub fn check_values(params: &BTreeMap<String, PolicyValue>) -> Result<Vec<u8>> {
    let mut stored = allowit_core::AllowitMap::new();
    for (key, value) in params {
        stored.insert(key.as_str().into(), value.0.clone());
    }
    allowit_core::check_params(&stored, allowit_core::AllowitTier::Custom).map_err(|error| {
        Error::usage(format!(
            "The wallet refuses these params ({error:?}): correct them before deploying"
        ))
    })?;
    let count = u16::try_from(params.len()).map_err(|_| invalid_param("*", "too many params"))?;
    let mut out = count.to_le_bytes().to_vec();
    // A `BTreeMap` gives the keys in ascending order.
    for (key, value) in params {
        let len = u8::try_from(key.len()).map_err(|_| invalid_param(key, "the key is too long"))?;
        out.push(len);
        out.extend_from_slice(key.as_bytes());
        put_check_value(&mut out, key, &value.0, 0)?;
    }
    Ok(out)
}

/// Read the canonical values written to a Custom wallet's check state.
pub(crate) fn read_check_values(bytes: &[u8]) -> Result<BTreeMap<String, PolicyValue>> {
    fn read(mut rest: &[u8]) -> Option<BTreeMap<String, PolicyValue>> {
        let count = u16::from_le_bytes(take(&mut rest, 2)?.try_into().ok()?);
        let mut values = BTreeMap::new();
        for _ in 0..count {
            let len = usize::from(take(&mut rest, 1)?[0]);
            let key = std::str::from_utf8(take(&mut rest, len)?).ok()?;
            let value = get_check_value(&mut rest, 0)?;
            if values.insert(key.to_owned(), PolicyValue(value)).is_some() {
                return None;
            }
        }
        rest.is_empty().then_some(values)
    }
    read(bytes)
        .filter(|values| check_values(values).is_ok_and(|canonical| canonical == bytes))
        .ok_or_else(|| Error::config("The wallet's check values are unreadable"))
}

fn put_check_value(out: &mut Vec<u8>, key: &str, value: &AllowitValue, depth: u8) -> Result<()> {
    match value {
        AllowitValue::Int(value) => {
            out.push(0);
            out.extend_from_slice(&value.to_le_bytes());
        }
        AllowitValue::Bool(value) => out.extend_from_slice(&[1, u8::from(*value)]),
        AllowitValue::Str(text) => {
            let text = text.as_str().as_bytes();
            let len =
                u16::try_from(text.len()).map_err(|_| invalid_param(key, "a text is too long"))?;
            out.push(2);
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(text);
        }
        AllowitValue::Addr(address) => {
            // The check program compares an address by its text: only the one text that the
            // ledger's address has is stored.
            let text = address.as_str();
            let parsed: Address = text
                .parse()
                .map_err(|_| invalid_param(key, "an entry is not a Solana address"))?;
            if parsed.to_string() != text {
                return Err(invalid_param(key, "an entry is not a Solana address"));
            }
            out.push(3);
            out.push(u8::try_from(text.len()).expect("a base58 address has at most 44 bytes"));
            out.extend_from_slice(text.as_bytes());
        }
        AllowitValue::List(items) => {
            if depth == 4 {
                return Err(invalid_param(key, "its lists are too deep"));
            }
            let items = items.as_slice();
            let count =
                u16::try_from(items.len()).map_err(|_| invalid_param(key, "a list is too long"))?;
            out.push(4);
            out.extend_from_slice(&count.to_le_bytes());
            for item in items {
                put_check_value(out, key, item, depth + 1)?;
            }
        }
    }
    Ok(())
}

fn invalid_param(key: &str, what: &str) -> Error {
    Error::usage(format!(
        "The param {key} cannot be stored by the vault: {what}"
    ))
}

fn address_bytes(key: &str, value: &AllowitValue) -> Result<[u8; 32]> {
    let AllowitValue::Addr(address) = value else {
        return Err(invalid_param(key, "each entry is an address"));
    };
    address
        .as_str()
        .parse::<Address>()
        .map(|address| address.to_bytes())
        .map_err(|_| invalid_param(key, "an entry is not a Solana address"))
}

/// The value of rule `index` as the vault stores it. The types follow the program's decoding:
/// amounts as `i128`, `call_limit` as a count, `expires_at` as a Unix time, `destinations` and
/// `tokens` as 32-byte addresses, `operations` as `*` or a list of names.
fn param(index: u8, key: &str, value: &PolicyValue) -> Result<Param> {
    let int = |value: &AllowitValue| match value {
        AllowitValue::Int(value) => Ok(*value),
        _ => Err(invalid_param(key, "it is a whole number")),
    };
    Ok(match index {
        0..=3 => Param::Amount(int(&value.0)?),
        4 => Param::Count(
            u64::try_from(int(&value.0)?).map_err(|_| invalid_param(key, "out of range"))?,
        ),
        5 | 6 => {
            let AllowitValue::List(entries) = &value.0 else {
                return Err(invalid_param(key, "it is a list of addresses"));
            };
            Param::Addresses(
                entries
                    .as_slice()
                    .iter()
                    .map(|entry| address_bytes(key, entry))
                    .collect::<Result<_>>()?,
            )
        }
        7 => Param::Expiry(
            i64::try_from(int(&value.0)?).map_err(|_| invalid_param(key, "out of range"))?,
        ),
        8 => match &value.0 {
            AllowitValue::Str(text) if text.as_str() == "*" => Param::Operations(Operations::Any),
            AllowitValue::List(names) => Param::Operations(Operations::Names(
                names
                    .as_slice()
                    .iter()
                    .map(|name| match name {
                        AllowitValue::Str(name) => Ok(name.as_str().to_owned()),
                        _ => Err(invalid_param(key, "each entry is an operation name")),
                    })
                    .collect::<Result<_>>()?,
            )),
            _ => return Err(invalid_param(key, "it is * or a list of operation names")),
        },
        _ => return Err(invalid_param(key, "it is not a standard param")),
    })
}

/// The standard rules that a Standard vault of `source` enforces on chain: the canonical
/// checks that Core's derivation keeps on chain, in source order. A param that no kept check
/// reads activates nothing.
pub fn standard_rules(source: &str) -> Result<Vec<String>> {
    let derived = allowit_core::policy_source::derive(source)
        .map_err(|error| Error::usage(format!("The policy source cannot be derived: {error}")))?;
    Ok(derived
        .kept
        .into_iter()
        .filter(|check| STANDARD_PARAMS.contains(&check.as_str()))
        .collect())
}

/// The rules and values that a Standard vault stores for `rules` (standard param names, in the
/// owner's order) with their values in `params`. A rule without a value is refused, as the
/// program refuses it; a param that no rule names stays off chain.
pub fn standard_policy(
    rules: &[String],
    params: &BTreeMap<String, PolicyValue>,
) -> Result<(Vec<u8>, Vec<Param>)> {
    let mut indices = Vec::with_capacity(rules.len());
    let mut values = Vec::with_capacity(rules.len());
    for rule in rules {
        let index = STANDARD_PARAMS
            .iter()
            .position(|key| key == rule)
            .ok_or_else(|| invalid_param(rule, "it is not a standard param"))?;
        let index = u8::try_from(index).expect("nine standard params");
        if indices.contains(&index) {
            return Err(invalid_param(rule, "it is named twice"));
        }
        let value = params
            .get(rule)
            .ok_or_else(|| invalid_param(rule, "it has no value"))?;
        values.push(param(index, rule, value)?);
        indices.push(index);
    }
    // The program checks the stored values with Core before it takes them: so does the rail,
    // before an owner signs a creation or an update that would fail on chain.
    let mut stored = allowit_core::AllowitMap::new();
    for rule in rules {
        stored.insert(rule.as_str().into(), params[rule].0.clone());
    }
    allowit_core::check_params(&stored, allowit_core::AllowitTier::Standard).map_err(|error| {
        Error::usage(format!(
            "The vault refuses these params ({error:?}): correct them before deploying"
        ))
    })?;
    Ok((indices, values))
}

/// The vault's refusal codes: Allowit's wallet error codes, the same on every rail.
pub const ERRORS: &[(u32, &str, &str)] = &[
    (
        1,
        "InvalidState",
        "the state or token account is not this wallet's",
    ),
    (2, "InvalidParam", "the owner's rules or params are invalid"),
    (
        3,
        "UnsupportedAsset",
        "the mint is not a 6-decimal SPL Token mint",
    ),
    (
        4,
        "InvalidActor",
        "a signer is not the wallet's owner, agent or server",
    ),
    (
        5,
        "StaleRequest",
        "the request was built against another version, nonce or creation slot of the wallet",
    ),
    (6, "Paused", "the owner paused the wallet"),
    (7, "Expired", "the request expired"),
    (8, "InvalidAmount", "the amount is zero"),
    (
        9,
        "InvalidRecipient",
        "the destination is not a token account of the wallet's mint, or is the wallet's own",
    ),
    (11, "Overflow", "an amount overflowed"),
    (
        14,
        "InsufficientFunds",
        "the wallet's balance is below the amount",
    ),
    (
        16,
        "UnsupportedOperation",
        "the wallet does not run this operation",
    ),
    (
        17,
        "InvalidInvocation",
        "the accounts do not fit the instruction",
    ),
    (
        18,
        "PolicyDenied",
        "a standard rule of the wallet denied the request",
    ),
];

/// The name and meaning of a vault refusal code.
pub fn error(code: u32) -> Option<(&'static str, &'static str)> {
    ERRORS
        .iter()
        .find(|(known, _, _)| *known == code)
        .map(|(_, name, meaning)| (*name, *meaning))
}

#[cfg(test)]
mod tests {
    use super::*;
    use allowit_core::Address as CoreAddress;

    /// The check program of a Custom vault sits at an address of its owner and its instance:
    /// another owner or another instance is another address, and the seed fits.
    #[test]
    fn the_check_program_is_the_account_of_its_owner_and_instance() {
        let vault = |owner: u8, instance: u8| Vault {
            program: DEVNET_PROGRAM,
            owner: Address::new_from_array([owner; 32]),
            instance: [instance; 32],
            mint: Address::new_from_array([3; 32]),
            rules: None,
        };
        let own = vault(1, 5);
        assert_eq!(own.check_program_seed().len(), 32);
        assert_eq!(
            own.check_program(),
            Address::create_with_seed(&own.owner, &own.check_program_seed(), &UPGRADEABLE_LOADER)
                .unwrap()
        );
        assert_ne!(own.check_program(), vault(2, 5).check_program());
        assert_ne!(own.check_program(), vault(1, 6).check_program());
        assert_ne!(own.check_program(), own.state());
    }

    fn key(byte: u8) -> Address {
        Address::new_from_array([byte; 32])
    }

    fn vault() -> Vault {
        Vault {
            program: DEVNET_PROGRAM,
            owner: key(11),
            instance: [18; 32],
            mint: key(14),
            rules: None,
        }
    }

    #[test]
    fn the_addresses_are_the_programs_seeds() {
        let v = vault();
        let (state, bump) = v.state_and_bump();
        assert_eq!(
            Address::create_program_address(
                &[VAULT_SEED, v.owner.as_ref(), &v.instance, &[bump]],
                &DEVNET_PROGRAM
            )
            .unwrap(),
            state
        );
        assert_eq!(v.token_account(), associated_token_account(&state, &v.mint));
        assert_ne!(v.token_account(), v.owner_token_account());
        assert_eq!(program(crate::networks::DEVNET).unwrap(), DEVNET_PROGRAM);
    }

    #[test]
    fn instructions_name_their_accounts_in_the_documented_order() {
        let v = vault();
        let execute = v.execute(
            &key(12),
            &key(13),
            &key(15),
            5,
            Bound {
                nonce: 1,
                version: 2,
                created_slot: 3,
            },
            100,
            None,
        );
        let order: Vec<_> = execute.accounts.iter().map(|m| m.pubkey).collect();
        assert_eq!(
            order,
            [
                v.state(),
                key(12),
                key(13),
                v.mint,
                v.token_account(),
                key(15),
                TOKEN_PROGRAM
            ]
        );
        assert!(execute.accounts[1].is_signer && execute.accounts[2].is_signer);
        assert!(!execute.accounts.iter().any(|m| m.pubkey == v.owner));
        let stop = v.stop(4);
        assert_eq!(stop.accounts[4].pubkey, v.owner_token_account());
        assert!(stop.accounts[1].is_signer && stop.accounts[1].is_writable);
        let pause = v.set_pause(true, 1);
        assert_eq!(pause.accounts.len(), 2);
        assert_eq!(
            VaultInstruction::try_from_slice(&pause.data).unwrap(),
            VaultInstruction::SetPause {
                paused: true,
                version: 1
            }
        );
    }

    #[test]
    fn a_vault_operation_and_a_share_recovery_name_their_accounts_in_the_documented_order() {
        let v = vault();
        let tokenized = Tokenized::of(&key(20), &v.mint);
        assert_eq!(
            tokenized.assets,
            associated_token_account(&key(20), &v.mint)
        );
        let op = v.vault_op(
            &key(12),
            &key(13),
            &tokenized,
            DEPOSIT,
            5,
            4,
            1,
            Bound {
                nonce: 1,
                version: 2,
                created_slot: 3,
            },
            100,
        );
        let order: Vec<_> = op
            .accounts
            .iter()
            .map(|m| (m.pubkey, m.is_writable, m.is_signer))
            .collect();
        assert_eq!(
            order,
            [
                (v.state(), true, false),
                (key(12), false, true),
                (key(13), false, true),
                (v.mint, false, false),
                (v.token_account(), true, false),
                (tokenized.share_mint, true, false),
                (v.share_account(&tokenized.share_mint), true, false),
                (TOKENIZED_VAULT_PROGRAM, false, false),
                (key(20), false, false),
                (tokenized.assets, true, false),
                (TOKEN_PROGRAM, false, false),
            ]
        );
        assert_eq!(
            VaultInstruction::try_from_slice(&op.data).unwrap(),
            VaultInstruction::VaultOp {
                op: DEPOSIT,
                amount: 5,
                min_out: 4,
                conversion: 1,
                nonce: 1,
                version: 2,
                created_slot: 3,
                expires_at: 100,
            }
        );
        let recover = v.recover_shares(&tokenized.share_mint, 7);
        let order: Vec<_> = recover
            .accounts
            .iter()
            .map(|m| (m.pubkey, m.is_writable, m.is_signer))
            .collect();
        assert_eq!(
            order,
            [
                (v.state(), true, false),
                (v.owner, true, true),
                (tokenized.share_mint, false, false),
                (v.share_account(&tokenized.share_mint), true, false),
                (v.owner_share_account(&tokenized.share_mint), true, false),
                (TOKEN_PROGRAM, false, false),
            ]
        );
        assert_eq!(
            TOKENIZED_VAULT_PROGRAM.to_string(),
            crate::networks::TEST_VAULT_DEVNET
        );
        // The close recovers the shares of each known vault first; a wallet of the earlier
        // program has none to recover. Close is bound to the creation slot even without a
        // check program. Only cleanup depends on whether the vault is paused.
        let known = [key(20), key(21)];
        let close = v.close_step(4, 9, false, &known).unwrap();
        assert_eq!(close, v.close_step(4, 9, true, &known).unwrap());
        assert_ne!(close[0], v.close_step(4, 10, true, &known).unwrap()[0]);
        assert_eq!(close.len(), 3 * known.len() + 3);
        for (i, state) in known.iter().enumerate() {
            let shares = Tokenized::of(state, &v.mint).share_mint;
            assert_eq!(close[3 * i + 1], v.open_share_account(&v.owner, &shares));
            assert_eq!(close[3 * i + 2], v.open_owner_share_account(&shares));
            assert_eq!(close[3 * i + 3], v.recover_shares(&shares, u64::MAX));
        }
        assert_eq!(close[close.len() - 2], v.open_owner_token_account());
        assert_eq!(close[close.len() - 1], v.close(4));
        let earlier = Vault {
            program: DEVNET_EARLIER_PROGRAM,
            ..v
        };
        assert_eq!(
            earlier.close_step(4, 9, false, &known).unwrap()[1..],
            [earlier.open_owner_token_account(), earlier.close(4)]
        );
        // A wallet of the shared rules program closes its check state right before the vault:
        // a paused wallet at the next version, and a wallet that is not paused after its pause
        // at that version, one version later. The recovery and the owner's token account come
        // first, as for every wallet of the program.
        for program in [DEVNET_PROGRAM, DEVNET_EARLIER_PROGRAM] {
            let plain = Vault { program, ..v };
            let shared = Vault {
                rules: Some(RULES_DEVNET),
                ..plain
            };
            let head = plain.close_step(4, 9, true, &known).unwrap();
            let head = &head[..head.len() - 1];
            let paused = shared.close_step(4, 9, true, &known).unwrap();
            assert_eq!(&paused[..head.len()], head);
            assert_eq!(
                paused[head.len()..],
                [shared.close_check_values(9), shared.close(4)]
            );
            let running = shared.close_step(4, 9, false, &known).unwrap();
            assert_eq!(&running[..head.len()], head);
            assert_eq!(
                running[head.len()..],
                [
                    shared.set_pause(true, 4),
                    shared.close_check_values(9),
                    shared.close(5)
                ]
            );
            assert_eq!(shared.close_check_values(9).program_id, RULES_DEVNET);
            // No version follows the last one: the pause would take it.
            assert!(shared.close_step(u32::MAX, 9, false, &known).is_err());
            assert!(shared.close_step(u32::MAX, 9, true, &known).is_ok());
        }
        assert!(runs_vault_ops(&DEVNET_PROGRAM) && !runs_vault_ops(&DEVNET_EARLIER_PROGRAM));
        assert_eq!(
            digest_of(crate::networks::DEVNET, &DEVNET_EARLIER_PROGRAM).unwrap(),
            DEVNET_EARLIER_PROGRAM_SHA256
        );
        assert!(digest_of(crate::networks::DEVNET, &TOKENIZED_VAULT_PROGRAM).is_err());
    }

    /// The rail knows each shared rules program of a network by its code: the program of new
    /// wallets, and the earlier build, which takes a state of the earlier vault program only and
    /// no write of this rail.
    #[test]
    fn the_shared_rules_programs_are_known_by_their_code() {
        let devnet = crate::networks::DEVNET;
        let current = rules_of_code(devnet, &RULES_DEVNET_SHA256).unwrap();
        assert_eq!((current.program, current.writes), (RULES_DEVNET, true));
        assert_eq!(current.vaults, [DEVNET_PROGRAM, DEVNET_EARLIER_PROGRAM]);
        let earlier = rules_of_code(devnet, &RULES_DEVNET_EARLIER_SHA256).unwrap();
        assert_eq!(
            (earlier.program, earlier.writes),
            (RULES_DEVNET_EARLIER, false)
        );
        assert_eq!(earlier.vaults, [DEVNET_EARLIER_PROGRAM]);
        assert!(rules_serve_of(earlier, &DEVNET_PROGRAM).is_err());
        let interim = rules_of_code(devnet, &RULES_DEVNET_INTERIM_SHA256).unwrap();
        assert_eq!(
            (interim.program, interim.writes),
            (RULES_DEVNET_INTERIM, false)
        );
        assert_eq!(interim.vaults, [DEVNET_PROGRAM, DEVNET_EARLIER_PROGRAM]);
        assert!(rules_of_code(devnet, &[7; 32]).is_none());
        assert!(rules_of_code("solana:unknown", &RULES_DEVNET_SHA256).is_none());
        assert_eq!(rules_programs(devnet).unwrap()[0], *current);
    }

    /// A check state of this revision records the vault's version at the last write of the
    /// values; one of the earlier layout, which the earlier shared rules program writes, has no
    /// version and a shorter head. Both are read.
    #[test]
    fn a_check_state_is_read_in_its_layout() {
        let state = key(5);
        let blob = [1u8, 0, 7];
        let mut data = vec![CHECK_STATE_LAYOUT];
        data.extend_from_slice(state.as_ref());
        data.extend_from_slice(&9u64.to_le_bytes());
        data.extend_from_slice(&3u32.to_le_bytes());
        data.extend_from_slice(&(blob.len() as u16).to_le_bytes());
        data.extend_from_slice(&blob);
        data.extend_from_slice(&[0, 0]);
        assert_eq!(data.len(), CHECK_STATE_HEAD + blob.len() + 2);
        let read = check_state_parts(&data, &state).unwrap();
        assert_eq!(
            (read.created_slot, read.written_at, read.values, read.kept),
            (9, Some(3), &blob[..], &[][..])
        );
        let mut earlier = vec![EARLIER_CHECK_STATE_LAYOUT];
        earlier.extend_from_slice(state.as_ref());
        earlier.extend_from_slice(&9u64.to_le_bytes());
        earlier.extend_from_slice(&(blob.len() as u16).to_le_bytes());
        earlier.extend_from_slice(&blob);
        earlier.extend_from_slice(&[0, 0]);
        let read = check_state_parts(&earlier, &state).unwrap();
        assert_eq!(
            (read.created_slot, read.written_at, read.values),
            (9, None, &blob[..])
        );
        // Another layout, and a check state of another vault.
        data[0] = 2;
        assert!(check_state_parts(&data, &state).is_none());
        assert!(check_state_parts(&earlier, &key(6)).is_none());
    }

    /// The shared rules program takes a Custom state of the vault programs that its code names,
    /// which are the vault programs that the rail serves on the network, and of no other. The
    /// rail refuses a rules wallet under another program before anyone signs for it. The list
    /// is the one in the program's source.
    #[test]
    fn the_rules_program_serves_the_vault_programs_of_its_code() {
        let devnet = crate::networks::DEVNET;
        let served = rules_vault_programs(devnet).unwrap();
        for (program, _) in programs(devnet).unwrap() {
            assert!(served.contains(program));
            rules_serve(devnet, program).unwrap();
        }
        assert_eq!(served.len(), programs(devnet).unwrap().len());
        for other in [TOKENIZED_VAULT_PROGRAM, RULES_DEVNET, key(10)] {
            let refusal = rules_serve(devnet, &other).unwrap_err();
            assert!(
                refusal.message.contains("takes no wallet"),
                "{}",
                refusal.message
            );
        }
        assert!(rules_serve("solana:unknown", &DEVNET_PROGRAM).is_err());
        assert!(rules_program("solana:unknown").is_err());
        assert_eq!(rules_program(devnet).unwrap(), RULES_DEVNET);
        // The program's source names each of them, and the id of the program tests.
        let source = include_str!("../../../programs/check/src/lib.rs");
        let named: Vec<&str> = source
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Pubkey::from_str_const(\""))
            .filter_map(|rest| rest.split('"').next())
            .collect();
        let listed: Vec<String> = served.iter().map(Address::to_string).collect();
        assert_eq!(named, listed);
    }

    /// The code that the rail names for a program of a network is the code that the `Vault
    /// program` workflow holds the pinned build to, and that the ABI document states: the three
    /// change together.
    #[test]
    fn the_workflow_and_the_document_name_the_code_that_the_rail_names() {
        let workflow = include_str!("../../../.github/workflows/vault.yml");
        let document = include_str!("../../../docs/vault-abi3.md");
        let hex = |digest: &[u8; 32]| -> String {
            digest.iter().map(|byte| format!("{byte:02x}")).collect()
        };
        for (digest, file) in [
            (DEVNET_PROGRAM_SHA256, "allowit_vault.so"),
            (RULES_DEVNET_SHA256, "allowit_rules.so"),
        ] {
            let line = format!("{}  target/deploy/{file}\"", hex(&digest));
            assert!(workflow.contains(&line), "{file}");
            assert!(document.contains(&hex(&digest)), "{file}");
        }
        for program in [DEVNET_PROGRAM, DEVNET_EARLIER_PROGRAM, RULES_DEVNET] {
            assert!(document.contains(&program.to_string()), "{program}");
        }
    }

    /// The program of new rules wallets on Devnet is the deployment of the code that the rail
    /// names: its address is none of the earlier deployments', whose code is another, and the
    /// ABI document's deployment state names the address with that code.
    #[test]
    fn current_devnet_rules_pin_matches_deployed_code() {
        let hex: String = RULES_DEVNET_SHA256
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hex,
            "610db86c01bdbdb99cf2a1fa85f7f0396bb734fe828dd3c18ad844db93171ae6"
        );
        assert_eq!(
            RULES_DEVNET.to_string(),
            "D13ekNBrmZGGUg6aSccmEamdfxCHbpL2wVXkshumSLZ6"
        );
        for earlier in [RULES_DEVNET_EARLIER, RULES_DEVNET_INTERIM] {
            assert_ne!(earlier, RULES_DEVNET);
        }
        let devnet = crate::networks::DEVNET;
        assert_eq!(rules_program(devnet).unwrap(), RULES_DEVNET);
        assert_eq!(rules_program_sha256(devnet).unwrap(), RULES_DEVNET_SHA256);
        // Each address of the table is one code.
        let table = rules_programs(devnet).unwrap();
        for rules in table {
            let mut same = table.iter().filter(|other| other.program == rules.program);
            assert!(same.all(|other| other.sha256 == rules.sha256));
        }
        let document = include_str!("../../../docs/vault-abi3.md");
        let state = document
            .split("Deployment state:")
            .nth(1)
            .and_then(|rest| rest.split("\n\n").next())
            .unwrap();
        assert!(state.contains(&format!("`{RULES_DEVNET}`")), "{state}");
        assert!(state.contains(&hex), "{state}");
        assert!(state.contains("136,600"), "{state}");
        let workflow = include_str!("../../../.github/workflows/vault.yml");
        assert!(workflow.contains(&RULES_DEVNET.to_string()));
    }

    /// The saved dump of the program at [`RULES_DEVNET`] is the code that the rail names. The
    /// dump is not kept in the repository: `ALLOWIT_RULES_DEVNET_DUMP` names the file
    /// (`solana program dump D13ekNBrmZGGUg6aSccmEamdfxCHbpL2wVXkshumSLZ6 <file>`).
    #[test]
    #[ignore = "reads a dump of the Devnet program named by ALLOWIT_RULES_DEVNET_DUMP"]
    fn current_devnet_rules_dump_is_the_pinned_code() {
        use sha2::{Digest as _, Sha256};
        let path = std::env::var("ALLOWIT_RULES_DEVNET_DUMP")
            .expect("ALLOWIT_RULES_DEVNET_DUMP names the dump of the Devnet rules program");
        let dump = std::fs::read(&path).unwrap();
        assert_eq!(dump.len(), 136_600);
        let digest: [u8; 32] = Sha256::digest(&dump).into();
        assert_eq!(digest, RULES_DEVNET_SHA256);
    }

    #[test]
    fn standard_params_take_the_programs_types_in_the_owners_order() {
        let mut params = BTreeMap::new();
        params.insert("payment_limit".into(), PolicyValue(AllowitValue::Int(5)));
        params.insert(
            "destinations".into(),
            PolicyValue(AllowitValue::List(
                vec![AllowitValue::Addr(CoreAddress::new(key(9).to_string()))].into(),
            )),
        );
        params.insert(
            "operations".into(),
            PolicyValue(AllowitValue::Str("*".into())),
        );
        params.insert("note".into(), PolicyValue(AllowitValue::Int(1)));
        let rules = ["destinations", "payment_limit", "operations"].map(String::from);
        let (indices, values) = standard_policy(&rules, &params).unwrap();
        assert_eq!(indices, [5, 0, 8]);
        assert_eq!(
            values,
            [
                Param::Addresses(vec![[9; 32]]),
                Param::Amount(5),
                Param::Operations(Operations::Any)
            ]
        );
        // A rule without a value, an unknown rule, a rule named twice and a wrong type.
        assert!(standard_policy(&["call_limit".into()], &params).is_err());
        assert!(standard_policy(&["note".into()], &params).is_err());
        assert!(
            standard_policy(&["payment_limit".into(), "payment_limit".into()], &params).is_err()
        );
        params.insert("call_limit".into(), PolicyValue(AllowitValue::Int(-1)));
        assert!(standard_policy(&["call_limit".into()], &params).is_err());
    }

    #[test]
    fn every_refusal_code_has_a_name() {
        assert_eq!(error(18).unwrap().0, "PolicyDenied");
        assert_eq!(error(5).unwrap().0, "StaleRequest");
        assert!(error(10).is_none());
        assert_eq!(
            kind_of(kind_byte(WalletKind::Standard).unwrap()).unwrap(),
            WalletKind::Standard
        );
        assert!(kind_byte(WalletKind::Native).is_err());
    }
}
