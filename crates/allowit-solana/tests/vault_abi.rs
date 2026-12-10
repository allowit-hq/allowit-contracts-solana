//! The rail's vault encoding is the program's: every instruction and a state encode to the same
//! bytes in both crates, and each decodes what the other wrote.
use allowit_solana::vault as rail;
use allowit_vault as program;
use borsh::{BorshDeserialize, to_vec};

fn rail_params() -> Vec<rail::Param> {
    vec![
        rail::Param::Amount(-7),
        rail::Param::Count(3),
        rail::Param::Expiry(1_800_000_000),
        rail::Param::Addresses(vec![[1; 32], [2; 32]]),
        rail::Param::Operations(rail::Operations::Any),
        rail::Param::Operations(rail::Operations::Names(vec!["transfer".into()])),
    ]
}
fn program_params() -> Vec<program::Param> {
    vec![
        program::Param::Amount(-7),
        program::Param::Count(3),
        program::Param::Expiry(1_800_000_000),
        program::Param::Addresses(vec![[1; 32], [2; 32]]),
        program::Param::Operations(program::Operations::Any),
        program::Param::Operations(program::Operations::Names(vec!["transfer".into()])),
    ]
}

#[test]
fn constants_are_the_programs() {
    assert_eq!(rail::ABI, program::ABI);
    assert_eq!(rail::VAULT_SEED, program::VAULT_SEED);
    assert_eq!(
        (rail::SIMPLE, rail::STANDARD, rail::CUSTOM, rail::DECIMALS),
        (
            program::SIMPLE,
            program::STANDARD,
            program::CUSTOM,
            program::DECIMALS
        )
    );
    assert_eq!(
        (rail::DEPOSIT, rail::REDEEM),
        (program::DEPOSIT, program::REDEEM)
    );
    // The tokenized vault that the program pins, and the layout of its state that both read.
    assert_eq!(
        rail::TOKENIZED_VAULT_PROGRAM.to_string(),
        program::TOKENIZED_VAULT_PROGRAM
    );
    assert_eq!(
        allowit_solana::networks::TEST_VAULT_DEVNET,
        program::TOKENIZED_VAULT_PROGRAM
    );
    assert_eq!(allowit_solana::price::TAG, program::TOKENIZED_VAULT_TAG);
    assert_eq!(
        allowit_solana::price::STATE_LEN,
        program::TOKENIZED_VAULT_LEN
    );
    assert_eq!(
        (
            program::TOKENIZED_VAULT_ASSET_MINT,
            program::TOKENIZED_VAULT_SHARE_MINT
        ),
        (44, 76)
    );
    for (code, name, _) in rail::ERRORS {
        let error: program::VaultError = match *code {
            1 => program::VaultError::InvalidState,
            2 => program::VaultError::InvalidParam,
            3 => program::VaultError::UnsupportedAsset,
            4 => program::VaultError::InvalidActor,
            5 => program::VaultError::StaleRequest,
            6 => program::VaultError::Paused,
            7 => program::VaultError::Expired,
            8 => program::VaultError::InvalidAmount,
            9 => program::VaultError::InvalidRecipient,
            11 => program::VaultError::Overflow,
            14 => program::VaultError::InsufficientFunds,
            16 => program::VaultError::UnsupportedOperation,
            17 => program::VaultError::InvalidInvocation,
            18 => program::VaultError::PolicyDenied,
            other => panic!("unknown code {other}"),
        };
        assert_eq!(error as u32, *code);
        assert_eq!(format!("{error:?}"), *name);
    }
}

#[test]
fn every_instruction_encodes_as_the_program_decodes_it() {
    let pairs = [
        (
            rail::VaultInstruction::Initialize {
                instance_id: [1; 32],
                kind: rail::STANDARD,
                agent: [2; 32],
                server: [3; 32],
                source_hash: [4; 32],
                check_program: [0; 32],
                rules: vec![0, 4, 5, 7, 8, 8],
                params: rail_params(),
            },
            program::VaultInstruction::Initialize {
                instance_id: [1; 32],
                kind: program::STANDARD,
                agent: [2; 32],
                server: [3; 32],
                source_hash: [4; 32],
                check_program: [0; 32],
                rules: vec![0, 4, 5, 7, 8, 8],
                params: program_params(),
            },
        ),
        (
            rail::VaultInstruction::Execute {
                amount: 5,
                nonce: 6,
                version: 7,
                created_slot: 8,
                expires_at: -9,
            },
            program::VaultInstruction::Execute {
                amount: 5,
                nonce: 6,
                version: 7,
                created_slot: 8,
                expires_at: -9,
            },
        ),
        (
            rail::VaultInstruction::SetPause {
                paused: true,
                version: 2,
            },
            program::VaultInstruction::SetPause {
                paused: true,
                version: 2,
            },
        ),
        (
            rail::VaultInstruction::Stop { version: 3 },
            program::VaultInstruction::Stop { version: 3 },
        ),
        (
            rail::VaultInstruction::Recover { amount: 4 },
            program::VaultInstruction::Recover { amount: 4 },
        ),
        (
            rail::VaultInstruction::UpdatePolicy {
                version: 5,
                agent: [6; 32],
                server: [7; 32],
                source_hash: [8; 32],
                check_program: [9; 32],
                rules: vec![1],
                params: rail_params(),
            },
            program::VaultInstruction::UpdatePolicy {
                version: 5,
                agent: [6; 32],
                server: [7; 32],
                source_hash: [8; 32],
                check_program: [9; 32],
                rules: vec![1],
                params: program_params(),
            },
        ),
        (
            rail::VaultInstruction::Close { version: 6 },
            program::VaultInstruction::Close { version: 6 },
        ),
        (
            rail::VaultInstruction::VaultOp {
                op: rail::REDEEM,
                amount: 7,
                min_out: 6,
                conversion: 5,
                nonce: 4,
                version: 3,
                created_slot: 2,
                expires_at: -1,
            },
            program::VaultInstruction::VaultOp {
                op: program::REDEEM,
                amount: 7,
                min_out: 6,
                conversion: 5,
                nonce: 4,
                version: 3,
                created_slot: 2,
                expires_at: -1,
            },
        ),
        (
            rail::VaultInstruction::RecoverShares { shares: 8 },
            program::VaultInstruction::RecoverShares { shares: 8 },
        ),
    ];
    for (ours, theirs) in pairs {
        let bytes = to_vec(&ours).unwrap();
        assert_eq!(bytes, to_vec(&theirs).unwrap(), "{ours:?}");
        assert_eq!(
            program::VaultInstruction::try_from_slice(&bytes).unwrap(),
            theirs
        );
    }
}

#[test]
fn a_state_that_the_program_writes_is_read_by_the_rail() {
    let state = program::VaultState {
        abi: program::ABI,
        bump: 254,
        kind: program::STANDARD,
        paused: true,
        version: 9,
        owner: [1; 32],
        agent: [2; 32],
        server: [3; 32],
        mint: [4; 32],
        instance_id: [5; 32],
        created_slot: 77,
        source_hash: [6; 32],
        check_program: [0; 32],
        nonce: 12,
        figures: program::Figures {
            calls: 1,
            spent: 2,
            day: 3,
            day_spent: 4,
            day_total: 5,
        },
        rules: vec![0, 4, 5, 7, 8, 8],
        params: program_params(),
    };
    let bytes = to_vec(&state).unwrap();
    let read = rail::VaultState::decode(&bytes).unwrap();
    assert_eq!(to_vec(&read).unwrap(), bytes);
    assert_eq!((read.version, read.nonce, read.created_slot), (9, 12, 77));
    // Trailing bytes, another ABI and an unknown kind are not a vault state.
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(rail::VaultState::decode(&longer).is_err());
    let mut other = bytes.clone();
    other[0] = 2;
    assert!(rail::VaultState::decode(&other).is_err());
    let mut kind = bytes;
    kind[2] = 9;
    assert!(rail::VaultState::decode(&kind).is_err());
}
