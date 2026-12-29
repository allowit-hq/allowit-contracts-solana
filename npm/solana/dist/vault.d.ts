/**
 * The owner's steps of a vault wallet on Solana, for a Simple or Standard wallet all of them and for a Custom wallet
 * the ones that write no policy (`custom.ts` has the others): the vault program ABI 3 as the rail crate speaks
 * it (`crates/allowit-solana/src/vault.rs`, `docs/vault-abi3.md`).
 *
 * The server prepares each owner step as one transaction that the owner signs and pays alone. This module reads such a
 * transaction back and tells what it does. Bytes are an owner step only when `vaultStepMessage` makes exactly them
 * from what was read, for the wallet of the request: nothing else is ever described or signed. `tests/vectors.json`
 * holds what the crate makes, and the tests compare every byte.
 */
import { type CanonicalFunctionName } from '@allowit/core';
import { programAddress, type Instruction, type Message } from './message.js';
import { type Account, type Send } from './rpc.js';
import { MAX_CODE, PROGRAM_DATA_HEAD, PROGRAM_LEN, UPGRADEABLE_LOADER } from './check-program.js';
import type { CustomExpected } from './custom.js';
import { ASSOCIATED_TOKEN_PROGRAM, associatedTokenAccount } from './native-wallet.js';
export { ASSOCIATED_TOKEN_PROGRAM, associatedTokenAccount, programAddress };
export { MAX_CODE, PROGRAM_DATA_HEAD, PROGRAM_LEN, UPGRADEABLE_LOADER };
export declare const programDataOf: (program: string) => string;
/** Verify the immutable program account and the hash of its executable bytes. */
export declare function programRefusal(network: string, program: string, codeHash: string, send?: Send): Promise<'missing' | 'mutable' | 'different' | null>;
/** The vault program of new wallets on a network, or null when the rail serves none there. */
export declare const vaultProgram: (network: string) => string | null;
/** Every vault program that the rail serves on a network, the program of new wallets first. */
export declare const vaultPrograms: (network: string) => readonly string[];
/**
 * The SHA-256 of the ELF of each vault program of `PROGRAMS` (`vault::programs` of the crate; `tests/vectors.json`
 * holds the crate's table). A Custom wallet's check program is never one of them: the crate refuses such a code.
 */
export declare const VAULT_CODES: Readonly<Record<string, string>>;
/** Whether the digest identifies the executable of any vault program that the rail serves. */
export declare const isVaultCode: (codeHash: unknown) => boolean;
/** The tokenized vault program that the vault program calls for a deposit and a redeem: the Devnet test vault. */
export declare const TEST_VAULT_PROGRAM = "EStHV2iCsSeajcHiXcb6Pt93VuJc93Jy183FHcKVkb4H";
/** Whether a wallet of `program` deposits, redeems and recovers shares. */
export declare const runsVaultOps: (program: string) => boolean;
/** The tokenized vaults whose shares the close of a wallet of `program` recovers. */
export declare const closeRecovers: (program: string, asset?: string) => readonly string[];
/** The share mint of the tokenized vault at `state`: `["shares", state]` under the test vault program. */
export declare function shareMint(state: string): string;
/**
 * The shared rules program of custom-policy wallets on each network (`programs/check` built with the feature
 * `rules`, `vault::RULES_DEVNET` of the crate): one immutable program for every wallet whose policy has a rules plan.
 * The owner writes the plan before the values; the program runs it on every payment (`custom.ts`).
 *
 * Deployed on Devnet, immutable, with the code `610db86c…1ae6` of `RULES_CODES`. `tests/vectors.json` is written from
 * the crate's address, and a test holds this one to it.
 */
export declare const RULES_PROGRAMS: Readonly<Record<string, string>>;
/**
 * A shared rules program as its code names it: its address, the SHA-256 of its code, the vault programs whose states
 * it takes, and whether it takes the writes of the values that this package makes (`vault::RulesProgram` of the crate).
 */
export interface RulesCode {
    program: string;
    codeHash: string;
    vaults: readonly string[];
    writes: boolean;
}
/**
 * The shared rules programs of each network that this package knows by their code: the program of new wallets, whose
 * code is this revision's, an earlier build and the interim deployment of an earlier commit, whose wallets keep working
 * and take no write of the values that this package makes. Each has an address of its own; the code, not the address,
 * decides what a review authorizes. `tests/vectors.json` holds the crate's table.
 */
export declare const RULES_CODES: Readonly<Record<string, readonly RulesCode[]>>;
/** Whether `program` is a known shared rules program, including a deployment for existing wallets. */
export declare const isRulesProgram: (program: string) => boolean;
/** Whether the digest identifies any registered shared rules executable. */
export declare const isRulesCode: (codeHash: unknown) => boolean;
/** Whether a known shared rules deployment at `rules` supports wallets of the vault program `program`. */
export declare const rulesServe: (rules: string, program: string) => boolean;
/** The shared rules program at `program` whose code is `codeHash` (hexadecimal SHA-256), or null for any other code. */
export declare const rulesCodeOf: (program: string, codeHash: unknown) => RulesCode | null;
/** The decimals of every mint that a vault holds. */
export declare const VAULT_DECIMALS = 6;
/**
 * The standard params that a Standard vault stores, in the order of their rule indices. The names and their order are
 * Core's canonical functions: this module states none of its own.
 */
export declare const STANDARD_PARAMS: readonly CanonicalFunctionName[];
/** The actions of a vault's owner steps, as the rail's runtime names them. Only a Custom wallet has `stage_params`. */
export declare const VAULT_ACTIONS: readonly ["create_wallet", "fund", "pause", "resume", "withdraw", "close", "update_params", "stage_params", "recover_shares"];
export type VaultAction = typeof VAULT_ACTIONS[number];
/** The state address of the vault of `owner` and `instance`, 32 bytes: the wallet's address. */
export declare function vaultState(program: string, owner: string, instance: Uint8Array): string;
/** One stored value, typed as the vault decodes it. */
export type VaultParam = {
    type: 'amount';
    value: bigint;
} | {
    type: 'count';
    value: bigint;
} | {
    type: 'expiry';
    value: bigint;
} | {
    type: 'addresses';
    value: string[];
} | {
    type: 'operations';
    value: '*' | string[];
};
/** The policy that a vault stores: its source hash, its check program (all zero unless Custom), its rules and values. */
export interface StoredPolicy {
    sourceHash: string;
    checkProgram: string;
    rules: number[];
    params: VaultParam[];
}
export type VaultKind = 'simple' | 'standard' | 'custom';
interface CheckCleanup {
    program: string;
    created: bigint;
    pause?: true;
}
/** What one owner step does to the vault. */
export interface DataGuard {
    account: string;
    start: number;
    length: number;
    digest: string;
}
export type VaultStep = 
/** Create the vault and its token account, then move `deposit` in from the owner's token account when it is positive. */
{
    kind: 'create_wallet';
    walletKind: VaultKind;
    instance: string;
    agent: string;
    server: string;
    policy: StoredPolicy;
    deposit: bigint;
}
/**
 * Move `amount` from the owner's token account into the vault if the vault exists and its settings match.
 */
 | {
    kind: 'fund';
    amount: bigint;
    guards: DataGuard[];
}
/** Pause at `version`. A data assertion binds the creation slot first: a vault created again at the address is not paused. */
 | {
    kind: 'pause';
    version: number;
    creation: DataGuard;
} | {
    kind: 'resume';
    version: number;
    guards: DataGuard[];
}
/**
 * Move `amount` from the vault to the token account `to`, which the vault requires the owner to own. A data
 * assertion binds the creation slot first: nothing moves out of a vault that was created again at the address.
 */
 | {
    kind: 'withdraw';
    amount: bigint;
    to: string;
    opens?: boolean;
    all?: true;
    creation: DataGuard;
}
/**
 * Open the owner's token account when it is not open, move the balance there and close the vault. A wallet of a
 * program with vault operations first moves every share of each vault of `closeRecovers` to the owner's share
 * account. With conditional recovery, only a transfer of held shares opens an owner share account. The legacy
 * instructions open both share accounts at the owner's cost. The wallet's emptied share account returns its deposit.
 * A Custom wallet with cleanup closes its check state and staging before the vault and returns their deposits.
 * Cleanup requires a paused wallet. The transaction pauses an active wallet first, one version before Close.
 * A data assertion binds the creation slot before any of these instructions run.
 */
 | {
    kind: 'close';
    version: number;
    creation: DataGuard;
    conditionalRecovery?: true;
    check?: CheckCleanup;
}
/**
 * Replace the roles and the stored policy at `version`. A data assertion binds the creation slot first: the update
 * writes every rule and value, so it never runs on a vault that was created again at the address.
 */
 | {
    kind: 'update_params';
    version: number;
    agent: string;
    server: string;
    policy: StoredPolicy;
    creation: DataGuard;
}
/**
 * Move every share of the wallet's share account of `shareMint` to the owner's share account of that mint, and close
 * the wallet's emptied share account; its deposit returns to the owner. `opens`: the owner's share account is opened
 * first when it is not, at the owner's cost (the rail opens it when the wallet holds shares).
 */
 | {
    kind: 'recover_shares';
    shareMint: string;
    opens: boolean;
};
/** The vault that a step acts on: its program, its state address, its owner and its mint. */
export interface VaultIds {
    program: string;
    wallet: string;
    owner: string;
    mint: string;
}
/**
 * The policy that the state of a vault stores (`docs/vault-abi3.md`): its source hash and check program at bytes 176
 * to 240, its rules and values after the nonce and the figures, at byte 312, to the end of the state. Null for bytes
 * that are no ABI 3 state.
 */
export declare function storedPolicyOf(data: Uint8Array): StoredPolicy | null;
/** The type of the value that the vault stores for the rule of each index. */
export declare const RULE_TYPES: readonly VaultParam['type'][];
export declare function dataGuardInstruction({ account, start, length, digest }: DataGuard): Instruction;
export declare function readDataGuard(ix: Instruction): DataGuard;
export declare function dataGuardHolds(guard: DataGuard, account: string, start: number, bytes: Uint8Array): boolean;
/** The message of one owner step: its instructions, then the memo `tag`. Only the owner signs, and the owner pays the fee. */
export declare function vaultStepMessage(ids: VaultIds, step: VaultStep, tag: string, blockhash: string, priced?: boolean): Message;
/** What an owner step of a vault does, read from its bytes. */
export interface VaultStepFacts extends VaultIds {
    /** The vault's token account and the owner's own, both of the mint. */
    tokenAccount: string;
    ownerTokenAccount: string;
    step: VaultStep;
}
/**
 * Reads the owner step of the vault `wallet` on `network`: the state address of the installation of the request. The
 * fee payer is the owner. A step that names no mint acts on the vault whatever it holds; `mint` is then the listed
 * token that the caller states, or the first listed token. The bytes are an owner step only when `vaultStepMessage`
 * makes exactly them from what was read: every account is then the vault's own, its token account or the owner's.
 */
export declare function vaultStepOf(messageBytesIn: Uint8Array, parsed: Message, network: string, wallet: string, mint?: string | null): VaultStepFacts | null;
/**
 * Whether the policy that a step stores is the reviewed one: exactly the rules `rules`, by their canonical names and
 * in their order, each with its value of `params`, and no value that names no stored rule.
 */
export declare function policyIsReviewed(policy: StoredPolicy, rules: unknown, params: unknown): boolean;
/** The most params that one update changes: Core refuses an update of more (`ParamsUpdate::MAX_CHANGES`). */
export declare const MAX_PARAM_CHANGES = 32;
/**
 * How many params of `before` the installed params `after` give another value, as Core decodes them (a value that Core
 * does not take is compared as stated). No change is counted where either is no map.
 */
export declare function changedParams(before: unknown, after: unknown): number;
/** A new vault needs a different signing key for each role, as the crate requires. */
export declare function vaultRolesCanSign(owner: string, agent: string, server: string): boolean;
/** What the host states of the request beside the installation: the review that the step is held to. */
export interface VaultExpected {
    sourceHash?: unknown;
    /** The reviewed kind, `simple` or `standard`. */
    kind?: unknown;
    /** The reviewed standard rules, by their canonical names and in the policy's order; none for a Simple wallet. */
    rules?: unknown;
    /** The reviewed value of each rule, by its name: base units and counts as decimal text, lists as arrays. */
    params?: unknown;
    /** The installed rules and values before a Standard params update, in the same form as `rules` and `params`. */
    currentRules?: unknown;
    currentParams?: unknown;
    /**
     * Every installed param of the installation after and before a Simple or Standard params update, on-chain and
     * off-chain, by name, in one form for both (`{Int: "10"}`). Core takes only an update that changes an installed param
     * and keeps its type: an update whose stored values stay the same is signed only when these state that an off-chain
     * param changes, and no update is signed when they give a param another type than Core takes.
     */
    installedParams?: unknown;
    currentInstalledParams?: unknown;
    /** The reviewed amount in base units: a creation's first deposit (0 for none), a deposit, a withdrawal. */
    amount?: unknown;
    recipient?: unknown;
    mint?: unknown;
    /** The state of the tokenized vault whose shares a share recovery moves. */
    vault?: unknown;
}
/**
 * Whether the step is the one that the request asked for: its action, and what the host states of the request in
 * `expected`. Nothing here is optional for a step that writes a policy or moves the owner's tokens in:
 *
 * - a creation writes the agent and the server of the installation, the source hash `expected.sourceHash`, the kind
 *   `expected.kind`, exactly the rules `expected.rules` with the values `expected.params`, and deposits
 *   `expected.amount`;
 * - an update writes the same roles, source hash, rules and values (the kind is the vault's own, which
 *   `vaultStepRefusal` reads);
 * - a deposit moves `expected.amount`.
 *
 * A withdrawal moves `expected.amount` to `expected.recipient` when the host states them. The wallet is the
 * installation's already: `vaultStepOf` read the step for it.
 */
export declare function vaultStepHolds(facts: VaultStepFacts, action: string, installation: {
    wallet: string;
    agent: string;
    server: string;
} | null, expected?: VaultExpected | null): boolean;
/** Initialization requires an unused vault address. An empty System account may already hold lamports. */
export declare function vaultInitializationRefusal(network: string, wallet: string, send?: Send): Promise<string | null>;
/**
 * Why a vault step must not be signed, or null: read from the vault's state in the finalized bank right
 * before the wallet signs. The state must be an ABI 3 state that the vault program holds, of the step's owner and
 * token; a deposit names only the vault's token account, which anyone can open while no vault exists, and a deposit
 * into another owner's vault or of another token could not be returned. The vault's agent and server must be the
 * installation's, which the owner reads. A Simple vault takes no
 * rules, and the vault is of the reviewed `kind` when the host states one. An update on a Standard vault requires
 * the current rules and values of the installation, preserves the rule list in its stored order and changes a stored
 * value or, as the whole installation before and after states, an off-chain param. An update on a Simple vault changes
 * an off-chain param, as the whole installation before and after states. A deposit into or a resume of a
 * rules wallet requires a rules program on the network that serves the wallet's vault program. A creation requires an
 * unused vault address. An unreadable node throws.
 * A caller that compares more of the state, such as the policy that it holds, passes the state that it read as `read`:
 * every check of the step is then made on that one read, never on two states of the wallet.
 */
export declare function vaultStepRefusal(network: string, facts: VaultStepFacts, installation: {
    agent: string;
    server: string;
}, send?: Send, kind?: unknown, review?: (VaultExpected & CustomExpected) | null, read?: Account | null): Promise<string | null>;
/** The rules that a policy stores, one line each: the standard param and its value as the vault will read it. */
export declare function policyLines(policy: StoredPolicy, symbol: string): string[];
/**
 * What an owner step does, in the owner's words, for a step that `vaultStepOf` read. A creation and an update list
 * every rule that the vault will enforce on chain; a rule that the list lacks is not enforced by the vault.
 */
export declare function describeVaultStep(facts: VaultStepFacts, network: string): string[];
