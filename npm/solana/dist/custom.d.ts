import { type Message } from './message.js';
import { type Send } from './rpc.js';
export { RULES_PROGRAMS, isRulesProgram, rulesServe } from './vault.js';
/** The upgradeable loader, which owns a check program, its data account and the buffer of its code. */
export declare const UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
/** The check program of the Custom wallet of `owner` and `instance`: an account of the owner's key and a seed of the instance. */
export declare const checkProgramOf: (owner: string, instance: Uint8Array) => string;
/** The buffer that holds the check program's code before the owner deploys it: an account of the server's key. */
export declare const checkBufferOf: (owner: string, server: string, instance: Uint8Array) => string;
/** The check state of a wallet, which holds the owner's values, and its staging account. */
export declare const checkStateOf: (wallet: string, checkProgram: string) => string;
export declare const checkStagingOf: (wallet: string, checkProgram: string) => string;
/**
 * The stored form of the owner's values, as the rail writes them to the check state: `params` is the policy's params
 * as Core states them, each value one of `{Int: decimal text}`, `{Bool}`, `{Str}`, `{Addr}`, `{List: [...]}`. The
 * form is canonical: the count, then the entries in ascending order of the keys' bytes.
 */
export declare function storedValues(params: unknown): Uint8Array;
/** The deployment of a check program in the transaction that creates its wallet. */
export interface Deployment {
    /** The lamports of the program account, of the returned buffer deposit, and the bytes of the code. */
    programDeposit: bigint;
    bufferDeposit: bigint;
    codeLength: bigint;
}
/** How a step writes the owner's values: with the one instruction, or by the commit of the staging of `id`. */
export type ValuesWrite = {
    values: Uint8Array;
} | {
    commit: string;
};
/**
 * What one step of a Custom wallet does. `funding` is the lamports that the owner sends to the account that the step
 * writes. `created` is the slot of the vault's creation that an instruction of the check program names: the program
 * refuses it for a vault of another creation, so a step that was signed for a wallet writes nothing to a wallet that
 * is created again at its address.
 */
export type CustomStep = 
/** Create the vault, with the deployment of its check program before it when the ledger does not hold the program. */
{
    kind: 'create_wallet';
    instance: string;
    agent: string;
    server: string;
    sourceHash: string;
    deposit: bigint;
    deployment: Deployment | null;
}
/**
 * Write the owner's values to the check state with one instruction, after the vault's move to `version`, the version
 * after the reviewed one, that keeps its pause `paused`: a write that lands after another one fails.
 */
 | {
    kind: 'write_values';
    funding: bigint;
    created: bigint;
    values: Uint8Array;
    version: number;
    paused: boolean;
}
/** Stage a part of the values in the staging account. */
 | {
    kind: 'stage_values';
    funding: bigint;
    created: bigint;
    id: string;
    total: number;
    offset: number;
    part: Uint8Array;
}
/** Commit the staged values of `id` to the check state, after the vault's move to `version` as a write makes it. */
 | {
    kind: 'commit_values';
    funding: bigint;
    created: bigint;
    id: string;
    version: number;
    paused: boolean;
}
/** Move the vault to `version` and write the values in the same transaction. */
 | {
    kind: 'update_params';
    version: number;
    agent: string;
    server: string;
    sourceHash: string;
    funding: bigint;
    created: bigint;
    write: ValuesWrite;
};
/** The wallet that a step acts on: the vault program, the state address, the owner, the mint and the check program. */
export interface CustomIds {
    program: string;
    wallet: string;
    owner: string;
    mint: string;
    checkProgram: string;
}
export interface CustomStepFacts extends CustomIds {
    step: CustomStep;
}
/** The message of one step: its instructions, then the memo `tag`. Only the owner signs, and the owner pays the fee. */
export declare function customStepMessage(ids: CustomIds, step: CustomStep, tag: string, blockhash: string): Message;
/**
 * Reads the step of the Custom wallet `wallet` on `network`. The fee payer is the owner. A step that names no mint
 * acts on the wallet whatever it holds; `mint` is then the listed token that the caller states, or the first listed
 * token. The bytes are a step only when `customStepMessage` makes exactly them from what was read. The check program
 * of a step that does not create the wallet is the one that its bytes name: `customStepRefusal` holds it to the
 * program that the wallet pins on the network.
 */
export declare function customStepOf(messageBytesIn: Uint8Array, parsed: Message, network: string, wallet: string, mint?: string | null): CustomStepFacts | null;
/** What the host states of the request beside the installation: the review that the step is held to. */
export interface CustomExpected {
    /** The reviewed kind: `custom`. */
    kind?: unknown;
    sourceHash?: unknown;
    /** The SHA-256 of the check program that the owner's build of the source gave, as hexadecimal text. A creation needs it. */
    codeHash?: unknown;
    /** The reviewed params, as Core states them (`storedValues`). */
    params?: unknown;
    /**
     * For a wallet of the shared rules program: the stored form of the rules plan of the reviewed source, as hexadecimal
     * text (`custom_plan::encode` of the crate). The owner writes it before the values, which must hold every param that it
     * reads; a wallet of its own program has none.
     */
    plan?: unknown;
    /** A creation's first deposit in base units (0 for none). */
    amount?: unknown;
    mint?: unknown;
    /**
     * The bytes that the wallet's check state holds after the values: the length of the state that the reviewed policy
     * keeps on chain and its room (`custom.kept` of the policy translator). Without it, the least that a check state keeps.
     */
    kept?: unknown;
}
/**
 * The params that a rules plan reads, or null when the bytes are not a whole plan of version 1 (`custom_plan::encode` of
 * the crate: version, step count, then each step; at most 32 steps, conditions 8 deep and 64 in all).
 */
export declare function planKeys(plan: Uint8Array): string[] | null;
/**
 * Whether the step is the one that the request asked for: its action, and what the host states of the request in
 * `expected`. Nothing here is optional:
 *
 * - `create_wallet` is the creation of the reviewed kind `custom` with the agent and the server of the installation,
 *   the source hash `expected.sourceHash` and the first deposit `expected.amount`; or, after it, a transaction of
 *   the creation that writes the values: the one write of exactly the reviewed params, a staged part of exactly
 *   them at its place, or the commit of their id;
 * - `stage_params` is a staged part of exactly the reviewed params at its place;
 * - `update_params` moves the vault's version with the same roles and source hash and writes exactly the reviewed
 *   params, by the one write or by the commit of their id.
 *
 * The code of the check program is not in the bytes: `customStepRefusal` compares it on the network. `expected.codeHash`
 * is required for every transaction of a creation. For a later step it is compared when the host states it; without
 * it the step is held to the program that the wallet pins, whose code cannot change.
 */
export declare function customStepHolds(facts: CustomStepFacts, action: string, installation: {
    wallet: string;
    agent: string;
    server: string;
} | null, expected?: CustomExpected | null): boolean;
/**
 * Why a step of a Custom wallet must not be signed, or null: read from the finalized bank right before the wallet
 * signs. An unreadable node throws: nothing is signed then.
 *
 * A creation that deploys the check program is held to the buffer: an account of the loader that the owner holds,
 * with exactly the reviewed code, whose lamports are the ones that return to the server, and a program account with
 * the deposit that the network asks. A creation without a deployment, and every other step, is held to the program
 * on the network: at the wallet's own address, with no upgrade authority and exactly the reviewed code. A step after
 * the creation is also held to the vault's state: a Custom vault of this owner and token that pins that program,
 * with the agent and the server of the installation, at the version before an update's. A transaction of the
 * creation that writes or stages values (`action` is `create_wallet`) is signed only while the check state holds no
 * values. That is the network before the wallet signs, not a lock: the lock is the write's own move of the vault's
 * version, from the version that the step names, which the network holds when the owner signs. Of two writes that the
 * owner signs for one wallet before either lands, the second to land fails: the first moved the version. A part under
 * `stage_params` and an update need those values. Every step after the creation names the slot of the vault's creation, and is signed only for the vault that
 * the network holds now: the check state and the staging account of a vault that its owner closed are not its own. A
 * part that continues a staging, and a commit, are signed only for the staging account as the network holds it: of
 * this creation and of the step's id, written up to the part's place, or whole for a commit, with exactly the
 * reviewed values in what is written. A creation is not
 * signed where a check program of an earlier build left a check state in another layout. The
 * lamports that a step sends to the staging account are at most the deposit that the network asks for an account of
 * the staged values. The lamports that a step sends to the check state are at most the deposit of an account of
 * 2,048 bytes, the most that a check state takes: the step does not say how long the wallet's check state is.
 */
export declare function customStepRefusal(network: string, facts: CustomStepFacts, installation: {
    agent: string;
    server: string;
}, expected: CustomExpected, action: string, send?: Send): Promise<string | null>;
/**
 * Why the check program `program` on the network does not run the code of the hash `code`, or null: a program of the
 * upgradeable loader that the network runs, with no upgrade authority, whose code hashes to `code`. With `code` null,
 * only that the program is there and cannot change. An unreadable node throws.
 */
export declare function checkCodeRefusal(network: string, program: string, code: string | null, send?: Send): Promise<string | null>;
/**
 * Why a Custom wallet does not hold the reviewed values, or null: its check state on the network, of the vault's
 * creation in the slot `created`, holds exactly the values that the owner writes for the review (with the plan before
 * them for a wallet of the shared rules program). The check state must be read at or after the slot of the vault
 * version that the step checks. An unreadable node throws.
 */
export declare function customValuesRefusal(network: string, wallet: string, checkProgram: string, created: bigint, expected: CustomExpected, vaultSlot: number, send?: Send): Promise<string | null>;
/** What a step of a Custom wallet does, in the owner's words, for a step that `customStepOf` read. */
export declare function describeCustomStep(facts: CustomStepFacts, network: string): string[];
