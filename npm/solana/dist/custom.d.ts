import { type Message } from './message.js';
import { type Send } from './rpc.js';
export { UPGRADEABLE_LOADER, checkProgramOf } from './check-program.js';
import { type VaultStepFacts } from './vault.js';
export { RULES_CODES, RULES_PROGRAMS, isRulesProgram, rulesCodeOf, rulesServe } from './vault.js';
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
/**
 * The params of the stored form `stored` as Core states them, or null for bytes that are not exactly a stored form that
 * `storedValues` makes: `storedValues` of the answer gives the same bytes.
 */
export declare function paramsOfStored(stored: Uint8Array): Record<string, unknown> | null;
/**
 * The params that the check state of the Custom wallet `wallet` holds on the network as Core states them, of the vault's
 * creation in the slot `created`; for a wallet of the shared rules program, after its plan. Null when the check state
 * holds no values of this creation that read. An unreadable node throws.
 */
export declare function customParamsOnChain(network: string, wallet: string, checkProgram: string, created: bigint, send?: Send): Promise<Record<string, unknown> | null>;
/** The deployment of a check program in the transaction that creates its wallet. */
export interface Deployment {
    /** The lamports of the program account, of the returned buffer deposit, and the bytes of the code. */
    programDeposit: bigint;
    bufferDeposit: bigint;
    codeLength: bigint;
}
/**
 * The data assertion before the creation's own write of the values, which the check program takes at any time without
 * a move of the vault's version: the check state is no account of the check program (`notOwned`), or the slot that it
 * names is still the earlier creation's that it named when the step was prepared (`slot`, the digest of its eight
 * bytes). Values that were written for this creation after that make the write fail: they change only by an update.
 */
export type FirstWrite = {
    notOwned: true;
} | {
    slot: string;
};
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
 * is created again at its address. A write of the values names the vault's version (`version`): the program writes
 * them once at a version, and only at the version that the write names, so a write that lands after an update, or
 * after another write of its version, changes nothing. An update's write names the version that the update moves to.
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
/** Write the owner's values to the check state with one instruction, the creation's own write (`first`). */
 | {
    kind: 'write_values';
    first: FirstWrite;
    funding: bigint;
    created: bigint;
    version: number;
    values: Uint8Array;
}
/**
 * Stage a part of the values in the staging account. The creation's first part, which locks the staging account's
 * deposit, carries the assertion of the creation's own write (`first`): values written for this creation after it
 * was prepared make it fail.
 */
 | {
    kind: 'stage_values';
    first?: FirstWrite;
    funding: bigint;
    created: bigint;
    id: string;
    total: number;
    offset: number;
    part: Uint8Array;
}
/** Commit the staged values of `id` to the check state, the creation's own write (`first`). */
 | {
    kind: 'commit_values';
    first: FirstWrite;
    funding: bigint;
    created: bigint;
    version: number;
    id: string;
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
export declare function customStepMessage(ids: CustomIds, step: CustomStep, tag: string, blockhash: string, priced?: boolean): Message;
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
    /** The SHA-256 of the check program that the owner's build of the source gave, as hexadecimal text. */
    codeHash?: unknown;
    /** The reviewed params, as Core states them (`storedValues`). */
    params?: unknown;
    /** The installation's params before the update, in the same form as `params`. Required for an update and its staged parts. */
    currentParams?: unknown;
    /**
     * For a wallet of the shared rules program: the stored form of the rules plan of the reviewed source, as hexadecimal
     * text (`custom_plan::encode` of the crate). The owner writes it before the values, which must hold every param that it
     * reads; a wallet of its own program has none.
     */
    plan?: unknown;
    /**
     * For a wallet of its own check program: the reads of the reviewed source, as a list of `{key, type}`
     * (`custom_plan::typed_reads`, `custom_plan::shaped_reads` and `custom_plan::unnamed_reads` of the crate). `type` is
     * `i128`, `u64` or `u32` for a read whose type the source names, whose value must be a whole number of that range,
     * `unnamed` for a read whose type Rust infers, whose whole number must fit each of the three (0 to 4294967295) and
     * whose installed list of addresses only stays one on an update (Rust may infer a `Vec<Address>`), and
     * `bool`, `text`, `address`, `list`, `addresses` or `any` for a read of a `bool`, a `String`, an `Address`, a
     * `Vec<AllowitValue>`, a `Vec<Address>` (a list of addresses only) or an `AllowitValue`. A canonical rule's read
     * (`custom_plan::rule_reads` of the crate) is `{key, type: 'rule', rule}`, with `rule` the rule's name of
     * `custom_plan::RULES` (`call_limit`, say): its value must be one that Core's rule decodes, on the first write and on
     * every update. Without it, an update keeps each
     * whole number in the narrowest of the three ranges that holds the installed one, and a list that holds addresses only
     * a list of addresses only.
     */
    reads?: unknown;
    /**
     * For a wallet of a check program of its own: the state keys that its policy keeps on chain, as Core derives them
     * from the source (`vault::kept_keys` of the crate), at most eight. The check state has room for each of them from the
     * first write on, so they fix its size and its deposit. A wallet of the shared rules program keeps none: the host
     * states none, or an empty list.
     */
    stateKeys?: unknown;
    /** A creation's first deposit in base units (0 for none). */
    amount?: unknown;
    mint?: unknown;
}
/**
 * The params that a rules plan reads, or null when the bytes are not a whole plan of version 1 (`custom_plan::encode` of
 * the crate: version, step count, then each step; at most 32 steps, conditions 8 deep and 64 in all).
 */
export declare function planKeys(plan: Uint8Array): string[] | null;
/** Check the reviewed executable and values before resuming or funding a Custom vault. */
export declare function customInstalledPolicyRefusal(network: string, facts: VaultStepFacts, state: Uint8Array, expected?: CustomExpected | null, send?: Send, bindsValues?: (account: string, prefix: Uint8Array) => boolean): Promise<string | null>;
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
 *   params, by the one write or by the commit of their id. The update and its staged parts also require the
 *   installation's current params.
 *
 * The code of the check program is not in the bytes: `customStepRefusal` compares it on the network.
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
 * Initialization requires an unused vault address. A creation that deploys the check program is held to the buffer:
 * an account of the loader that the owner holds,
 * with exactly the reviewed code, whose lamports are the ones that return to the server, and a program account with
 * the deposit that the network asks. A creation without a deployment, and every other step, is held to the program
 * on the network: at the wallet's own address, with no upgrade authority and exactly the reviewed code. A step after
 * the creation is also held to the vault's state: a Custom vault of this owner and token that pins that program,
 * with the agent and the server of the installation and the reviewed source, at the version before an update's and at
 * the version now for a write or a commit of the creation (the check program writes the values once at a version, and
 * only at the version that the write names). A transaction of the
 * creation that writes or stages values (`action` is `create_wallet`) is signed only while the check state holds no
 * values: with values there it would replace them without moving the vault's version, so a payment that was
 * prepared with the earlier values would run with the new ones. That is the network before the wallet signs, not a
 * lock: the lock is the version that the write names, which the network holds when the owner signs. Of two writes
 * that the owner signs for one wallet before either lands, the second to land fails: the check program took the
 * first at that version. A part under `stage_params` and an update need those
 * values to equal the installation's current params. Every step after the creation names the slot of the vault's
 * creation, and is signed only for the vault that the network holds now: the check state and the staging account of
 * a vault that its owner closed are not its own. A staged part starts at the end of the matching staged prefix, and
 * a commit requires the complete reviewed blob. A creation is not
 * signed where a check program of an earlier build left a check state in another layout, nor is a write, a part, a
 * commit or an update where the check state is in another layout or of another vault, as the crate refuses them. The
 * lamports that a step sends to the staging account or to the check state are exactly what its deposit lacks for
 * its size: the staged values, or the head, the values and the kept-state reserve. An update checks that reserve
 * against the live allocation.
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
