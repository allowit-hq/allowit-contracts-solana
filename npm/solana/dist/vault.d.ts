import { type Message } from './message.js';
import { type Send } from './rpc.js';
export declare const ASSOCIATED_TOKEN_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
/** The vault program of a network, or null when the rail serves none there. */
export declare const vaultProgram: (network: string) => string | null;
/** The decimals of every mint that a vault holds. */
export declare const VAULT_DECIMALS = 6;
/** The standard params that a Standard vault stores, in the order of their rule indices: Core's `STANDARD_PARAMS`. */
export declare const STANDARD_PARAMS: readonly ["payment_limit", "lifetime_spending_limit", "daily_spending_limit", "daily_volume_limit", "call_limit", "destinations", "tokens", "expires_at", "operations"];
/** The actions of a vault's owner steps, as the rail's runtime names them. */
export declare const VAULT_ACTIONS: readonly ["create_wallet", "fund", "pause", "resume", "withdraw", "close", "update_params"];
export type VaultAction = typeof VAULT_ACTIONS[number];
/**
 * The program address of `seeds` under `program`, with its bump: the first bump from 255 down to 1 that is off the
 * curve, as Solana's `find_program_address` searches. The bump is one of the 16 seeds that an address may have.
 */
export declare function programAddress(seeds: readonly Uint8Array[], program: string): {
    address: string;
    bump: number;
};
/** The associated token account of `holder` for `mint` under SPL Token. */
export declare function associatedTokenAccount(holder: string, mint: string): string;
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
/** What one owner step does to the vault. */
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
/** Move `amount` from the owner's token account into the vault. */
 | {
    kind: 'fund';
    amount: bigint;
} | {
    kind: 'pause' | 'resume';
    version: number;
}
/** Move `amount` from the vault to the token account `to`, which the vault requires the owner to own. */
 | {
    kind: 'withdraw';
    amount: bigint;
    to: string;
}
/** Open the owner's token account when it is not open, move the balance there and close the vault. */
 | {
    kind: 'close';
    version: number;
}
/** Replace the roles and the stored policy at `version`. */
 | {
    kind: 'update_params';
    version: number;
    agent: string;
    server: string;
    policy: StoredPolicy;
};
/** The vault that a step acts on: its program, its state address, its owner and its mint. */
export interface VaultIds {
    program: string;
    wallet: string;
    owner: string;
    mint: string;
}
/** The message of one owner step: its instructions, then the memo `tag`. Only the owner signs, and the owner pays the fee. */
export declare function vaultStepMessage(ids: VaultIds, step: VaultStep, tag: string, blockhash: string): Message;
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
 * Whether the step is the one that the request asked for: its action, and what the host states of the request in
 * `expected`. A step that writes the roles and the policy must write the agent and the server of the installation and
 * the source hash of the reviewed policy, `expected.sourceHash`: without that hash no such step holds. A withdrawal
 * goes to `expected.recipient` when the host states one. The wallet is the installation's already: `vaultStepOf` read
 * the step for it.
 */
export declare function vaultStepHolds(facts: VaultStepFacts, action: string, installation: {
    wallet: string;
    agent: string;
    server: string;
} | null, expected?: {
    sourceHash?: unknown;
    recipient?: unknown;
    rules?: unknown;
    mint?: unknown;
} | null): boolean;
/**
 * Why a step on an existing vault must not be signed, or null: read from the vault's state in the finalized bank right
 * before the wallet signs. The state must be an ABI 3 state that the vault program holds, of the step's owner and
 * token; a deposit names only the vault's token account, which anyone can open while no vault exists, and a deposit
 * into another owner's vault or of another token could not be returned. The vault's agent and server must be the
 * installation's, which the owner reads, unless the step is the update that writes them. A Simple vault takes no
 * rules. A creation needs no state and is not checked. An unreadable node throws: nothing is signed then.
 */
export declare function vaultStepRefusal(network: string, facts: VaultStepFacts, installation: {
    agent: string;
    server: string;
}, send?: Send): Promise<string | null>;
/** The rules that a policy stores, one line each: the standard param and its value as the vault will read it. */
export declare function policyLines(policy: StoredPolicy, symbol: string): string[];
/**
 * What an owner step does, in the owner's words, for a step that `vaultStepOf` read. A creation and an update list
 * every rule that the vault will enforce on chain; a rule that the list lacks is not enforced by the vault.
 */
export declare function describeVaultStep(facts: VaultStepFacts, network: string): string[];
