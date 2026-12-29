/**
 * The reads and the one send that the rail asks a Solana RPC node. Every read is of the finalized bank: an owner
 * workflow settles a step only from what can no longer change. A reply of another shape is an error, never a value.
 */
import { base58 } from './bytes.js';
export type Send = typeof fetch;
/** A call that the node limited (HTTP 429): the method, the attempt that it refused (1 for the first) and the wait before the next one. */
export interface RateLimited {
    method: string;
    attempt: number;
    waitMs: number;
}
/**
 * The waits before each new attempt of a call that the node limited, in milliseconds. A node that names its own wait
 * (`Retry-After`, in seconds) gets that wait instead, up to `MAX_RATE_LIMIT_WAIT_MS`. After the last wait the call fails
 * with the code `rate_limited`.
 */
export declare const RATE_LIMIT_WAITS_MS: readonly number[];
export declare const MAX_RATE_LIMIT_WAIT_MS = 30000;
/**
 * Calls `listener` before each wait of a call that the node limited, so a page can tell the owner why nothing happens.
 * The node limits the page, so every listener of the page hears every limited call. Returns the function that ends the
 * listening.
 */
export declare function onRateLimited(listener: (notice: RateLimited) => void): () => void;
/** Replaces the wait between the attempts of a limited call, for a test; returns the wait that it replaces. */
export declare function setRateLimitPause(next: (ms: number) => Promise<void>): (ms: number) => Promise<void>;
/**
 * One JSON-RPC call. Throws on a transport failure, an error reply or a reply without a result. A call that the node
 * limits (HTTP 429, or an error of code 429) is made again after the waits of `RATE_LIMIT_WAITS_MS`, and each wait is
 * told to the listeners of `onRateLimited` first; once they are spent, it throws an error whose code is `rate_limited`.
 * With no `waits`, the first limited reply is that error.
 */
export declare function call(network: string, method: string, params: unknown[], send?: Send, timeoutMs?: number, waits?: readonly number[]): Promise<unknown>;
export interface Account {
    lamports: bigint;
    owner: string;
    data: Uint8Array;
    executable?: boolean;
}
/** The account at `at` in the finalized bank, or null when there is none. */
export declare function account(network: string, at: string, send?: Send, maxEncodedBytes?: number, timeoutMs?: number): Promise<Account | null>;
/** Accounts from one finalized bank, in the order requested. */
export declare function accounts(network: string, addresses: string[], send?: Send): Promise<Array<Account | null>>;
/**
 * The finalized account at `at`, or null. With a slot `minContextSlot`, the reply itself must be of a bank at or after
 * that slot; without one, it is `account`.
 */
export declare function accountAt(network: string, at: string, minContextSlot: number | undefined, send?: Send): Promise<Account | null>;
/** The account at `at` and the finalized bank slot that supplied it. */
export declare function accountContext(network: string, at: string, send?: Send): Promise<{
    account: Account | null;
    slot: number;
}>;
/** The deposit that keeps an account of `length` bytes, in lamports. */
export declare function deposit(network: string, length: number, send?: Send): Promise<bigint>;
/** A blockhash of the confirmed bank. */
export declare function recentBlockhash(network: string, send?: Send): Promise<string>;
/**
 * A confirmed blockhash, the slot of the bank that supplied it, and the last block height at which a transaction with
 * it is valid (null when the node does not say).
 */
export declare function recentBlockhashContext(network: string, send?: Send): Promise<{
    blockhash: string;
    at: number;
    lastValid: number | null;
}>;
/**
 * The lamports of the account at `at` on the confirmed bank, 0 for no account: the bank on which the node checks a
 * transaction before it takes it. Null when the node limits the read, refuses it or is slow. It never throws.
 */
export declare function newestLamports(network: string, at: string, send?: Send): Promise<bigint | null>;
/** The least lamports that an account without data keeps, or null when the node does not say. It never throws. */
export declare function leastLamports(network: string, send?: Send): Promise<bigint | null>;
/** The time of a slot in the fastest of the last five minutes, in milliseconds, read once a minute. It never throws. */
export declare function slotMillis(network: string, send?: Send, now?: () => number): Promise<number>;
/**
 * A confirmed blockhash, the slot of its bank, and the time in milliseconds at which a transaction on it ends. The
 * blockhash is the last read, so the reads before it do not use up its life. Its life counts from the attempt that the
 * node answered, so the waits of a limited read do not use it up either.
 */
export declare function freshBlockhash(network: string, now: () => number, send?: Send): Promise<{
    blockhash: string;
    at: number;
    endsAt: number;
}>;
/** What the node holds for a signature: nothing, or its slot, whether it is finalized and whether it failed. */
export interface Status {
    slot: number;
    finalized: boolean;
    failed: boolean;
}
/** The status of `signature` with the node's whole history, and the slot of the bank that answered. */
export declare function status(network: string, signature: string, send?: Send): Promise<{
    at: number;
    status: Status | null;
}>;
/**
 * The block height of the finalized block at `slot`: the ledger of a transaction in that block, as the server's receipt
 * names it. Heights count blocks and slots count leader turns, so the two differ wherever a slot was skipped.
 */
export declare function blockHeight(network: string, slot: number, send?: Send): Promise<number>;
/** The time of the finalized block at `slot`, in Unix seconds. */
export declare function blockTime(network: string, slot: number, send?: Send): Promise<number>;
/** One transaction that names an account: `time` is the Unix time of its block, when the node knows it. */
export interface Listed {
    signature: string;
    slot: number;
    time: number | null;
    failed: boolean;
}
/**
 * The finalized transactions that name `at`, newest first: at most 1000, older than the signature `before` when there is
 * one, read by a bank at or after `minContextSlot`.
 */
export declare function signaturesFor(network: string, at: string, minContextSlot: number, before?: string, send?: Send): Promise<Listed[]>;
/** Whether `blockhash` can still carry a transaction into a block after the finalized bank, and that bank's slot. */
export declare function blockhashValid(network: string, blockhash: string, send?: Send): Promise<{
    at: number;
    valid: boolean;
}>;
/**
 * Whether the confirmed bank takes `blockhash`, and that bank's slot. A finalized bank does not know a fresh blockhash
 * for about 13 seconds. `valid: false` proves no lapse: only the finalized bank does (`blockhashValid`).
 */
export declare function blockhashConfirmed(network: string, blockhash: string, send?: Send): Promise<{
    at: number;
    valid: boolean;
}>;
/** Sends signed transaction bytes as base64 text. The node simulates them on the confirmed bank first, which gave their blockhash. */
export declare function sendRaw(network: string, wireBase64: string, send?: Send): Promise<string>;
export { base58 };
