/**
 * The reads and the one send that the rail asks a Solana RPC node. Every read is of the finalized bank: an owner
 * workflow settles a step only from what can no longer change. A reply of another shape is an error, never a value.
 */
import {base58, unbase64} from './bytes.js';
import {address} from './message.js';
import {rpcUrl} from './networks.js';

export type Send = typeof fetch;
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const count = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

/** A call that the node limited (HTTP 429): the method, the attempt that it refused (1 for the first) and the wait before the next one. */
export interface RateLimited {method: string; attempt: number; waitMs: number}
/**
 * The waits before each new attempt of a call that the node limited, in milliseconds. A node that names its own wait
 * (`Retry-After`, in seconds) gets that wait instead, up to `MAX_RATE_LIMIT_WAIT_MS`. After the last wait the call fails
 * with the code `rate_limited`.
 */
export const RATE_LIMIT_WAITS_MS: readonly number[] = Object.freeze([1_000, 2_000, 4_000, 8_000]);
export const MAX_RATE_LIMIT_WAIT_MS = 30_000;
const limitedListeners = new Set<(notice: RateLimited) => void>();
/**
 * Calls `listener` before each wait of a call that the node limited, so a page can tell the owner why nothing happens.
 * The node limits the page, so every listener of the page hears every limited call. Returns the function that ends the
 * listening.
 */
export function onRateLimited(listener: (notice: RateLimited) => void): () => void {
  limitedListeners.add(listener);
  return () => void limitedListeners.delete(listener);
}
let pause = (ms: number): Promise<void> => new Promise(done => setTimeout(done, ms));
/** Replaces the wait between the attempts of a limited call, for a test; returns the wait that it replaces. */
export function setRateLimitPause(next: (ms: number) => Promise<void>): (ms: number) => Promise<void> {
  const previous = pause;
  pause = next;
  return previous;
}
/** The wait that a limited reply names: `Retry-After` in whole seconds, within the bound; otherwise null. */
function namedWait(response: Response): number | null {
  const text = typeof response.headers?.get === 'function' ? response.headers.get('Retry-After') : null;
  return text !== null && /^[0-9]{1,6}$/.test(text.trim()) ? Math.min(Number(text.trim()) * 1_000, MAX_RATE_LIMIT_WAIT_MS) : null;
}
const rateLimited = (method: string, waits: number) => Object.assign(
  new Error(`The Solana RPC node limits the requests of this page and refused ${method} ${waits === 0 ? 'at once' : `again after ${waits} waits`}. Wait a minute, then try again.`),
  {code: 'rate_limited', rpc: null});

/**
 * One JSON-RPC call. Throws on a transport failure, an error reply or a reply without a result. A call that the node
 * limits (HTTP 429, or an error of code 429) is made again after the waits of `RATE_LIMIT_WAITS_MS`, and each wait is
 * told to the listeners of `onRateLimited` first; once they are spent, it throws an error whose code is `rate_limited`.
 * With no `waits`, the first limited reply is that error.
 */
export async function call(network: string, method: string, params: unknown[], send: Send = fetch, timeoutMs = 15_000,
  waits: readonly number[] = RATE_LIMIT_WAITS_MS): Promise<unknown> {
  const url = rpcUrl(network);
  if (!url) throw new Error('Select a supported Solana network.');
  for (let attempt = 0; ; attempt++) {
    const response = await send(url, {
      method: 'POST', headers: {'Content-Type': 'application/json', Accept: 'application/json'},
      body: JSON.stringify({jsonrpc: '2.0', id: 1, method, params}), signal: AbortSignal.timeout(timeoutMs),
    });
    const body: unknown = response.ok || response.status === 429 ? await response.json().catch(() => null) : null;
    const limited = response.status === 429 || (object(body) && object(body.error) && body.error.code === 429);
    if (limited) {
      if (attempt >= waits.length) throw rateLimited(method, waits.length);
      const waitMs = namedWait(response) ?? waits[attempt];
      for (const listener of [...limitedListeners]) {
        try {listener({method, attempt: attempt + 1, waitMs});} catch {/* a listener's failure stops no call */}
      }
      await pause(waitMs);
      continue;
    }
    if (!object(body) || body.error !== undefined || !('result' in body)) {
      const reason = object(body) && object(body.error) && typeof body.error.message === 'string' ? `: ${body.error.message}` : '';
      throw Object.assign(new Error(`The Solana RPC node refused ${method}${reason}`), {rpc: object(body) ? body.error : null});
    }
    return body.result;
  }
}

const FINALIZED = {commitment: 'finalized'};
/** The bank that a new transaction is built on: a finalized blockhash is about 32 blocks old already. */
const CONFIRMED = {commitment: 'confirmed'};
export interface Account {lamports: bigint; owner: string; data: Uint8Array; executable?: boolean}

/** The account at `at` in the finalized bank, or null when there is none. */
export async function account(network: string, at: string, send?: Send, maxEncodedBytes = 16_384, timeoutMs = 15_000): Promise<Account | null> {
  const result = await call(network, 'getAccountInfo', [at, {encoding: 'base64', ...FINALIZED}], send, timeoutMs);
  if (!object(result) || !('value' in result)) throw new Error('The Solana RPC node gave no account answer.');
  return readAccount(result.value, maxEncodedBytes);
}

/** Accounts from one finalized bank, in the order requested. */
export async function accounts(network: string, addresses: string[], send?: Send): Promise<Array<Account | null>> {
  const result = await call(network, 'getMultipleAccounts', [addresses, {encoding: 'base64', ...FINALIZED}], send);
  if (!object(result) || !object(result.context) || !count(result.context.slot)
    || !Array.isArray(result.value) || result.value.length !== addresses.length) {
    throw new Error('The Solana RPC node gave no account snapshot.');
  }
  return result.value.map(value => readAccount(value, 16_384));
}

async function accountResult(network: string, at: string, send?: Send, minContextSlot?: number): Promise<Record<string, unknown>> {
  const options = {encoding: 'base64', ...FINALIZED, ...(minContextSlot === undefined ? {} : {minContextSlot})};
  const result = await call(network, 'getAccountInfo', [at, options], send);
  if (!object(result) || !('value' in result)) throw new Error('The Solana RPC node gave no account answer.');
  return result;
}

function accountSlot(result: Record<string, unknown>): number {
  const slot = object(result.context) ? result.context.slot : null;
  if (!count(slot)) throw new Error('The Solana RPC node gave no account context slot.');
  return slot;
}

/** An account of an RPC answer, with whether the network runs it as a program: the loader marks a program so when it deploys it. */
function readAccount(value: unknown, maxEncodedBytes: number): Account | null {
  if (value === null) return null;
  const data = object(value) && Array.isArray(value.data) && value.data[1] === 'base64' ? unbase64(value.data[0], maxEncodedBytes) : null;
  if (!object(value) || !count(value.lamports) || !address(value.owner) || !data) throw new Error('The Solana RPC node gave an unreadable account.');
  return {lamports: BigInt(value.lamports), owner: value.owner as string, data, executable: value.executable === true};
}

/**
 * The finalized account at `at`, or null. With a slot `minContextSlot`, the reply itself must be of a bank at or after
 * that slot; without one, it is `account`.
 */
export async function accountAt(network: string, at: string, minContextSlot: number | undefined, send?: Send): Promise<Account | null> {
  if (minContextSlot === undefined) return account(network, at, send);
  const result = await accountResult(network, at, send, minContextSlot);
  if (accountSlot(result) < minContextSlot) throw new Error(`The Solana RPC node read the account before the required slot ${minContextSlot}.`);
  return readAccount(result.value, 16_384);
}

/** The account at `at` and the finalized bank slot that supplied it. */
export async function accountContext(network: string, at: string, send?: Send): Promise<{account: Account | null; slot: number}> {
  const result = await accountResult(network, at, send);
  return {account: readAccount(result.value, 16_384), slot: accountSlot(result)};
}

/** The deposit that keeps an account of `length` bytes, in lamports. */
export async function deposit(network: string, length: number, send?: Send): Promise<bigint> {
  const result = await call(network, 'getMinimumBalanceForRentExemption', [length, FINALIZED], send);
  if (!count(result) || result === 0) throw new Error('The Solana RPC node gave no deposit.');
  return BigInt(result);
}

/** A blockhash of the confirmed bank. */
export async function recentBlockhash(network: string, send?: Send): Promise<string> {
  return (await recentBlockhashContext(network, send)).blockhash;
}

/**
 * A confirmed blockhash, the slot of the bank that supplied it, and the last block height at which a transaction with
 * it is valid (null when the node does not say).
 */
export async function recentBlockhashContext(network: string, send?: Send): Promise<{blockhash: string; at: number; lastValid: number | null}> {
  const result = await call(network, 'getLatestBlockhash', [CONFIRMED], send);
  const value = object(result) ? result.value : null;
  const at = object(result) && object(result.context) ? result.context.slot : null;
  if (!object(value) || !address(value.blockhash) || !count(at)) throw new Error('The Solana RPC node gave no blockhash.');
  return {blockhash: value.blockhash as string, at, lastValid: count(value.lastValidBlockHeight) ? value.lastValidBlockHeight : null};
}

/**
 * How long a transaction lives, as the rail crate counts it (`src/lifetime.rs`): the blocks that its blockhash has left,
 * less a margin for the send, times a low estimate of the time of a slot. A slot took about 240 ms on Devnet on
 * 2026-12-29, so a transaction lived about 36 seconds.
 */
const BLOCKHASH_LIFE_BLOCKS = 150, SEND_MARGIN_BLOCKS = 8, MAX_LIFE_MS = 60_000;
/** The time of a slot when the node gives no usable samples: below every measured value, so the stated end is early. */
const FALLBACK_SLOT_MS = 200;

/** The longest wait for an answer that the rail can do without. */
const OPTIONAL_TIMEOUT_MS = 3_000;
/** One attempt of a read that has a fallback: null when the node limits it, refuses it or is slow. It never throws. */
const optional = (network: string, method: string, params: unknown[], send?: Send): Promise<unknown> =>
  call(network, method, params, send, OPTIONAL_TIMEOUT_MS, []).catch(() => null);

/**
 * The lamports of the account at `at` on the confirmed bank, 0 for no account: the bank on which the node checks a
 * transaction before it takes it. Null when the node limits the read, refuses it or is slow. It never throws.
 */
export async function newestLamports(network: string, at: string, send?: Send): Promise<bigint | null> {
  const result = await optional(network, 'getBalance', [at, CONFIRMED], send);
  return object(result) && count(result.value) ? BigInt(result.value) : null;
}
/** The least lamports that an account without data keeps, or null when the node does not say. It never throws. */
export async function leastLamports(network: string, send?: Send): Promise<bigint | null> {
  const result = await optional(network, 'getMinimumBalanceForRentExemption', [0, FINALIZED], send);
  return count(result) && result > 0 ? BigInt(result) : null;
}

/** How long the slot time of a network is used. */
const SLOT_TIME_AGE_MS = 60_000;
/**
 * The last slot time of each network, for each transport that read it. The fallback is kept too, so a node that limits
 * or lacks the samples is not asked before every transaction.
 */
const slotTimes = new WeakMap<Send, Map<string, {at: number; slot: number}>>();

/** The time of a slot in the fastest of the last five minutes, in milliseconds, read once a minute. It never throws. */
export async function slotMillis(network: string, send: Send = fetch, now: () => number = Date.now): Promise<number> {
  const kept = slotTimes.get(send) ?? new Map<string, {at: number; slot: number}>();
  slotTimes.set(send, kept);
  const at = now(), last = kept.get(network);
  if (last && at >= last.at && at - last.at < SLOT_TIME_AGE_MS) return last.slot;
  const slot = slotMillisOf(await optional(network, 'getRecentPerformanceSamples', [5], send));
  kept.set(network, {at, slot});
  return slot;
}

function slotMillisOf(samples: unknown): number {
  if (!Array.isArray(samples) || samples.length === 0) return FALLBACK_SLOT_MS;
  const times = samples.map(sample => object(sample) && count(sample.numSlots) && count(sample.samplePeriodSecs)
    ? Math.floor(sample.samplePeriodSecs * 1_000 / sample.numSlots) : NaN);
  return times.every(time => time >= 50 && time <= 5_000) ? Math.min(...times) : FALLBACK_SLOT_MS;
}

/**
 * A confirmed blockhash, the slot of its bank, and the time in milliseconds at which a transaction on it ends. The
 * blockhash is the last read, so the reads before it do not use up its life. Its life counts from the attempt that the
 * node answered, so the waits of a limited read do not use it up either.
 */
export async function freshBlockhash(network: string, now: () => number, send: Send = fetch): Promise<{blockhash: string; at: number; endsAt: number}> {
  const slot = await slotMillis(network, send, now);
  const life = (blocks: number) => Math.max(0, blocks - SEND_MARGIN_BLOCKS) * slot;
  const readAt = now();
  const bank = await optional(network, 'getEpochInfo', [{commitment: 'processed'}], send);
  const height = object(bank) && count(bank.blockHeight) ? bank.blockHeight : null;
  let askedAt = now();
  const {blockhash, at, lastValid} = await recentBlockhashContext(network, (url, init) => {
    askedAt = now();
    return send(url, init);
  });
  const longest = askedAt + Math.min(life(BLOCKHASH_LIFE_BLOCKS), MAX_LIFE_MS);
  const endsAt = height === null || lastValid === null ? longest : Math.min(longest, readAt + life(lastValid - height));
  if (endsAt < askedAt + 1_000) throw new Error('The Solana RPC node gave a blockhash that is about to expire. Nothing was signed. Try again.');
  return {blockhash, at, endsAt};
}

/** What the node holds for a signature: nothing, or its slot, whether it is finalized and whether it failed. */
export interface Status {slot: number; finalized: boolean; failed: boolean}
/** The status of `signature` with the node's whole history, and the slot of the bank that answered. */
export async function status(network: string, signature: string, send?: Send): Promise<{at: number; status: Status | null}> {
  const result = await call(network, 'getSignatureStatuses', [[signature], {searchTransactionHistory: true}], send);
  const at = object(result) && object(result.context) ? result.context.slot : null;
  const list = object(result) ? result.value : null;
  if (!count(at) || !Array.isArray(list) || list.length !== 1) throw new Error('The Solana RPC node gave no signature status.');
  const [value] = list;
  if (value === null) return {at, status: null};
  if (!object(value) || !count(value.slot) || value.slot === 0) throw new Error('The Solana RPC node gave an unreadable signature status.');
  return {at, status: {slot: value.slot, finalized: value.confirmationStatus === 'finalized', failed: value.err !== null && value.err !== undefined}};
}

/**
 * The block height of the finalized block at `slot`: the ledger of a transaction in that block, as the server's receipt
 * names it. Heights count blocks and slots count leader turns, so the two differ wherever a slot was skipped.
 */
export async function blockHeight(network: string, slot: number, send?: Send): Promise<number> {
  const result = await call(network, 'getBlock', [slot, {commitment: 'finalized', transactionDetails: 'none', rewards: false, maxSupportedTransactionVersion: 0}], send);
  const height = object(result) ? result.blockHeight : null;
  if (!count(height) || height === 0) throw new Error('The Solana RPC node gave no block height for the slot of the transaction.');
  return height;
}

/** The time of the finalized block at `slot`, in Unix seconds. */
export async function blockTime(network: string, slot: number, send?: Send): Promise<number> {
  const result = await call(network, 'getBlock', [slot, {commitment: 'finalized', transactionDetails: 'none', rewards: false, maxSupportedTransactionVersion: 0}], send);
  const time = object(result) ? result.blockTime : null;
  if (!count(time) || time === 0) throw new Error('The Solana RPC node gave no time for its finalized block.');
  return time;
}

/** One transaction that names an account: `time` is the Unix time of its block, when the node knows it. */
export interface Listed {signature: string; slot: number; time: number | null; failed: boolean}
/**
 * The finalized transactions that name `at`, newest first: at most 1000, older than the signature `before` when there is
 * one, read by a bank at or after `minContextSlot`.
 */
export async function signaturesFor(network: string, at: string, minContextSlot: number, before?: string, send?: Send): Promise<Listed[]> {
  const result = await call(network, 'getSignaturesForAddress', [at, {limit: 1000, ...FINALIZED, minContextSlot, ...(before === undefined ? {} : {before})}], send);
  if (!Array.isArray(result) || !result.every(item => object(item) && typeof item.signature === 'string' && count(item.slot)))
    throw new Error('The Solana RPC node gave no history of the account.');
  return result.map(item => ({signature: item.signature, slot: item.slot, time: count(item.blockTime) && item.blockTime > 0 ? item.blockTime : null,
    failed: item.err !== null && item.err !== undefined}));
}

/** Whether `blockhash` can still carry a transaction into a block after the finalized bank, and that bank's slot. */
export async function blockhashValid(network: string, blockhash: string, send?: Send): Promise<{at: number; valid: boolean}> {
  return readBlockhash(network, blockhash, FINALIZED, send);
}

/**
 * Whether the confirmed bank takes `blockhash`, and that bank's slot. A finalized bank does not know a fresh blockhash
 * for about 13 seconds. `valid: false` proves no lapse: only the finalized bank does (`blockhashValid`).
 */
export async function blockhashConfirmed(network: string, blockhash: string, send?: Send): Promise<{at: number; valid: boolean}> {
  return readBlockhash(network, blockhash, CONFIRMED, send);
}

async function readBlockhash(network: string, blockhash: string, bank: {commitment: string}, send?: Send): Promise<{at: number; valid: boolean}> {
  const result = await call(network, 'isBlockhashValid', [blockhash, bank], send);
  const at = object(result) && object(result.context) ? result.context.slot : null;
  if (!object(result) || !count(at) || typeof result.value !== 'boolean') throw new Error('The Solana RPC node gave no blockhash answer.');
  return {at, valid: result.value};
}

/** Sends signed transaction bytes as base64 text. The node simulates them on the confirmed bank first, which gave their blockhash. */
export async function sendRaw(network: string, wireBase64: string, send?: Send): Promise<string> {
  const result = await call(network, 'sendTransaction', [wireBase64, {encoding: 'base64', preflightCommitment: 'confirmed'}], send, 30_000);
  if (typeof result !== 'string') throw new Error('The Solana RPC node gave no signature.');
  return result;
}

export {base58};
