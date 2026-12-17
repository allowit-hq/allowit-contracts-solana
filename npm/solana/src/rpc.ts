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

/** One JSON-RPC call. Throws on a transport failure, an error reply or a reply without a result. */
export async function call(network: string, method: string, params: unknown[], send: Send = fetch, timeoutMs = 15_000): Promise<unknown> {
  const url = rpcUrl(network);
  if (!url) throw new Error('Select a supported Solana network.');
  const response = await send(url, {
    method: 'POST', headers: {'Content-Type': 'application/json', Accept: 'application/json'},
    body: JSON.stringify({jsonrpc: '2.0', id: 1, method, params}), signal: AbortSignal.timeout(timeoutMs),
  });
  const body: unknown = response.ok ? await response.json() : null;
  if (!object(body) || body.error !== undefined || !('result' in body)) {
    const reason = object(body) && object(body.error) && typeof body.error.message === 'string' ? `: ${body.error.message}` : '';
    throw Object.assign(new Error(`The Solana RPC node refused ${method}${reason}`), {rpc: object(body) ? body.error : null});
  }
  return body.result;
}

const FINALIZED = {commitment: 'finalized'};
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

/** A blockhash of the finalized bank. */
export async function recentBlockhash(network: string, send?: Send): Promise<string> {
  return (await recentBlockhashContext(network, send)).blockhash;
}

/** A finalized blockhash and the slot of the bank that supplied it. */
export async function recentBlockhashContext(network: string, send?: Send): Promise<{blockhash: string; at: number}> {
  const result = await call(network, 'getLatestBlockhash', [FINALIZED], send);
  const value = object(result) ? result.value : null;
  const at = object(result) && object(result.context) ? result.context.slot : null;
  if (!object(value) || !address(value.blockhash) || !count(at)) throw new Error('The Solana RPC node gave no blockhash.');
  return {blockhash: value.blockhash as string, at};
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

/** Whether `blockhash` can still carry a transaction into a block after the finalized bank, and that bank's slot. */
export async function blockhashValid(network: string, blockhash: string, send?: Send): Promise<{at: number; valid: boolean}> {
  const result = await call(network, 'isBlockhashValid', [blockhash, FINALIZED], send);
  const at = object(result) && object(result.context) ? result.context.slot : null;
  if (!object(result) || !count(at) || typeof result.value !== 'boolean') throw new Error('The Solana RPC node gave no blockhash answer.');
  return {at, valid: result.value};
}

/** Sends signed transaction bytes as base64 text. The node simulates them on the finalized bank first. */
export async function sendRaw(network: string, wireBase64: string, send?: Send): Promise<string> {
  const result = await call(network, 'sendTransaction', [wireBase64, {encoding: 'base64', preflightCommitment: 'finalized'}], send, 30_000);
  if (typeof result !== 'string') throw new Error('The Solana RPC node gave no signature.');
  return result;
}

export {base58};
