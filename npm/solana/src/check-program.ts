import {base58, concat, hex, readU32, sha256, unbase64, utf8} from './bytes.js';
import {address, programAddress, withSeed} from './message.js';
import {call, type Account, type Send} from './rpc.js';

export const UPGRADEABLE_LOADER = 'BPFLoaderUpgradeab1e11111111111111111111111';
export const PROGRAM_LEN = 36, BUFFER_HEAD = 37, PROGRAM_DATA_HEAD = 45;
export const MAX_CODE = 390_000;

/** The check program derived from the Custom wallet's owner and instance. */
export const checkProgramOf = (owner: string, instance: Uint8Array): string =>
  withSeed(owner, hex(sha256(concat(utf8('allowit-check-v1'), [0], instance)).subarray(0, 16)), UPGRADEABLE_LOADER);

/** An account in the finalized bank, including the full bytes of a program or buffer. */
export async function wholeAccount(network: string, at: string, send?: Send): Promise<Account | null> {
  const result = await call(network, 'getAccountInfo', [at, {encoding: 'base64', commitment: 'finalized'}], send, 30_000) as {value?: unknown} | null;
  if (!result || typeof result !== 'object' || !('value' in result)) throw new Error('The Solana RPC node gave no account answer.');
  if (result.value === null) return null;
  const value = result.value as {lamports?: unknown; owner?: unknown; data?: unknown};
  const data = Array.isArray(value.data) && value.data[1] === 'base64' ? unbase64(value.data[0], 4 * (PROGRAM_DATA_HEAD + MAX_CODE)) : null;
  if (typeof value.lamports !== 'number' || !Number.isSafeInteger(value.lamports) || value.lamports < 0 || !address(value.owner) || !data) {
    throw new Error('The Solana RPC node gave an unreadable account.');
  }
  return {lamports: BigInt(value.lamports), owner: value.owner as string, data};
}

/** The digest of the immutable executable at the pinned address, or its availability. */
export async function checkProgramDigest(network: string, at: string, send?: Send): Promise<{digest: string} | 'absent' | 'unreadable' | 'mutable'> {
  const program = await wholeAccount(network, at, send);
  if (!program) return 'absent';
  if (program.owner !== UPGRADEABLE_LOADER || program.data.length !== PROGRAM_LEN || readU32(program.data, 0) !== 2) return 'unreadable';
  const dataAt = programAddress([address(at)!], UPGRADEABLE_LOADER).address;
  if (dataAt !== base58(program.data.subarray(4))) return 'unreadable';
  const data = await wholeAccount(network, dataAt, send);
  if (!data || data.owner !== UPGRADEABLE_LOADER || data.data.length <= PROGRAM_DATA_HEAD || readU32(data.data, 0) !== 3) return 'unreadable';
  if (data.data[12] !== 0) return 'mutable';
  return {digest: hex(sha256(data.data.subarray(PROGRAM_DATA_HEAD)))};
}
