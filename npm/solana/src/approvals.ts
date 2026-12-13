/**
 * The approvals of Native wallets that this browser's owner signed and that can still reach the network. SPL Token
 * sets a wallet's delegate and allowance anew with each approval, whatever the wallet held before: of a refill, a pause
 * and a setup with another server, the approval that lands last decides, not the one that the owner signed last. A
 * refill that lands after a confirmed pause lets the wallet pay again; one that lands after a setup with another
 * server hands the wallet back to the earlier server. SPL Token has no approval that holds only on a state, so the
 * element keeps the order: it signs no approval of a wallet while another approval of it that this browser signed can
 * still land. An approval can no longer land once the network holds it finalized, or once its blockhash lapsed at the
 * finalized bank and the network holds no transaction of it. An approval that the owner signed in another browser is
 * not known here.
 */
import {base58, unbase58} from './bytes.js';
import {blockhashValid, status, type Send} from './rpc.js';

const PREFIX = 'allowit-solana:approving:';
/** The most approvals of one wallet that are kept: a page signs one at a time, and each lapses within minutes. */
const KEPT = 16;
interface Approving {hash: string; signature: string; blockhash: string}
const seen = new Map<string, Approving[]>();
const prompting = new Set<string>();
const storage = (): Storage | null => {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage;
  } catch {
    return null;
  }
};
const keyOf = (network: string, wallet: string) => `${PREFIX}${network}:${wallet}`;
const wellFormed = (item: unknown): item is Approving => !!item && typeof item === 'object'
  && typeof (item as Approving).hash === 'string' && /^[0-9a-f]{64}$/.test((item as Approving).hash)
  && typeof (item as Approving).signature === 'string' && unbase58((item as Approving).signature, 64) !== null
  && typeof (item as Approving).blockhash === 'string' && unbase58((item as Approving).blockhash, 32) !== null;

function load(key: string): Approving[] {
  const saved = seen.get(key);
  if (saved) return [...saved];
  try {
    const stored: unknown = JSON.parse(storage()?.getItem(key) ?? '[]');
    return Array.isArray(stored) ? stored.filter(wellFormed) : [];
  } catch {
    return [];
  }
}
function save(key: string, list: Approving[]): void {
  const store = storage();
  if (store) {
    try {
      if (list.length === 0) store.removeItem(key);
      else store.setItem(key, JSON.stringify(list));
      seen.delete(key);
      return;
    } catch {
      // Keep the signature in this page if browser storage is unavailable.
    }
  }
  seen.set(key, list);
}

/** Reserve this wallet from its ledger check through the recording of its signature. */
export async function withApprovalPrompt<T>(network: string, wallet: string, prompt: () => Promise<T>): Promise<T> {
  const key = keyOf(network, wallet);
  const busy = () => Object.assign(new Error('Another step for this wallet is being signed. Finish that step before signing this one.'), {code: 'wallet_mismatch'});
  if (prompting.has(key)) throw busy();
  prompting.add(key);
  try {
    const locks = globalThis.navigator?.locks;
    if (!locks) return await prompt();
    return await locks.request(key, {ifAvailable: true}, lock => {
      if (!lock) throw busy();
      return prompt();
    });
  } finally {
    prompting.delete(key);
  }
}

/** Keep the approval of `wallet` with `hash`, its owner's `signature` and its `blockhash`, which the owner signed. */
export function approving(network: string, wallet: string, hash: string, blockhash: string, signature: Uint8Array): void {
  const item = {hash, signature: base58(signature), blockhash};
  if (!wellFormed(item) || signature.every(byte => byte === 0)) return;
  const key = keyOf(network, wallet);
  save(key, [...load(key).filter(earlier => earlier.hash !== hash), item].slice(-KEPT));
}

/**
 * Why the approval of `wallet` with `hash` may not be signed now, or null: another approval of the wallet that this
 * browser signed can still land after it. The approvals that can no longer land are forgotten. A node that cannot be
 * read throws.
 */
export async function earlierApproval(network: string, wallet: string, hash: string, send?: Send): Promise<string | null> {
  const key = keyOf(network, wallet), gone = new Set<string>();
  let open: Approving | null = null;
  for (const item of load(key)) {
    if (item.hash === hash) continue;
    if (await mayLand(network, item, send)) {
      open = item;
      break;
    }
    gone.add(item.hash);
  }
  // Re-read storage so that a signature recorded during these RPC calls is kept.
  if (gone.size > 0) save(key, load(key).filter(item => !gone.has(item.hash)));
  return open && `You signed another step of this wallet that can still reach the network (step ${open.hash.slice(0, 16)}…). The network applies the allowance and the server of the step that lands last, whatever the order in which you signed them. Wait until that step is final, or until it lapses about two minutes after it was prepared, and sign this step then.`;
}

/** Whether `item` can still land: the network holds it but not finalized, or its blockhash is still valid. */
async function mayLand(network: string, item: Approving, send?: Send): Promise<boolean> {
  const first = await status(network, item.signature, send);
  if (first.status) return !first.status.finalized;
  // Once the blockhash is invalid at a finalized bank, no later block can hold the transaction: the signature is read
  // again after it, at that bank or past it.
  const lapsed = await blockhashValid(network, item.blockhash, send);
  if (lapsed.valid) return true;
  const after = await status(network, item.signature, send);
  if (after.status) return !after.status.finalized;
  return after.at < lapsed.at;
}
