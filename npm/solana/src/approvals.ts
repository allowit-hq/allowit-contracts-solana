/**
 * The approvals of Native wallets that this browser's owner signed and that can still reach the network. SPL Token
 * sets a wallet's delegate and allowance anew with each approval, whatever the wallet held before: of a refill, a pause
 * and a setup with another server, the approval that lands last decides, not the one that the owner signed last. A
 * refill that lands after a confirmed pause lets the wallet pay again; one that lands after a setup with another
 * server hands the wallet back to the earlier server. SPL Token has no approval that holds only on a state, so the
 * element keeps the order: it signs no approval of a wallet while another approval of it that this browser signed can
 * still land. An approval can no longer land once the network holds it finalized, or once a finalized bank past one
 * that held its blockhash no longer accepts it and the network holds no transaction of it. An approval that the owner
 * signed in another browser is not known here.
 */
import {base58, unbase58} from './bytes.js';
import {blockhashValid, status, type Send} from './rpc.js';

const PREFIX = 'allowit-solana:approving:';
/** The most approvals of one wallet that are kept: a page signs one at a time, and each lapses within minutes. */
const KEPT = 16;
/** The most signing slots of lapsed approvals of one wallet that are kept: a saved setup may wait long for its end. */
const LAPSED_KEPT = 256;
/**
 * `validAt`: the slot of a bank that accepted the blockhash, seen at the signature or later. The read before the
 * signature is of the confirmed bank, which is ahead of the finalized one. A lapse needs a finalized bank past that
 * slot, so the newer slot only makes the proof later. `signedAt`: the slot read before
 * the signature. Only `signedAt` is older than every bank that can hold the transaction; an earlier page saved none.
 */
interface Approving {hash: string; signature: string; blockhash: string; validAt?: number; signedAt?: number}
interface Lapsed {hash: string; signedAt: number}
/** `lapsed` keeps the signing slot of approvals that can no longer land: the SDK may still hold such a setup and ask for its end. */
interface ApprovalHistory {pending: Approving[]; finalizedAt?: number; lapsed?: Lapsed[]}
/** `gone`: the approvals that this page ended but could not remove from the browser's storage. */
const seen = new Map<string, ApprovalHistory & {gone: string[]}>();
const prompting = new Set<string>();
const storage = (): Storage | null => {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage;
  } catch {
    return null;
  }
};
const keyOf = (network: string, wallet: string) => `${PREFIX}${network}:${wallet}`;
const isSlot = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const wellFormed = (item: unknown): item is Approving => !!item && typeof item === 'object'
  && typeof (item as Approving).hash === 'string' && /^[0-9a-f]{64}$/.test((item as Approving).hash)
  && typeof (item as Approving).signature === 'string' && unbase58((item as Approving).signature, 64) !== null
  && typeof (item as Approving).blockhash === 'string' && unbase58((item as Approving).blockhash, 32) !== null
  && ((item as Approving).validAt === undefined || isSlot((item as Approving).validAt))
  && ((item as Approving).signedAt === undefined || isSlot((item as Approving).signedAt));
const wellLapsed = (item: unknown): item is Lapsed => !!item && typeof item === 'object'
  && typeof (item as Lapsed).hash === 'string' && /^[0-9a-f]{64}$/.test((item as Lapsed).hash) && isSlot((item as Lapsed).signedAt);

/** What this page could not save, with what the browser holds now: another tab may have saved since. */
function load(key: string): ApprovalHistory {
  const stored = loadStored(key), own = seen.get(key);
  if (!own) return stored;
  const slots = [stored.finalizedAt, own.finalizedAt].filter(isSlot);
  const lapsed = union(stored.lapsed ?? [], own.lapsed ?? []);
  return {
    pending: union(stored.pending.filter(item => !own.gone.includes(item.hash)), own.pending), finalizedAt: slots.length > 0 ? Math.max(...slots) : undefined,
    ...(lapsed.length > 0 ? {lapsed} : {}),
  };
}
const union = <T extends {hash: string}>(stored: T[], own: T[]): T[] => [...stored.filter(item => !own.some(mine => mine.hash === item.hash)), ...own];
function loadStored(key: string): ApprovalHistory {
  try {
    const stored: unknown = JSON.parse(storage()?.getItem(key) ?? 'null');
    // Earlier pages saved just the pending records.
    if (Array.isArray(stored)) return {pending: stored.filter(wellFormed)};
    if (stored && typeof stored === 'object') {
      const {pending, finalizedAt, lapsed} = stored as Partial<ApprovalHistory>;
      return {pending: Array.isArray(pending) ? pending.filter(wellFormed) : [], finalizedAt: isSlot(finalizedAt) ? finalizedAt : undefined,
        ...(Array.isArray(lapsed) ? {lapsed: lapsed.filter(wellLapsed)} : {})};
    }
  } catch {
    // The page can still record new approvals if storage later becomes available.
  }
  return {pending: []};
}
function save(key: string, history: ApprovalHistory, ended: string[] = []): void {
  const store = storage();
  if (store) {
    try {
      if (history.pending.length === 0 && history.finalizedAt === undefined && !history.lapsed?.length) store.removeItem(key);
      else store.setItem(key, JSON.stringify(history));
      seen.delete(key);
      return;
    } catch {
      // Keep the signature in this page if browser storage is unavailable.
    }
  }
  // Only what the browser does not hold: another tab may end the rest meanwhile.
  const stored = loadStored(key);
  const unsaved = <T extends {hash: string}>(items: T[], held: T[]) => {
    const texts = new Set(held.map(item => JSON.stringify(item)));
    return items.filter(item => !texts.has(JSON.stringify(item)));
  };
  // An approval that is signed again is pending again.
  const gone = [...new Set([...seen.get(key)?.gone ?? [], ...ended])].filter(hash => !history.pending.some(item => item.hash === hash));
  seen.set(key, {...history, pending: unsaved(history.pending, stored.pending), lapsed: unsaved(history.lapsed ?? [], stored.lapsed ?? []), gone});
}

/** The earliest bank that can be used to read the wallet after this browser observed its approval settle. */
export function approvalFinalizedAt(network: string, wallet: string): number | undefined {
  return load(keyOf(network, wallet)).finalizedAt;
}

/** The finalized slot that accepted the blockhash of the approval `hash` of `wallet` before this browser signed it. */
export function approvalValidAt(network: string, wallet: string, hash: string): number | undefined {
  const {pending, lapsed} = load(keyOf(network, wallet));
  return pending.find(item => item.hash === hash)?.signedAt ?? lapsed?.find(item => item.hash === hash)?.signedAt;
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

/** Keep the approval of `wallet` and the finalized slot that accepted its blockhash before signing. */
export function approving(network: string, wallet: string, hash: string, blockhash: string, signature: Uint8Array, validAt: number): void {
  const item = {hash, signature: base58(signature), blockhash, validAt, signedAt: validAt};
  if (!wellFormed(item) || signature.every(byte => byte === 0)) return;
  const key = keyOf(network, wallet);
  const history = load(key);
  save(key, {...history, pending: [...history.pending.filter(earlier => earlier.hash !== hash), item].slice(-KEPT)});
}

/**
 * Why the approval of `wallet` with `hash` may not be signed now, or null: another approval of the wallet that this
 * browser signed can still land after it. When a successful approval settles, keep its slot even after forgetting
 * its signature, so a later check cannot read a wallet from before the approval. An unreadable node throws.
 */
export async function earlierApproval(network: string, wallet: string, hash: string, send?: Send): Promise<string | null> {
  const key = keyOf(network, wallet), gone = new Set<string>();
  const {pending, finalizedAt: previousSlot} = load(key);
  let finalizedAt = previousSlot;
  let open: Approving | null = null;
  let observed = false;
  const ended: Lapsed[] = [];
  for (const item of pending) {
    if (item.hash === hash) continue;
    const read = await pendingApproval(network, item, send);
    if (read && typeof read === 'object' && 'hash' in read) {
      open = read;
      observed = open !== item;
      break;
    }
    if (typeof read === 'number') finalizedAt = Math.max(finalizedAt ?? 0, read);
    else {
      // A node that forgot the signature answers as for one that never ran: read the wallet past every bank that took it.
      if (read) finalizedAt = Math.max(finalizedAt ?? 0, read.lapsedAt);
      if (item.signedAt !== undefined) ended.push({hash: item.hash, signedAt: item.signedAt});
    }
    gone.add(item.hash);
  }
  // Re-read storage so that a signature recorded during these RPC calls is kept.
  if (gone.size > 0 || observed) {
    const latest = load(key);
    const remaining = latest.pending.filter(item => !gone.has(item.hash)).map(item =>
      observed && open && item.signature === open.signature ? open : item);
    if (latest.finalizedAt !== undefined) finalizedAt = Math.max(finalizedAt ?? 0, latest.finalizedAt);
    const lapsed = [...(latest.lapsed ?? []).filter(item => !gone.has(item.hash)), ...ended].slice(-LAPSED_KEPT);
    save(key, {pending: remaining, finalizedAt, ...(lapsed.length > 0 ? {lapsed} : {})}, [...gone]);
  }
  return open && `You signed another step of this wallet that can still reach the network (step ${open.hash.slice(0, 16)}…). The network applies the allowance and the server of the step that lands last, whatever the order in which you signed them. Wait until that step is final, or until the network can confirm its blockhash lapsed, and sign this step then.`;
}

/** The pending record, the slot it applied at, null when it failed, or the bank past its blockhash when it has no status. */
async function pendingApproval(network: string, item: Approving, send?: Send): Promise<Approving | number | null | {lapsedAt: number}> {
  const first = await status(network, item.signature, send);
  const completed = (held: NonNullable<typeof first.status>) => held.failed ? null : held.slot;
  if (first.status) return first.status.finalized ? completed(first.status) : item;
  const lapsed = await blockhashValid(network, item.blockhash, send);
  if (lapsed.valid) return item.validAt === undefined ? {...item, validAt: lapsed.at} : item;
  // An older bank may never have seen the blockhash. Only a bank past one that accepted it can prove it lapsed.
  if (item.validAt === undefined || lapsed.at <= item.validAt) return item;
  // A transaction might have landed before expiry. Read the signature again at the expiry bank or past it.
  const after = await status(network, item.signature, send);
  if (after.status) return after.status.finalized ? completed(after.status) : item;
  return after.at < lapsed.at ? item : {lapsedAt: lapsed.at};
}
