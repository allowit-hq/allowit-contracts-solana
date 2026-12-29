// What the tests of this package share: the crate's vectors and a fake RPC node.
import {readFileSync} from 'node:fs';
import {keccak_256} from '@noble/hashes/sha3';
import {base64, hex, u64} from '../dist/bytes.js';
import {address} from '../dist/message.js';
import {TOKEN_PROGRAM, associatedTokenAccount} from '../dist/native-wallet.js';

export const v = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
export const creationGuard = (wallet, created = BigInt(v.rules.created)) => ({
  account: wallet, start: 168, length: 8, digest: hex(keccak_256(u64(created))),
});
export const roles = {owner: v.owner, mint: v.mint, agent: v.agent, server: v.server};
export const USDC = {symbol: 'USDC', issuer: v.mint};
/** The installation of the wallet of the request, as the host states it: the wallet and its agent and server. */
export const installation = {wallet: v.tokenAccount, agent: v.agent, server: v.server};
export const found = value => value === 'ready' ? 'ready' : 'nothing' in value ? {nothing: BigInt(value.nothing)} : {funded: BigInt(value.funded)};

export const snapshot = read => ([addresses]) => ({context: {slot: 101}, value: addresses.map(at => read([at]).value)});

/** A fake RPC node: `answers` maps a method to its result, or to a function of the params. */
export function node(answers, asked = []) {
  return async (url, init) => {
    const {method, params} = JSON.parse(init.body);
    asked.push({url, method, params});
    const answer = answers[method];
    if (answer === undefined) return {ok: true, json: async () => ({error: {message: `no ${method}`}})};
    const result = typeof answer === 'function' ? answer(params) : answer;
    return {ok: true, json: async () => (result instanceof Error ? {error: {message: result.message}} : {result})};
  };
}

/**
 * What a fake node says of time: slots of 240 ms, as Devnet had on 2026-12-29, and a newest bank that gave the
 * blockhash whose last valid height is 400. A step on it ends 142 blocks later, after 34 seconds.
 */
export const freshBank = {
  getRecentPerformanceSamples: [{slot: 9, numSlots: 250, samplePeriodSecs: 60, numTransactions: 1}],
  getEpochInfo: {blockHeight: 250, absoluteSlot: 10},
};
/** The owner's associated token account of `mint` as the finalized bank answers it, holding `balance` base units. */
export function ownerTokens(owner, mint = v.mint, balance = 1_000_000_000_000n) {
  const data = new Uint8Array(165);
  data.set(address(mint), 0);
  data.set(address(owner), 32);
  new DataView(data.buffer).setBigUint64(64, BigInt(balance), true);
  data[108] = 1;
  return {context: {slot: 10}, value: {lamports: 2_039_280, owner: TOKEN_PROGRAM, data: [base64(data), 'base64'], executable: false, rentEpoch: 0}};
}
/**
 * `answers` of a fake node whose `getAccountInfo` also answers the owner's associated token account of `mint`, which
 * a Native setup funds the wallet from, with `balance`.
 */
export function withOwnerTokens(answers, owner = v.owner, balance = undefined, mint = v.mint) {
  const at = associatedTokenAccount(owner, mint), rest = answers.getAccountInfo;
  return {...answers, getAccountInfo: params => params[0] === at ? ownerTokens(owner, mint, balance)
    : typeof rest === 'function' ? rest(params) : rest};
}

/**
 * A refill step as an attacker that prepares owner steps could make it: the crate's refill (a `TransferChecked` of 7
 * USDC from the owner's associated token account, the assertions of the delegate and of the allowance that it raises,
 * an `ApproveChecked` and a memo), with `account` as the token account that it funds and approves, `delegate` as the
 * delegate that it approves and `memo` as the memo. The defaults are the crate's own refill step.
 */
export async function forgedRefill({account = v.tokenAccount, delegate = v.delegate, memo} = {}) {
  const {base64, unbase64, utf8} = await import('../dist/bytes.js');
  const {compileOwnerStep, ownerStepInstructions, messageBytes, readMessage} = await import('../dist/message.js');
  const [transfer, delegateGuard, allowanceGuard, approve, note] = ownerStepInstructions(readMessage(unbase64(v.refill.message))).instructions;
  const swap = (ix, at, address) => ({...ix, accounts: ix.accounts.map((meta, i) => i === at ? {...meta, address} : meta)});
  return base64(messageBytes(compileOwnerStep([
    swap(transfer, 2, account), swap(delegateGuard, 0, account), swap(allowanceGuard, 0, account), swap(swap(approve, 0, account), 2, delegate),
    memo === undefined ? note : {...note, data: utf8(memo)},
  ], v.owner, v.blockhash)));
}

/** The fixture of owner steps that the package ships, as the crate writes it. */
export const fixture = JSON.parse(readFileSync(new URL('./fixtures/owner-steps.json', import.meta.url), 'utf8'));
/** The honest case of the fixture with `name`, and the changed case whose name starts with `name` and holds `word`. */
export const honest = name => fixture.cases.find(c => !c.refusal && c.name === name);
export const changed = (name, word) => fixture.cases.find(c => c.refusal && c.name.startsWith(`${name}:`) && c.name.includes(word));
/** JSON text with the keys of each object in one order. */
const ordered = value => JSON.stringify(value, (_key, part) =>
  part && typeof part === 'object' && !Array.isArray(part) ? Object.fromEntries(Object.entries(part).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) : part);
/**
 * The network of a fixture case: it answers the reads that the case states, by URL and body, and the package's own
 * policy translator from `dist/`. Any other request is refused as a host's test refuses it, and is kept in `unknown`.
 */
export function ledger(reads, unknown = []) {
  return async (url, init) => {
    if (String(url).endsWith('/policy-translator.wasm')) {
      const bytes = readFileSync(new URL('../dist/policy-translator.wasm', import.meta.url));
      return {ok: true, arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength)};
    }
    const body = JSON.parse(init.body);
    // A browser names the endpoint with the path of its root.
    const find = wanted => reads.find(r => r.url === new URL(url).href && ordered(r.body) === ordered(wanted));
    // Accounts of one bank are the case's reads of each account.
    if (body.method === 'getMultipleAccounts' && Array.isArray(body.params?.[0])) {
      const [addresses, options] = body.params;
      const each = addresses.map(at => find({...body, method: 'getAccountInfo', params: [at, options]}));
      if (each.some(read => !read)) {
        unknown.push(body);
        return {ok: false, json: async () => ({})};
      }
      const slot = Math.max(...each.map(read => read.reply.result.context.slot));
      return {ok: true, json: async () => ({jsonrpc: '2.0', id: body.id, result: {context: {slot}, value: each.map(read => read.reply.result.value)}})};
    }
    const read = find(body);
    if (!read) unknown.push(body);
    return read ? {ok: true, json: async () => read.reply} : {ok: false, json: async () => ({})};
  };
}
