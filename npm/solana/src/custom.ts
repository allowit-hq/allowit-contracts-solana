/**
 * The owner's steps of a Custom wallet on Solana that the other vault kinds do not have: the creation that deploys
 * the wallet's check program, the write of the owner's values to the wallet's check state, and the update of those
 * values (`crates/allowit-solana/src/vault.rs`, `loader.rs`, `docs/vault-abi3.md`, "Check state of a Custom wallet").
 * A pause, a resume, a deposit, a withdrawal and a close of a Custom wallet are the steps of every vault
 * (`vault.ts`): they never call the check program.
 *
 * The server prepares each step as one transaction that the owner signs and pays alone. This module reads such a
 * transaction back and tells what it does. Bytes are a step only when `customStepMessage` makes exactly them from
 * what was read, for the wallet of the request. What the bytes cannot prove, the ledger must: `customStepRefusal`
 * reads the buffer or the deployed program and compares its code with the code hash that the host reviewed, and
 * every deposit with what the network asks. `tests/vectors.json` holds what the crate makes.
 */
import {Reader, base58, concat, equal, hex, readU32, readU64, sha256, u32, u64, utf8} from './bytes.js';
import {address, compile, instructionsOf, messageBytes, withSeed, type AccountMeta, type Instruction, type Message} from './message.js';
import {MEMO_PROGRAM, SYSTEM_PROGRAM, TOKEN_PROGRAM} from './native-wallet.js';
import {assets} from './networks.js';
import {account, call, deposit as rentOf, type Account, type Send} from './rpc.js';
import {ASSOCIATED_TOKEN_PROGRAM, VAULT_DECIMALS, associatedTokenAccount, isRulesProgram, programAddress, rulesServe, vaultProgram, vaultPrograms, vaultState} from './vault.js';
export {RULES_PROGRAMS, isRulesProgram, rulesServe} from './vault.js';
import {unbase64} from './bytes.js';

/** The upgradeable loader, which owns a check program, its data account and the buffer of its code. */
export const UPGRADEABLE_LOADER = 'BPFLoaderUpgradeab1e11111111111111111111111';
const RENT_SYSVAR = 'SysvarRent111111111111111111111111111111111';
const CLOCK_SYSVAR = 'SysvarC1ock11111111111111111111111111111111';
/** The bytes of a program account, of a buffer before its code and of a program data account before its code. */
const PROGRAM_LEN = 36, BUFFER_HEAD = 37, PROGRAM_DATA_HEAD = 45;
/** The most code bytes of a check program that the rail deploys. */
const MAX_CODE = 390_000;
/** The most bytes of a check state, and of the stored values that one instruction writes and that one part stages. */
const MAX_CHECK_STATE = 2_048, DIRECT_VALUES = 600, STAGED_PART = 760;
/** The layout byte of a check state, and its bytes before the values: the layout, the vault, its creation slot, the length. */
const CHECK_STATE_LAYOUT = 3, CHECK_STATE_HEAD = 43;
/** The fewest bytes of a check state after the values: the kept state's length and its count of keys, both `u16`. */
const KEPT_MIN = 4;
/** The bytes of a staging account before the values: the vault's creation slot, the id, the whole length and the written length. */
const STAGING_HEAD = 44;
const OWNER_TAG = /^allowit:owner:[0-9a-f]{64}$/;
const CUSTOM_KIND = 3;

const w = (at: string): AccountMeta => ({address: at, signer: false, writable: true});
const r = (at: string): AccountMeta => ({address: at, signer: false, writable: false});
const ws = (at: string): AccountMeta => ({address: at, signer: true, writable: true});
const rs = (at: string): AccountMeta => ({address: at, signer: true, writable: false});
const key = (text: string): Uint8Array => {
  const bytes = address(text);
  if (!bytes) throw new Error('The step names an invalid address.');
  return bytes;
};
const hash32 = (text: string): Uint8Array => {
  if (!/^[0-9a-f]{64}$/.test(text)) throw new Error('The step names an invalid hash.');
  return Uint8Array.from(text.match(/../g)!, byte => parseInt(byte, 16));
};
const u16 = (value: number): Uint8Array => {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff) throw new Error('The length is out of range.');
  return Uint8Array.of(value & 0xff, value >> 8);
};
const seedOf = (label: string, ...parts: Uint8Array[]): string => hex(sha256(concat(utf8(label), [0], ...parts)).subarray(0, 16));

/** The check program of the Custom wallet of `owner` and `instance`: an account of the owner's key and a seed of the instance. */
export const checkProgramOf = (owner: string, instance: Uint8Array): string => withSeed(owner, seedOf('allowit-check-v1', instance), UPGRADEABLE_LOADER);
/** The buffer that holds the check program's code before the owner deploys it: an account of the server's key. */
export const checkBufferOf = (owner: string, server: string, instance: Uint8Array): string =>
  withSeed(server, seedOf('allowit-check-buffer-v1', key(owner), instance), UPGRADEABLE_LOADER);
/** The check state of a wallet, which holds the owner's values, and its staging account. */
export const checkStateOf = (wallet: string, checkProgram: string): string => programAddress([key(wallet)], checkProgram).address;
export const checkStagingOf = (wallet: string, checkProgram: string): string => programAddress([key(wallet), utf8('staging')], checkProgram).address;
const programDataOf = (program: string): string => programAddress([key(program)], UPGRADEABLE_LOADER).address;

/** A signed integer of 16 bytes, little-endian. */
function i128(value: bigint): Uint8Array {
  if (value < -(1n << 127n) || value >= 1n << 127n) throw new Error('A value is out of range.');
  let rest = BigInt.asUintN(128, value);
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++, rest >>= 8n) out[i] = Number(rest & 0xffn);
  return out;
}
/** Core's bounds of the owner's values: params, the bytes of a text, and the items of the lists of one value. */
const MAX_PARAMS = 32, MAX_TEXT = 256, MAX_ITEMS = 64;
/**
 * Core's budget of the params' encoded size (`check_params`): at most `MAX_PARAM_BYTES` in all, of `KEY_BYTES` a key
 * and `VALUE_BYTES` a value, a list and each of its items too, beside a text padded to four bytes.
 */
const MAX_PARAM_BYTES = 16 * 1024, KEY_BYTES = 40, VALUE_BYTES = 80;
/** A key of the values: 1 to 32 ASCII letters, digits or underscores, as Core and the check program read it. */
const KEY = /^[A-Za-z0-9_]{1,32}$/;
/** What Core counts of one value: the values nested in it so far, and the budget bytes of the params so far. */
interface Counted {count: number; bytes: number}
/** One value in its stored form: a tag and its body, as the check program reads it. */
function storedValue(value: unknown, depth: number, items: Counted): Uint8Array {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 1) throw new Error('A value is unreadable.');
  const [type, body] = Object.entries(value as Record<string, unknown>)[0];
  items.bytes += VALUE_BYTES;
  switch (type) {
    case 'Int': {
      if (typeof body !== 'string' || !/^-?(0|[1-9][0-9]{0,39})$/.test(body)) throw new Error('A number is unreadable.');
      return concat([0], i128(BigInt(body)));
    }
    case 'Bool':
      if (typeof body !== 'boolean') throw new Error('A flag is unreadable.');
      return Uint8Array.of(1, body ? 1 : 0);
    case 'Str': {
      if (typeof body !== 'string') throw new Error('A text is unreadable.');
      const text = utf8(body);
      if (text.length > MAX_TEXT) throw new Error('A text is too long.');
      items.bytes += Math.ceil(text.length / 4) * 4;
      return concat([2], u16(text.length), text);
    }
    case 'Addr': {
      // The check program compares an address by its text: only the one text that the ledger's address has is stored.
      const bytes = address(body);
      if (typeof body !== 'string' || !bytes || base58(bytes) !== body) throw new Error('An address is unreadable.');
      return concat([3], [body.length], utf8(body));
    }
    case 'List':
      if (!Array.isArray(body) || depth === 4) throw new Error('A list is unreadable.');
      // Every item of the lists of one value counts, at any depth.
      if ((items.count += body.length) > MAX_ITEMS) throw new Error('A list has too many items.');
      // The list is walked by its length: `map` of an array with holes skips them.
      return concat([4], u16(body.length), ...Array.from({length: body.length}, (_, i) => storedValue(body[i], depth + 1, items)));
    default: throw new Error('A value has an unknown type.');
  }
}
/**
 * The stored form of the owner's values, as the rail writes them to the check state: `params` is the policy's params
 * as Core states them, each value one of `{Int: decimal text}`, `{Bool}`, `{Str}`, `{Addr}`, `{List: [...]}`. The
 * form is canonical: the count, then the entries in ascending order of the keys' bytes.
 */
export function storedValues(params: unknown): Uint8Array {
  if (!params || typeof params !== 'object' || Array.isArray(params)) throw new Error('The values are unreadable.');
  const entries = Object.entries(params as Record<string, unknown>).map(([name, value]) => ({name: utf8(name), value}));
  const order = (a: Uint8Array, b: Uint8Array) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  };
  entries.sort((a, b) => order(a.name, b.name));
  // Values that the check program refuses would fail the write after the creation paid its deposit, and the crate
  // prepares no step for values that Core refuses.
  if (entries.length > MAX_PARAMS) throw new Error('The values have too many params.');
  if (Object.keys(params).some(name => !KEY.test(name))) throw new Error('A key is not 1 to 32 letters, digits or underscores.');
  let bytes = 0;
  const stored = entries.flatMap(entry => {
    // The items of the lists of one value count together; the budget bytes count over all the params.
    const counted = {count: 0, bytes: 0};
    const value = storedValue(entry.value, 0, counted);
    bytes += KEY_BYTES + counted.bytes;
    return [Uint8Array.of(entry.name.length), entry.name, value];
  });
  if (bytes > MAX_PARAM_BYTES) throw new Error('The values are larger than a wallet stores.');
  return concat(u16(entries.length), ...stored);
}

/** The deployment of a check program in the transaction that creates its wallet. */
export interface Deployment {
  /** The lamports of the program account, of the returned buffer deposit, and the bytes of the code. */
  programDeposit: bigint;
  bufferDeposit: bigint;
  codeLength: bigint;
}
/** How a step writes the owner's values: with the one instruction, or by the commit of the staging of `id`. */
export type ValuesWrite = {values: Uint8Array} | {commit: string};
/**
 * What one step of a Custom wallet does. `funding` is the lamports that the owner sends to the account that the step
 * writes. `created` is the slot of the vault's creation that an instruction of the check program names: the program
 * refuses it for a vault of another creation, so a step that was signed for a wallet writes nothing to a wallet that
 * is created again at its address.
 */
export type CustomStep =
  /** Create the vault, with the deployment of its check program before it when the ledger does not hold the program. */
  | {kind: 'create_wallet'; instance: string; agent: string; server: string; sourceHash: string; deposit: bigint; deployment: Deployment | null}
  /**
   * Write the owner's values to the check state with one instruction, after the vault's move to `version`, the version
   * after the reviewed one, that keeps its pause `paused`: a write that lands after another one fails.
   */
  | {kind: 'write_values'; funding: bigint; created: bigint; values: Uint8Array; version: number; paused: boolean}
  /** Stage a part of the values in the staging account. */
  | {kind: 'stage_values'; funding: bigint; created: bigint; id: string; total: number; offset: number; part: Uint8Array}
  /** Commit the staged values of `id` to the check state, after the vault's move to `version` as a write makes it. */
  | {kind: 'commit_values'; funding: bigint; created: bigint; id: string; version: number; paused: boolean}
  /** Move the vault to `version` and write the values in the same transaction. */
  | {kind: 'update_params'; version: number; agent: string; server: string; sourceHash: string; funding: bigint; created: bigint; write: ValuesWrite};

/** The wallet that a step acts on: the vault program, the state address, the owner, the mint and the check program. */
export interface CustomIds {program: string; wallet: string; owner: string; mint: string; checkProgram: string}
export interface CustomStepFacts extends CustomIds {step: CustomStep}

const transfer = (from: string, to: string, lamports: bigint): Instruction =>
  ({program: SYSTEM_PROGRAM, data: concat(u32(2), u64(lamports)), accounts: [ws(from), w(to)]});
/** The stored policy of a Custom vault: its source hash and its check program, and no rule. */
const customPolicy = (sourceHash: string, checkProgram: string): Uint8Array => concat(hash32(sourceHash), key(checkProgram), u32(0), u32(0));

/** The instructions of `step` on the wallet of `ids`, as the crate's `Vault`, `loader` and runtime make them. */
function stepInstructions(ids: CustomIds, step: CustomStep): Instruction[] {
  // The shared rules program takes a wallet of the vault programs that its code names only: a wallet of another
  // program would be created and never get its values.
  if (isRulesProgram(ids.checkProgram) && !rulesServe(ids.checkProgram, ids.program)) throw new Error('The shared rules program takes no wallet of this vault program.');
  const checkState = checkStateOf(ids.wallet, ids.checkProgram), staging = checkStagingOf(ids.wallet, ids.checkProgram);
  const check = (data: Uint8Array, accounts: AccountMeta[]): Instruction => ({program: ids.checkProgram, accounts, data});
  const funded = (to: string, lamports: bigint, ixs: Instruction[]) => lamports === 0n ? ixs : [transfer(ids.owner, to, lamports), ...ixs];
  // The vault's `SetPause` that keeps its pause at the next version: it binds a write of the creation to the state of
  // the vault that the owner reviewed, as an update's own move of the version binds the update.
  const holds = (step: {version: number; paused: boolean}): Instruction => {
    if (!Number.isInteger(step.version) || step.version < 1 || step.version > 0xffff_ffff) throw new Error('The version is out of range.');
    return {program: ids.program, accounts: [w(ids.wallet), rs(ids.owner)], data: concat([2], [step.paused ? 1 : 0], u32(step.version))};
  };
  const write = (created: bigint, how: ValuesWrite): Instruction => 'values' in how
    ? check(concat([0], u64(created), how.values), [r(ids.wallet), ws(ids.owner), w(checkState), r(SYSTEM_PROGRAM)])
    : check(concat([2], u64(created), hash32(how.commit)), [r(ids.wallet), ws(ids.owner), w(checkState), r(SYSTEM_PROGRAM), w(staging)]);
  switch (step.kind) {
    case 'create_wallet': {
      const instance = hash32(step.instance);
      // The wallet's check program: its own, of the owner and the instance, or the shared rules program, which nobody
      // deploys for it.
      const shared = isRulesProgram(ids.checkProgram);
      if (vaultState(ids.program, ids.owner, instance) !== ids.wallet || (!shared && checkProgramOf(ids.owner, instance) !== ids.checkProgram)) {
        throw new Error('The wallet is not the one of its owner and instance.');
      }
      if (shared && step.deployment) throw new Error('The shared rules program is deployed already.');
      const tokenAccount = associatedTokenAccount(ids.wallet, ids.mint);
      const ixs: Instruction[] = [];
      if (step.deployment) {
        const seed = seedOf('allowit-check-v1', instance), buffer = checkBufferOf(ids.owner, step.server, instance), data = programDataOf(ids.checkProgram);
        ixs.push(
          // System `CreateAccountWithSeed`: the program account, of the owner's key and the seed, under the loader.
          {program: SYSTEM_PROGRAM, accounts: [ws(ids.owner), w(ids.checkProgram), rs(ids.owner)],
            data: concat(u32(3), key(ids.owner), u64(BigInt(seed.length)), utf8(seed), u64(step.deployment.programDeposit), u64(BigInt(PROGRAM_LEN)), key(UPGRADEABLE_LOADER))},
          // Loader `DeployWithMaxDataLen`, then `SetAuthority` with no new authority: the code cannot change again.
          {program: UPGRADEABLE_LOADER, data: concat(u32(2), u64(step.deployment.codeLength)),
            accounts: [ws(ids.owner), w(data), w(ids.checkProgram), w(buffer), r(RENT_SYSVAR), r(CLOCK_SYSVAR), r(SYSTEM_PROGRAM), rs(ids.owner)]},
          {program: UPGRADEABLE_LOADER, data: u32(4), accounts: [w(data), rs(ids.owner)]},
          // The loader gives the buffer's lamports to the owner: they return to the server, which paid them.
          transfer(ids.owner, step.server, step.deployment.bufferDeposit));
      }
      ixs.push({program: ids.program,
        data: concat([0], instance, [CUSTOM_KIND], key(step.agent), key(step.server), customPolicy(step.sourceHash, ids.checkProgram)),
        accounts: [w(ids.wallet), ws(ids.owner), r(ids.mint), w(tokenAccount), r(SYSTEM_PROGRAM), r(TOKEN_PROGRAM), r(ASSOCIATED_TOKEN_PROGRAM)]});
      if (step.deposit > 0n) {
        ixs.push({program: TOKEN_PROGRAM, data: concat([12], u64(step.deposit), [VAULT_DECIMALS]),
          accounts: [w(associatedTokenAccount(ids.owner, ids.mint)), r(ids.mint), w(tokenAccount), rs(ids.owner)]});
      }
      return ixs;
    }
    case 'write_values': return funded(checkState, step.funding, [holds(step), write(step.created, {values: step.values})]);
    case 'stage_values': return funded(staging, step.funding, [
      check(concat([1], u64(step.created), hash32(step.id), u16(step.total), u16(step.offset), step.part), [r(ids.wallet), ws(ids.owner), w(staging), r(SYSTEM_PROGRAM)])]);
    case 'commit_values': return funded(checkState, step.funding, [holds(step), write(step.created, {commit: step.id})]);
    case 'update_params': {
      if (!Number.isInteger(step.version) || step.version < 0 || step.version > 0xffff_ffff) throw new Error('The version is out of range.');
      return funded(checkState, step.funding, [
        {program: ids.program, accounts: [w(ids.wallet), ws(ids.owner), r(SYSTEM_PROGRAM)],
          data: concat([5], u32(step.version), key(step.agent), key(step.server), customPolicy(step.sourceHash, ids.checkProgram))},
        write(step.created, step.write)]);
    }
  }
}

/** The message of one step: its instructions, then the memo `tag`. Only the owner signs, and the owner pays the fee. */
export function customStepMessage(ids: CustomIds, step: CustomStep, tag: string, blockhash: string): Message {
  if (!OWNER_TAG.test(tag)) throw new Error('The step has no owner tag.');
  return compile([...stepInstructions(ids, step), {program: MEMO_PROGRAM, accounts: [], data: utf8(tag)}], ids.owner, blockhash);
}

const isTransfer = (ix: Instruction | undefined): ix is Instruction => !!ix && ix.program === SYSTEM_PROGRAM && ix.data.length === 12 && readU32(ix.data, 0) === 2 && ix.accounts.length === 2;
/** How an instruction of a check program writes the values, and the creation slot that it names, or null: the one write (0) or the commit (2). */
function writeOf(ix: Instruction): {created: bigint; write: ValuesWrite} | null {
  if (ix.data.length < 9) return null;
  const created = readU64(ix.data, 1);
  if (ix.data[0] === 0) return {created, write: {values: ix.data.subarray(9)}};
  return ix.data[0] === 2 && ix.data.length === 41 ? {created, write: {commit: hex(ix.data.subarray(9))}} : null;
}
/** The stored policy of a Custom vault at `reader`: its source hash and its check program, with no rule and no value. */
function readCustomPolicy(reader: Reader): {sourceHash: string; checkProgram: string} | null {
  const sourceHash = hex(reader.take(32)), checkProgram = base58(reader.take(32));
  return readU32(reader.take(4), 0) === 0 && readU32(reader.take(4), 0) === 0 && reader.done ? {sourceHash, checkProgram} : null;
}

/** The step that the instructions before the memo state, with the check program that they name, or null. The caller rebuilds and compares. */
function readStep(body: Instruction[], program: string): {step: CustomStep; checkProgram: string; mint: string | null} | null {
  const vaultAt = body.findIndex(ix => ix.program === program);
  const first = body[vaultAt];
  if (vaultAt >= 0 && first.data[0] === 0) {
    // A creation: the deployment's four instructions or none, the vault's creation, then its deposit or none.
    const reader = new Reader(first.data.subarray(1));
    const instance = hex(reader.take(32));
    if (reader.byte() !== CUSTOM_KIND) return null;
    const agent = base58(reader.take(32)), server = base58(reader.take(32)), policy = readCustomPolicy(reader);
    const after = body.slice(vaultAt + 1);
    if (!policy || first.accounts.length !== 7 || after.length > 1 || (vaultAt !== 0 && vaultAt !== 4)) return null;
    const paid = after[0];
    if (paid && !(paid.program === TOKEN_PROGRAM && paid.data.length === 10 && paid.data[0] === 12)) return null;
    let deployment: Deployment | null = null;
    if (vaultAt === 4) {
      const [create, deploy, , back] = body;
      if (create.program !== SYSTEM_PROGRAM || create.data.length !== 124 || deploy.program !== UPGRADEABLE_LOADER || deploy.data.length !== 12 || !isTransfer(back)) return null;
      deployment = {programDeposit: readU64(create.data, 76), codeLength: readU64(deploy.data, 4), bufferDeposit: readU64(back.data, 4)};
    }
    return {step: {kind: 'create_wallet', instance, agent, server, sourceHash: policy.sourceHash, deposit: paid ? readU64(paid.data, 1) : 0n, deployment},
      checkProgram: policy.checkProgram, mint: first.accounts[2].address};
  }
  // Every other step: the owner's lamports for the account that the step writes, or none; then the step.
  const funding = isTransfer(body[0]) ? readU64(body[0].data, 4) : 0n;
  const rest = isTransfer(body[0]) ? body.slice(1) : body;
  if (rest.length === 2 && rest[0].program === program && rest[0].data[0] === 5) {
    const reader = new Reader(rest[0].data.subarray(1));
    const version = readU32(reader.take(4), 0), agent = base58(reader.take(32)), server = base58(reader.take(32)), policy = readCustomPolicy(reader);
    const named = writeOf(rest[1]);
    return policy && named && rest[1].program === policy.checkProgram
      ? {step: {kind: 'update_params', version, agent, server, sourceHash: policy.sourceHash, funding, created: named.created, write: named.write}, checkProgram: policy.checkProgram, mint: null} : null;
  }
  // A write or a commit of the creation follows the vault's move to its next version (`SetPause`, 6 bytes).
  if (rest.length === 2 && rest[0].program === program && rest[0].data.length === 6 && rest[0].data[0] === 2 && rest[0].data[1] <= 1 && rest[1].program !== program) {
    const named = writeOf(rest[1]);
    if (!named) return null;
    const {created, write} = named, version = readU32(rest[0].data, 2), paused = rest[0].data[1] === 1;
    return {step: 'values' in write ? {kind: 'write_values', funding, created, values: write.values, version, paused}
      : {kind: 'commit_values', funding, created, id: write.commit, version, paused}, checkProgram: rest[1].program, mint: null};
  }
  // A staged part changes nothing that a check reads: it names no version.
  if (rest.length !== 1 || rest[0].program === program) return null;
  const [ix] = rest;
  if (ix.data[0] === 1 && ix.data.length > 1 + STAGING_HEAD) {
    const total = ix.data[41] | ix.data[42] << 8, offset = ix.data[43] | ix.data[44] << 8;
    return {step: {kind: 'stage_values', funding, created: readU64(ix.data, 1), id: hex(ix.data.subarray(9, 41)), total, offset, part: ix.data.subarray(45)}, checkProgram: ix.program, mint: null};
  }
  return null;
}

/**
 * Reads the step of the Custom wallet `wallet` on `network`. The fee payer is the owner. A step that names no mint
 * acts on the wallet whatever it holds; `mint` is then the listed token that the caller states, or the first listed
 * token. The bytes are a step only when `customStepMessage` makes exactly them from what was read. The check program
 * of a step that does not create the wallet is the one that its bytes name: `customStepRefusal` holds it to the
 * program that the wallet pins on the network.
 */
export function customStepOf(messageBytesIn: Uint8Array, parsed: Message, network: string, wallet: string, mint?: string | null): CustomStepFacts | null {
  // The step is of one of the network's vault programs, the one whose step its bytes are exactly: a wallet of the
  // earlier program keeps its steps with that program. Only the program of new wallets creates one.
  for (const program of vaultPrograms(network)) {
    const facts = stepOfProgram(messageBytesIn, parsed, network, program, wallet, mint);
    if (facts && (facts.step.kind !== 'create_wallet' || program === vaultProgram(network))) return facts;
  }
  return null;
}

/** `customStepOf` for a wallet of the vault program `program`. */
function stepOfProgram(messageBytesIn: Uint8Array, parsed: Message, network: string, program: string, wallet: string,
  mint?: string | null): CustomStepFacts | null {
  try {
    const ixs = instructionsOf(parsed);
    const memo = ixs.at(-1), body = ixs.slice(0, -1);
    if (!address(wallet) || parsed.signers !== 1 || !memo || memo.program !== MEMO_PROGRAM || memo.accounts.length !== 0
      || body.length === 0 || body.length > 6) return null;
    const tag = new TextDecoder('utf-8', {fatal: true}).decode(memo.data);
    const read = readStep(body, program);
    if (!read) return null;
    const tokens = assets(network).filter(asset => asset.symbol !== 'SOL' && asset.decimals === VAULT_DECIMALS);
    const named = read.mint ?? mint ?? tokens[0]?.id;
    if (!named || !tokens.some(asset => asset.id === named)) return null;
    const ids: CustomIds = {program, wallet, owner: parsed.keys[0], mint: named, checkProgram: read.checkProgram};
    if (!equal(messageBytes(customStepMessage(ids, read.step, tag, parsed.blockhash)), messageBytesIn)) return null;
    return {...ids, step: read.step};
  } catch {
    return null;
  }
}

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
/** The bytes of the check state after the values, as `expected` states them, or the least that a check state keeps. */
const keptOf = (expected?: CustomExpected | null): number =>
  Number.isSafeInteger(expected?.kept) && (expected!.kept as number) >= KEPT_MIN ? expected!.kept as number : KEPT_MIN;
const statedUnits = (value: unknown): bigint | null => typeof value === 'bigint' ? (value >= 0n ? value : null)
  : typeof value === 'number' ? (Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : null)
  : typeof value === 'string' && /^(0|[1-9][0-9]{0,38})$/.test(value) ? BigInt(value) : null;
/** The most bytes of a rules plan's stored form. */
const MAX_PLAN = 768;
/**
 * The params that a rules plan reads, or null when the bytes are not a whole plan of version 1 (`custom_plan::encode` of
 * the crate: version, step count, then each step; at most 32 steps, conditions 8 deep and 64 in all).
 */
export function planKeys(plan: Uint8Array): string[] | null {
  let at = 2;
  const keys: string[] = [];
  const byte = (): number => {
    if (at >= plan.length) throw new Error('short');
    return plan[at++];
  };
  // A key is 1 to 32 ASCII letters, digits or underscores, as the rules program reads it.
  const key = () => {
    const length = byte();
    if (length < 1 || length > 32 || at + length > plan.length) throw new Error('key');
    const text = String.fromCharCode(...plan.subarray(at, at + length));
    if (!/^[A-Za-z0-9_]+$/.test(text)) throw new Error('key');
    keys.push(text);
    at += length;
  };
  let conds = 64;
  const cond = (depth: number): void => {
    if (depth >= 8 || --conds < 0) throw new Error('deep');
    switch (byte()) {
      case 0: if ((at += 16) > plan.length) throw new Error('short'); return;
      case 1: if (byte() > 2) throw new Error('type'); key(); return;
      case 2: if (byte() > 3) throw new Error('field'); return;
      case 3: if (byte() > 5) throw new Error('comparison'); cond(depth + 1); cond(depth + 1); return;
      case 4: case 5: cond(depth + 1); cond(depth + 1); return;
      default: throw new Error('condition');
    }
  };
  try {
    if (plan.length < 2 || plan[0] !== 1 || plan[1] > 32) return null;
    for (let step = 0; step < plan[1]; step++) {
      switch (byte()) {
        case 0: if (byte() > 8) return null; key(); break;
        case 1: if (byte() > 2) return null; key(); break;
        case 2: cond(0); break;
        default: return null;
      }
    }
    return at === plan.length ? keys : null;
  } catch {
    return null;
  }
}
/** The reviewed rules plan, or null when the host states none or its bytes are no plan. */
function reviewedPlan(expected?: CustomExpected | null): Uint8Array | null {
  const plan = expected?.plan;
  if (typeof plan !== 'string' || !/^([0-9a-f]{2})+$/.test(plan) || plan.length / 2 > MAX_PLAN) return null;
  const bytes = Uint8Array.from(plan.match(/../g)!, byte => parseInt(byte, 16));
  return planKeys(bytes) ? bytes : null;
}
/**
 * The bytes that the owner writes to the check state for the review, or null when the host states none that this module
 * reads: the stored form of the params, and for a wallet of the shared rules program the plan's length and the plan before it.
 */
function reviewedValues(expected?: CustomExpected | null): Uint8Array | null {
  try {
    if (expected?.params === undefined || expected.params === null) return null;
    const values = storedValues(expected.params);
    if (expected.plan === undefined || expected.plan === null) return values;
    const plan = reviewedPlan(expected);
    // Values that lack a param that the plan reads stop every payment at that step: the crate refuses to prepare them.
    // The keys of the values are those that `storedValues` writes: the object's own enumerable ones.
    const keys = Object.keys(expected.params as object);
    if (!plan || !planKeys(plan)!.every(key => keys.includes(key))) return null;
    return concat(u16(plan.length), plan, values);
  } catch {
    return null;
  }
}
/** Whether a write of the values writes exactly `stored`: the bytes themselves, or the commit of their id. */
const writes = (write: ValuesWrite, stored: Uint8Array): boolean => 'values' in write
  ? stored.length <= DIRECT_VALUES && equal(write.values, stored)
  : stored.length > DIRECT_VALUES && write.commit === hex(sha256(stored));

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
export function customStepHolds(facts: CustomStepFacts, action: string, installation: {wallet: string; agent: string; server: string} | null,
  expected?: CustomExpected | null): boolean {
  if (!installation || installation.wallet !== facts.wallet || expected?.kind !== 'custom') return false;
  // A reviewed rules plan and the shared rules program go together: a wallet without a plan has a program of its own.
  const planned = expected.plan !== undefined && expected.plan !== null;
  if (planned !== isRulesProgram(facts.checkProgram) || (planned && !reviewedPlan(expected))) return false;
  if (expected.mint !== undefined && expected.mint !== null && expected.mint !== facts.mint) return false;
  // A transaction of the creation is held to the code of the owner's build. A later step names the program that the
  // wallet pins, whose code cannot change: a host that states its hash again has it compared, and one that states none
  // leaves it to that pin.
  const coded = typeof expected.codeHash === 'string' && /^[0-9a-f]{64}$/.test(expected.codeHash);
  if (!coded && (action === 'create_wallet' || (expected.codeHash !== undefined && expected.codeHash !== null))) return false;
  const step = facts.step, reviewed = reviewedValues(expected);
  // Values that no check state of the rail holds beside the state that the policy keeps are no review, for any step
  // that writes or stages them.
  const stored = reviewed && CHECK_STATE_HEAD + reviewed.length + keptOf(expected) <= MAX_CHECK_STATE ? reviewed : null;
  const part = (staged: Extract<CustomStep, {kind: 'stage_values'}>) => !!stored && stored.length > DIRECT_VALUES && staged.total === stored.length
    && staged.id === hex(sha256(stored)) && staged.part.length > 0 && staged.part.length <= STAGED_PART
    && equal(staged.part, stored.subarray(staged.offset, staged.offset + staged.part.length));
  switch (step.kind) {
    case 'create_wallet':
      // Values that no check state holds are refused before the creation pays anything: the values come after it.
      // The check state holds the head, the values, the kept state's length and the room of the state that the policy
      // keeps (`expected.kept`), as the rail's own preparation and the owner's Rust client count it.
      // Values that this module cannot read, or that lack a param of the plan, are no review: nothing is created for them.
      if (!stored) return false;
      // The vault refuses an owner that is also its agent or its server, and one key in both roles.
      return action === 'create_wallet' && step.agent !== facts.owner && step.server !== facts.owner && step.agent !== step.server
        && step.agent === installation.agent && step.server === installation.server
        && typeof expected.sourceHash === 'string' && expected.sourceHash === step.sourceHash && statedUnits(expected.amount) === step.deposit;
    case 'write_values': return action === 'create_wallet' && !!stored && writes({values: step.values}, stored);
    case 'commit_values': return action === 'create_wallet' && !!stored && writes({commit: step.id}, stored);
    case 'stage_values': return (action === 'create_wallet' || action === 'stage_params') && part(step);
    case 'update_params':
      return action === 'update_params' && step.agent === installation.agent && step.server === installation.server
        && typeof expected.sourceHash === 'string' && expected.sourceHash === step.sourceHash && !!stored && writes(step.write, stored);
  }
}

/**
 * The account at `at` in the finalized bank, whole: a buffer and a program's code are far larger than a wallet's
 * accounts. With whether the network runs it as a program: the loader marks a program account so when it deploys it.
 */
async function wholeAccount(network: string, at: string, send?: Send): Promise<(Account & {executable: boolean}) | null> {
  const result = await call(network, 'getAccountInfo', [at, {encoding: 'base64', commitment: 'finalized'}], send, 30_000) as {value?: unknown} | null;
  if (!result || typeof result !== 'object' || !('value' in result)) throw new Error('The Solana RPC node gave no account answer.');
  if (result.value === null) return null;
  const value = result.value as {lamports?: unknown; owner?: unknown; data?: unknown; executable?: unknown};
  const data = Array.isArray(value.data) && value.data[1] === 'base64' ? unbase64(value.data[0], 4 * (PROGRAM_DATA_HEAD + MAX_CODE)) : null;
  if (typeof value.lamports !== 'number' || !Number.isSafeInteger(value.lamports) || value.lamports < 0 || !address(value.owner) || !data) {
    throw new Error('The Solana RPC node gave an unreadable account.');
  }
  return {lamports: BigInt(value.lamports), owner: value.owner as string, data, executable: value.executable === true};
}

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
export async function customStepRefusal(network: string, facts: CustomStepFacts, installation: {agent: string; server: string}, expected: CustomExpected, action: string, send?: Send): Promise<string | null> {
  const step = facts.step, code = typeof expected.codeHash === 'string' ? expected.codeHash : '';
  const otherCode = 'The check program on the network is not the code that was reviewed.';
  if (step.kind === 'create_wallet' && step.deployment) {
    const instance = hash32(step.instance);
    const buffer = await wholeAccount(network, checkBufferOf(facts.owner, step.server, instance), send);
    if (!buffer || buffer.owner !== UPGRADEABLE_LOADER || buffer.data.length <= BUFFER_HEAD || readU32(buffer.data, 0) !== 1) return 'The server has not written the check program of this wallet yet.';
    if (buffer.data[4] !== 1 || base58(buffer.data.subarray(5, 37)) !== facts.owner) return 'The code of the check program could still change: its buffer is not yours.';
    const held = buffer.data.subarray(BUFFER_HEAD);
    if (held.length > MAX_CODE || hex(sha256(held)) !== code) return otherCode;
    if (step.deployment.codeLength !== BigInt(held.length) || step.deployment.bufferDeposit !== buffer.lamports) return 'This step does not deploy the code as the network holds it.';
    if (step.deployment.programDeposit !== await rentOf(network, PROGRAM_LEN, send)) return 'This step pays another deposit for the check program than the network asks.';
    return null;
  }
  // The program at the wallet's own address: immutable, with exactly the reviewed code.
  const coded = await checkCodeRefusal(network, facts.checkProgram, code || action === 'create_wallet' ? code : null, send);
  if (coded) return coded;
  if (step.kind === 'create_wallet') {
    // A check state that this program left in another layout: the program is of an earlier build, which takes none
    // of the steps that write the values. The vault would be created, with its deposit, and never get its values.
    const left = await wholeAccount(network, checkStateOf(facts.wallet, facts.checkProgram), send);
    return left && left.owner === facts.checkProgram && left.data[0] !== CHECK_STATE_LAYOUT
      ? 'A wallet of an earlier build was at this address, and its check program is not served. Create the wallet from a new policy instance.' : null;
  }
  // The vault's state: ABI, bump, kind, paused, version, then the owner, the agent, the server and the mint.
  const state = await wholeAccount(network, facts.wallet, send);
  // An update, a write and a commit name the vault's program, which must own the state. A part names only the check
  // program and the wallet: the same bytes serve a wallet of either program of the network.
  const owners = step.kind === 'stage_values' ? vaultPrograms(network) : [facts.program];
  if (!state || !owners.includes(state.owner) || state.data.length < 240 || state.data[0] !== 3) return 'This wallet does not exist on the network.';
  const at = (offset: number) => base58(state.data.subarray(offset, offset + 32));
  if (state.data[2] !== CUSTOM_KIND || at(208) !== facts.checkProgram) return 'This wallet is of another kind or program than the one that was reviewed.';
  // Every step after the creation is for the policy that the vault holds: the reviewed source. Wallets of the shared
  // rules program share their check program and the code of their build, so neither tells their policies apart, and a
  // write of one source's values into a wallet of another would be taken.
  if (hex(state.data.subarray(176, 208)) !== expected.sourceHash) return 'This wallet runs another policy than the one that was reviewed.';
  if (at(8) !== facts.owner) return 'This wallet belongs to another owner.';
  if (at(104) !== facts.mint) return 'This wallet holds another token than this step names.';
  if (at(40) !== installation.agent || at(72) !== installation.server) return 'The agent or the server of this wallet on the network differs from the ones shown.';
  // An update, a write and a commit move the vault from the version of the state that was reviewed: a step that
  // another step overtook fails on the network, and a write of the creation that lands after another write with it.
  if (step.kind !== 'stage_values' && step.version !== readU32(state.data, 4) + 1) return 'This step was prepared for another state of the wallet than the network holds now.';
  // A write and a commit keep the pause of the wallet: one that pauses or resumes it is another step.
  if ((step.kind === 'write_values' || step.kind === 'commit_values') && step.paused !== (state.data[3] === 1))
    return state.data[3] === 1 ? 'This step resumes the paused wallet.' : 'This step pauses the wallet.';
  // The check program takes the step only for the vault of the creation that the step names.
  if (step.created !== readU64(state.data, 168)) return 'This step was prepared for another creation of this wallet than the network holds now.';
  {
    // The check state is an account of the check program once the owner's values are written.
    // It names the vault and the slot of the vault's creation (layout 3: the layout byte, the
    // vault's address, the slot). The check state of a vault at this address that its owner
    // closed names another slot: it is not this wallet's, and the check program refuses it.
    const values = await wholeAccount(network, checkStateOf(facts.wallet, facts.checkProgram), send);
    const written = !!values && values.owner === facts.checkProgram && values.data.length >= CHECK_STATE_HEAD
      && values.data[0] === CHECK_STATE_LAYOUT && base58(values.data.subarray(1, 33)) === facts.wallet
      && equal(values.data.subarray(33, 41), state.data.subarray(168, 176));
    // An update needs them as a part under `stage_params` does: before the creation's own write there is nothing to update.
    if (step.kind !== 'update_params' && action === 'create_wallet' && written) return 'This wallet has its values already: they change only by an update.';
    if ((step.kind === 'update_params' || action !== 'create_wallet') && !written) return 'The creation of this wallet is not complete: it has no values to update yet.';
    // The shared rules program keeps a wallet's plan for its life: a write with another plan fails.
    if (written && isRulesProgram(facts.checkProgram)) {
      const plan = reviewedPlan(expected), at = CHECK_STATE_HEAD + 2;
      const held = values.data.length >= at ? values.data.subarray(at, at + (values.data[CHECK_STATE_HEAD] | values.data[CHECK_STATE_HEAD + 1] << 8)) : null;
      if (!plan || !held || !equal(held, plan)) return 'This wallet holds another rules plan than the one that was reviewed: a plan does not change.';
    }
  }
  // A part that continues a staging, and a commit, act on the staging account as the network holds it: of this
  // creation of the vault, of the id that the step names, written up to where the part starts, or whole for a
  // commit. The check program refuses any other, and the owner would pay the fee of a transaction that fails.
  const commit = step.kind === 'commit_values' ? step.id : step.kind === 'update_params' && 'commit' in step.write ? step.write.commit : null;
  if (commit !== null || (step.kind === 'stage_values' && step.offset > 0)) {
    const staged = await wholeAccount(network, checkStagingOf(facts.wallet, facts.checkProgram), send);
    const head = staged && staged.owner === facts.checkProgram && staged.data.length >= STAGING_HEAD ? staged.data : null;
    const total = head ? head[40] | head[41] << 8 : -1, written = head ? head[42] | head[43] << 8 : -1;
    // The bytes written so far are exactly the reviewed values up to there: the program does not compute the id.
    const reviewed = reviewedValues(expected);
    const holds = !!head && !!reviewed && readU64(head, 0) === step.created && head.length === STAGING_HEAD + total
      && total === reviewed.length && equal(head.subarray(STAGING_HEAD, STAGING_HEAD + written), reviewed.subarray(0, written))
      && (step.kind === 'stage_values'
        ? hex(head.subarray(8, 40)) === step.id && total === step.total && written === step.offset
        : hex(head.subarray(8, 40)) === commit && written === total);
    if (!holds) return 'The values that are prepared on the network are not the ones that this step goes on with.';
  }
  // The owner's lamports stay in the account that the step writes: exactly what its deposit lacks, where its size is
  // known (a staging, the check state of a wallet of the shared rules program, and any check state whose kept room
  // `expected.kept` states), and no more than the largest deposit otherwise.
  const shortfall = async (at: string, len: number) => {
    const deposit = await rentOf(network, len, send), held = (await wholeAccount(network, at, send))?.lamports ?? 0n;
    return deposit > held ? deposit - held : 0n;
  };
  const reviewed = reviewedValues(expected);
  if (step.kind === 'stage_values') {
    const need = step.offset === 0 ? await shortfall(checkStagingOf(facts.wallet, facts.checkProgram), STAGING_HEAD + step.total) : 0n;
    if (step.funding !== need) return 'This step sends other lamports to the wallet than its deposit lacks.';
  } else if (isRulesProgram(facts.checkProgram) || keptOf(expected) === expected.kept) {
    if (!reviewed) return 'The values that were reviewed are unreadable.';
    const need = await shortfall(checkStateOf(facts.wallet, facts.checkProgram), CHECK_STATE_HEAD + reviewed.length + keptOf(expected));
    if (step.funding !== need) return 'This step sends other lamports to the wallet than its deposit lacks.';
  } else if (step.funding > await rentOf(network, MAX_CHECK_STATE, send)) {
    return 'This step sends more lamports to the wallet than its deposit asks.';
  }
  return null;
}

/**
 * Why the check program `program` on the network does not run the code of the hash `code`, or null: a program of the
 * upgradeable loader that the network runs, with no upgrade authority, whose code hashes to `code`. With `code` null,
 * only that the program is there and cannot change. An unreadable node throws.
 */
export async function checkCodeRefusal(network: string, program: string, code: string | null, send?: Send): Promise<string | null> {
  const absent = 'The check program of this wallet is not on the network.';
  const held = await wholeAccount(network, program, send);
  if (!held || held.owner !== UPGRADEABLE_LOADER || held.data.length !== PROGRAM_LEN || readU32(held.data, 0) !== 2 || !held.executable) return absent;
  const dataAt = base58(held.data.subarray(4));
  if (dataAt !== programDataOf(program)) return absent;
  const data = await wholeAccount(network, dataAt, send);
  if (!data || data.owner !== UPGRADEABLE_LOADER || data.data.length <= PROGRAM_DATA_HEAD || readU32(data.data, 0) !== 3) return absent;
  if (data.data[12] !== 0) return 'The code of the check program can still change: it has an upgrade authority.';
  if (code !== null && hex(sha256(data.data.subarray(PROGRAM_DATA_HEAD))) !== code) return 'The check program on the network is not the code that was reviewed.';
  return null;
}

/**
 * Why a Custom wallet does not hold the reviewed values, or null: its check state on the network, of the vault's
 * creation in the slot `created`, holds exactly the values that the owner writes for the review (with the plan before
 * them for a wallet of the shared rules program). The check state must be read at or after the slot of the vault
 * version that the step checks. An unreadable node throws.
 */
export async function customValuesRefusal(network: string, wallet: string, checkProgram: string, created: bigint, expected: CustomExpected, vaultSlot: number, send?: Send): Promise<string | null> {
  const reviewed = reviewedValues(expected);
  if (!reviewed) return 'The values that were reviewed are unreadable.';
  const values = await account(network, checkStateOf(wallet, checkProgram), send, vaultSlot);
  const written = !!values && values.owner === checkProgram && values.data.length >= CHECK_STATE_HEAD && values.data[0] === CHECK_STATE_LAYOUT
    && base58(values.data.subarray(1, 33)) === wallet && readU64(values.data, 33) === created;
  if (!written) return 'The creation of this wallet is not complete: it has no values yet.';
  const length = values.data[CHECK_STATE_HEAD - 2] | values.data[CHECK_STATE_HEAD - 1] << 8;
  if (!equal(values.data.subarray(CHECK_STATE_HEAD, CHECK_STATE_HEAD + length), reviewed)) return 'This wallet on the network holds other values than the ones that you reviewed.';
  // After the values, the state that the policy keeps, as the check program writes it: its length, then its count of
  // entries and the entries. The program refuses a payment of a check state whose kept state is not of that form.
  const at = CHECK_STATE_HEAD + length, data = values.data;
  const kept = data.length >= at + 2 ? data[at] | data[at + 1] << 8 : -1;
  const count = kept >= 2 && data.length >= at + 2 + kept ? data[at + 2] | data[at + 3] << 8 : -1;
  return count < 0 || (count === 0 ? kept !== 2 : kept <= 2) ? 'The check state of this wallet on the network is not one that serves a payment.' : null;
}

/** Lamports as SOL, in decimal text. */
function sol(lamports: bigint): string {
  const fraction = (lamports % 1_000_000_000n).toString().padStart(9, '0').replace(/0+$/, '');
  return `${lamports / 1_000_000_000n}${fraction ? `.${fraction}` : ''} SOL`;
}
/** What a step of a Custom wallet does, in the owner's words, for a step that `customStepOf` read. */
export function describeCustomStep(facts: CustomStepFacts, network: string): string[] {
  const symbol = assets(network).find(asset => asset.id === facts.mint)?.symbol ?? `base units of the token ${facts.mint}`;
  const step = facts.step, sent = (lamports: bigint) => lamports > 0n ? [`Pay ${sol(lamports)} of deposit for the account that holds your values.`] : [];
  const checked = `The wallet enforces your policy on every payment through its check program ${facts.checkProgram}, which nobody can change.`;
  const bound = 'The write moves the wallet to its next version, so it lands only on the wallet as you reviewed it: another write that landed first makes it fail.';
  switch (step.kind) {
    case 'create_wallet': return [
      `Create the Custom wallet ${facts.wallet} for your agent ${step.agent}. It pays only when the agent and the server ${step.server} sign together.`,
      `The wallet holds ${symbol} (mint ${facts.mint}) and no other token; this cannot be changed later.`,
      checked,
      ...(step.deployment ? [`Deploy that check program from the code that the server wrote: you pay its deposit, which does not return, and ${sol(step.deployment.bufferDeposit)} go back to the server for the code's buffer.`] : []),
      'The wallet pays nothing until a next step writes your values.',
      ...(step.deposit > 0n ? [`Move ${step.deposit} base units of ${symbol} from your token account into the wallet.`] : []),
    ];
    case 'write_values': return [`Write your policy's values to the wallet ${facts.wallet}: ${step.values.length} bytes, exactly the values that you reviewed.`, bound, ...sent(step.funding)];
    case 'stage_values': return [`Prepare bytes ${step.offset} to ${step.offset + step.part.length} of the ${step.total} bytes of your policy's values for the wallet ${facts.wallet}. Nothing that the wallet enforces changes yet.`, ...sent(step.funding)];
    case 'commit_values': return [`Write the prepared values of your policy to the wallet ${facts.wallet}: exactly the values that you reviewed.`, bound, ...sent(step.funding)];
    case 'update_params': return [
      `Replace the values of the wallet ${facts.wallet} with exactly the values that you reviewed. After this step its agent is ${step.agent} and its server is ${step.server}; what it recorded of earlier payments stays.`,
      'A payment that was prepared before this step is refused by the wallet.', ...sent(step.funding)];
  }
}
