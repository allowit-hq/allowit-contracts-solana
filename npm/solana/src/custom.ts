/**
 * The owner's steps of a Custom wallet on Solana that the other vault kinds do not have: the creation that deploys
 * the wallet's check program, the write of the owner's values to the wallet's check state, and the update of those
 * values (`crates/allowit-solana/src/vault.rs`, `loader.rs`, `docs/vault-abi3.md`, "Check state of a Custom wallet").
 * A pause, a resume, a deposit, a withdrawal and a close of a Custom wallet are the steps of every vault
 * (`vault.ts`). A close can call the shared rules program to recover shares and return check-state rent.
 *
 * The server prepares each step as one transaction that the owner signs and pays alone. This module reads such a
 * transaction back and tells what it does. Bytes are a step only when `customStepMessage` makes exactly them from
 * what was read, for the wallet of the request. What the bytes cannot prove, the ledger must: `customStepRefusal`
 * reads the buffer or the deployed program and compares its code with the code hash that the host reviewed, and
 * every deposit with what the network asks. `tests/vectors.json` holds what the crate makes.
 */
import {canonicalFunctions} from '@allowit/core';
import {Reader, base58, concat, equal, hex, readU32, readU64, sha256, statedUnits, u32, u64, utf8} from './bytes.js';
import {address, compileOwnerStep, ownerStepInstructions, messageBytes, withSeed, type AccountMeta, type Instruction, type Message} from './message.js';
import {LIGHTHOUSE_PROGRAM, MEMO_PROGRAM, SYSTEM_PROGRAM, TOKEN_PROGRAM} from './native-wallet.js';
import {assets} from './networks.js';
import {account, accountAt, accounts, deposit as rentOf, type Send} from './rpc.js';
import {BUFFER_HEAD, MAX_CODE, PROGRAM_DATA_HEAD, PROGRAM_LEN, UPGRADEABLE_LOADER, checkProgramDigest, checkProgramOf, wholeAccount} from './check-program.js';
export {UPGRADEABLE_LOADER, checkProgramOf} from './check-program.js';
import {ASSOCIATED_TOKEN_PROGRAM, RULES_PROGRAMS, VAULT_DECIMALS, associatedTokenAccount, dataGuardHolds, dataGuardInstruction, isRulesCode, isRulesProgram, isVaultCode,
  programAddress, programDataOf, programRefusal, readDataGuard, rulesCodeOf, rulesServe, vaultInitializationRefusal, vaultProgram, vaultPrograms,
  vaultRolesCanSign, vaultState, type VaultStepFacts} from './vault.js';
export {RULES_CODES, RULES_PROGRAMS, isRulesProgram, rulesCodeOf, rulesServe} from './vault.js';
const RENT_SYSVAR = 'SysvarRent111111111111111111111111111111111';
const CLOCK_SYSVAR = 'SysvarC1ock11111111111111111111111111111111';
const INSTRUCTIONS_SYSVAR = 'Sysvar1nstructions1111111111111111111111111';
/** The most bytes of a check state, and of the stored values that one instruction writes and that one part stages. */
const MAX_CHECK_STATE = 2_048, DIRECT_VALUES = 556;
/**
 * The bytes of one staged part, now and in an earlier release, whose steps name no compute-unit price and write up to 600
 * bytes with one instruction. A creation's first part carries an assertion and is 128 bytes shorter.
 */
const STAGED_PARTS = [716, 760], EARLIER_DIRECT_VALUES = 600, FIRST_PART_ROOM = 128;
/**
 * The layout byte of a check state, and its bytes before the values: the layout, the vault, its creation slot, the
 * vault's version at the last write of the values (`u32`) and the length.
 */
const CHECK_STATE_LAYOUT = 4, CHECK_STATE_HEAD = 47, EARLIER_CHECK_STATE_LAYOUT = 3, EARLIER_CHECK_STATE_HEAD = 43;
/** The fewest bytes of a check state after the values: the kept state's length and its count of keys, both `u16`. */
const KEPT_MIN = 4;
/** The most state keys that a check program keeps, and the most bytes of the stored form of one kept value. */
const MAX_KEPT_KEYS = 8, MAX_STATE_VALUE = 64;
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

/** The buffer that holds the check program's code before the owner deploys it: an account of the server's key. */
export const checkBufferOf = (owner: string, server: string, instance: Uint8Array): string =>
  withSeed(server, seedOf('allowit-check-buffer-v1', key(owner), instance), UPGRADEABLE_LOADER);
/** The check state of a wallet, which holds the owner's values, and its staging account. */
export const checkStateOf = (wallet: string, checkProgram: string): string => programAddress([key(wallet)], checkProgram).address;
export const checkStagingOf = (wallet: string, checkProgram: string): string => programAddress([key(wallet), utf8('staging')], checkProgram).address;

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

/** The type byte of each type of a value in its stored form. */
const TYPE_BYTES: Readonly<Record<string, number>> = {Int: 0, Bool: 1, Str: 2, Addr: 3, List: 4};
/**
 * Read the keys of installed values and the type byte of each, without interpreting the values as policy inputs, into
 * `ints` each value that is a whole number, and into `addressLists` the key of each list that holds addresses only, an
 * empty list among them: a `Vec<Address>` takes an empty list.
 */
function storedKeys(bytes: Uint8Array, ints?: Map<string, bigint>, addressLists?: Set<string>): Map<string, number> {
  const reader = new Reader(bytes);
  let key = '';
  const word = () => reader.byte() | reader.byte() << 8;
  // Skip one value and give its type byte.
  const skipValue = (depth: number): number => {
    const type = reader.byte();
    switch (type) {
      case 0: {
        const body = reader.take(16);
        if (depth === 0 && ints) ints.set(key, BigInt.asIntN(128, body.reduceRight((n, b) => n << 8n | BigInt(b), 0n)));
        break;
      }
      case 1: reader.take(1); break;
      case 2: reader.take(word()); break;
      case 3: reader.take(reader.byte()); break;
      case 4: {
        const count = word();
        if (depth === 4 || count > MAX_ITEMS) throw new Error('Invalid installed list.');
        let addresses = true;
        for (let i = 0; i < count; i++) addresses = skipValue(depth + 1) === 3 && addresses;
        if (depth === 0 && addresses && addressLists) addressLists.add(key);
        break;
      }
      default: throw new Error('Invalid installed value.');
    }
    return type;
  };
  const count = word(), keys = new Map<string, number>();
  if (count > MAX_PARAMS) throw new Error('Too many installed parameters.');
  for (let i = 0; i < count; i++) {
    key = String.fromCharCode(...reader.take(reader.byte()));
    if (!KEY.test(key) || keys.has(key)) throw new Error('Invalid installed parameter key.');
    keys.set(key, skipValue(0));
  }
  if (!reader.done) throw new Error('Unexpected bytes after installed values.');
  return keys;
}
/** What Core counts of one value: the values nested in it so far, and the budget bytes of the params so far. */
interface Counted {count: number; bytes: number}
/** One value in its stored form: a tag and its body, as the check program reads it. */
function storedValue(value: unknown, depth: number, items: Counted): Uint8Array {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 1) throw new Error('A value is unreadable.');
  const [type, body] = Object.entries(value as Record<string, unknown>)[0];
  items.bytes += VALUE_BYTES;
  switch (type) {
    case 'Int': {
      // Core takes the canonical decimal text only: no sign on zero (`-0`), no leading zero.
      if (typeof body !== 'string' || !/^(0|-?[1-9][0-9]{0,39})$/.test(body)) throw new Error('A number is unreadable.');
      return concat([0], i128(BigInt(body)));
    }
    case 'Bool':
      if (typeof body !== 'boolean') throw new Error('A flag is unreadable.');
      return Uint8Array.of(1, body ? 1 : 0);
    case 'Str': {
      // In Unicode mode a valid surrogate pair is one code point, so this only finds unmatched halves.
      if (typeof body !== 'string' || /[\uD800-\uDFFF]/u.test(body)) throw new Error('A text is unreadable.');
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

/**
 * The params of the stored form `stored` as Core states them, or null for bytes that are not exactly a stored form that
 * `storedValues` makes: `storedValues` of the answer gives the same bytes.
 */
export function paramsOfStored(stored: Uint8Array): Record<string, unknown> | null {
  const reader = new Reader(stored);
  const u16At = () => {
    const [low, high] = reader.take(2);
    return low | high << 8;
  };
  const text = (bytes: Uint8Array) => new TextDecoder('utf-8', {fatal: true}).decode(bytes);
  const value = (depth: number): unknown => {
    switch (reader.byte()) {
      case 0: return {Int: BigInt.asIntN(128, readU64(reader.take(8), 0) | readU64(reader.take(8), 0) << 64n).toString()};
      case 1: {
        const flag = reader.byte();
        if (flag > 1) throw new Error('flag');
        return {Bool: flag === 1};
      }
      case 2: return {Str: text(reader.take(u16At()))};
      case 3: return {Addr: text(reader.take(reader.byte()))};
      case 4: {
        if (depth === 4) throw new Error('deep');
        return {List: Array.from({length: u16At()}, () => value(depth + 1))};
      }
      default: throw new Error('tag');
    }
  };
  try {
    const params: Record<string, unknown> = {};
    for (let count = u16At(); count > 0; count--) {
      const name = text(reader.take(reader.byte()));
      if (Object.hasOwn(params, name)) return null;
      params[name] = value(0);
    }
    return reader.done && equal(storedValues(params), stored) ? params : null;
  } catch {
    return null;
  }
}

/**
 * The params that the check state of the Custom wallet `wallet` holds on the network as Core states them, of the vault's
 * creation in the slot `created`; for a wallet of the shared rules program, after its plan. Null when the check state
 * holds no values of this creation that read. An unreadable node throws.
 */
export async function customParamsOnChain(network: string, wallet: string, checkProgram: string, created: bigint, send?: Send): Promise<Record<string, unknown> | null> {
  const values = await account(network, checkStateOf(wallet, checkProgram), send);
  if (!values || values.owner !== checkProgram || values.data.length < CHECK_STATE_HEAD || values.data[0] !== CHECK_STATE_LAYOUT
    || base58(values.data.subarray(1, 33)) !== wallet || readU64(values.data, 33) !== created) return null;
  const end = CHECK_STATE_HEAD + (values.data[CHECK_STATE_HEAD - 2] | values.data[CHECK_STATE_HEAD - 1] << 8);
  if (end > values.data.length) return null;
  let stored = values.data.subarray(CHECK_STATE_HEAD, end);
  if (isRulesProgram(checkProgram)) {
    if (stored.length < 2) return null;
    const plan = 2 + (stored[0] | stored[1] << 8);
    if (plan > stored.length) return null;
    stored = stored.subarray(plan);
  }
  return paramsOfStored(stored);
}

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
export type FirstWrite = {notOwned: true} | {slot: string};
/** How a step writes the owner's values: with the one instruction, or by the commit of the staging of `id`. */
export type ValuesWrite = {values: Uint8Array} | {commit: string};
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
  | {kind: 'create_wallet'; instance: string; agent: string; server: string; sourceHash: string; deposit: bigint; deployment: Deployment | null}
  /** Write the owner's values to the check state with one instruction, the creation's own write (`first`). */
  | {kind: 'write_values'; first: FirstWrite; funding: bigint; created: bigint; version: number; values: Uint8Array}
  /**
   * Stage a part of the values in the staging account. The creation's first part, which locks the staging account's
   * deposit, carries the assertion of the creation's own write (`first`): values written for this creation after it
   * was prepared make it fail.
   */
  | {kind: 'stage_values'; first?: FirstWrite; funding: bigint; created: bigint; id: string; total: number; offset: number; part: Uint8Array}
  /** Commit the staged values of `id` to the check state, the creation's own write (`first`). */
  | {kind: 'commit_values'; first: FirstWrite; funding: bigint; created: bigint; version: number; id: string}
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
  const firstGuard = (first: FirstWrite): Instruction => 'notOwned' in first
    ? {program: LIGHTHOUSE_PROGRAM, accounts: [r(checkState)], data: concat([5, 0, 2], key(ids.checkProgram), [1])}
    : dataGuardInstruction({account: checkState, start: 33, length: 8, digest: first.slot});
  const write = (created: bigint, version: number, how: ValuesWrite, programAccount = SYSTEM_PROGRAM): Instruction => {
    if (!Number.isInteger(version) || version < 0 || version > 0xffff_ffff) throw new Error('The version is out of range.');
    return 'values' in how
      ? check(concat([0], u64(created), u32(version), how.values), [r(ids.wallet), ws(ids.owner), w(checkState), r(programAccount)])
      : check(concat([2], u64(created), u32(version), hash32(how.commit)), [r(ids.wallet), ws(ids.owner), w(checkState), r(programAccount), w(staging)]);
  };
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
    case 'write_values': return [firstGuard(step.first), ...funded(checkState, step.funding, [write(step.created, step.version, {values: step.values})])];
    case 'stage_values': return [...(step.first ? [firstGuard(step.first)] : []), ...funded(staging, step.funding, [
      check(concat([1], u64(step.created), hash32(step.id), u16(step.total), u16(step.offset), step.part), [r(ids.wallet), ws(ids.owner), w(staging), r(SYSTEM_PROGRAM)])])];
    case 'commit_values': return [firstGuard(step.first), ...funded(checkState, step.funding, [write(step.created, step.version, {commit: step.id})])];
    case 'update_params': {
      if (!Number.isInteger(step.version) || step.version < 0 || step.version > 0xffff_ffff) throw new Error('The version is out of range.');
      return funded(checkState, step.funding, [
        {program: ids.program, accounts: [w(ids.wallet), ws(ids.owner), r(SYSTEM_PROGRAM)],
          data: concat([5], u32(step.version), key(step.agent), key(step.server), customPolicy(step.sourceHash, ids.checkProgram))},
        write(step.created, step.version, step.write, INSTRUCTIONS_SYSVAR)]);
    }
  }
}

/** The message of one step: its instructions, then the memo `tag`. Only the owner signs, and the owner pays the fee. */
export function customStepMessage(ids: CustomIds, step: CustomStep, tag: string, blockhash: string, priced = true): Message {
  if (!OWNER_TAG.test(tag)) throw new Error('The step has no owner tag.');
  return compileOwnerStep([...stepInstructions(ids, step), {program: MEMO_PROGRAM, accounts: [], data: utf8(tag)}], ids.owner, blockhash, priced);
}

const isTransfer = (ix: Instruction | undefined): ix is Instruction => !!ix && ix.program === SYSTEM_PROGRAM && ix.data.length === 12 && readU32(ix.data, 0) === 2 && ix.accounts.length === 2;
/**
 * How an instruction of a check program writes the values, with the creation slot and the version that it names, or
 * null: the one write (0) or the commit (2).
 */
function writeOf(ix: Instruction): {created: bigint; version: number; write: ValuesWrite} | null {
  if (ix.data.length < 13) return null;
  const created = readU64(ix.data, 1), version = readU32(ix.data, 9);
  if (ix.data[0] === 0) return {created, version, write: {values: ix.data.subarray(13)}};
  return ix.data[0] === 2 && ix.data.length === 45 ? {created, version, write: {commit: hex(ix.data.subarray(13))}} : null;
}
/** The stored policy of a Custom vault at `reader`: its source hash and its check program, with no rule and no value. */
function readCustomPolicy(reader: Reader): {sourceHash: string; checkProgram: string} | null {
  const sourceHash = hex(reader.take(32)), checkProgram = base58(reader.take(32));
  return readU32(reader.take(4), 0) === 0 && readU32(reader.take(4), 0) === 0 && reader.done ? {sourceHash, checkProgram} : null;
}

/** The step that the instructions before the memo state, with the check program that they name, or null. The caller rebuilds and compares. */
function readStep(body: Instruction[], program: string): {step: CustomStep; checkProgram: string; mint: string | null} | null {
  // The creation reads its body whole; the other steps take the assertion of a first write off the front.
  const vaultAt = body.findIndex(ix => ix.program === program);
  const first = body[vaultAt];
  if (vaultAt >= 0 && first.data[0] === 0) {
    // A creation: the deployment's four instructions or none, the vault's creation, then its deposit or none.
    const reader = new Reader(first.data.subarray(1));
    const instance = reader.take(32);
    if (instance.every(byte => byte === 0)) return null;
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
    return {step: {kind: 'create_wallet', instance: hex(instance), agent, server, sourceHash: policy.sourceHash, deposit: paid ? readU64(paid.data, 1) : 0n, deployment},
      checkProgram: policy.checkProgram, mint: first.accounts[2].address};
  }
  // The creation's own write of the values: the assertion of the check state first.
  let firstWrite: FirstWrite | null = null;
  if (body[0]?.program === LIGHTHOUSE_PROGRAM) {
    const guard = body[0];
    if (guard.accounts.length !== 1) return null;
    if (guard.data.length === 36 && guard.data[0] === 5 && guard.data[1] === 0 && guard.data[2] === 2 && guard.data[35] === 1) firstWrite = {notOwned: true};
    else {
      const read = readDataGuard(guard);
      if (read.start !== 33 || read.length !== 8) return null;
      firstWrite = {slot: read.digest};
    }
    body = body.slice(1);
  }
  // Every other step: the owner's lamports for the account that the step writes, or none; then the step.
  const funding = isTransfer(body[0]) ? readU64(body[0].data, 4) : 0n;
  const rest = isTransfer(body[0]) ? body.slice(1) : body;
  if (firstWrite === null && rest.length === 2 && rest[0].program === program && rest[0].data[0] === 5) {
    const reader = new Reader(rest[0].data.subarray(1));
    const version = readU32(reader.take(4), 0), agent = base58(reader.take(32)), server = base58(reader.take(32)), policy = readCustomPolicy(reader);
    const named = writeOf(rest[1]);
    return policy && named && rest[1].program === policy.checkProgram && named.version === version
      ? {step: {kind: 'update_params', version, agent, server, sourceHash: policy.sourceHash, funding, created: named.created, write: named.write}, checkProgram: policy.checkProgram, mint: null} : null;
  }
  // A staged part, a write and a commit of the creation are one instruction of the check program.
  if (rest.length !== 1 || rest[0].program === program) return null;
  const [ix] = rest;
  if (ix.data[0] === 1 && ix.data.length > 1 + STAGING_HEAD) {
    const total = ix.data[41] | ix.data[42] << 8, offset = ix.data[43] | ix.data[44] << 8;
    return {step: {kind: 'stage_values', ...(firstWrite ? {first: firstWrite} : {}), funding, created: readU64(ix.data, 1), id: hex(ix.data.subarray(9, 41)), total, offset, part: ix.data.subarray(45)}, checkProgram: ix.program, mint: null};
  }
  const named = writeOf(ix);
  if (!named || firstWrite === null) return null;
  const {created, version, write} = named;
  return {step: 'values' in write ? {kind: 'write_values', first: firstWrite, funding, created, version, values: write.values}
    : {kind: 'commit_values', first: firstWrite, funding, created, version, id: write.commit}, checkProgram: ix.program, mint: null};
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
    const {instructions: ixs, priced} = ownerStepInstructions(parsed);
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
    if (!equal(messageBytes(customStepMessage(ids, read.step, tag, parsed.blockhash, priced)), messageBytesIn)) return null;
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
/** The most bytes of a rules plan's stored form. */
const MAX_PLAN = 768;
/**
 * The params that a rules plan reads, or null when the bytes are not a whole plan of version 1 (`custom_plan::encode` of
 * the crate: version, step count, then each step; at most 32 steps, conditions 8 deep and 64 in all).
 */
export function planKeys(plan: Uint8Array): string[] | null {
  return planReads(plan)?.map(read => read.key) ?? null;
}

/** A param that a plan reads: with the integer type of a typed read (0 an i128, 1 a u64, 2 a u32), or the canonical rule that takes it. */
type PlanRead = {key: string; integer?: number; rule?: number};
function planReads(plan: Uint8Array): PlanRead[] | null {
  let at = 2;
  const reads: PlanRead[] = [];
  const byte = (): number => {
    if (at >= plan.length) throw new Error('short');
    return plan[at++];
  };
  // A key is 1 to 32 ASCII letters, digits or underscores, as the rules program reads it.
  const key = (integer?: number, rule?: number) => {
    const length = byte();
    if (length < 1 || length > 32 || at + length > plan.length) throw new Error('key');
    const text = String.fromCharCode(...plan.subarray(at, at + length));
    if (!/^[A-Za-z0-9_]+$/.test(text)) throw new Error('key');
    reads.push({key: text, integer, rule});
    at += length;
  };
  const typedKey = (): number => {
    const integer = byte();
    if (integer > 2) throw new Error('type');
    key(integer);
    return integer;
  };
  let conds = 64;
  // Numeric operands return their encoded type or the literal that must fit the other operand's type.
  const cond = (depth: number, boolean: boolean): number | bigint | null => {
    if (depth >= 8 || --conds < 0) throw new Error('deep');
    const tag = byte();
    if (boolean !== (tag >= 3 && tag <= 5)) throw new Error('type');
    switch (tag) {
      case 0: {
        if (at + 16 > plan.length) throw new Error('short');
        const value = readU64(plan, at) | (readU64(plan, at + 8) << 64n);
        at += 16;
        return BigInt.asIntN(128, value);
      }
      case 1: return typedKey();
      case 2: if (byte() > 3) throw new Error('field'); return 0;
      case 3: {
        if (byte() > 5) throw new Error('comparison');
        const left = cond(depth + 1, false), right = cond(depth + 1, false);
        const type = typeof left === 'number' ? left : right;
        const other = typeof left === 'number' ? right : left;
        if (typeof type !== 'number' || other === null || (typeof other === 'number' && type !== other)
          || (typeof other === 'bigint' && type !== 0 && (other < 0n || other >= (1n << (type === 1 ? 64n : 32n))))) throw new Error('type');
        return null;
      }
      case 4: case 5: cond(depth + 1, true); cond(depth + 1, true); return null;
      default: throw new Error('condition');
    }
  };
  try {
    if (plan.length < 2 || plan[0] !== 1 || plan[1] > 32) return null;
    for (let step = 0; step < plan[1]; step++) {
      switch (byte()) {
        case 0: {
          const rule = byte();
          if (rule > 8) return null;
          key(undefined, rule);
          break;
        }
        case 1: typedKey(); break;
        case 2: cond(0, true); break;
        default: return null;
      }
    }
    return at === plan.length ? reads : null;
  } catch {
    return null;
  }
}
/** Whether a whole number of the decimal text `value` lies from `low` below `high`. */
function intWithin(value: unknown, low: bigint, high: bigint): boolean {
  if (typeof value !== 'string' || !/^-?(0|[1-9][0-9]*)$/.test(value)) return false;
  const units = BigInt(value);
  return units >= low && units < high;
}
/** Whether an entry of an `operations` value names an operation, as Core's `op_name_ok` reads it. */
function opNameOk(name: string): boolean {
  const symbol = (text: string) => /^[A-Za-z0-9_]{1,32}$/.test(text);
  if (name.startsWith('custom.')) return symbol(name.slice(7));
  if (name.startsWith('custom:')) {
    const call = name.slice(7), dot = call.lastIndexOf('.');
    return dot >= 0 && /^[A-Za-z0-9]+$/.test(call.slice(0, dot)) && symbol(call.slice(dot + 1));
  }
  return ['transfer', 'swap', 'deposit', 'redeem', 'custom'].includes(name);
}
/**
 * Whether the canonical rule of index `rule` (the order of `custom_plan::RULES` of the crate) decodes `value`, as Core's
 * rule does before it checks the request: a limit a whole number from 0, a call limit or an expiry one of a u64, the
 * destinations or tokens a list of addresses only, and the operations `*` or a list of operation names. A value that the
 * rule cannot decode stops every payment at the rule.
 */
function ruleTakes(rule: number, value: unknown): boolean {
  if (!value || typeof value !== 'object') return false;
  const held = value as {Int?: unknown; Str?: unknown; List?: unknown};
  const list = Array.isArray(held.List) ? Array.from(held.List as unknown[]) : null;
  const item = (entry: unknown, tag: string) => !!entry && typeof entry === 'object' && Object.hasOwn(entry, tag);
  switch (rule) {
    case 0: case 1: case 2: case 3: return intWithin(held.Int, 0n, 1n << 127n);
    case 4: case 7: return intWithin(held.Int, 0n, 1n << 64n);
    case 5: case 6: return !!list && list.every(entry => item(entry, 'Addr'));
    case 8: return held.Str === '*' || !!list && list.every(entry => item(entry, 'Str')
      && typeof (entry as {Str: unknown}).Str === 'string' && utf8((entry as {Str: string}).Str).length <= MAX_TEXT
      && opNameOk((entry as {Str: string}).Str));
    default: return false;
  }
}
/** The canonical rules by their index in a plan's stored form: `custom_plan::RULES` of the crate. */
const RULES = ['payment_limit', 'lifetime_spending_limit', 'daily_spending_limit', 'daily_volume_limit', 'call_limit',
  'destinations', 'tokens', 'expires_at', 'operations'] as const;
/**
 * A read of a wallet's own check program: the type that the source names, `unnamed` for an integer of another, or `rule`
 * for the value that the canonical rule `rule` takes.
 */
type Read = {key: string; type: 'i128' | 'u64' | 'u32' | 'unnamed' | 'bool' | 'text' | 'address' | 'list' | 'addresses' | 'any' | 'rule';
  rule?: string};
/** The value that each read of another type than an integer takes. */
const SHAPES: Readonly<Record<string, (value: Record<string, unknown>) => boolean>> = {
  bool: value => Object.hasOwn(value, 'Bool'),
  text: value => Object.hasOwn(value, 'Str'),
  address: value => Object.hasOwn(value, 'Addr'),
  list: value => Object.hasOwn(value, 'List'),
  addresses: value => Array.isArray(value.List) && Array.from(value.List as unknown[]).every(item =>
    !!item && typeof item === 'object' && Object.hasOwn(item as object, 'Addr')),
  any: () => true,
};
/** The reviewed reads of a wallet of its own check program: undefined when the host states none, null when unreadable. */
function statedReads(expected?: CustomExpected | null): Read[] | null | undefined {
  const reads = expected?.reads;
  if (reads === undefined || reads === null) return undefined;
  if (!Array.isArray(reads)) return null;
  const known = ['i128', 'u64', 'u32', 'unnamed', ...Object.keys(SHAPES)];
  return reads.every(read => read && typeof read === 'object' && typeof read.key === 'string'
    && (read.type === 'rule' ? (RULES as readonly unknown[]).includes(read.rule) : known.includes(read.type) && read.rule === undefined))
    ? reads as Read[] : null;
}
/**
 * Whether every read of `reads` takes its value of `params`: a named integer type its whole number, `unnamed` a value of
 * any type and a whole number only from 0 to 4294967295, and a read of another type a value of that type, `addresses` a
 * list of addresses only. Every read needs its value: the program stops a payment at a read of a param that it lacks.
 * The `first` values of a wallet hold no `unnamed` read: Rust infers its type from a later use, a `String` or a `u32`
 * alike, which nothing here tells. An update keeps the kind of the installed value instead. A canonical rule's read
 * takes a value that the rule decodes, on the first write and on every update: a call limit below zero, say, stops every
 * payment at the rule.
 */
function readsHold(reads: Read[], params: unknown, first = false): boolean {
  if (!params || typeof params !== 'object') return false;
  const values = params as Record<string, {Int?: unknown} | undefined>;
  return reads.every(({key, type, rule}) => {
    if (!Object.hasOwn(values, key)) return false;
    if (type === 'rule') return ruleTakes(RULES.indexOf(rule as typeof RULES[number]), values[key]);
    // Rust infers the type of an `unnamed` read from a later use, which nothing here tells: no first value is one that the
    // compiled read is known to decode.
    if (type === 'unnamed' && first) return false;
    if (Object.hasOwn(SHAPES, type)) {
      const value = Object.hasOwn(values, key) ? values[key] : undefined;
      return !!value && typeof value === 'object' && SHAPES[type](value as Record<string, unknown>);
    }
    const value = Object.hasOwn(values, key) ? values[key]?.Int : undefined;
    if (typeof value !== 'string' || !/^-?(0|[1-9][0-9]*)$/.test(value)) return type === 'unnamed';
    const units = BigInt(value);
    return type === 'i128' ? units >= -(1n << 127n) && units < 1n << 127n
      : units >= 0n && units < 1n << (type === 'u64' ? 64n : 32n);
  });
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
 * The `first` values of a wallet are held to the reads as `readsHold` holds a first write.
 */
function reviewedValues(expected?: CustomExpected | null, first = false): Uint8Array | null {
  try {
    if (expected?.params === undefined || expected.params === null) return null;
    const values = storedValues(expected.params);
    if (expected.plan === undefined || expected.plan === null) {
      // A wallet of its own check program: values that a stated read of the program cannot take stop every payment that
      // runs the read.
      const reads = statedReads(expected);
      return reads === null || (reads && !readsHold(reads, expected.params, first)) ? null : values;
    }
    const plan = reviewedPlan(expected);
    // Values that lack a param that the plan reads stop every payment at that step: the crate refuses to prepare them.
    // The keys of the values are those that `storedValues` writes: the object's own enumerable ones.
    const params = expected.params as Record<string, {Int?: string}>;
    const keys = Object.keys(params);
    if (!plan || !planReads(plan)!.every(({key, integer, rule}) => {
      if (!keys.includes(key)) return false;
      // A canonical rule decodes its value first: one that it cannot decode stops every payment at the rule.
      if (rule !== undefined) return ruleTakes(rule, params[key]);
      if (integer === undefined) return true;
      const value = params[key]?.Int;
      if (typeof value !== 'string') return false;
      const units = BigInt(value);
      return integer === 0 || (units >= 0n && units < (1n << (integer === 1 ? 64n : 32n)));
    })) return null;
    return concat(u16(plan.length), plan, values);
  } catch {
    return null;
  }
}

/**
 * The bytes of a check state before its values, as its layout byte says: this build's layout, which records the
 * vault's version at the last write, or the earlier layout without it. Null for another layout.
 */
function checkStateHead(data: Uint8Array): number | null {
  return data[0] === CHECK_STATE_LAYOUT ? CHECK_STATE_HEAD : data[0] === EARLIER_CHECK_STATE_LAYOUT ? EARLIER_CHECK_STATE_HEAD : null;
}
/** The end of the stored values of a check state whose head `checkStateHead` reads. */
function checkStateValuesEnd(data: Uint8Array, head: number): number {
  return head + (data[head - 2] | data[head - 1] << 8);
}
function checkStateNamesVault(data: Uint8Array, wallet: string, creation: Uint8Array): boolean {
  const head = checkStateHead(data);
  return head !== null && data.length >= head
    && base58(data.subarray(1, 33)) === wallet && equal(data.subarray(33, 41), creation);
}

/** Check the reviewed executable and values before resuming or funding a Custom vault. */
export async function customInstalledPolicyRefusal(network: string, facts: VaultStepFacts, state: Uint8Array,
  expected?: CustomExpected | null, send?: Send, bindsValues?: (account: string, prefix: Uint8Array) => boolean): Promise<string | null> {
  if (state.length < 240) return 'The Custom wallet state is unreadable.';
  if (expected?.sourceHash !== hex(state.subarray(176, 208))) return 'This wallet runs another policy than the one that was reviewed.';
  const program = base58(state.subarray(208, 240)), shared = isRulesProgram(program);
  if (shared ? !rulesServe(program, facts.program) : checkProgramOf(facts.owner, state.subarray(136, 168)) !== program) {
    return 'This wallet pins another check program than the one that was reviewed.';
  }
  const executable = await checkProgramDigest(network, program, send);
  if (executable === 'absent' || executable === 'unreadable') return 'The check program of this wallet is not on the network.';
  if (executable === 'mutable') return 'The code of the check program can still change: it has an upgrade authority.';
  if (executable.digest !== expected?.codeHash) return 'The check program on the network is not the code that was reviewed.';
  const reviewed = reviewedValues(expected);
  const checkAccount = checkStateOf(facts.wallet, program);
  const held = await wholeAccount(network, checkAccount, send);
  if (!held || held.owner !== program || !checkStateNamesVault(held.data, facts.wallet, state.subarray(168, 176))) {
    return 'The wallet has no installed values for this creation.';
  }
  const {data} = held;
  // A wallet of an earlier rules deployment keeps the earlier layout: its deposit and its resume assert that layout.
  const head = checkStateHead(data)!, end = checkStateValuesEnd(data, head);
  if (!reviewed || shared !== (expected?.plan != null) || end + 2 > data.length
    || end + 2 + (data[end] | data[end + 1] << 8) > data.length || !equal(data.subarray(head, end), reviewed)) {
    return 'The installed values are not the values that were reviewed.';
  }
  if (bindsValues && !bindsValues(checkAccount, data.subarray(0, end))) {
    const operation = facts.step.kind === 'resume' ? 'resume' : 'deposit';
    return `This ${operation} was prepared for different Custom values. Prepare it again.`;
  }
  return null;
}
/** Both maps have been encoded by `reviewedValues`. An update keeps the installed keys and their storage types. */
function keepsParamTypes(current: object, next: object): boolean {
  const before = Object.entries(current), after = Object.fromEntries(Object.entries(next));
  return before.length === Object.keys(after).length && before.every(([key, value]) => {
    if (!Object.hasOwn(after, key)) return false;
    const [oldType] = Object.keys(value), [newType] = Object.keys(after[key]);
    if (oldType === newType) return true;
    const types = canonicalFunctions.find(fn => fn.name === key)?.parameter.storageTypes;
    return !!types && types.some(type => type === oldType) && types.some(type => type === newType);
  });
}
/**
 * The bytes of a check state after the values, for the review: the kept state's length, its count and the room of each
 * state key at its bound, as the check program allocates them. Null when the host states no keys that this module
 * reads: a wallet of its own program needs them, and a wallet of the shared rules program keeps none.
 */
function keptBytes(expected: CustomExpected, shared: boolean): number | null {
  const keys = expected.stateKeys ?? (shared ? [] : null);
  if (!Array.isArray(keys) || keys.length > MAX_KEPT_KEYS || (shared && keys.length > 0)) return null;
  if (!keys.every(key => typeof key === 'string' && KEY.test(key)) || new Set(keys).size !== keys.length) return null;
  return KEPT_MIN + (keys as string[]).reduce((room, key) => room + 1 + key.length + 8 + MAX_STATE_VALUE, 0);
}
/** Whether a write of the values writes exactly `stored`: the bytes themselves, or the commit of their id. */
const writes = (write: ValuesWrite, stored: Uint8Array): boolean => 'values' in write
  ? stored.length <= EARLIER_DIRECT_VALUES && equal(write.values, stored)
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
 *   params, by the one write or by the commit of their id. The update and its staged parts also require the
 *   installation's current params.
 *
 * The code of the check program is not in the bytes: `customStepRefusal` compares it on the network.
 */
export function customStepHolds(facts: CustomStepFacts, action: string, installation: {wallet: string; agent: string; server: string} | null,
  expected?: CustomExpected | null): boolean {
  if (!installation || installation.wallet !== facts.wallet || expected?.kind !== 'custom') return false;
  // A reviewed rules plan and the shared rules program go together: a wallet without a plan has a program of its own.
  const planned = expected.plan !== undefined && expected.plan !== null;
  if (planned !== isRulesProgram(facts.checkProgram) || (planned && !reviewedPlan(expected))) return false;
  // The shared rules program is the code that the review names, of the code that this package knows at its address, and
  // that code takes a state of the wallet's vault program and the writes of the values that this package makes. The
  // address alone does not say it: an earlier build at the same address takes another vault program's states only.
  if (planned) {
    const code = rulesCodeOf(facts.checkProgram, expected.codeHash);
    if (!code || !code.writes || !code.vaults.includes(facts.program)) return false;
  } else if (isRulesCode(expected.codeHash)) {
    return false;
  }
  // The executable of a vault program is no check program: it cannot write the wallet's values, and the crate refuses
  // a Custom installation that names its code.
  if (isVaultCode(expected.codeHash)) return false;
  if (expected.mint !== undefined && expected.mint !== null && expected.mint !== facts.mint) return false;
  if (typeof expected.codeHash !== 'string' || !/^[0-9a-f]{64}$/.test(expected.codeHash)) return false;
  // The creation's steps write the wallet's first values.
  const step = facts.step, reviewed = reviewedValues(expected, action === 'create_wallet'), kept = keptBytes(expected, planned);
  if (action === 'update_params' || action === 'stage_params') {
    const current = reviewedValues({...expected, params: expected.currentParams});
    if (!reviewed || !current || equal(current, reviewed)
      || !keepsParamTypes(expected.currentParams as object, expected.params as object)) return false;
  }
  // Values that no check state of the rail holds are no review, for any step that writes or stages them: the check
  // state holds the head, the values and the room of the policy's kept state.
  const stored = reviewed && kept !== null && CHECK_STATE_HEAD + reviewed.length + kept <= MAX_CHECK_STATE ? reviewed : null;
  const part = (staged: Extract<CustomStep, {kind: 'stage_values'}>) => !!stored && stored.length > DIRECT_VALUES && staged.total === stored.length
    && staged.id === hex(sha256(stored)) && staged.offset >= 0 && staged.offset < stored.length
    // The creation's first part carries the assertion of its own write, which takes room: it is shorter.
    && STAGED_PARTS.some(size => staged.part.length === Math.min(staged.first ? size - FIRST_PART_ROOM : size, stored.length - staged.offset))
    && equal(staged.part, stored.subarray(staged.offset, staged.offset + staged.part.length));
  switch (step.kind) {
    case 'create_wallet':
      // Values that no check state holds are refused before the creation pays anything: the values come after it.
      // The check state holds the head, the values and the room of every state key that the policy keeps.
      // Values that this module cannot read, or that lack a param of the plan, are no review: nothing is created for them.
      if (!stored) return false;
      return action === 'create_wallet' && vaultRolesCanSign(facts.owner, step.agent, step.server)
        && step.agent === installation.agent && step.server === installation.server
        && typeof expected.sourceHash === 'string' && expected.sourceHash === step.sourceHash && statedUnits(expected.amount) === step.deposit;
    case 'write_values': return action === 'create_wallet' && !!stored && writes({values: step.values}, stored);
    case 'commit_values': return action === 'create_wallet' && !!stored && writes({commit: step.id}, stored);
    // The creation's first part carries the assertion of its own write, and no other part does.
    case 'stage_values': return (action === 'create_wallet' ? (step.first !== undefined) === (step.offset === 0)
      : action === 'stage_params' && step.first === undefined) && part(step);
    case 'update_params':
      return action === 'update_params' && step.agent === installation.agent && step.server === installation.server
        && typeof expected.sourceHash === 'string' && expected.sourceHash === step.sourceHash && !!stored && writes(step.write, stored);
  }
}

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
export async function customStepRefusal(network: string, facts: CustomStepFacts, installation: {agent: string; server: string}, expected: CustomExpected, action: string, send?: Send): Promise<string | null> {
  const step = facts.step, code = typeof expected.codeHash === 'string' ? expected.codeHash : '';
  const otherCode = 'The check program on the network is not the code that was reviewed.';
  if (isVaultCode(code)) return 'The reviewed check program is a vault program, which cannot write the values of this wallet.';
  if (step.kind === 'create_wallet') {
    const refusal = await vaultInitializationRefusal(network, facts.wallet, send);
    if (refusal) return refusal;
  }
  // Before any step that writes or stages the values of a wallet of its own program, a staged part included: values that
  // a read of the program cannot take would stop every payment, and the owner would pay for the steps before the last.
  if (step.kind !== 'create_wallet' && !isRulesProgram(facts.checkProgram)) {
    const reads = statedReads(expected);
    if (reads === null) return 'The reviewed reads of the check program are unreadable.';
    if (reads && !readsHold(reads, expected.params, action === 'create_wallet' && step.kind !== 'update_params')) return 'A reviewed value does not fit a read of the check program of this wallet: every payment that runs the read would stop.';
  }
  if (step.kind === 'create_wallet' && step.deployment) {
    const instance = hash32(step.instance);
    const buffer = await wholeAccount(network, checkBufferOf(facts.owner, step.server, instance), send);
    if (!buffer || buffer.owner !== UPGRADEABLE_LOADER || buffer.data.length <= BUFFER_HEAD || readU32(buffer.data, 0) !== 1) return 'The server has not written the check program of this wallet yet.';
    if (buffer.data[4] !== 1 || base58(buffer.data.subarray(5, 37)) !== facts.owner) return 'The code of the check program could still change: its buffer is not yours.';
    const held = buffer.data.subarray(BUFFER_HEAD);
    if (held.length > MAX_CODE || hex(sha256(held)) !== code) return otherCode;
    if (step.deployment.codeLength !== BigInt(held.length) || step.deployment.bufferDeposit !== buffer.lamports) return 'This step does not deploy the code as the network holds it.';
    const destinations = await accounts(network, [facts.checkProgram, programDataOf(facts.checkProgram)], send);
    if (destinations.some(held => held !== null)) return 'A destination for the check program already holds an account. Create the wallet from a new policy instance.';
    if (step.deployment.programDeposit !== await rentOf(network, PROGRAM_LEN, send)) return 'This step pays another deposit for the check program than the network asks.';
    return null;
  }
  // The program at the wallet's own address: immutable, with exactly the reviewed code.
  const coded = await checkCodeRefusal(network, facts.checkProgram, code, send);
  if (coded) return coded;
  if (step.kind === 'create_wallet') {
    // A check state that this program left in another layout: the program is of an earlier build, which takes none
    // of the steps that write the values. The vault would be created, with its deposit, and never get its values.
    const left = await wholeAccount(network, checkStateOf(facts.wallet, facts.checkProgram), send);
    return left && left.owner === facts.checkProgram && left.data[0] !== CHECK_STATE_LAYOUT
      ? 'A wallet of an earlier build was at this address, and its check program is not served. Create the wallet from a new policy instance.' : null;
  }
  // The vault's state: ABI, bump, kind, paused, version, then the owner, the agent, the server and the mint.
  const commit = step.kind === 'commit_values' ? step.id : step.kind === 'update_params' && 'commit' in step.write ? step.write.commit : null;
  const reads = [facts.wallet, checkStateOf(facts.wallet, facts.checkProgram)];
  if (commit !== null || step.kind === 'stage_values') reads.push(checkStagingOf(facts.wallet, facts.checkProgram));
  const [state, values, staged] = await accounts(network, reads, send);
  // An update names the vault's program, which must own the state. A write, a part and a commit name only the check
  // program and the wallet: the same bytes serve a wallet of either program of the network.
  const owners = step.kind === 'update_params' ? [facts.program] : vaultPrograms(network);
  if (!state || !owners.includes(state.owner) || state.data.length < 240 || state.data[0] !== 3) return 'This wallet does not exist on the network.';
  const at = (offset: number) => base58(state.data.subarray(offset, offset + 32));
  if (state.data[2] !== CUSTOM_KIND || at(208) !== facts.checkProgram) return 'This wallet is of another kind or program than the one that was reviewed.';
  // Every step after the creation is for the policy that the vault holds: the reviewed source. Wallets of the shared
  // rules program share their check program and the code of their build, so neither tells their policies apart, and a
  // write of one source's values into a wallet of another would be taken.
  // An update writes the reviewed source again: `customStepHolds` holds its source hash to it.
  if (typeof expected.sourceHash !== 'string' || hex(state.data.subarray(176, 208)) !== expected.sourceHash) return 'This wallet runs another policy than the one that was reviewed.';
  if (at(8) !== facts.owner) return 'This wallet belongs to another owner.';
  if (at(104) !== facts.mint) return 'This wallet holds another token than this step names.';
  if (at(40) !== installation.agent || at(72) !== installation.server) return 'The agent or the server of this wallet on the network differs from the ones shown.';
  if (step.kind === 'update_params' && step.version !== readU32(state.data, 4) + 1) return 'This step was prepared for another state of the wallet than the network holds now.';
  // A write of the creation names the vault's version now: the check program writes the values only at that version,
  // and once.
  if ((step.kind === 'write_values' || step.kind === 'commit_values') && step.version !== readU32(state.data, 4)) {
    return 'This step was prepared for another state of the wallet than the network holds now.';
  }
  // The check program takes the step only for the vault of the creation that the step names.
  if (step.created !== readU64(state.data, 168)) return 'This step was prepared for another creation of this wallet than the network holds now.';
  // A check state of the program in another layout, or of another vault, holds no values that a step of this build
  // writes over: an earlier build wrote layout 3, which records no write version, and its values change only by a new
  // wallet. Such a state for this creation is the wallet's values already; the program takes no versioned write.
  if (values && values.owner === facts.checkProgram) {
    if (values.data[0] === EARLIER_CHECK_STATE_LAYOUT) return "This wallet's check program uses an earlier layout of the values, which change only by a new wallet: close this wallet and create one from a new policy instance.";
    if (values.data.length < CHECK_STATE_HEAD || values.data[0] !== CHECK_STATE_LAYOUT || base58(values.data.subarray(1, 33)) !== facts.wallet) {
      return "The wallet's check state is unreadable: close this wallet and create one from a new policy instance.";
    }
  }
  const shared = isRulesProgram(facts.checkProgram);
  const kept = keptBytes(expected, shared);
  {
    // The check state is an account of the check program once the owner's values are written.
    // It names the vault and the slot of the vault's creation (layout 4: the layout byte, the
    // vault's address, the slot). The check state of a vault at this address that its owner
    // closed names another slot: it is not this wallet's, and the check program refuses it.
    const written = !!values && values.owner === facts.checkProgram
      && checkStateNamesVault(values.data, facts.wallet, state.data.subarray(168, 176));
    // An update needs them as a part under `stage_params` does: before the creation's own write there is nothing to update.
    if (step.kind !== 'update_params' && action === 'create_wallet' && written) return 'This wallet has its values already: they change only by an update.';
    if ((step.kind === 'update_params' || action !== 'create_wallet') && !written) return 'The creation of this wallet is not complete: it has no values to update yet.';
    // The creation's own write is bound to the check state as the network holds it now, which has no values of this
    // creation: its assertion holds now, and values written for this creation before the step runs make it fail.
    // The creation's first staged part is bound alike: it locks the staging account's deposit.
    const first = step.kind === 'write_values' || step.kind === 'commit_values' || step.kind === 'stage_values' ? step.first : undefined;
    if (first) {
      if (action !== 'create_wallet') return 'The values of a wallet change only by an update.';
      const at = checkStateOf(facts.wallet, facts.checkProgram);
      const held = !!values && values.owner === facts.checkProgram;
      const holds = 'notOwned' in first ? !held
        : held && values.data.length >= 41 && readU64(values.data, 33) !== step.created
          && dataGuardHolds({account: at, start: 33, length: 8, digest: first.slot}, at, 33, values.data.subarray(33, 41));
      if (!holds) return 'This write was prepared for another state of the check state of the wallet than the network holds now.';
    }
    if (written) {
      const end = checkStateValuesEnd(values.data, CHECK_STATE_HEAD);
      if (end > values.data.length) return 'The installed parameter keys are unreadable.';
      let at = CHECK_STATE_HEAD;
      // The shared rules program keeps a wallet's plan for its life: a write with another plan fails.
      if (isRulesProgram(facts.checkProgram)) {
        const plan = reviewedPlan(expected);
        const planEnd = at + 2 + (values.data[at] | values.data[at + 1] << 8);
        if (!plan || at + 2 > end || planEnd > end || !equal(values.data.subarray(at + 2, planEnd), plan)) {
          return 'This wallet holds another rules plan than the one that was reviewed: a plan does not change.';
        }
        at = planEnd;
      }
      try {
        const ints = new Map<string, bigint>(), addressLists = new Set<string>();
        const keys = storedKeys(values.data.subarray(at, end), ints, addressLists);
        const next = Object.entries(expected.params as Record<string, unknown>);
        if (next.length !== keys.size || next.some(([key]) => !keys.has(key))) return 'An update must preserve the installed parameter keys.';
        // Without the reviewed reads, and for a reviewed read whose type Rust infers (`unnamed`), the program may read a
        // param with the type of its installed value and no other.
        const stated = statedReads(expected);
        const inferred = (key: string) => stated === undefined || !!stated?.some(read => read.key === key && read.type === 'unnamed');
        // Each value keeps its type, as Core's update keeps it: `operations`, which Core declares as a text (`*`) or
        // a list, keeps either of the two where the rules program or the reviewed reads take either; a read whose type
        // is inferred takes the installed one only.
        const typeOf = (value: unknown) => value && typeof value === 'object' && !Array.isArray(value)
          && Object.keys(value).length === 1 && Object.hasOwn(TYPE_BYTES, Object.keys(value)[0]) ? TYPE_BYTES[Object.keys(value)[0]] : undefined;
        const declared = (key: string, type: number | undefined) => key === 'operations'
          && (isRulesProgram(facts.checkProgram) || !inferred(key)) ? type === 2 || type === 4 : false;
        if (next.some(([key, value]) => {
          const installedType = keys.get(key), type = typeOf(value);
          return type !== installedType && !(declared(key, installedType) && declared(key, type));
        })) return 'An update must preserve the type of each installed parameter.';
        // Without the reviewed reads, a wallet's own check program may read a whole number as an i128, a u64 or a u32, each
        // range inside the next, with a type that nothing here reads. The installed number fits that type, so an update and
        // each of its staged parts keep each number in the narrowest of these ranges that holds the installed one.
        const outOfRange = ([key, value]: [string, unknown]) => {
          const held = ints.get(key), body = (value as {Int?: unknown}).Int;
          if (held === undefined || typeof body !== 'string') return false;
          const bits = held < 0n ? null : held < 1n << 32n ? 32n : held < 1n << 64n ? 64n : null;
          const units = BigInt(body);
          return bits !== null && (units < 0n || units >= 1n << bits);
        };
        if (!isRulesProgram(facts.checkProgram) && statedReads(expected) === undefined && next.some(outOfRange)) {
          return 'An update keeps each number of a wallet with its own check program in the range that holds its installed value: the program may read it only in that range.';
        }
        // Without the reviewed reads, and for a reviewed read whose type Rust infers (`unnamed`), a list that holds addresses
        // only may be read as a `Vec<Address>`, which takes no other item: an update keeps such a list a list of addresses only.
        const addressesOnly = SHAPES.addresses;
        if (!isRulesProgram(facts.checkProgram)
          && next.some(([key, value]) => inferred(key) && addressLists.has(key) && !addressesOnly(value as Record<string, unknown>))) {
          return 'An update keeps each list of addresses of a wallet with its own check program a list of addresses only: the program may read it as a list of addresses.';
        }
      } catch {
        return 'The installed parameter keys are unreadable.';
      }
    }
    if (written && (step.kind === 'update_params' || action === 'stage_params')) {
      const current = reviewedValues({...expected, params: expected.currentParams});
      const end = CHECK_STATE_HEAD + (values.data[CHECK_STATE_HEAD - 2] | values.data[CHECK_STATE_HEAD - 1] << 8);
      if (!current || end + KEPT_MIN > values.data.length || !equal(values.data.subarray(CHECK_STATE_HEAD, end), current)) {
        return "The wallet's values on the network differ from the installation's current values. Read the wallet again before updating it.";
      }
      if (values.data.length - end !== kept) return "The wallet's kept state reserve on the network differs from the one reviewed.";
    }
  }
  // Only a prefix of the reviewed blob, for this creation and id, counts as progress.
  const reviewed = reviewedValues(expected);
  if (commit !== null || step.kind === 'stage_values') {
    const head = staged && staged.owner === facts.checkProgram && staged.data.length >= STAGING_HEAD ? staged.data : null;
    const total = head ? head[40] | head[41] << 8 : -1, written = head ? head[42] | head[43] << 8 : -1;
    const id = step.kind === 'stage_values' ? step.id : commit;
    const matches = !!head && !!reviewed && readU64(head, 0) === step.created && head.length === STAGING_HEAD + total
      && total === reviewed.length && written <= total && hex(head.subarray(8, 40)) === id
      && equal(head.subarray(STAGING_HEAD, STAGING_HEAD + written), reviewed.subarray(0, written));
    const holds = step.kind === 'stage_values'
      ? step.offset === (matches ? written : 0) && step.offset < step.total
      : matches && written === total;
    if (!holds) return 'The values that are prepared on the network are not the ones that this step goes on with.';
  }
  // The owner's lamports stay in the account that the step writes: exactly what its deposit lacks, for its size. The
  // size of a check state is the head, the values and the kept-state reserve.
  const shortfall = async (held: bigint, len: number) => {
    const deposit = await rentOf(network, len, send);
    return deposit > held ? deposit - held : 0n;
  };
  if (step.kind === 'stage_values') {
    const need = step.offset === 0 ? await shortfall(staged?.lamports ?? 0n, STAGING_HEAD + step.total) : 0n;
    if (step.funding !== need) return 'This step sends other lamports to the wallet than its deposit lacks.';
  } else {
    if (!reviewed || kept === null) return 'The values that were reviewed are unreadable.';
    const need = await shortfall(values?.lamports ?? 0n, CHECK_STATE_HEAD + reviewed.length + kept);
    if (step.funding !== need) return 'This step sends other lamports to the wallet than its deposit lacks.';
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
  // The node's own reading, with whether the account is executable.
  const wholeAccount = (network: string, at: string, send?: Send) => account(network, at, send, 4 * (PROGRAM_DATA_HEAD + MAX_CODE), 30_000);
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
  const values = await accountAt(network, checkStateOf(wallet, checkProgram), vaultSlot, send);
  // A check program of an earlier build keeps the earlier layout, and its wallets keep working.
  const head = values && values.owner === checkProgram ? checkStateHead(values.data) : null;
  if (!values || head === null || !checkStateNamesVault(values.data, wallet, u64(created))) return 'The creation of this wallet is not complete: it has no values yet.';
  const end = checkStateValuesEnd(values.data, head);
  if (!equal(values.data.subarray(head, end), reviewed)) {
    // The translator of an earlier rules program can make another plan of the same source; this package has only its own.
    return isRulesProgram(checkProgram) && !Object.values(RULES_PROGRAMS).includes(checkProgram)
      ? 'This wallet of an earlier rules program holds other values, or another form of the policy, than what you reviewed. You can return its funds and close it.'
      : 'This wallet on the network holds other values than the ones that you reviewed.';
  }
  // After the values, the state that the policy keeps, as the check program writes it: its length, then its count of
  // entries and the entries. The program refuses a payment of a check state whose kept state is not of that form.
  const at = end, data = values.data;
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
  const bound = (version: number) => `The write names the wallet's version ${version}: the check program writes values once at a version, so the write lands only on the wallet as you reviewed it, and fails when another write landed first.`;
  switch (step.kind) {
    case 'create_wallet': return [
      `Create the Custom wallet ${facts.wallet} for your agent ${step.agent}. It pays only when the agent and the server ${step.server} sign together.`,
      `The wallet holds ${symbol} (mint ${facts.mint}) and no other token; this cannot be changed later.`,
      checked,
      ...(step.deployment ? [`Deploy that check program from the code that the server wrote: you pay its deposit, which does not return, and ${sol(step.deployment.bufferDeposit)} go back to the server for the code's buffer.`] : []),
      'The wallet pays nothing until a next step writes your values.',
      ...(step.deposit > 0n ? [`Move ${step.deposit} base units of ${symbol} from your token account into the wallet.`] : []),
    ];
    case 'write_values': return [`Write your policy's values to the wallet ${facts.wallet}: ${step.values.length} bytes, exactly the values that you reviewed.`, bound(step.version), ...sent(step.funding)];
    case 'stage_values': return [`Prepare bytes ${step.offset} to ${step.offset + step.part.length} of the ${step.total} bytes of your policy's values for the wallet ${facts.wallet}. Nothing that the wallet enforces changes yet.`, ...sent(step.funding)];
    case 'commit_values': return [`Write the prepared values of your policy to the wallet ${facts.wallet}: exactly the values that you reviewed.`, bound(step.version), ...sent(step.funding)];
    case 'update_params': return [
      `Replace the values of the wallet ${facts.wallet} with exactly the values that you reviewed. After this step its agent is ${step.agent} and its server is ${step.server}; what it recorded of earlier payments stays.`,
      'A payment that was prepared before this step is refused by the wallet.', ...sent(step.funding)];
  }
}
