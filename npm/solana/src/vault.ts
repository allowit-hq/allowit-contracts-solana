/**
 * The owner's steps of a vault wallet on Solana, for a Simple or Standard wallet all of them and for a Custom wallet
 * the ones that write no policy (`custom.ts` has the others): the vault program ABI 3 as the rail crate speaks
 * it (`crates/allowit-solana/src/vault.rs`, `docs/vault-abi3.md`).
 *
 * The server prepares each owner step as one transaction that the owner signs and pays alone. This module reads such a
 * transaction back and tells what it does. Bytes are an owner step only when `vaultStepMessage` makes exactly them
 * from what was read, for the wallet of the request: nothing else is ever described or signed. `tests/vectors.json`
 * holds what the crate makes, and the tests compare every byte.
 */
import {canonicalFunctions, type CanonicalFunctionName} from '@allowit/core';
import {keccak_256} from '@noble/hashes/sha3';
import {Reader, base58, base64, compact, concat, equal, hex, readU32, readU64, sha256, statedUnits, u32, u64, utf8} from './bytes.js';
import {address, canSign, compile, compileOwnerStep, ownerStepInstructions, messageBytes, programAddress, wire, type AccountMeta, type Instruction, type Message} from './message.js';
import {DEVNET, assets, canonicalNetwork} from './networks.js';
import {account, call, type Account, type Send} from './rpc.js';
import {MAX_CODE, PROGRAM_DATA_HEAD, PROGRAM_LEN, UPGRADEABLE_LOADER, checkProgramDigest, checkProgramOf} from './check-program.js';
import type {CustomExpected} from './custom.js';
import {ASSOCIATED_TOKEN_PROGRAM, LIGHTHOUSE_PROGRAM, MEMO_PROGRAM, SYSTEM_PROGRAM, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM,
  associatedTokenAccount, isTokenBalanceGuard, openOwnerTokenAccount, ownerTokenAccount, tokenBalanceGuard} from './native-wallet.js';
export {ASSOCIATED_TOKEN_PROGRAM, associatedTokenAccount, programAddress};
const EARLIER_VAULT_DEVNET = '4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc';
export {MAX_CODE, PROGRAM_DATA_HEAD, PROGRAM_LEN, UPGRADEABLE_LOADER};

export const programDataOf = (program: string): string => programAddress([key(program)], UPGRADEABLE_LOADER).address;

/** Verify the immutable program account and the hash of its executable bytes. */
export async function programRefusal(network: string, program: string, codeHash: string, send?: Send): Promise<'missing' | 'mutable' | 'different' | null> {
  const code = await immutableProgram(network, program, send);
  return typeof code === 'string' ? code : code.hash === codeHash ? null : 'different';
}

async function immutableProgram(network: string, program: string, send?: Send): Promise<'missing' | 'mutable' | {hash: string}> {
  const held = await account(network, program, send, 16_384, 30_000);
  const dataAt = programDataOf(program);
  if (!held || held.owner !== UPGRADEABLE_LOADER || held.data.length !== PROGRAM_LEN || readU32(held.data, 0) !== 2
    || base58(held.data.subarray(4)) !== dataAt) return 'missing';
  const data = await account(network, dataAt, send, 4 * (PROGRAM_DATA_HEAD + MAX_CODE), 30_000);
  if (!data || data.owner !== UPGRADEABLE_LOADER || data.data.length <= PROGRAM_DATA_HEAD || readU32(data.data, 0) !== 3) return 'missing';
  if (data.data[12] !== 0) return 'mutable';
  return {hash: hex(sha256(data.data.subarray(PROGRAM_DATA_HEAD)))};
}
/**
 * The immutable vault programs of each network that serves one (`docs/vault-abi3.md`, "Devnet deployment"): the
 * program of new wallets first, then the earlier one, which runs transfers only and whose wallets keep working.
 */
const PROGRAMS: Readonly<Record<string, readonly string[]>> = {
  [DEVNET]: Object.freeze(['49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC', EARLIER_VAULT_DEVNET]),
};
/** The vault program of new wallets on a network, or null when the rail serves none there. */
export const vaultProgram = (network: string): string | null => PROGRAMS[canonicalNetwork(network) ?? '']?.[0] ?? null;
/** Every vault program that the rail serves on a network, the program of new wallets first. */
export const vaultPrograms = (network: string): readonly string[] => PROGRAMS[canonicalNetwork(network) ?? ''] ?? [];
/**
 * The SHA-256 of the ELF of each vault program of `PROGRAMS` (`vault::programs` of the crate; `tests/vectors.json`
 * holds the crate's table). A Custom wallet's check program is never one of them: the crate refuses such a code.
 */
export const VAULT_CODES: Readonly<Record<string, string>> = Object.freeze({
  '49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC': '23e538ce9cb13da0aadadc3cfe920196bd8f742a0349d0d566a84186791b57e1',
  '4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc': '4d3dd61dad875131f39329c94e7e3165ac487be5c2322a40e82a4f1461eeea7b',
});
/** Whether the digest identifies the executable of any vault program that the rail serves. */
export const isVaultCode = (codeHash: unknown): boolean => Object.values(VAULT_CODES).some(code => code === codeHash);
/** The tokenized vault program that the vault program calls for a deposit and a redeem: the Devnet test vault. */
export const TEST_VAULT_PROGRAM = 'EStHV2iCsSeajcHiXcb6Pt93VuJc93Jy183FHcKVkb4H';
/**
 * The tokenized vaults whose shares the close of a wallet of each vault program recovers first, in order: the vaults
 * that the rail knows on the program's network (`networks::test_vault_states`). An earlier program has no shares.
 */
const SHARE_RECOVERY: Readonly<Record<string, readonly string[]>> = {
  '49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC': Object.freeze([
    '523htaHskBWTA2r8pY6TcA99HTr71sdGiXHQEfkkcicM', // devnet-usdc
    '6F2a6aqKjhDdDCwxqHdvsxz3gm1DDBF7EnGGRZqt7RJS', // devnet-usdc-b
    'FffGEDRw6kdT4WZbWR2nDcmr7yiZPFUCK52868UwfMPD', // devnet-usdc-c
  ]),
};
/** The vault programs that run a deposit, a redeem and a share recovery; an earlier program makes transfers only. */
const VAULT_OP_PROGRAMS: ReadonlySet<string> = new Set(['49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC']);
/** Whether a wallet of `program` deposits, redeems and recovers shares. */
export const runsVaultOps = (program: string): boolean => VAULT_OP_PROGRAMS.has(program);
/** The tokenized vaults whose shares the close of a wallet of `program` recovers. */
export const closeRecovers = (program: string, asset?: string): readonly string[] => {
  const states = SHARE_RECOVERY[program] ?? [];
  return asset === undefined ? states : states.filter(state => shareMint(state) !== asset);
};
/** The share mint of the tokenized vault at `state`: `["shares", state]` under the test vault program. */
export function shareMint(state: string): string {
  return programAddress([utf8('shares'), key(state)], TEST_VAULT_PROGRAM).address;
}
/**
 * The most instructions of one owner step of a vault: a close with the recovery of three per known vault, the owner's
 * token account, the pause and the check-state close of a wallet of the shared rules program, and the vault's close.
 */
const MAX_BODY = 5 + 3 * Math.max(0, ...Object.values(SHARE_RECOVERY).map(states => states.length));
/**
 * The shared rules program of custom-policy wallets on each network (`programs/check` built with the feature
 * `rules`, `vault::RULES_DEVNET` of the crate): one immutable program for every wallet whose policy has a rules plan.
 * The owner writes the plan before the values; the program runs it on every payment (`custom.ts`).
 *
 * Deployed on Devnet, immutable, with the code `610db86c…1ae6` of `RULES_CODES`. `tests/vectors.json` is written from
 * the crate's address, and a test holds this one to it.
 */
export const RULES_PROGRAMS: Readonly<Record<string, string>> = Object.freeze({
  [DEVNET]: 'D13ekNBrmZGGUg6aSccmEamdfxCHbpL2wVXkshumSLZ6',
});
/**
 * A shared rules program as its code names it: its address, the SHA-256 of its code, the vault programs whose states
 * it takes, and whether it takes the writes of the values that this package makes (`vault::RulesProgram` of the crate).
 */
export interface RulesCode {program: string; codeHash: string; vaults: readonly string[]; writes: boolean}
/**
 * The shared rules programs of each network that this package knows by their code: the program of new wallets, whose
 * code is this revision's, an earlier build and the interim deployment of an earlier commit, whose wallets keep working
 * and take no write of the values that this package makes. Each has an address of its own; the code, not the address,
 * decides what a review authorizes. `tests/vectors.json` holds the crate's table.
 */
export const RULES_CODES: Readonly<Record<string, readonly RulesCode[]>> = Object.freeze({
  [DEVNET]: Object.freeze([
    Object.freeze({program: 'D13ekNBrmZGGUg6aSccmEamdfxCHbpL2wVXkshumSLZ6', codeHash: '610db86c01bdbdb99cf2a1fa85f7f0396bb734fe828dd3c18ad844db93171ae6',
      vaults: Object.freeze(['49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC', '4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc']), writes: true}),
    Object.freeze({program: '35sfAzdJE4nxHBL3Ev4aHX9Nxf3s61GNbrXHvq4mLZBx', codeHash: '4d2301e91688f2616ed19cdc9469af7503854650a6d85e8a95c6ec59916e20b4',
      vaults: Object.freeze(['4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc']), writes: false}),
    // The interim deployment of an earlier commit of this revision: no new wallet, and its close closes the check state.
    Object.freeze({program: '9hCQb3sFXYyQUijNVgDFSwoQtYs7QVMSzjmDdVciWtDy', codeHash: '98af0ae5e40e14252477cabd8f9ab2f952688815e42804e241970542c1f88226',
      vaults: Object.freeze(['49tfwU2SvbZcskXW1mvqHdqaAcRwXguc5Cxhtsz7oPxC', '4DndpzM9r5svGVEUzBWEgVVu6mvn9hb7L4woy48Q98qc']), writes: false}),
  ]),
});
/** Whether `program` is a known shared rules program, including a deployment for existing wallets. */
export const isRulesProgram = (program: string): boolean =>
  Object.values(RULES_CODES).some(codes => codes.some(code => code.program === program));
/** Whether the digest identifies any registered shared rules executable. */
export const isRulesCode = (codeHash: unknown): boolean =>
  Object.values(RULES_CODES).some(codes => codes.some(code => code.codeHash === codeHash));
/** Whether a known shared rules deployment at `rules` supports wallets of the vault program `program`. */
export const rulesServe = (rules: string, program: string): boolean =>
  Object.values(RULES_CODES).some(codes => codes.some(code => code.program === rules && code.vaults.includes(program)));
/** The shared rules program at `program` whose code is `codeHash` (hexadecimal SHA-256), or null for any other code. */
export const rulesCodeOf = (program: string, codeHash: unknown): RulesCode | null =>
  Object.values(RULES_CODES).flatMap(codes => codes).find(code => code.program === program && code.codeHash === codeHash) ?? null;
/** The first seed of a state address. */
const VAULT_SEED = utf8('allowit-vault-v3');
/** The decimals of every mint that a vault holds. */
export const VAULT_DECIMALS = 6;
/**
 * The standard params that a Standard vault stores, in the order of their rule indices. The names and their order are
 * Core's canonical functions: this module states none of its own.
 */
export const STANDARD_PARAMS: readonly CanonicalFunctionName[] = Object.freeze(canonicalFunctions.map(fn => fn.name));
/** The actions of a vault's owner steps, as the rail's runtime names them. Only a Custom wallet has `stage_params`. */
export const VAULT_ACTIONS = Object.freeze(['create_wallet', 'fund', 'pause', 'resume', 'withdraw', 'close', 'update_params', 'stage_params', 'recover_shares'] as const);
export type VaultAction = typeof VAULT_ACTIONS[number];
/** The memo of an owner step: a tag that tells two preparations of one step apart. */
const OWNER_TAG = /^allowit:owner:[0-9a-f]{64}$/;
/** The most entries of one stored list and the most bytes of one operation name: bounds of this reader, above any real policy. */
const MAX_ENTRIES = 64;
const MAX_NAME_BYTES = 256;
/** The check program of a Simple or Standard vault: none, the all-zero address. */
const NO_CHECK_PROGRAM = '11111111111111111111111111111111';

/** The state address of the vault of `owner` and `instance`, 32 bytes: the wallet's address. */
export function vaultState(program: string, owner: string, instance: Uint8Array): string {
  const of = address(owner);
  if (!of || instance.length !== 32) throw new Error('The vault is invalid.');
  return programAddress([VAULT_SEED, of, instance], program).address;
}

/** One stored value, typed as the vault decodes it. */
export type VaultParam =
  | {type: 'amount'; value: bigint}
  | {type: 'count'; value: bigint}
  | {type: 'expiry'; value: bigint}
  | {type: 'addresses'; value: string[]}
  | {type: 'operations'; value: '*' | string[]};
/** The policy that a vault stores: its source hash, its check program (all zero unless Custom), its rules and values. */
export interface StoredPolicy {sourceHash: string; checkProgram: string; rules: number[]; params: VaultParam[]}
export type VaultKind = 'simple' | 'standard' | 'custom';
const KIND_BYTES: Readonly<Record<VaultKind, number>> = {simple: 1, standard: 2, custom: 3};
const kindOf = (byte: number): VaultKind | null => (Object.keys(KIND_BYTES) as VaultKind[]).find(kind => KIND_BYTES[kind] === byte) ?? null;

interface CheckCleanup {program: string; created: bigint; pause?: true}

/** What one owner step does to the vault. */
export interface DataGuard {account: string; start: number; length: number; digest: string}

export type VaultStep =
  /** Create the vault and its token account, then move `deposit` in from the owner's token account when it is positive. */
  | {kind: 'create_wallet'; walletKind: VaultKind; instance: string; agent: string; server: string; policy: StoredPolicy; deposit: bigint}
  /**
   * Move `amount` from the owner's token account into the vault if the vault exists and its settings match.
   */
  | {kind: 'fund'; amount: bigint; guards: DataGuard[]}
  /** Pause at `version`. A data assertion binds the creation slot first: a vault created again at the address is not paused. */
  | {kind: 'pause'; version: number; creation: DataGuard}
  | {kind: 'resume'; version: number; guards: DataGuard[]}
  /**
   * Move `amount` from the vault to the token account `to`, which the vault requires the owner to own. A data
   * assertion binds the creation slot first: nothing moves out of a vault that was created again at the address.
   */
  | {kind: 'withdraw'; amount: bigint; to: string; opens?: boolean; all?: true; creation: DataGuard}
  /**
   * Open the owner's token account when it is not open, move the balance there and close the vault. A wallet of a
   * program with vault operations first moves every share of each vault of `closeRecovers` to the owner's share
   * account. With conditional recovery, only a transfer of held shares opens an owner share account. The legacy
   * instructions open both share accounts at the owner's cost. The wallet's emptied share account returns its deposit.
   * A Custom wallet with cleanup closes its check state and staging before the vault and returns their deposits.
   * Cleanup requires a paused wallet. The transaction pauses an active wallet first, one version before Close.
   * A data assertion binds the creation slot before any of these instructions run.
   */
  | {kind: 'close'; version: number; creation: DataGuard; conditionalRecovery?: true; check?: CheckCleanup}
  /**
   * Replace the roles and the stored policy at `version`. A data assertion binds the creation slot first: the update
   * writes every rule and value, so it never runs on a vault that was created again at the address.
   */
  | {kind: 'update_params'; version: number; agent: string; server: string; policy: StoredPolicy; creation: DataGuard}
  /**
   * Move every share of the wallet's share account of `shareMint` to the owner's share account of that mint, and close
   * the wallet's emptied share account; its deposit returns to the owner. `opens`: the owner's share account is opened
   * first when it is not, at the owner's cost (the rail opens it when the wallet holds shares).
   */
  | {kind: 'recover_shares'; shareMint: string; opens: boolean};

/** The vault that a step acts on: its program, its state address, its owner and its mint. */
export interface VaultIds {program: string; wallet: string; owner: string; mint: string}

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
/** A signed integer of `bytes` bytes, little-endian, as borsh writes it. */
function signed(value: bigint, bytes: number): Uint8Array {
  const bits = BigInt(8 * bytes);
  if (value < -(1n << (bits - 1n)) || value >= 1n << (bits - 1n)) throw new Error('The value is out of range.');
  let rest = BigInt.asUintN(8 * bytes, value);
  const out = new Uint8Array(bytes);
  for (let i = 0; i < bytes; i++, rest >>= 8n) out[i] = Number(rest & 0xffn);
  return out;
}
function readSigned(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) value = (value << 8n) | BigInt(bytes[i]);
  return BigInt.asIntN(8 * bytes.length, value);
}
const version = (value: number): Uint8Array => {
  if (!Number.isInteger(value) || value < 0 || value > 0xffff_ffff) throw new Error('The version is out of range.');
  return u32(value);
};

function writeParam(param: VaultParam): Uint8Array {
  switch (param.type) {
    case 'amount': return concat([0], signed(param.value, 16));
    case 'count': return concat([1], u64(param.value));
    case 'expiry': return concat([2], signed(param.value, 8));
    case 'addresses': return concat([3], u32(param.value.length), ...param.value.map(key));
    case 'operations': return param.value === '*' ? concat([4], [0])
      : concat([4], [1], u32(param.value.length), ...param.value.flatMap(name => [u32(utf8(name).length), utf8(name)]));
  }
}
function writePolicy(policy: StoredPolicy): Uint8Array {
  if (policy.rules.some(rule => !Number.isInteger(rule) || rule < 0 || rule > 255)) throw new Error('A rule index is out of range.');
  return concat(hash32(policy.sourceHash), key(policy.checkProgram), u32(policy.rules.length), policy.rules,
    u32(policy.params.length), ...policy.params.map(writeParam));
}
function readLength(reader: Reader, most = MAX_ENTRIES): number {
  const bytes = reader.take(4);
  const length = new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0, true);
  if (length > most) throw new Error('The list is too long.');
  return length;
}
function readParam(reader: Reader): VaultParam {
  switch (reader.byte()) {
    case 0: return {type: 'amount', value: readSigned(reader.take(16))};
    case 1: return {type: 'count', value: BigInt.asUintN(64, readSigned(reader.take(8)))};
    case 2: return {type: 'expiry', value: readSigned(reader.take(8))};
    case 3: return {type: 'addresses', value: Array.from({length: readLength(reader)}, () => base58(reader.take(32)))};
    case 4: {
      const all = reader.byte();
      if (all === 0) return {type: 'operations', value: '*'};
      if (all !== 1) throw new Error('The operations are unreadable.');
      return {type: 'operations', value: Array.from({length: readLength(reader)},
        () => new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(reader.take(readLength(reader, MAX_NAME_BYTES))))};
    }
    default: throw new Error('The value has an unknown type.');
  }
}
function readPolicy(reader: Reader): StoredPolicy {
  const sourceHash = hex(reader.take(32)), checkProgram = base58(reader.take(32));
  return {sourceHash, checkProgram, ...readRulesAndParams(reader)};
}
function readRulesAndParams(reader: Reader): Pick<StoredPolicy, 'rules' | 'params'> {
  const rules = Array.from(reader.take(readLength(reader)));
  const params = Array.from({length: readLength(reader)}, () => readParam(reader));
  return {rules, params};
}
/**
 * The policy that the state of a vault stores (`docs/vault-abi3.md`): its source hash and check program at bytes 176
 * to 240, its rules and values after the nonce and the figures, at byte 312, to the end of the state. Null for bytes
 * that are no ABI 3 state.
 */
export function storedPolicyOf(data: Uint8Array): StoredPolicy | null {
  try {
    if (data.length < 320 || data[0] !== 3) return null;
    const reader = new Reader(concat(data.subarray(176, 240), data.subarray(312)));
    const policy = readPolicy(reader);
    return reader.done ? policy : null;
  } catch {
    return null;
  }
}

/** The type of the value that the vault stores for the rule of each index. */
export const RULE_TYPES: readonly VaultParam['type'][] = ['amount', 'amount', 'amount', 'amount', 'count', 'addresses', 'addresses', 'expiry', 'operations'];
const OPERATION_NAMES = new Set(['transfer', 'swap', 'deposit', 'redeem', 'custom']);
/** Core's operation names and custom call forms, within Core's `MAX_TEXT`. A custom function is a 1 to 32 byte symbol. */
const operationName = (name: string): boolean => name.length <= 256 && (OPERATION_NAMES.has(name)
  || /^custom(?::[A-Za-z0-9]+)?\.[A-Za-z0-9_]{1,32}(?![\s\S])/.test(name));
/**
 * Whether the vault takes `policy` for a wallet of `kind` (null: an update, whose kind the bytes do not name). A
 * creation and an update of a Custom wallet name a check program, which the vault would call on every payment:
 * they are no step of this module (`custom.ts` reads them). A Simple vault stores no rules. Each rule is a standard
 * param, named once, with a value of its type.
 */
function policyFits(kind: VaultKind | null, policy: StoredPolicy): boolean {
  if (kind === 'custom' || policy.checkProgram !== NO_CHECK_PROGRAM || policy.rules.length !== policy.params.length) return false;
  if ((kind === 'simple' && policy.rules.length !== 0) || (kind === 'standard' && policy.rules.length === 0)) return false;
  // The vault refuses negative limits and times and names outside Core's operations grammar.
  const sane = (param: VaultParam) => param.type === 'amount' || param.type === 'expiry' ? param.value >= 0n
    : param.type !== 'operations' || param.value === '*' || param.value.every(operationName);
  return new Set(policy.rules).size === policy.rules.length
    && policy.rules.every((rule, i) => RULE_TYPES[rule] === policy.params[i].type && sane(policy.params[i]));
}

/** The owner's transfer of `amount` from the owner's token account into the vault: SPL Token `TransferChecked`. */
function depositInstruction(ids: VaultIds, amount: bigint): Instruction {
  if (amount <= 0n) throw new Error('A deposit moves a positive amount.');
  return {program: TOKEN_PROGRAM, data: concat([12], u64(amount), [VAULT_DECIMALS]),
    accounts: [w(associatedTokenAccount(ids.owner, ids.mint)), r(ids.mint), w(associatedTokenAccount(ids.wallet, ids.mint)), rs(ids.owner)]};
}

const DATA_GUARD = [5, 0, 8]; // Lighthouse AssertAccountInfo, silent logging, VerifyDatahash.

export function dataGuardInstruction({account, start, length, digest}: DataGuard): Instruction {
  return {program: LIGHTHOUSE_PROGRAM, accounts: [r(account)], data: concat(DATA_GUARD, hash32(digest), compact(start), compact(length))};
}

export function readDataGuard(ix: Instruction): DataGuard {
  if (ix.program !== LIGHTHOUSE_PROGRAM || ix.accounts.length !== 1 || !equal(ix.data.subarray(0, 3), Uint8Array.from(DATA_GUARD))) {
    throw new Error('Expected a wallet settings assertion.');
  }
  const reader = new Reader(ix.data.subarray(3));
  const guard = {account: ix.accounts[0].address, digest: hex(reader.take(32)), start: reader.compact(), length: reader.compact()};
  if (!reader.done || guard.length === 0) throw new Error('Invalid wallet settings assertion.');
  return guard;
}

/** Whether `ix` is a data assertion of the form that `dataGuardInstruction` makes. */
const isDataGuard = (ix: Instruction | undefined): boolean => !!ix && ix.program === LIGHTHOUSE_PROGRAM && ix.accounts.length === 1
  && equal(ix.data.subarray(0, 3), Uint8Array.from(DATA_GUARD));

export function dataGuardHolds(guard: DataGuard, account: string, start: number, bytes: Uint8Array): boolean {
  return guard.account === account && guard.start === start && guard.length === bytes.length && guard.digest === hex(keccak_256(bytes));
}

/** Whether `guard` is the assertion of the creation slot of the vault of `ids`: its eight bytes at 168. */
const bindsCreation = (ids: VaultIds, guard: DataGuard): boolean => guard.account === ids.wallet && guard.start === 168 && guard.length === 8;

/** The instructions of `step` on the vault of `ids`, as the crate's `Vault` and its runtime make them. */
function stepInstructions(ids: VaultIds, step: VaultStep): Instruction[] {
  const tokenAccount = associatedTokenAccount(ids.wallet, ids.mint), ownerTokenAccount = associatedTokenAccount(ids.owner, ids.mint);
  const vault = (data: Uint8Array, accounts: AccountMeta[]): Instruction => ({program: ids.program, accounts, data});
  const ownerTransfer = (to: string) => [w(ids.wallet), ws(ids.owner), r(ids.mint), w(tokenAccount), w(to), r(TOKEN_PROGRAM)];
  switch (step.kind) {
    case 'create_wallet': {
      const instance = hash32(step.instance);
      if (vaultState(ids.program, ids.owner, instance) !== ids.wallet) throw new Error('The vault is not the one of its owner and instance.');
      const create = vault(concat([0], instance, [KIND_BYTES[step.walletKind]], key(step.agent), key(step.server), writePolicy(step.policy)),
        [w(ids.wallet), ws(ids.owner), r(ids.mint), w(tokenAccount), r(SYSTEM_PROGRAM), r(TOKEN_PROGRAM), r(ASSOCIATED_TOKEN_PROGRAM)]);
      return step.deposit === 0n ? [create] : [create, depositInstruction(ids, step.deposit)];
    }
    case 'fund': return [vault(concat([4], u64(0n)), ownerTransfer(ownerTokenAccount)),
      ...step.guards.map(dataGuardInstruction), depositInstruction(ids, step.amount)];
    case 'pause':
      if (!bindsCreation(ids, step.creation)) throw new Error('A pause must bind the wallet creation slot.');
      return [dataGuardInstruction(step.creation), vault(concat([2, 1], version(step.version)), [w(ids.wallet), rs(ids.owner)])];
    case 'resume': return [...step.guards.map(dataGuardInstruction), vault(concat([2, 0], version(step.version)), [w(ids.wallet), rs(ids.owner)])];
    case 'withdraw':
      if (step.amount <= 0n) throw new Error('A withdrawal moves a positive amount.');
      if (step.to === tokenAccount) throw new Error("A withdrawal goes to another account than the wallet's own.");
      key(step.to);
      if (step.all && step.to !== ownerTokenAccount) throw new Error("The full balance returns to the owner's associated token account.");
      if (step.opens && step.to !== ownerTokenAccount) throw new Error("The return opens only the owner's associated token account.");
      if (!bindsCreation(ids, step.creation)) throw new Error('A withdrawal must bind the wallet creation slot.');
      return [dataGuardInstruction(step.creation), ...(step.opens ? [openOwnerTokenAccount(ids.owner, ids.mint)] : []),
        ...(step.all ? [tokenBalanceGuard(tokenAccount, step.amount)] : []),
        vault(concat([4], u64(step.amount)), ownerTransfer(step.to))];
    case 'close': {
      const known = closeRecovers(ids.program, ids.mint);
      if (step.conditionalRecovery && known.length === 0) throw new Error('This vault program has no share recovery.');
      const recovery = known.flatMap(state => {
        const mint = shareMint(state);
        const walletShares = associatedTokenAccount(ids.wallet, mint), ownerShares = associatedTokenAccount(ids.owner, mint);
        const accounts = [w(ids.wallet), ws(ids.owner), r(mint), w(walletShares), w(ownerShares), r(TOKEN_PROGRAM)];
        if (step.conditionalRecovery) return [{
          program: RULES_PROGRAMS[DEVNET], data: Uint8Array.of(5),
          accounts: [...accounts, r(ASSOCIATED_TOKEN_PROGRAM), r(SYSTEM_PROGRAM), r(ids.program)],
        }];
        return [
          {program: ASSOCIATED_TOKEN_PROGRAM, data: Uint8Array.of(1),
            accounts: [ws(ids.owner), w(walletShares), r(ids.wallet), r(mint), r(SYSTEM_PROGRAM), r(TOKEN_PROGRAM)]},
          {program: ASSOCIATED_TOKEN_PROGRAM, data: Uint8Array.of(1),
            accounts: [ws(ids.owner), w(ownerShares), r(ids.owner), r(mint), r(SYSTEM_PROGRAM), r(TOKEN_PROGRAM)]},
          vault(concat([8], u64(0xffff_ffff_ffff_ffffn)), accounts),
        ];
      });
      // Open the owner's associated token account when it is not open: the idempotent creation.
      const open = openOwnerTokenAccount(ids.owner, ids.mint);
      const close = vault(concat([6], version(step.version)), ownerTransfer(ownerTokenAccount));
      if (step.creation.account !== ids.wallet || step.creation.start !== 168 || step.creation.length !== 8) {
        throw new Error('Close must bind the wallet creation slot.');
      }
      const guard = dataGuardInstruction(step.creation);
      if (!step.check) return [guard, ...recovery, open, close];
      return [guard, ...recovery, open, ...closeCheckInstructions(ids, step.check, step.version), close];
    }
    case 'update_params':
      if (step.creation.account !== ids.wallet || step.creation.start !== 168 || step.creation.length !== 8) {
        throw new Error('An update must bind the wallet creation slot.');
      }
      return [dataGuardInstruction(step.creation), vault(concat([5], version(step.version), key(step.agent), key(step.server), writePolicy(step.policy)),
        [w(ids.wallet), ws(ids.owner), r(SYSTEM_PROGRAM)])];
    case 'recover_shares': {
      if (!runsVaultOps(ids.program)) throw new Error('A wallet of this program holds no shares.');
      if (step.shareMint === ids.mint) throw new Error("The wallet's own token is no share.");
      const walletShares = associatedTokenAccount(ids.wallet, step.shareMint), ownerShares = associatedTokenAccount(ids.owner, step.shareMint);
      return [
        ...(step.opens ? [{program: ASSOCIATED_TOKEN_PROGRAM, data: Uint8Array.of(1),
          accounts: [ws(ids.owner), w(ownerShares), r(ids.owner), r(step.shareMint), r(SYSTEM_PROGRAM), r(TOKEN_PROGRAM)]}] : []),
        // RecoverShares of the whole balance at execution (`u64::MAX`), as the rail always asks.
        vault(concat([8], u64(0xffff_ffff_ffff_ffffn)), [w(ids.wallet), ws(ids.owner), r(step.shareMint), w(walletShares), w(ownerShares), r(TOKEN_PROGRAM)]),
      ];
    }
  }
}

function closeCheckInstructions(ids: VaultIds, check: CheckCleanup, closeVersion: number): Instruction[] {
  if (isRulesProgram(check.program) && !rulesServe(check.program, ids.program)) throw new Error('The shared rules program takes no wallet of this vault program.');
  const state = programAddress([key(ids.wallet)], check.program).address;
  const staging = programAddress([key(ids.wallet), utf8('staging')], check.program).address;
  const cleanup = {program: check.program, data: concat([4], u64(check.created)),
    accounts: [r(ids.wallet), ws(ids.owner), w(state), w(staging)]};
  if (!check.pause) return [cleanup];
  const pause = {program: ids.program, data: concat([2], [1], version(closeVersion - 1)), accounts: [w(ids.wallet), rs(ids.owner)]};
  return [pause, cleanup];
}

/** The message of one owner step: its instructions, then the memo `tag`. Only the owner signs, and the owner pays the fee. */
export function vaultStepMessage(ids: VaultIds, step: VaultStep, tag: string, blockhash: string, priced = true): Message {
  if (!OWNER_TAG.test(tag)) throw new Error('The step has no owner tag.');
  return compileOwnerStep([...stepInstructions(ids, step), {program: MEMO_PROGRAM, accounts: [], data: utf8(tag)}], ids.owner, blockhash, priced);
}

/** What an owner step of a vault does, read from its bytes. */
export interface VaultStepFacts extends VaultIds {
  /** The vault's token account and the owner's own, both of the mint. */
  tokenAccount: string;
  ownerTokenAccount: string;
  step: VaultStep;
}

/** The step that the instructions before the memo state for a vault of `program`, or null. The caller rebuilds and compares. */
function readStep(body: Instruction[], program: string): {step: VaultStep; mint: string | null} | null {
  const [first, second] = body;
  const isDeposit = (ix: Instruction | undefined) => !!ix && ix.program === TOKEN_PROGRAM && ix.data.length === 10 && ix.data[0] === 12
    && ix.data[9] === VAULT_DECIMALS && ix.accounts.length === 4;
  const amountOf = (ix: Instruction) => BigInt.asUintN(64, readSigned(ix.data.subarray(1, 9)));
  // Funding checks the vault and asserts its settings before the deposit. The Custom check
  // state, when present, contributes a third assertion.
  const deposit = body.at(-1)!;
  if ((body.length === 4 || body.length === 5) && first.program === program && first.data.length === 9
    && first.data[0] === 4 && first.data.subarray(1).every(byte => byte === 0) && first.accounts.length === 6 && isDeposit(deposit)) {
    return {step: {kind: 'fund', amount: amountOf(deposit), guards: body.slice(1, -1).map(readDataGuard)}, mint: deposit.accounts[1].address};
  }
  // A pause or a withdrawal: the assertion of the creation first. A withdrawal then opens the owner's token
  // account or not, asserts the whole balance or not, and recovers.
  const guarded = isDataGuard(first);
  if (guarded && body.length === 2 && second.program === program && second.data.length === 6 && second.data[0] === 2 && second.data[1] === 1) {
    const version = new DataView(second.data.buffer, second.data.byteOffset, second.data.byteLength).getUint32(2, true);
    return {step: {kind: 'pause', version, creation: readDataGuard(first)}, mint: null};
  }
  const opens = body[1]?.program === ASSOCIATED_TOKEN_PROGRAM;
  const all = isTokenBalanceGuard(body[opens ? 2 : 1]);
  const recover = body[1 + (opens ? 1 : 0) + (all ? 1 : 0)];
  if (guarded && recover === body.at(-1) && recover?.program === program
    && recover.data[0] === 4 && recover.data.length === 9 && recover.accounts.length === 6) {
    return {step: {kind: 'withdraw', amount: amountOf(recover), to: recover.accounts[4].address,
      ...(opens ? {opens: true} : {}), ...(all ? {all: true} : {}), creation: readDataGuard(first)}, mint: recover.accounts[2].address};
  }
  const last = body.at(-1)!;
  if ((body.length === 3 || body.length === 4) && last.program === program && last.data.length === 6
    && last.data[0] === 2 && last.data[1] === 0) {
    const version = new DataView(last.data.buffer, last.data.byteOffset, last.data.byteLength).getUint32(2, true);
    return {step: {kind: 'resume', version, guards: body.slice(0, -1).map(readDataGuard)}, mint: null};
  }
  // A share recovery: RecoverShares last, after the opening of the owner's share account or alone.
  if (last.program === program && last.data[0] === 8 && last.data.length === 9 && last.accounts.length === 6 && body.length <= 2) {
    return {step: {kind: 'recover_shares', shareMint: last.accounts[2].address, opens: body.length === 2}, mint: null};
  }
  // A close ends with the vault's Close. Before it, a Custom wallet can close its check state (9
  // bytes of data, the first one 4), after its pause when it is not paused; before them the owner's token account
  // is opened, after the recovery of the shares that the vault's program names, if any. The caller rebuilds the
  // whole step, recovery and pause included, and compares.
  // An update: the assertion of the creation, then the vault's update.
  if (body.length === 2 && first.program === LIGHTHOUSE_PROGRAM && second.program === program && second.data[0] === 5) {
    const reader = new Reader(second.data);
    reader.byte();
    const at = Number(BigInt.asUintN(32, readSigned(reader.take(4)))), agent = base58(reader.take(32)), server = base58(reader.take(32));
    const policy = readPolicy(reader);
    if (!reader.done || !policyFits(null, policy)) return null;
    return {step: {kind: 'update_params', version: at, agent, server, policy, creation: readDataGuard(first)}, mint: null};
  }
  if (body.length >= 3 && first.program === LIGHTHOUSE_PROGRAM && last.program === program && last.data[0] === 6) {
    const reader = new Reader(last.data);
    reader.byte();
    const at = readSigned(reader.take(4));
    if (!reader.done) return null;
    const closing = body.at(-2)!;
    let check: CheckCleanup | undefined;
    if (closing.program !== ASSOCIATED_TOKEN_PROGRAM) {
      if (closing.data.length !== 9 || closing.data[0] !== 4 || closing.accounts.length !== 4) return null;
      const paused = body.at(-3)?.program === ASSOCIATED_TOKEN_PROGRAM;
      check = {program: closing.program, created: BigInt.asUintN(64, readSigned(closing.data.subarray(1, 9))), ...(paused ? {} : {pause: true as const})};
    }
    const open = body.at(check ? (check.pause ? -4 : -3) : -2);
    if (!open || open.program !== ASSOCIATED_TOKEN_PROGRAM || open.accounts.length !== 6) return null;
    // The creation's assertion comes first; a conditional recovery is the rules program's instruction 5 after it.
    const recovery = body[1];
    const conditionalRecovery = recovery?.program === RULES_PROGRAMS[DEVNET] && recovery.data[0] === 5;
    return {step: {kind: 'close', version: Number(BigInt.asUintN(32, at)), creation: readDataGuard(first),
      ...(conditionalRecovery ? {conditionalRecovery: true} : {}), ...(check ? {check} : {})}, mint: open.accounts[3].address};
  }
  if (first.program !== program || body.length > 2) return null;
  const reader = new Reader(first.data);
  const variant = reader.byte();
  const u32At = () => Number(BigInt.asUintN(32, readSigned(reader.take(4))));
  let read: {step: VaultStep; mint: string | null};
  switch (variant) {
    case 0: {
      const instance = reader.take(32), walletKind = kindOf(reader.byte());
      const agent = base58(reader.take(32)), server = base58(reader.take(32)), policy = readPolicy(reader);
      if (instance.every(byte => byte === 0) || !walletKind || !policyFits(walletKind, policy) || first.accounts.length !== 7 || (body.length === 2 && !isDeposit(second))) return null;
      read = {step: {kind: 'create_wallet', walletKind, instance: hex(instance), agent, server, policy, deposit: body.length === 2 ? amountOf(second) : 0n},
        mint: first.accounts[2].address};
      break;
    }
    default: return null;
  }
  // Only a creation carries a second instruction, its deposit.
  return reader.done && (body.length === 1 || read.step.kind === 'create_wallet') ? read : null;
}

/**
 * Reads the owner step of the vault `wallet` on `network`: the state address of the installation of the request. The
 * fee payer is the owner. A step that names no mint acts on the vault whatever it holds; `mint` is then the listed
 * token that the caller states, or the first listed token. The bytes are an owner step only when `vaultStepMessage`
 * makes exactly them from what was read: every account is then the vault's own, its token account or the owner's.
 */
export function vaultStepOf(messageBytesIn: Uint8Array, parsed: Message, network: string, wallet: string, mint?: string | null): VaultStepFacts | null {
  // The step is of one of the network's vault programs: the one whose step its bytes are exactly. Only the program of
  // new wallets creates one; only a program with vault operations recovers shares (`stepInstructions` refuses).
  for (const program of vaultPrograms(network)) {
    const facts = stepOfProgram(messageBytesIn, parsed, network, program, wallet, mint);
    if (facts && (facts.step.kind !== 'create_wallet' || program === vaultProgram(network))) return facts;
  }
  return null;
}

/** `vaultStepOf` for a vault of `program`. */
function stepOfProgram(messageBytesIn: Uint8Array, parsed: Message, network: string, program: string, wallet: string,
  mint?: string | null): VaultStepFacts | null {
  try {
    const {instructions: ixs, priced} = ownerStepInstructions(parsed);
    const memo = ixs.at(-1), body = ixs.slice(0, -1);
    if (!address(wallet) || parsed.signers !== 1 || !memo || memo.program !== MEMO_PROGRAM || memo.accounts.length !== 0
      || body.length === 0 || body.length > MAX_BODY) return null;
    const tag = new TextDecoder('utf-8', {fatal: true}).decode(memo.data);
    const read = readStep(body, program);
    if (!read) return null;
    const tokens = assets(network).filter(asset => asset.symbol !== 'SOL' && asset.decimals === VAULT_DECIMALS);
    const named = read.mint ?? mint ?? tokens[0]?.id;
    if (!named || !tokens.some(asset => asset.id === named)) return null;
    // A listed token is no share mint: the wallet's own asset account is never a share account.
    const step = read.step;
    if (step.kind === 'recover_shares' && assets(network).some(asset => asset.id === step.shareMint)) return null;
    const ids: VaultIds = {program, wallet, owner: parsed.keys[0], mint: named};
    if (!equal(messageBytes(vaultStepMessage(ids, read.step, tag, parsed.blockhash, priced)), messageBytesIn)) return null;
    return {...ids, tokenAccount: associatedTokenAccount(wallet, named), ownerTokenAccount: associatedTokenAccount(ids.owner, named), step: read.step};
  } catch {
    return null;
  }
}

/** Whether a stored value is the reviewed one: integers as decimal text, lists in their order, `*` for any operation. */
function sameValue(stored: VaultParam, reviewed: unknown): boolean {
  if (stored.type === 'amount' || stored.type === 'count' || stored.type === 'expiry') return statedUnits(reviewed) === stored.value;
  if (stored.value === '*') return reviewed === '*';
  // The stored list is walked, not the reviewed one: `every` of an array with holes skips them.
  return Array.isArray(reviewed) && reviewed.length === stored.value.length && stored.value.every((item, i) => Object.hasOwn(reviewed, i) && reviewed[i] === item);
}
/**
 * Whether the policy that a step stores is the reviewed one: exactly the rules `rules`, by their canonical names and
 * in their order, each with its value of `params`, and no value that names no stored rule.
 */
export function policyIsReviewed(policy: StoredPolicy, rules: unknown, params: unknown): boolean {
  if (!Array.isArray(rules) || rules.length !== policy.rules.length || !policy.rules.every((_, i) => Object.hasOwn(rules, i) && typeof rules[i] === 'string') || policy.params.length !== policy.rules.length
    || !params || typeof params !== 'object' || Array.isArray(params)) return false;
  const values = params as Record<string, unknown>;
  return Object.keys(values).length === rules.length
    && policy.rules.every((rule, i) => rules[i] === STANDARD_PARAMS[rule] && Object.hasOwn(values, rules[i]) && sameValue(policy.params[i], values[rules[i]]));
}
/** JSON text of `value` with the keys of every object in their sorted order, or null for a value that JSON lacks. */
function canonicalJson(value: unknown): string | null {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') return Number.isFinite(value) ? JSON.stringify(value) : null;
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let i = 0; i < value.length; i++) {
      const item = Object.hasOwn(value, i) ? canonicalJson(value[i]) : null;
      if (item === null) return null;
      items.push(item);
    }
    return `[${items.join(',')}]`;
  }
  if (typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) return null;
  const entries: string[] = [];
  for (const name of Object.keys(value).sort()) {
    const item = canonicalJson((value as Record<string, unknown>)[name]);
    if (item === null) return null;
    entries.push(`${JSON.stringify(name)}:${item}`);
  }
  return `{${entries.join(',')}}`;
}
const I128_MAX = (1n << 127n) - 1n, I128_MIN = -(1n << 127n);
/**
 * The canonical JSON text of an installed param value in its stated form, as Core takes it, or null for another form:
 * `{Int: "10"}` with canonical decimal text in the `i128` range (no sign on zero, no leading zero, no `+`), `{Bool:
 * true}`, `{Str: "text"}`, `{Addr: "text"}` and `{List: [...]}` of such values. Two values are one value exactly when
 * their texts are equal.
 */
function installedValue(value: unknown): string | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) return null;
  const names = Object.keys(value);
  if (names.length !== 1) return null;
  const [name] = names, item = (value as Record<string, unknown>)[name];
  switch (name) {
    case 'Int': {
      if (typeof item !== 'string' || !/^(0|-?[1-9][0-9]{0,38})$/.test(item)) return null;
      const int = BigInt(item);
      return int >= I128_MIN && int <= I128_MAX ? canonicalJson({Int: item}) : null;
    }
    case 'Bool': return typeof item === 'boolean' ? canonicalJson({Bool: item}) : null;
    case 'Str': case 'Addr': return typeof item === 'string' && wellFormed(item) ? canonicalJson({[name]: item}) : null;
    case 'List': {
      if (!Array.isArray(item)) return null;
      const items: string[] = [];
      for (let i = 0; i < item.length; i++) {
        const entry = Object.hasOwn(item, i) ? installedValue(item[i]) : null;
        if (entry === null) return null;
        items.push(entry);
      }
      return `{"List":[${items.join(',')}]}`;
    }
    default: return null;
  }
}
/** Whether `text` is text that UTF-8 encodes, as Core takes a text: no UTF-16 surrogate without its pair. */
function wellFormed(text: string): boolean {
  return !/\p{Surrogate}/u.test(text);
}
/** The installed form of a value that the vault stores, as the crate reads it (`vault::param`), in canonical JSON. */
function storedAsInstalled(param: VaultParam): string {
  switch (param.type) {
    case 'amount': case 'count': case 'expiry': return canonicalJson({Int: param.value.toString()}) as string;
    case 'addresses': return canonicalJson({List: param.value.map(address => ({Addr: address}))}) as string;
    case 'operations': return canonicalJson(param.value === '*' ? {Str: '*'} : {List: param.value.map(name => ({Str: name}))}) as string;
  }
}
/** Whether `value` is a map of installed params whose every value is in a form that Core takes. */
function installedMap(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)
    && Object.keys(value).every(wellFormed)
    && Object.values(value).every(item => installedValue(item) !== null);
}
/**
 * Whether the installed params `installed` hold, for each rule that `policy` stores, the value that it stores, under
 * the rule's canonical name. The crate builds an update's stored values from the installation's own.
 */
function installedHoldsStored(installed: unknown, policy: StoredPolicy): boolean {
  if (!installedMap(installed)) return false;
  return policy.rules.every((rule, i) => {
    const name = STANDARD_PARAMS[rule], param = policy.params[i];
    return name !== undefined && param !== undefined && Object.hasOwn(installed, name)
      && installedValue(installed[name]) === storedAsInstalled(param);
  });
}
/**
 * Whether the installed params `after` change an off-chain param of `before` while the wallet stores `policy` before
 * and after: both are maps of the same names, as Core's update keeps the installation's names; each stored rule's
 * param keeps one value in both, the stored one for a number; and a param that no stored rule holds differs. A map
 * that differs only in a stored rule's param states a change that the update does not make.
 */
function installedParamsChange(before: unknown, after: unknown, policy: StoredPolicy): boolean {
  // Values are compared as Core decodes them: `{Int: "-0"}` is no value that Core takes, and no change of `{Int: "0"}`.
  if (!installedMap(before) || !installedMap(after)) return false;
  const was = before, now = after;
  const names = Object.keys(was).sort(), next = Object.keys(now).sort();
  if (names.length !== next.length || names.some((name, i) => name !== next[i])) return false;
  const stored = new Set<string>();
  for (const [i, rule] of policy.rules.entries()) {
    const name = STANDARD_PARAMS[rule], param = policy.params[i];
    if (name === undefined || param === undefined || !Object.hasOwn(was, name)) return false;
    stored.add(name);
    const value = installedValue(was[name]);
    if (value !== installedValue(now[name])) return false;
    if ((param.type === 'amount' || param.type === 'count' || param.type === 'expiry')
      && value !== storedAsInstalled(param)) return false;
  }
  return names.some(name => !stored.has(name) && installedValue(was[name]) !== installedValue(now[name]));
}
/** The most params that one update changes: Core refuses an update of more (`ParamsUpdate::MAX_CHANGES`). */
export const MAX_PARAM_CHANGES = 32;
/**
 * How many params of `before` the installed params `after` give another value, as Core decodes them (a value that Core
 * does not take is compared as stated). No change is counted where either is no map.
 */
export function changedParams(before: unknown, after: unknown): number {
  const map = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
  if (!map(before) || !map(after)) return 0;
  const form = (value: unknown) => installedValue(value) ?? JSON.stringify(value);
  return Object.keys(before).filter(name => Object.hasOwn(after, name) && form(before[name]) !== form(after[name])).length;
}
/** The storage types that Core declares for a canonical param of more than one type. Every other param keeps its type. */
const DECLARED_TYPES: Readonly<Record<string, readonly string[]>> = {operations: ['Str', 'List']};
/** The storage type of an installed param value in its stated form, `{Int: "10"}`, or null for another form. */
function storageType(value: unknown): string | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const names = Object.keys(value);
  return names.length === 1 && ['Int', 'Bool', 'Str', 'Addr', 'List'].includes(names[0]) ? names[0] : null;
}
/**
 * Whether the installation `after` gives a param of `before` another type than Core's update takes: each value keeps
 * its storage type, or both types are ones that Core declares for that canonical param (`operations`: a text or a
 * list). Core refuses the whole update otherwise, so the crate builds no step for it. Maps that are not both stated
 * change no type here; a value of no stated type is another type.
 */
function installedParamRetyped(before: unknown, after: unknown): boolean {
  const map = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
  if (!map(before) || !map(after)) return false;
  return Object.keys(after).some(name => {
    if (!Object.hasOwn(before, name)) return false;
    const was = storageType(before[name]), now = storageType(after[name]);
    if (was === null || now === null) return true;
    const declared = Object.hasOwn(DECLARED_TYPES, name) ? DECLARED_TYPES[name] : [];
    return was !== now && !(declared.includes(was) && declared.includes(now));
  });
}
/**
 * Whether the installations `before` and `after` a params update hold other param names: Core applies an update's
 * changes to the installed params, so a name is never dropped or added. Maps that are not both stated hold no names here.
 */
function installedNamesDiffer(before: unknown, after: unknown): boolean {
  const map = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
  if (!map(before) || !map(after)) return false;
  const names = Object.keys(before);
  return names.length !== Object.keys(after).length || names.some(name => !Object.hasOwn(after, name));
}
/** A new vault needs a different signing key for each role, as the crate requires. */
export function vaultRolesCanSign(owner: string, agent: string, server: string): boolean {
  return owner !== agent && owner !== server && agent !== server && [owner, agent, server].every(canSign);
}

/** What the host states of the request beside the installation: the review that the step is held to. */
export interface VaultExpected {
  sourceHash?: unknown;
  /** The reviewed kind, `simple` or `standard`. */
  kind?: unknown;
  /** The reviewed standard rules, by their canonical names and in the policy's order; none for a Simple wallet. */
  rules?: unknown;
  /** The reviewed value of each rule, by its name: base units and counts as decimal text, lists as arrays. */
  params?: unknown;
  /** The installed rules and values before a Standard params update, in the same form as `rules` and `params`. */
  currentRules?: unknown;
  currentParams?: unknown;
  /**
   * Every installed param of the installation after and before a Simple or Standard params update, on-chain and
   * off-chain, by name, in one form for both (`{Int: "10"}`). Core takes only an update that changes an installed param
   * and keeps its type: an update whose stored values stay the same is signed only when these state that an off-chain
   * param changes, and no update is signed when they give a param another type than Core takes.
   */
  installedParams?: unknown;
  currentInstalledParams?: unknown;
  /** The reviewed amount in base units: a creation's first deposit (0 for none), a deposit, a withdrawal. */
  amount?: unknown;
  recipient?: unknown;
  mint?: unknown;
  /** The state of the tokenized vault whose shares a share recovery moves. */
  vault?: unknown;
}
/**
 * Whether the step is the one that the request asked for: its action, and what the host states of the request in
 * `expected`. Nothing here is optional for a step that writes a policy or moves the owner's tokens in:
 *
 * - a creation writes the agent and the server of the installation, the source hash `expected.sourceHash`, the kind
 *   `expected.kind`, exactly the rules `expected.rules` with the values `expected.params`, and deposits
 *   `expected.amount`;
 * - an update writes the same roles, source hash, rules and values (the kind is the vault's own, which
 *   `vaultStepRefusal` reads);
 * - a deposit moves `expected.amount`.
 *
 * A withdrawal moves `expected.amount` to `expected.recipient` when the host states them. The wallet is the
 * installation's already: `vaultStepOf` read the step for it.
 */
export function vaultStepHolds(facts: VaultStepFacts, action: string, installation: {wallet: string; agent: string; server: string} | null,
  expected?: VaultExpected | null): boolean {
  if (!installation || installation.wallet !== facts.wallet || facts.step.kind !== (action === 'return' ? 'withdraw' : action)) return false;
  // The token that the host states for the wallet is the token of the step: a step in another token holds nothing.
  if (expected?.mint !== undefined && expected.mint !== null && expected.mint !== facts.mint) return false;
  const step = facts.step;
  const stated = (value: unknown) => value !== undefined && value !== null;
  if (step.kind === 'create_wallet' || step.kind === 'update_params') {
    if (step.kind === 'create_wallet') {
      if (!vaultRolesCanSign(facts.owner, step.agent, step.server)) return false;
    } else if (step.agent === facts.owner || step.server === facts.owner || step.agent === step.server) {
      return false;
    }
    // The source hash names the reviewed source, not what the vault stores of it. The stored rules and values are
    // therefore held to the reviewed ones too, and a creation to the reviewed kind and first deposit.
    if (step.kind === 'create_wallet' && (expected?.kind !== step.walletKind || statedUnits(expected?.amount) !== step.deposit)) return false;
    return step.agent === installation.agent && step.server === installation.server
      && typeof expected?.sourceHash === 'string' && expected.sourceHash === step.policy.sourceHash
      && policyIsReviewed(step.policy, expected.rules, expected.params);
  }
  if (step.kind === 'fund') return statedUnits(expected?.amount) === step.amount;
  // A share recovery holds for the tokenized vault that the request names: its share mint is the step's.
  if (step.kind === 'recover_shares') return typeof expected?.vault === 'string' && shareMint(expected.vault) === step.shareMint;
  if (step.kind === 'withdraw') return (action === 'return' ? step.to === facts.ownerTokenAccount
    : !stated(expected?.recipient) || expected?.recipient === step.to)
    && (stated(expected?.amount) ? statedUnits(expected?.amount) === step.amount : step.all === true);
  return true;
}

/** Initialization requires an unused vault address. An empty System account may already hold lamports. */
export async function vaultInitializationRefusal(network: string, wallet: string, send?: Send): Promise<string | null> {
  const state = await account(network, wallet, send);
  return state && (state.owner !== SYSTEM_PROGRAM || state.data.length !== 0)
    ? 'This wallet address already holds an account.' : null;
}

/**
 * Why a vault step must not be signed, or null: read from the vault's state in the finalized bank right
 * before the wallet signs. The state must be an ABI 3 state that the vault program holds, of the step's owner and
 * token; a deposit names only the vault's token account, which anyone can open while no vault exists, and a deposit
 * into another owner's vault or of another token could not be returned. The vault's agent and server must be the
 * installation's, which the owner reads. A Simple vault takes no
 * rules, and the vault is of the reviewed `kind` when the host states one. An update on a Standard vault requires
 * the current rules and values of the installation, preserves the rule list in its stored order and changes a stored
 * value or, as the whole installation before and after states, an off-chain param. An update on a Simple vault changes
 * an off-chain param, as the whole installation before and after states. A deposit into or a resume of a
 * rules wallet requires a rules program on the network that serves the wallet's vault program. A creation requires an
 * unused vault address. An unreadable node throws.
 * A caller that compares more of the state, such as the policy that it holds, passes the state that it read as `read`:
 * every check of the step is then made on that one read, never on two states of the wallet.
 */
export async function vaultStepRefusal(network: string, facts: VaultStepFacts, installation: {agent: string; server: string}, send?: Send, kind?: unknown,
  review?: (VaultExpected & CustomExpected) | null, read?: Account | null): Promise<string | null> {
  if (facts.step.kind === 'create_wallet') return vaultInitializationRefusal(network, facts.wallet, send);
  // The code that the host reviewed for a Custom wallet's own check program: a close that cleans up its check state is
  // signed only for that code.
  const codeHash = review?.codeHash;
  const state = read === undefined ? await account(network, facts.wallet, send) : read;
  // The state's fixed head: ABI, bump, kind, paused, version, then the owner, the agent, the server and the mint.
  if (!state || state.owner !== facts.program || state.data.length < 136 || state.data[0] !== 3) return 'This wallet does not exist on the network.';
  const at = (offset: number) => base58(state.data.subarray(offset, offset + 32));
  // A Custom vault shares the steps that write no policy, including closing its check accounts.
  // Its creation and values writes are read by `custom.ts`.
  if (kindOf(state.data[2]) === null || (state.data[2] === KIND_BYTES.custom && facts.step.kind === 'update_params')) return 'This wallet is of a kind that this step does not fit.';
  // The kind that the host reviewed is the kind of the vault: an update names none, the state does.
  if (kind !== undefined && kind !== null && KIND_BYTES[kind as VaultKind] !== state.data[2]) return 'This wallet is of another kind than the one that was reviewed.';
  if (at(8) !== facts.owner) return 'This wallet belongs to another owner.';
  if (at(104) !== facts.mint) return 'This wallet holds another token than this step names.';
  if (at(40) !== installation.agent || at(72) !== installation.server) return 'The agent or the server of this wallet on the network differs from the ones shown.';
  if (facts.step.kind === 'update_params' && state.data[2] === KIND_BYTES.simple && facts.step.policy.rules.length !== 0) return 'A Simple wallet stores no rules.';
  // An update keeps the wallet's source: the vault holds the reviewed one. An update that was reviewed for another
  // policy would replace that policy's source hash and rules at the expected version.
  if (facts.step.kind === 'update_params' && (state.data.length < 240 || hex(state.data.subarray(176, 208)) !== facts.step.policy.sourceHash)) {
    return 'This wallet runs another policy than the one that was reviewed.';
  }
  // A step that names a version is for the vault as it is now: the vault takes it at its next version only, and a
  // step for a later version could run after other steps changed the wallet's agent, server or rules.
  const step = facts.step;
  if (step.kind === 'pause' || step.kind === 'resume' || step.kind === 'close' || step.kind === 'update_params') {
    const stored = new DataView(state.data.buffer, state.data.byteOffset, state.data.byteLength).getUint32(4, true);
    // A close that pauses the wallet first moves two versions: the pause's and its own.
    const moves = step.kind === 'close' && step.check?.pause ? 2 : 1;
    if (step.version !== stored + moves) return 'This step was prepared for another state of the wallet than the network holds now.';
  }
  const paused = state.data[3] === 1;
  // The vault moves tokens only to an open token account of its token whose owner is the vault's owner: a withdrawal
  // to any other account fails, after the owner paid its fee. A return that opens the owner's associated token
  // account makes that account in the same transaction when it is not there; when it is, it must be the owner's, as
  // for any withdrawal: the opening refuses an account that another key controls. An account of the System Program
  // with no data at that address, one that someone sent lamports to, is not open yet: the opening allocates and
  // assigns it, and adds what its deposit lacks.
  if (step.kind === 'withdraw') {
    const held = await account(network, step.to, send);
    const destination = held && step.opens && step.to === facts.ownerTokenAccount && held.owner === SYSTEM_PROGRAM
      && held.data.length === 0 ? null : held;
    if (destination && (destination.owner !== TOKEN_PROGRAM || !ownerTokenAccount(destination.data, facts.mint, facts.owner))) {
      return step.to === facts.ownerTokenAccount ? 'Your associated token account is not open for you in this token: another key controls it, or it is frozen.'
        : 'The withdrawal goes to a token account that is not yours, or not of this token: the wallet refuses it.';
    }
    if (!destination && !step.opens) {
      return step.to === facts.ownerTokenAccount ? 'The withdrawal needs your associated token account to be open.'
        : 'The withdrawal goes to a token account that is not yours, or not of this token: the wallet refuses it.';
    }
  }
  if (step.kind === 'update_params') {
    const liveKind = kindOf(state.data[2]);
    const reader = new Reader(state.data);
    let live: StoredPolicy;
    try {
      // The stored source hash and check program precede the nonce and 64 bytes of figures.
      reader.take(176);
      const sourceHash = hex(reader.take(32)), checkProgram = base58(reader.take(32));
      reader.take(8 + 64);
      live = {sourceHash, checkProgram, ...readRulesAndParams(reader)};
      if (!reader.done || !policyFits(liveKind, live)) return "The wallet's current policy is unreadable.";
    } catch {
      return "The wallet's current policy is unreadable.";
    }
    // Core keeps the type of every installed param: a review whose installation after the update gives one another type
    // states an update that Core refuses, whatever the vault stores.
    if (installedParamRetyped(review?.currentInstalledParams, review?.installedParams)) {
      return 'This update gives an installed param another type than the installed value.';
    }
    // Core's update changes installed params only: the installation after it holds the same names as before, with no
    // param dropped and none added, whatever the vault stores.
    if (installedNamesDiffer(review?.currentInstalledParams, review?.installedParams)) {
      return 'This update drops or adds an installed param: Core keeps the names of the installed params.';
    }
    // Core changes at most 32 params in one update: an installation after it that differs in more is no update it takes.
    if (changedParams(review?.currentInstalledParams, review?.installedParams) > MAX_PARAM_CHANGES) {
      return `This update changes more than ${MAX_PARAM_CHANGES} installed params: Core takes at most ${MAX_PARAM_CHANGES} changes in one update.`;
    }
    // A stated installation holds each value in the form that Core takes, and the values that the vault stores before
    // and after the update: the crate builds the update's stored values from the installation's new ones.
    for (const [installed, policy, when] of [[review?.currentInstalledParams, live, 'before'], [review?.installedParams, step.policy, 'after']] as const) {
      if (installed === undefined || installed === null || Array.isArray(installed) || typeof installed !== 'object') continue;
      if (!installedMap(installed)) return 'This update states an installed param in a form that Core does not take.';
      if (liveKind === 'standard' && !installedHoldsStored(installed, policy)) {
        return `The installation ${when} this update differs from the values that the wallet stores ${when} it.`;
      }
    }
    if (liveKind === 'standard') {
      if (review?.currentRules == null || review.currentParams == null) {
        return "This update requires the installation's current rules and values.";
      }
      if (!policyIsReviewed(live, review.currentRules, review.currentParams)) {
        return "The wallet's rules or values on the network differ from the installation. Read the wallet again before updating.";
      }
      const nextRules = step.policy.rules;
      if (nextRules.length !== live.rules.length || live.rules.some((rule, i) => rule !== nextRules[i])) {
        return "A params update must keep the wallet's current rules in the same order.";
      }
      // An installed off-chain parameter can change while the reviewed on-chain values stay the same. Core takes no
      // update that changes no installed param, so such an update needs the whole installation before and after, and
      // the change it states is of a param that the vault does not store.
      if (step.policy.params.every((param, i) => sameValue(param, live.params[i].value))
        && !installedParamsChange(review.currentInstalledParams, review.installedParams, live)) {
        return 'This update changes no installed param.';
      }
    }
    // Core takes no update that changes no installed param on a Simple wallet either. Such a vault stores no values,
    // so only the whole installation before and after can state the change.
    if (liveKind === 'simple' && !installedParamsChange(review?.currentInstalledParams, review?.installedParams, live)) {
      return 'This update changes no installed param.';
    }
  }
  // A wallet that pins the shared rules program closes its check state in the same transaction: the shared program
  // reads the vault's owner, so after the vault's close the deposits of the check state and its staging stay behind.
  if (step.kind === 'close' && !step.check && state.data.length >= 240 && state.data[2] === KIND_BYTES.custom && isRulesProgram(at(208))) {
    return 'This close leaves the deposit of the rules state of the wallet behind: it must close that state too.';
  }
  if ((step.kind === 'update_params' || step.kind === 'pause' || step.kind === 'withdraw')
    && (state.data.length < 176 || !dataGuardHolds(step.creation, facts.wallet, 168, state.data.subarray(168, 176)))) {
    const named = step.kind === 'update_params' ? 'update' : step.kind === 'pause' ? 'pause' : 'withdrawal';
    return `This ${named} was prepared for another creation of the wallet.`;
  }
  if (step.kind === 'close') {
    if (state.data.length < 176 || !dataGuardHolds(step.creation, facts.wallet, 168, state.data.subarray(168, 176))) {
      return 'This close was prepared for another creation of the wallet.';
    }
    if (state.data[2] === KIND_BYTES.custom && state.data.length >= 240) {
      const refusal = await checkCloseRefusal(network, facts, step, state.data, codeHash, send);
      if (refusal) return refusal;
    } else if (step.check || state.data[2] === KIND_BYTES.custom) {
      return 'This close names another check program or another creation of the wallet than the network holds.';
    }
  }
  const codes = RULES_CODES[canonicalNetwork(network) ?? ''] ?? [];
  // A close names a rules program only for a wallet of the shared rules program; another Custom wallet's cleanup is
  // checked against its own program (`checkCloseRefusal`).
  let rules = step.kind === 'close' && step.check && isRulesProgram(step.check.program) ? step.check.program : undefined;
  // A deposit or a resume makes a rules wallet able to pay again: its pinned rules program must serve its vault program.
  if ((step.kind === 'fund' || step.kind === 'resume') && state.data[2] === KIND_BYTES.custom) {
    if (state.data.length < 240) return "The wallet's check program is unreadable.";
    const pinned = at(208);
    if (isRulesProgram(pinned)) rules = pinned;
  }
  const deployed = rules ? await immutableProgram(network, rules, send) : null;
  if (rules && (deployed === null || typeof deployed === 'string'
    || !codes.some(code => code.program === rules && code.codeHash === deployed.hash && code.vaults.includes(facts.program)))) {
    return 'The immutable rules program on the network does not support this vault program.';
  }
  if (step.kind === 'close') {
    if (closeRecovers(facts.program, facts.mint).length === 0) return null;
    const helper = codes[0];
    const available = !!helper && (rules === helper.program
      ? deployed !== null && typeof deployed !== 'string' && deployed.hash === helper.codeHash
      : await programRefusal(network, helper.program, helper.codeHash, send) === null);
    if (step.conditionalRecovery && !available) {
      return 'The immutable share recovery program is unavailable on this network.';
    }
    if (!step.conditionalRecovery && available) {
      return 'This close must use conditional share recovery: the immutable share recovery program is available.';
    }
  }
  if (step.kind === 'recover_shares') {
    const shares = await account(network, associatedTokenAccount(facts.wallet, step.shareMint), send);
    if (!shares || shares.owner !== TOKEN_PROGRAM || shares.data.length !== TOKEN_ACCOUNT_LEN
      || base58(shares.data.subarray(0, 32)) !== step.shareMint || base58(shares.data.subarray(32, 64)) !== facts.wallet) {
      return 'The wallet has no valid share account for this recovery.';
    }
    const positive = readU64(shares.data, 64) > 0n;
    if (step.opens && !positive) return 'The wallet holds no shares: this recovery would open an empty account at your cost.';
    if (!step.opens && positive) return 'The wallet holds shares: prepare the recovery again with the owner share account opening.';
  }
  if (step.kind === 'pause' && paused) return 'This wallet is paused already.';
  if (step.kind === 'resume' && !paused) return 'This wallet is not paused.';
  if (step.kind !== 'resume' && step.kind !== 'fund') return null;
  const custom = state.data[2] === KIND_BYTES.custom;
  if (state.data[2] === KIND_BYTES.standard) {
    // In ABI 3 the source and check program precede the nonce and figures. The rules and values follow them.
    try {
      const reader = new Reader(state.data);
      reader.take(176);
      const sourceHash = hex(reader.take(32)), checkProgram = base58(reader.take(32));
      reader.take(8 + 64);
      const policy = {sourceHash, checkProgram, ...readRulesAndParams(reader)};
      if (!reader.done || !policyFits('standard', policy) || sourceHash !== review?.sourceHash
        || !policyIsReviewed(policy, review.rules, review.params)) return 'The installed Standard policy differs from the one reviewed.';
    } catch {
      return 'The installed Standard policy is unreadable.';
    }
  }
  const operation = step.kind === 'fund' ? 'deposit' : 'resume';
  if (step.guards.length !== (custom ? 3 : 2)
    || !dataGuardHolds(step.guards[0], facts.wallet, 0, state.data.subarray(0, 240))
    || !dataGuardHolds(step.guards[1], facts.wallet, 312, state.data.subarray(312))) {
    return `This ${operation} was prepared for different wallet settings. Prepare it again.`;
  }
  if (custom) {
    const {customInstalledPolicyRefusal} = await import('./custom.js');
    return customInstalledPolicyRefusal(network, facts, state.data, review, send,
      (at, prefix) => dataGuardHolds(step.guards[2], at, 0, prefix));
  }
  return null;
}

async function checkCloseRefusal(network: string, facts: VaultStepFacts, step: Extract<VaultStep, {kind: 'close'}>, data: Uint8Array,
  codeHash: unknown, send?: Send): Promise<string | null> {
  const state = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const program = base58(data.subarray(208, 240)), created = state.getBigUint64(168, true), paused = data[3] === 1;
  if (step.check && (step.check.program !== program || step.check.created !== created)) {
    return 'This close names another check program or another creation of the wallet than the network holds.';
  }
  if (step.check && !step.check.pause && !paused) return 'This close does not pause the wallet first: the check state of a wallet that is not paused does not close.';
  if (step.check?.pause && paused) return 'This wallet is paused already.';
  if (rulesServe(program, facts.program)) {
    return step.check ? null : 'This close leaves the deposit of the rules state of the wallet behind: it must close that state too.';
  }
  // A deployment of the shared rules program that does not serve this vault program: the checks of the known rules
  // codes refuse it.
  if (isRulesProgram(program)) return null;
  if (checkProgramOf(facts.owner, data.subarray(136, 168)) !== program) return 'The wallet pins another check program than the one derived for it.';
  const executable = await checkProgramDigest(network, program, send);
  if (executable === 'absent') return step.check ? 'The check program of this wallet is not on the network.' : null;
  if (executable === 'unreadable') return 'The check program of this wallet is unreadable.';
  if (executable === 'mutable') return 'The code of the check program can still change: it has an upgrade authority.';
  if (step.check && (typeof codeHash !== 'string' || !/^[0-9a-f]{64}$/.test(codeHash))) {
    return 'The close needs the reviewed check program hash.';
  }
  if (codeHash != null && codeHash !== executable.digest) return 'The check program on the network is not the code that was reviewed.';
  // Probe the cleanup alone so an unrelated share or token-account instruction cannot determine support.
  const version = state.getUint32(4, true) + (paused ? 1 : 2);
  const instructions = closeCheckInstructions(facts, {program, created, ...(!paused ? {pause: true} : {})}, version);
  const probe = messageBytes(compile(instructions, facts.owner, SYSTEM_PROGRAM));
  const reply = await call(network, 'simulateTransaction', [base64(wire([new Uint8Array(64)], probe)),
    {encoding: 'base64', commitment: 'finalized', sigVerify: false, replaceRecentBlockhash: true}], send) as {value?: {err?: unknown}} | null;
  const error = reply?.value?.err;
  if (error === null) return step.check ? null : 'This close leaves the deposit of the check state of the wallet behind: it must close that state too.';
  const failure = error as {InstructionError?: unknown} | null;
  const detail = failure?.InstructionError;
  if (Array.isArray(detail) && detail.length === 2 && detail[0] === instructions.length - 1 && detail[1] === 'NotEnoughAccountKeys') {
    return step.check ? 'The check program of this wallet does not support cleanup.' : null;
  }
  throw new Error('Custom check cleanup could not be verified.');
}

/** Decimal text of base units of a 6-decimal token, with its sign. */
function tokens(value: bigint): string {
  const scale = 10n ** BigInt(VAULT_DECIMALS), size = value < 0n ? -value : value;
  const fraction = (size % scale).toString().padStart(VAULT_DECIMALS, '0').replace(/0+$/, '');
  return `${value < 0n ? '-' : ''}${size / scale}${fraction ? `.${fraction}` : ''}`;
}
/** The rules that a policy stores, one line each: the standard param and its value as the vault will read it. */
export function policyLines(policy: StoredPolicy, symbol: string): string[] {
  if (policy.rules.length !== policy.params.length) return ['The rules and their values do not match: the vault refuses this policy.'];
  return policy.rules.map((rule, i) => {
    const name = STANDARD_PARAMS[rule] ?? `rule ${rule}`, param = policy.params[i];
    switch (param.type) {
      case 'amount': return `${name}: ${tokens(param.value)} ${symbol}`;
      case 'count': return `${name}: ${param.value}`;
      case 'expiry': {
        // A time that a date cannot hold is shown as its seconds alone.
        const at = new Date(Number(param.value) * 1000);
        return `${name}: ${param.value}${Number.isNaN(at.getTime()) ? ' seconds of Unix time' : ` (${at.toISOString()})`}`;
      }
      case 'addresses': return `${name}: ${param.value.length ? param.value.join(', ') : 'none'}`;
      case 'operations': return `${name}: ${param.value === '*' ? 'any operation' : param.value.join(', ') || 'none'}`;
    }
  });
}
const KIND_LABELS: Readonly<Record<VaultKind, string>> = {simple: 'Simple', standard: 'Standard', custom: 'Custom'};
/**
 * What an owner step does, in the owner's words, for a step that `vaultStepOf` read. A creation and an update list
 * every rule that the vault will enforce on chain; a rule that the list lacks is not enforced by the vault.
 */
export function describeVaultStep(facts: VaultStepFacts, network: string): string[] {
  const symbol = assets(network).find(asset => asset.id === facts.mint)?.symbol ?? `base units of the token ${facts.mint}`;
  const step = facts.step;
  const stored = (policy: StoredPolicy) => policy.rules.length
    ? ['The wallet enforces these rules on every payment:', ...policyLines(policy, symbol)]
    : ['The wallet stores no rules: the server checks every payment against your policy, and the wallet checks only its signatures, its pause and its balance.'];
  switch (step.kind) {
    case 'create_wallet': return [
      `Create the ${KIND_LABELS[step.walletKind]} wallet ${facts.wallet} for your agent ${step.agent}. It pays only when the agent and the server ${step.server} sign together.`,
      `The wallet holds ${symbol} (mint ${facts.mint}) and no other token; this cannot be changed later.`,
      ...stored(step.policy),
      ...(step.deposit > 0n ? [`Move ${tokens(step.deposit)} ${symbol} from your token account ${facts.ownerTokenAccount} into the wallet.`] : []),
    ];
    case 'fund': return [`Move ${tokens(step.amount)} ${symbol} from your token account ${facts.ownerTokenAccount} into the wallet ${facts.wallet}.`,
      'The deposit lands only while the wallet holds the values that you reviewed: it fails if its settings changed, or if it was closed and created again.'];
    case 'pause': return [`Pause the wallet ${facts.wallet}: the agent and the server can pay nothing until you resume it.`,
      'A payment that was prepared before this step is refused by the wallet.'];
    case 'resume': return [`Resume the wallet ${facts.wallet}: the agent and the server can pay again.`,
      'A payment that was prepared before this step is refused by the wallet.'];
    // The vault moves tokens only to a token account that its owner owns; this page cannot read whose account it is.
    case 'withdraw': return [`Move ${tokens(step.amount)} ${symbol} from the wallet ${facts.wallet} to the token account ${step.to}. The wallet refuses an account that you do not own.`,
      ...(step.all ? ['The return fails if the wallet balance has changed.'] : []),
      ...(step.opens ? [`Open ${step.to} if needed. You pay its account deposit.`] : [])];
    case 'close': return [
      ...closeRecovers(facts.program, facts.mint).map(state => {
        const accounts = step.conditionalRecovery
          ? "If shares move and your share account is missing, you pay its deposit."
          : "This step opens both share accounts if needed, and you pay their deposits.";
        return `First every share that the wallet holds of the vault ${state} moves to your share account ${associatedTokenAccount(facts.owner, shareMint(state))}. ${accounts} The wallet's emptied share account returns its deposit to you.`;
      }),
      `Close the wallet ${facts.wallet}: its whole balance moves to your token account ${facts.ownerTokenAccount}, and the deposits of its accounts${step.check ? ', its check state among them,' : ''} return to you.`,
      ...(step.check?.pause ? ['The step pauses the wallet before it closes the check state, which closes only while the wallet is paused.'] : []),
      'If your token account is not open, this step opens it first and you pay its deposit.'];
    case 'recover_shares': return [
      `Move every share of the token ${step.shareMint} that the wallet ${facts.wallet} holds to your share account ${associatedTokenAccount(facts.owner, step.shareMint)}, and close the wallet's share account: its deposit returns to you.`,
      ...(step.opens ? ['If your share account is not open, this step opens it first and you pay its deposit.'] : [])];
    case 'update_params': return [
      `Replace the rules of the wallet ${facts.wallet}. After this step its agent is ${step.agent} and its server is ${step.server}; what it recorded of earlier payments stays.`,
      'A payment that was prepared before this step is refused by the wallet.',
      'The step fails if the wallet was created again at its address after it was prepared.',
      ...stored(step.policy),
    ];
  }
}
