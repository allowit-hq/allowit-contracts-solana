/**
 * The check of an owner step against what the owner asked for, before the wallet opens.
 *
 * The page gives the step that the service prepared and the owner's intent (Core's `OwnerIntent`, from the owner's own
 * input: the signed-in account, the reviewed policy, its installation, its agent, the action and the amount). This
 * module reads the step from its bytes for the wallet of that intent and compares it with the intent. A step that
 * differs is refused with the code `owner_step_differs` and a text that says what the step does and what the owner
 * asked for. What the bytes do not hold is read from the finalized bank, never from the service: a wallet whose state
 * there does not fit the step is refused with `wallet_mismatch`, and a node that cannot be read with
 * `network_unavailable`.
 *
 * The wallet of an intent follows from the owner's own values. A Native wallet is the token account of the owner's
 * account, the policy's token and the agent's key. A vault wallet is the state address of the owner's account and the
 * policy's installation under a vault program of the network. A step on any other wallet is refused, also when the
 * page names that wallet.
 *
 * What a Standard wallet enforces and the rules plan of a Custom wallet come from the reviewed source through the
 * rail's own translator (`policy-translator.ts`).
 */
import type {OwnerIntent, OwnerIntentAction, OwnerStep, ReviewedPolicy, WalletKindId} from '@allowit/core';
import {approvalFinalizedAt, earlierApproval} from './approvals.js';
import {base58, hex, readU32, readU64, sha256, unbase64, utf8} from './bytes.js';
import {checkCodeRefusal, customParamsOnChain, customStepHolds, customStepOf, customStepRefusal, customValuesRefusal, describeCustomStep, isRulesProgram, rulesCodeOf, rulesServe, type CustomExpected, type CustomStepFacts} from './custom.js';
import {MAX_TRANSACTION_BYTES, address, canSign, readMessage, type Message} from './message.js';
import {APPROVE_POLICY, MAX_FEE_LAMPORTS, MIN_FEE_LAMPORTS, SET_UP_WALLET, SYSTEM_PROGRAM, TOKEN_ACCOUNT_LEN, TOKEN_PROGRAM, approvalHolds, approvalMessage, canonical, delegateIsSetUp, messageHash, ownerStepsOf,
  OWNER_BALANCE_LOW, ownerTokensOf, pausedDelegateOf, plainDecimal, policyApproval, nativePolicyInstance, sameFound, setupFound, setupOf, solRefusal, stepsAre, units, walletAddressOf, walletOnChain, type OwnerStepsFacts, type PolicyApproval, type SetupFacts} from './native-wallet.js';
import {SOL_MINT, assets, canonicalNetwork, type AssetInfo} from './networks.js';
import {translate, type Translated} from './policy-translator.js';
import {account, accountContext, newestLamports, type Account, type Send} from './rpc.js';
import {RULE_TYPES, RULES_PROGRAMS, STANDARD_PARAMS, VAULT_DECIMALS, associatedTokenAccount, describeVaultStep, policyIsReviewed, storedPolicyOf, vaultProgram, vaultPrograms,
  vaultInitializationRefusal, vaultState, vaultStepHolds, vaultStepOf, vaultStepRefusal, type VaultExpected, type VaultParam, type VaultStepFacts} from './vault.js';

/** The refusal of a step that is not the owner's request, or that the page cannot compare with it. */
export type RefusalCode = 'owner_step_differs' | 'wallet_mismatch' | 'network_unavailable' | 'owner_balance_low';
export class OwnerStepRefused extends Error {
  constructor(message: string, readonly code: RefusalCode = 'owner_step_differs') {
    super(message);
    this.name = 'OwnerStepRefused';
  }
}

const ACTIONS: readonly OwnerIntentAction[] = ['create_wallet', 'extend', 'fund', 'update_params', 'pause', 'resume', 'return', 'close'];
const KINDS: readonly WalletKindId[] = ['native', 'simple', 'standard', 'custom'];
const HASH = /^[0-9a-f]{64}$/;
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);
const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 1_048_576;
const optionalText = (v: unknown): v is string | undefined => v === undefined || text(v);

/**
 * The owner's intent of host data, copied once: the element compares and signs for this copy, whatever the host does
 * to its object later. Null for data that is no intent.
 */
export function ownerIntentOf(value: unknown): OwnerIntent | null {
  if (!object(value) || !object(value.reviewed)) return null;
  const {action, owner, walletKind, wallet, installation, agent, amount, codeHash} = value, {source, params, asset, rules, tier} = value.reviewed;
  if (!ACTIONS.includes(action as OwnerIntentAction) || !KINDS.includes(walletKind as WalletKindId) || !text(owner) || typeof source !== 'string'
    || !object(params) || !optionalText(wallet) || !optionalText(installation) || !optionalText(agent) || !optionalText(amount) || !optionalText(codeHash)) return null;
  if (asset !== undefined && asset !== null && !(object(asset) && text(asset.symbol) && (asset.issuer === null || text(asset.issuer)))) return null;
  // The reviewed policy is copied whole: its rules and its tier bind an approval too (`approvalHolds`).
  let values: OwnerIntent['reviewed']['params'], stated: {rules?: unknown; tier?: unknown};
  try {
    values = JSON.parse(JSON.stringify(params)) as OwnerIntent['reviewed']['params'];
    stated = JSON.parse(JSON.stringify({rules, tier})) as {rules?: unknown; tier?: unknown};
  } catch {
    return null;
  }
  // A value that JSON cannot carry is not the value that the host reviewed.
  if ((rules !== undefined && stated.rules === undefined) || (tier !== undefined && stated.tier === undefined)) return null;
  return {
    action: action as OwnerIntentAction, owner, walletKind: walletKind as WalletKindId,
    reviewed: {source, params: values, ...(object(asset) ? {asset: {symbol: asset.symbol as string, issuer: asset.issuer as string | null}} : {}),
      ...(rules === undefined ? {} : {rules: stated.rules}), ...(tier === undefined ? {} : {tier: stated.tier})},
    ...(wallet === undefined ? {} : {wallet}), ...(installation === undefined ? {} : {installation}), ...(agent === undefined ? {} : {agent}),
    ...(amount === undefined ? {} : {amount}), ...(codeHash === undefined ? {} : {codeHash}),
  };
}

/**
 * The settings that a vault wallet holds before a change of its values, as the service stores them for the wallet and
 * the page shows them for the review (`data.installed` of `owner-sign`): the wallet, the revision of the wallet that
 * they are of (the vault's version on the network when they were stored), and every installed param by its name, on
 * chain and off chain, in Core's form (`{Int: "10"}`). A vault stores none of a Simple wallet's params and only the
 * canonical checks of a Standard one, so the values before a change of a param that the vault does not store are read
 * here; the values that the vault stores are read from the network and must be these.
 */
export interface StoredSettings {wallet: string; revision: number; params: Record<string, unknown>}

/** A copy of stored settings, taken once, or null for a value that is no such settings. */
export function storedSettingsOf(value: unknown): StoredSettings | null {
  if (!object(value)) return null;
  const {wallet, revision, params} = value;
  if (typeof wallet !== 'string' || !address(wallet) || typeof revision !== 'number' || !Number.isSafeInteger(revision) || revision < 0 || revision > 0xffff_ffff
    || !object(params)) return null;
  try {
    const copy = JSON.parse(JSON.stringify(params)) as unknown;
    return object(copy) ? {wallet, revision, params: copy} : null;
  } catch {
    return null;
  }
}

/**
 * The stored settings that a host states for a step: none (`undefined`), a record, or a read that resolves with one,
 * which runs when the step needs them, right before the wallet opens. A read that fails, or answers no settings, is
 * refused with `network_unavailable`: nothing is signed against values that were not read.
 */
async function settingsRead(value: unknown): Promise<StoredSettings | undefined> {
  if (value === undefined || value === null) return undefined;
  const failed = (why: string) => new OwnerStepRefused(`The stored settings of this wallet could not be read${why}, so the values before this change are unknown and the step cannot be compared with your request. Nothing was signed. Try again.`, 'network_unavailable');
  let read: unknown = value;
  if (typeof value === 'function') {
    try {
      read = await (value as () => unknown)();
    } catch (error) {
      throw failed(`: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  const settings = storedSettingsOf(read);
  if (!settings) throw failed('');
  return settings;
}

/** The message of a transaction step: one that only its fee payer signs, whose hash is the hash of the step. */
export interface StepMessage {bytes: Uint8Array; owner: string; parsed: Message}
export function stepMessage(step: OwnerStep): StepMessage | null {
  const bytes = unbase64(step.payload, 2_048);
  // A one-signer transaction has a one-byte signature count and the owner's 64-byte signature.
  if (!bytes || bytes.length + 1 + 64 > MAX_TRANSACTION_BYTES) return null;
  const parsed = readMessage(bytes);
  return parsed && parsed.signers === 1 && messageHash(bytes) === step.hash ? {bytes, owner: parsed.keys[0], parsed} : null;
}

/**
 * The token of the reviewed policy as the rail lists it, `'native'` for SOL, or `'unlisted'`. A policy that names no
 * asset pays in the asset of the network itself (Core's `ReviewedPolicy.asset`): SOL. A wallet of this rail holds a
 * listed token, so no step of a policy in SOL is the owner's request.
 */
function tokenOf(network: string, intent: OwnerIntent): AssetInfo | 'native' | 'unlisted' {
  const asset = intent.reviewed.asset;
  if (asset === undefined || asset === null || (asset.symbol === 'SOL' && (asset.issuer === null || asset.issuer === SOL_MINT))) return 'native';
  return assets(network).find(item => item.symbol !== 'SOL' && item.id === asset.issuer && item.symbol === asset.symbol) ?? 'unlisted';
}
/** A token that a wallet of the rail holds, or null for a policy in SOL or in a token that the network does not list. */
const heldToken = (token: AssetInfo | 'native' | 'unlisted'): AssetInfo | null => typeof token === 'object' ? token : null;

const KIND_NAMES: Readonly<Record<WalletKindId, string>> = {native: 'Native', simple: 'Simple', standard: 'Standard', custom: 'Custom'};
/** What the owner asked for, in the owner's words: the second sentence of a refusal. */
export function asked(intent: OwnerIntent, network: string): string {
  const token = tokenOf(network, intent);
  const unit = token === 'native' ? ' SOL' : token !== 'unlisted' ? ` ${token.symbol}` : '';
  const amount = intent.amount === undefined ? '' : ` with ${intent.amount}${unit}`;
  switch (intent.action) {
    case 'create_wallet': return `You asked to create the ${KIND_NAMES[intent.walletKind]} wallet of this policy${intent.agent ? ` for the agent ${intent.agent}` : ''} and to fund it${amount}.`;
    case 'fund': return intent.walletKind === 'native'
      ? `You asked to move ${intent.amount ?? 'an amount'}${unit} from your account into the wallet of this policy and to let its agent and its server spend that much more from it.`
      : `You asked to fund the wallet of this policy${amount}.`;
    case 'update_params': return 'You asked to change the values of this policy to the values that you reviewed.';
    case 'pause': return 'You asked to pause the wallet of this policy.';
    case 'resume': return 'You asked to resume the wallet of this policy.';
    case 'return': return 'You asked to return the funds of the wallet of this policy to your account.';
    case 'close': return 'You asked to close the wallet of this policy.';
    case 'extend': return 'You asked to extend the lifetime of the wallet of this policy.';
  }
}

/**
 * What each owner step of a Native wallet does, in the owner's words, for steps that `ownerStepsOf` read: every step
 * acts on the wallet of the roles that the memo names, and an approval names only that wallet's delegate.
 */
export function describe(facts: OwnerStepsFacts, network: string): string[] {
  const listed = assets(network).find(a => a.id === facts.mint);
  const amount = (value: bigint, decimals: number) => listed && listed.decimals === decimals
    ? `${plainDecimal(value, listed.decimals)} ${listed.symbol}` : `${value} base units of the token ${facts.mint}`;
  return [...facts.steps.map(step => {
    switch (step.kind) {
      case 'approve': return step.allowance === 0n
        ? `Stop the wallet ${facts.wallet}: its agent and its server can pay nothing until you approve an allowance again. The wallet keeps its agent and its server.`
        : `Let the wallet's agent and the server spend up to ${amount(step.allowance, step.decimals)} from the wallet ${facts.wallet}. This replaces the earlier allowance: what they could still spend before is not added to it. It moves no tokens.`;
      case 'fund': return `Move ${amount(step.amount, step.decimals)} from your account's token account ${associatedTokenAccount(facts.owner, facts.mint)} into the wallet ${facts.wallet}, and let the wallet's agent and the server spend up to ${amount(step.allowance + step.amount, step.decimals)} from it: what they could still spend, ${amount(step.allowance, step.decimals)}, and this amount.`
        + (step.paused ? ' This resumes the paused wallet.' : '')
        + ' The step fails if they spend from the wallet before it runs.';
      case 'pause': return `Pause the wallet ${facts.wallet}: its agent and its server can pay nothing. Its remaining allowance of ${amount(step.allowance, step.decimals)} is kept, for a resume, at an address that cannot sign and that names its agent and its server.`;
      case 'resume': return `Resume the wallet ${facts.wallet} with its kept allowance of ${amount(step.allowance, step.decimals)}: its agent and its server can pay again.`;
      case 'open_owner_token_account': return 'Open your token account of this token if it is not open. You pay its account deposit.';
      case 'stop': return `Revoke the delegate of the wallet ${facts.wallet}: the agent and the server can pay nothing, and the network no longer names the wallet's server. Only a new setup resumes it.`;
      case 'recover': return `Move ${amount(step.amount, step.decimals)} from the wallet ${facts.wallet} to the token account ${step.to}.`
        + (step.all ? ' The return fails if the balance of the wallet changed before it runs.' : '');
      case 'close': return `Close the empty wallet ${facts.wallet}. Its deposit returns to your account.`;
    }
  }), 'A note that names this request.'];
}

/** The wallets of an intent: the one wallet of a Native policy, or the state address under each vault program. */
function walletsOf(network: string, intent: OwnerIntent, token: AssetInfo): {wallet: string; program: string | null}[] {
  if (intent.walletKind === 'native') {
    const wallet = intent.agent ? walletAddressOf(intent.owner, token.id, intent.agent) : null;
    return wallet ? [{wallet, program: null}] : [];
  }
  if (!canSign(intent.owner) || intent.installation === undefined || !HASH.test(intent.installation)) return [];
  const instance = Uint8Array.from(intent.installation.match(/../g)!, byte => parseInt(byte, 16));
  // A creation makes a wallet of the program of new wallets; an installed wallet can be of an earlier program.
  const programs = intent.action === 'create_wallet' && intent.wallet === undefined ? [vaultProgram(network)].filter((p): p is string => p !== null) : vaultPrograms(network);
  return programs.map(program => ({program, wallet: vaultState(program, intent.owner, instance)}));
}

/** What a step is, read from its bytes for the wallet of an intent. */
export type StepReading =
  | {kind: 'setup'; wallet: string; setup: SetupFacts}
  | {kind: 'native'; wallet: string; steps: OwnerStepsFacts}
  | {kind: 'vault'; wallet: string; vault: VaultStepFacts}
  | {kind: 'custom'; wallet: string; custom: CustomStepFacts};

/**
 * Whether a step approves the delegate of a Native wallet: a setup, a refill, a pause or a resume. SPL Token sets the delegate and
 * the allowance anew with each approval, so the approval that lands last decides (`approvals.ts`).
 */
export const approvesDelegate = (reading: StepReading | null): reading is Extract<StepReading, {kind: 'setup' | 'native'}> =>
  reading?.kind === 'setup' || (reading?.kind === 'native' && reading.steps.steps.some(one => one.kind === 'approve' || one.kind === 'fund' || one.kind === 'pause' || one.kind === 'resume'));

/**
 * The step of `tx`, read for the wallet of `intent`: a Native wallet's setup or owner steps, or the step of a vault
 * at one of the intent's state addresses. Null for bytes that are none of them. It compares nothing with the intent
 * beyond the wallet's address for a vault: `ownerStepCheck` does.
 */
export function readStep(network: string, tx: StepMessage, intent: OwnerIntent): StepReading | null {
  const id = canonicalNetwork(network), token = id ? heldToken(tokenOf(id, intent)) : null;
  if (!id || !token) return null;
  if (intent.walletKind === 'native') {
    const setup = setupOf(tx.bytes, tx.parsed);
    if (setup) return {kind: 'setup', wallet: setup.wallet, setup};
    const steps = ownerStepsOf(tx.bytes, tx.parsed, id);
    return steps ? {kind: 'native', wallet: steps.wallet, steps} : null;
  }
  const named = walletsOf(id, intent, token).filter(candidate => intent.wallet === undefined || candidate.wallet === intent.wallet);
  for (const {wallet} of named) {
    const vault = vaultStepOf(tx.bytes, tx.parsed, id, wallet, token.id);
    if (vault) return {kind: 'vault', wallet, vault};
    const custom = customStepOf(tx.bytes, tx.parsed, id, wallet, token.id);
    if (custom) return {kind: 'custom', wallet, custom};
  }
  return null;
}

/** What a read step does, in the owner's words: one line for each thing that it does. */
export function stepLines(network: string, reading: StepReading): string[] {
  switch (reading.kind) {
    case 'setup': {
      const {setup} = reading, token = assets(network).find(a => a.id === setup.mint && a.decimals === setup.decimals);
      const of = (value: bigint) => token ? `${plainDecimal(value, token.decimals)} ${token.symbol}` : `${value} base units of the token ${setup.mint}`;
      const moves = setup.funding > 0n
        ? `This step moves ${of(setup.funding)} from your account's token account ${associatedTokenAccount(setup.owner, setup.mint)} into the wallet.`
        : 'This step moves no tokens.';
      return [`Set up the wallet ${setup.wallet} for the agent ${setup.agent}, and let that agent and the server ${setup.server} spend up to ${of(setup.allowance)} from it, only together. ${moves}`,
        ...(setup.opens.token === 'ready' ? ['This wallet exists already: if it is paused, this step resumes it.'] : [])];
    }
    case 'native': return describe(reading.steps, network).slice(0, -1);
    case 'vault': return describeVaultStep(reading.vault, network);
    case 'custom': return describeCustomStep(reading.custom, network);
  }
}
/**
 * The first sentence of a refusal: what the step does, as `The step …`. A Native step can bundle several operations:
 * the refusal names each of them, so that the one that does not fit the request is never left out. A vault's step is
 * one operation, and its first line says what it is.
 */
function does(network: string, reading: StepReading): string {
  const lines = stepLines(network, reading);
  return `The step does this: ${(reading.kind === 'native' ? lines : lines.slice(0, 1)).join(' ')}`;
}

/** The plain value that `vaultStepHolds` compares a stored value with, of a reviewed value as Core states it. */
function statedValue(type: typeof RULE_TYPES[number], value: unknown): unknown {
  if (!object(value)) return undefined;
  const list = (item: 'Addr' | 'Str') => Array.isArray(value.List) && value.List.every(entry => object(entry) && typeof entry[item] === 'string')
    ? (value.List as Record<string, string>[]).map(entry => entry[item]) : undefined;
  switch (type) {
    case 'amount': case 'count': case 'expiry': return typeof value.Int === 'string' ? value.Int : undefined;
    case 'addresses': return list('Addr');
    case 'operations': return value.Str === '*' ? '*' : list('Str');
  }
}

/**
 * A vault's state in the finalized bank: its fixed head (`docs/vault-abi3.md`), or null for anything else. `state` is
 * the one read of the account that every later check of the step uses too.
 */
interface HeldVault {program: string; kind: number; paused: boolean; version: number; owner: string; agent: string; server: string; mint: string; data: Uint8Array; state: Account; slot: number}
async function vaultOnChain(network: string, wallet: string, send?: Send): Promise<HeldVault | null> {
  const {account: state, slot} = await accountContext(network, wallet, send);
  if (!state || !vaultPrograms(network).includes(state.owner) || state.data.length < 136 || state.data[0] !== 3) return null;
  const at = (offset: number) => base58(state.data.subarray(offset, offset + 32));
  return {program: state.owner, kind: state.data[2], paused: state.data[3] === 1, version: readU32(state.data, 4), owner: at(8), agent: at(40), server: at(72), mint: at(104),
    data: state.data, state, slot};
}

/** The rules and values that the vault of the state `data` stores, in the form of a review, or null when it stores none that reads. */
function currentOf(data: Uint8Array): {currentRules: string[]; currentParams: Record<string, unknown>} | null {
  const policy = storedPolicyOf(data);
  if (!policy || policy.rules.some(rule => STANDARD_PARAMS[rule] === undefined)) return null;
  const stated = (param: VaultParam): unknown =>
    param.type === 'addresses' ? [...param.value] : param.type === 'operations' ? (param.value === '*' ? '*' : [...param.value]) : param.value.toString();
  return {currentRules: policy.rules.map(rule => STANDARD_PARAMS[rule]),
    currentParams: Object.fromEntries(policy.rules.map((rule, i) => [STANDARD_PARAMS[rule], stated(policy.params[i])]))};
}

const sourceHash = (intent: OwnerIntent): string => hex(sha256(utf8(intent.reviewed.source)));
const mismatch = (message: string) => new OwnerStepRefused(message, 'wallet_mismatch');
/**
 * A change of values keeps the agent that the wallet holds on the network. A page that still shows an earlier agent of
 * the wallet would write it back: the step differs from the network, not from a request that names no agent.
 */
const keepsAgent = (held: string, written: string) =>
  mismatch(`This wallet on the network has the agent ${held}, and the step sets the agent ${written}: a change of values keeps the agent. Load the policy of the wallet again before you change its values.`);

/** Wait for an earlier approval before reading the state it can change. */
async function checkEarlierApproval(network: string, wallet: string, hash: string, send?: Send): Promise<void> {
  const open = await earlierApproval(network, wallet, hash, send);
  if (open) throw mismatch(open);
}

/** The comparison of one transaction step with the owner's intent. It resolves for the step of the owner's request. */
async function compare(id: string, step: OwnerStep, tx: StepMessage, intent: OwnerIntent, send: Send | undefined, now: number, installed?: unknown): Promise<void> {
  const request = asked(intent, id);
  const differs = (what: string) => new OwnerStepRefused(`${what} ${request}`);
  const checkVaultRoles = (agent: string, server: string): void => {
    if (!canSign(server)) throw differs(`The step names ${server} as server: its server must be an Ed25519 signing key.`);
    if (!canSign(agent)) throw differs(`The step names ${agent} as agent: its agent must be an Ed25519 signing key.`);
    if (new Set([intent.owner, agent, server]).size !== 3) throw differs('The owner, the agent and the server of this wallet must be three different keys.');
  };
  const stated = tokenOf(id, intent);
  if (stated === 'unlisted') throw differs('The policy that you reviewed pays in a token that this network does not list, so no step of it can be compared.');
  // Core reads a policy that names no asset as one in the asset of the network itself.
  if (stated === 'native') throw differs('The policy that you reviewed pays in SOL, the asset of this network itself. A wallet of this network holds a listed token, and no step of a policy in SOL moves or holds one.');
  const token: AssetInfo = stated;
  if (intent.action === 'extend') throw differs('A wallet on this network has no lifetime to extend.');
  const native = intent.walletKind === 'native';
  if (native && !intent.agent) throw differs('This page names no agent key of the policy, so the wallet of the step cannot be told from another wallet.');
  if (!native && (intent.installation === undefined || !HASH.test(intent.installation)))
    throw differs('This page names no installation of the policy, so the wallet of the step cannot be told from another wallet.');
  const own = walletsOf(id, intent, token);
  if (own.length === 0) throw differs('The account, the agent key or the token of this request makes no wallet on this network.');
  if (intent.wallet !== undefined && !own.some(candidate => candidate.wallet === intent.wallet))
    throw differs(`This page names the wallet ${intent.wallet}, which is not the wallet of your account and this policy (${own.map(candidate => candidate.wallet).join(' or ')}).`);
  const reading = readStep(id, tx, intent);
  if (!reading) throw differs('The step is no step of the wallet of this policy that this page can read.');
  // A vault's step was read for a wallet of the intent. A Native wallet's step names its own wallet: it is compared
  // below, after its agent and its token, so that the text names the value that differs.
  const otherWallet = () => differs(`The step acts on the wallet ${reading.wallet}, which is not the wallet of your account and this policy.`);
  const amount = (decimals: number, what: string): bigint => {
    const value = units(intent.amount, decimals);
    if (value === null) throw differs(`This page names no amount for ${what}.`);
    return value;
  };

  if (reading.kind === 'setup') {
    const {setup} = reading, listed = token;
    if (intent.action !== 'create_wallet') throw differs(does(id, reading));
    if (setup.agent !== intent.agent) throw differs(`The step sets up a wallet for the agent ${setup.agent}: its agent key is not the agent key of this policy.`);
    if (setup.mint !== listed.id || setup.decimals !== listed.decimals) throw differs(`The step sets up a wallet of the token ${setup.mint}, which is not the token of this policy.`);
    if (setup.allowance !== amount(listed.decimals, 'the funding'))
      throw differs(`The step lets the agent and the server spend up to ${plainDecimal(setup.allowance, listed.decimals)} ${listed.symbol}: its funding is not the amount of your request.`);
    // The setup funds the wallet with the amount of the request, so the agent can pay once it is set up.
    if (setup.funding !== setup.allowance)
      throw differs(`The step moves ${plainDecimal(setup.funding, listed.decimals)} ${listed.symbol} into the wallet: its funding is not the amount of your request.`);
    // The bytes are sent again until the time that their memo names: the time of the step, and five minutes at most.
    if (setup.validUntil !== step.expiresAt) throw differs('The step is valid until another time than this page states.');
    if (setup.validUntil - now > 300) throw differs('The step stays valid for longer than five minutes.');
    if (!own.some(candidate => candidate.wallet === setup.wallet)) throw otherWallet();
    await checkEarlierApproval(id, setup.wallet, step.hash, send);
    const roles = {owner: intent.owner, mint: setup.mint, agent: setup.agent, server: setup.server};
    // What the setup opens follows from the network, never from the step: at each of the two addresses the account
    // that is there, or the deposit that the network asks for one that is not, less what someone sent there already.
    // A delegate account takes no more lamports than its deposit: SPL Token never closes a multisig.
    const found = await setupFound(id, roles, send, approvalFinalizedAt(id, setup.wallet));
    if (found.token === null) throw mismatch('The wallet\'s address holds an account that is not this wallet\'s token account.');
    if (found.delegate === null) throw mismatch('The delegate address of this wallet holds an account that is not the two-of-two multisig of this agent and this server.');
    if (!sameFound(setup.opens.token, found.token) || !sameFound(setup.opens.delegate, found.delegate))
      throw mismatch('The step opens the accounts of this wallet with other deposits than the network asks for them now.');
    if (found.token !== 'ready') return;
    // The server's key is the service's own value. A wallet that the network already holds keeps its server.
    const held = await walletOnChain(id, setup.wallet, send);
    if (typeof held !== 'object' || held.owner !== intent.owner || held.mint !== setup.mint) throw mismatch('The account at the wallet\'s address has another owner or another token than this setup names.');
    if (held.installation && (held.installation.agent !== setup.agent || held.installation.server !== setup.server))
      throw mismatch('This wallet exists on the network with another server than the one of this step: a setup would hand its allowance to that other server.');
    // A paused wallet names its server by the address of its pause: a setup, which ends the pause, keeps that server.
    if (!held.installation && held.delegateAddress !== undefined && held.delegateAddress !== pausedDelegateOf(roles))
      throw mismatch('This wallet exists on the network and is paused with another server than the one of this step, or names a delegate that is not its own: a setup would end that and let the server of this step spend from it.');
    if (!held.installation && !await delegateIsSetUp(id, roles, send))
      throw mismatch('This wallet exists on the network and names no agent and server there, and your account never set it up with the server of this step.');
    return;
  }

  if (reading.kind === 'native') {
    const facts = reading.steps, listed = token;
    if (facts.agent !== intent.agent) throw differs(`The step acts on the wallet of the agent ${facts.agent}: its agent key is not the agent key of this policy.`);
    if (facts.mint !== listed.id) throw differs(`The step acts on a wallet of the token ${facts.mint}, which is not the token of this policy.`);
    if (!own.some(candidate => candidate.wallet === facts.wallet)) throw otherWallet();
    const [one] = facts.steps;
    // A pause keeps the allowance for a resume at an address that cannot sign and that names the wallet's agent and
    // server: the network still tells the wallet's server, which a resume and a refill keep. A revocation would leave
    // the network naming none.
    if (facts.steps.length === 1 && intent.action === 'pause' && one.kind === 'stop')
      throw differs('The step revokes the delegate of the wallet: the network would then name no server for it, and no refill could be held to its server. A pause keeps the allowance for a resume instead.');
    // A return goes to the owner's own token account of the wallet's token, and to no other account.
    const home = associatedTokenAccount(intent.owner, listed.id);
    const recover = facts.steps.find(each => each.kind === 'recover');
    if ((intent.action === 'return' || intent.action === 'close') && recover && recover.kind === 'recover' && recover.to !== home)
      throw differs(`The step moves the funds to the token account ${recover.to}, which is not the token account of your account (${home}).`);
    // The steps of each action, as the rail's runtime makes them (`stepsAre`): a return and a close with funds open
    // your token account when it is not open and move the funds there.
    if (!stepsAre(facts, intent.action)) throw differs(does(id, reading));
    if (facts.steps.some(each => (each.kind === 'recover' || each.kind === 'approve' || each.kind === 'fund' || each.kind === 'pause' || each.kind === 'resume') && each.decimals !== listed.decimals))
      throw differs('The step counts the token in other decimals than the network lists.');
    // A return of an amount moves that amount; a return of no amount moves the whole balance, and fails when the balance
    // changed before it runs.
    if (intent.action === 'return' && recover && recover.kind === 'recover') {
      if (intent.amount !== undefined) {
        const asked = amount(listed.decimals, 'the return');
        if (recover.amount !== asked) throw differs(`The step moves ${plainDecimal(recover.amount, listed.decimals)} ${listed.symbol}: the return is not the amount of your request.`);
      } else if (!recover.all) {
        throw differs('The step moves part of the funds: a return of the whole balance fails when the balance changed before it runs.');
      }
    }
    // A refill moves the amount of the request into the wallet and raises the allowance by it, and by no more: the
    // approval asserts the allowance that it raises, so what the delegate spends while the owner signs fails the step.
    if (intent.action === 'fund' && one.kind === 'fund') {
      const funding = amount(listed.decimals, 'the refill');
      if (one.amount !== funding)
        throw differs(`The step moves ${plainDecimal(one.amount, listed.decimals)} ${listed.symbol} into the wallet. A refill moves the amount of your request, ${plainDecimal(funding, listed.decimals)} ${listed.symbol}, and raises what the wallet can spend by it.`);
    }
    const approves = one.kind === 'approve' || one.kind === 'fund' || one.kind === 'pause' || one.kind === 'resume';
    if (approves) await checkEarlierApproval(id, facts.wallet, step.hash, send);
    const held = await walletOnChain(id, facts.wallet, send);
    if (held === 'absent') throw mismatch('This wallet does not exist on the network.');
    if (held === 'foreign') throw mismatch('The wallet\'s address holds an account that is not this wallet\'s token account.');
    if (held.owner !== intent.owner) throw mismatch('This wallet belongs to another owner than the account that signs.');
    if (held.mint !== listed.id) throw mismatch('This wallet holds another token than the one of this policy.');
    const roles = {owner: intent.owner, mint: listed.id, agent: facts.agent, server: facts.server};
    const parked = held.delegateAddress === pausedDelegateOf(roles);
    // The wallet's address leaves the server out: the network names it. An approval keeps the server of the delegate
    // that the wallet names: its own multisig, or the address of a pause, which names the agent and the server. SPL Token
    // keeps the multisig of every server that the owner ever set the wallet up with, so an account at a server's
    // delegate address does not tell the current server from an earlier one. A wallet that names no delegate of its
    // own takes no approval: the owner sets it up again.
    if (approves && !held.installation && !parked)
      throw mismatch('This wallet names no agent and server on the network: its delegate was revoked, or never approved. The network cannot tell its server from an earlier one, so it takes no approval. Set the wallet up again.');
    if (one.kind === 'pause' && !held.installation) throw mismatch('This wallet is paused already, or names no delegate of this installation.');
    if (one.kind === 'resume' && !parked) throw mismatch('This wallet holds no allowance that a pause kept: fund it to set a new allowance.');
    if (held.installation ? held.installation.agent !== facts.agent || held.installation.server !== facts.server
      : !await delegateIsSetUp(id, roles, send))
      throw mismatch(held.installation ? 'The server of this wallet on the network differs from the server that the step names.'
        : 'This wallet names no agent and server on the network, and your account never set it up with the server that the step names.');
    // A pause and a resume move the allowance that the wallet holds now, whole: the step asserts it at execution too.
    if ((one.kind === 'pause' || one.kind === 'resume') && held.allowance !== one.allowance)
      throw mismatch(`The step keeps an allowance of ${plainDecimal(one.allowance, listed.decimals)} ${listed.symbol}, and the wallet's delegate may spend ${plainDecimal(held.allowance, listed.decimals)} ${listed.symbol} on the network. Prepare this step again.`);
    // A refill raises the allowance that the wallet's delegate holds now, and the step asserts it at execution too. Its
    // tokens come from your associated token account, which must hold them: the transaction fails as a whole otherwise.
    if (one.kind === 'fund') {
      if (one.paused !== parked || held.allowance !== one.allowance)
        throw mismatch(`The step raises ${one.paused ? 'the kept allowance of a paused wallet' : 'an allowance'} of ${plainDecimal(one.allowance, listed.decimals)} ${listed.symbol}, and the wallet's delegate may spend ${plainDecimal(held.allowance, listed.decimals)} ${listed.symbol} on the network${parked ? ' while the wallet is paused' : ''}. Prepare this step again.`);
      const tokens = await ownerTokensOf(id, intent.owner, listed.id, send);
      if (tokens < one.amount)
        throw new OwnerStepRefused(`Your account holds ${plainDecimal(tokens, listed.decimals)} ${listed.symbol}, less than the ${plainDecimal(one.amount, listed.decimals)} ${listed.symbol} that the refill moves into the wallet. Add ${listed.symbol} to your account and try again.`, OWNER_BALANCE_LOW);
    }
    // SPL Token closes only an empty token account and moves no more than the account holds.
    const moved = recover && recover.kind === 'recover' ? recover.amount : 0n;
    if (facts.steps.some(each => each.kind === 'close') && held.balance !== moved)
      throw mismatch(`This wallet holds ${plainDecimal(held.balance, listed.decimals)} ${listed.symbol}: a token account closes only when it is empty, and the step returns ${plainDecimal(moved, listed.decimals)} ${listed.symbol} before.`);
    if (recover && recover.kind === 'recover') {
      if (recover.amount > held.balance) throw mismatch(`The step moves ${plainDecimal(recover.amount, listed.decimals)} ${listed.symbol}, and the wallet holds ${plainDecimal(held.balance, listed.decimals)} ${listed.symbol} on the network.`);
      if (recover.all && recover.amount !== held.balance) throw mismatch(`The step returns ${plainDecimal(recover.amount, listed.decimals)} ${listed.symbol} as the whole balance, and the wallet holds ${plainDecimal(held.balance, listed.decimals)} ${listed.symbol} on the network.`);
      // The owner's associated token account is the owner's while the network names the owner as its holder: SPL Token
      // lets the holder of a token account hand it to another key, and the tokens would then be that key's. A step that
      // opens it first finds it not open, or open as the owner's.
      const to = await account(id, home, send);
      const opens = facts.steps[0].kind === 'open_owner_token_account';
      const absent = !to || (to.owner === SYSTEM_PROGRAM && to.data.length === 0);
      if (!(opens && absent) && (!to || to.owner !== TOKEN_PROGRAM || to.data.length !== TOKEN_ACCOUNT_LEN || base58(to.data.subarray(0, 32)) !== listed.id
        || base58(to.data.subarray(32, 64)) !== intent.owner || to.data[108] !== 1))
        throw mismatch(`Your token account ${home} is not open on the network as an account of your account and this token: the funds would not be yours there.`);
    }
    return;
  }

  if (reading.kind === 'vault') {
    const facts = reading.vault, kind = intent.walletKind as 'simple' | 'standard' | 'custom';
    if (facts.mint !== token.id) throw differs(`The step is for a wallet of the token ${facts.mint}, which is not the token of this policy.`);
    const actions: Partial<Record<VaultStepFacts['step']['kind'], OwnerIntentAction>> =
      {create_wallet: 'create_wallet', fund: 'fund', pause: 'pause', resume: 'resume', withdraw: 'return', close: 'close', update_params: 'update_params'};
    const one = facts.step;
    if (actions[one.kind] !== intent.action) throw differs(does(id, reading));
    const expected: VaultExpected & {kind: string} = {kind, sourceHash: sourceHash(intent), mint: facts.mint};
    // What the wallet enforces is read from the reviewed source: none for a Simple wallet, and the canonical checks
    // that the source keeps on chain for a Standard one, each with its reviewed value.
    const enforced = async (): Promise<void> => {
      let rules: string[] = [];
      if (kind === 'standard') {
        const read = (await translated(intent, send)).standard;
        if ('error' in read) throw differs(`The policy that you reviewed makes no Standard wallet on this network: ${read.error}.`);
        rules = read.rules;
        // The vault program stores a Standard wallet without rules, and the rail installs and serves none: the
        // deposit of its creation would lie in a wallet that no payment leaves.
        if (rules.length === 0) throw differs('The policy that you reviewed keeps no check on the network: a Standard wallet enforces at least one, and none is installed or served without.');
      }
      const values = intent.reviewed.params as Record<string, unknown>;
      expected.rules = rules;
      expected.params = Object.fromEntries(rules.map(rule => [rule, statedValue(RULE_TYPES[STANDARD_PARAMS.indexOf(rule as never)], Object.hasOwn(values, rule) ? values[rule] : undefined)]));
    };
    if (one.kind === 'create_wallet' || one.kind === 'update_params') {
      await enforced();
      const rules = expected.rules as string[];
      if (one.policy.sourceHash !== expected.sourceHash) throw differs('The step writes the hash of another policy source than the one that you reviewed.');
      const stored = one.policy.rules.map(rule => STANDARD_PARAMS[rule] ?? `rule ${rule}`);
      if (stored.length !== rules.length || stored.some((rule, i) => rule !== rules[i]))
        throw differs(`The step makes the wallet enforce ${stored.join(', ') || 'no rules'}: its set of rules is not the one of the policy that you reviewed (${rules.join(', ') || 'no rules'}).`);
    }
    if (one.kind === 'create_wallet') {
      if (one.walletKind !== kind) throw differs(`The step creates a ${KIND_NAMES[one.walletKind]} wallet.`);
      if (!intent.agent || one.agent !== intent.agent) throw differs(`The step creates a wallet for the agent ${one.agent}: its agent key is not the agent key of this policy.`);
      checkVaultRoles(one.agent, one.server);
      expected.amount = amount(VAULT_DECIMALS, 'the funding');
      if (one.deposit !== expected.amount) throw differs(`The step moves ${plainDecimal(one.deposit, VAULT_DECIMALS)} of the token into the wallet: its funding is not the amount of your request.`);
      // The server's key is the service's own value at a creation.
      if (!vaultStepHolds(facts, 'create_wallet', {wallet: reading.wallet, agent: one.agent, server: one.server}, expected))
        throw differs('The step creates a wallet with values: its set of values is not the values that you reviewed.');
      // A creation takes an address that holds no account yet.
      const used = await vaultInitializationRefusal(id, reading.wallet, send);
      if (used) throw mismatch(used);
      return;
    }
    const held = await vaultOnChain(id, reading.wallet, send);
    if (!held) throw mismatch('This wallet does not exist on the network.');
    // An installed wallet keeps its server: the network names it, and a change of values writes it again.
    const installation = {wallet: reading.wallet, agent: intent.agent ?? held.agent, server: held.server};
    // An agent that the request names is the owner's: a step that writes another one is not the request. A request that
    // names no agent keeps the wallet's: a step that writes another one does not fit the wallet on the network.
    if (one.kind === 'update_params' && one.agent !== installation.agent)
      throw intent.agent === undefined ? keepsAgent(held.agent, one.agent) : differs(`The step sets the agent ${one.agent}: its agent key is not the agent key of this policy.`);
    if (one.kind === 'update_params' && one.server !== installation.server) throw differs(`The step sets the server ${one.server}, which is not the server of this wallet on the network.`);
    // A change of values changes the values only: the wallet keeps the source and the agent that the network holds,
    // as the rail's update writes them. A page that still shows an earlier source or agent of the wallet would write
    // that source or that agent back.
    // The values before a change: the ones that the vault stores, from the network, and every installed param, from the
    // wallet's stored settings that the page shows. Those settings are of this wallet and of the revision that the
    // network holds now: settings of another wallet, or of a revision before a later change, state other values before.
    let before: Pick<VaultExpected, 'currentInstalledParams' | 'installedParams'> = {};
    if (one.kind === 'update_params') {
      const stored = storedPolicyOf(held.data);
      if (!stored || stored.sourceHash !== expected.sourceHash)
        throw mismatch('This wallet on the network runs another policy source than the policy that you reviewed: a change of values keeps the source. Load the policy of the wallet again before you change its values.');
      if (held.agent !== one.agent) throw keepsAgent(held.agent, one.agent);
      const settings = await settingsRead(installed);
      // A Simple wallet stores none of its values on the network: only its stored settings say what the change changes.
      if (!settings && kind === 'simple')
        throw differs('This page states no stored settings of the wallet, and a Simple wallet holds none of its values on the network, so the values before this change are unknown.');
      if (settings) {
        if (settings.wallet !== reading.wallet)
          throw differs(`The stored settings that this page states are of the wallet ${settings.wallet}, which is not the wallet of this step.`);
        if (settings.revision !== held.version)
          throw mismatch(`The stored settings that this page states are of revision ${settings.revision} of the wallet, and the network holds revision ${held.version}: they are not the values of the wallet now. Load the policy of the wallet again before you change its values.`);
        before = {currentInstalledParams: settings.params, installedParams: intent.reviewed.params};
      }
    }
    if (one.kind === 'fund') expected.amount = amount(VAULT_DECIMALS, 'the funding');
    if (one.kind === 'fund' && one.amount !== expected.amount) throw differs(does(id, reading));
    if (one.kind === 'withdraw') {
      // A return goes to the owner's own token account of the wallet's token. A return of an amount moves that amount;
      // a return of no amount moves the whole balance, and fails when the balance changed before it runs.
      expected.recipient = associatedTokenAccount(intent.owner, facts.mint);
      if (one.to !== expected.recipient) throw differs(`The step moves the funds to the token account ${one.to}, which is not the token account of your account (${expected.recipient}).`);
      if (intent.amount !== undefined) expected.amount = amount(VAULT_DECIMALS, 'the return');
    }
    if (!vaultStepHolds(facts, one.kind, installation, expected))
      throw differs(one.kind === 'update_params' ? 'The step writes values to the wallet: its set of values is not the values that you reviewed.' : does(id, reading));
    // A deposit and a resume let the wallet pay under the policy that it holds: that policy is the one that the owner
    // reviewed. A record that the page holds of an earlier policy of the wallet funds nothing that pays under another.
    // This compares the wallet as the network holds it when the owner signs, at the version that the step moves from
    // (`vaultStepRefusal`): a change of values that settles before the step lands moves the version first, and the
    // step then fails on the network.
    if (one.kind === 'fund' || one.kind === 'resume') {
      const stored = storedPolicyOf(held.data);
      const other = (what: string) => mismatch(`This wallet on the network ${what} than the policy that you reviewed. Load the policy of the wallet again before you ${intent.action === 'fund' ? 'fund' : 'resume'} it.`);
      if (!stored || stored.sourceHash !== expected.sourceHash) throw other('runs another policy source');
      if (kind !== 'custom') {
        await enforced();
        if (!policyIsReviewed(stored, expected.rules, expected.params)) throw other('enforces other rules or other values');
      } else {
        const custom = await customExpected(intent, send, differs);
        // A wallet of an earlier shared rules program keeps that program: its deposit and its resume run as before.
        if ((custom.plan !== undefined) !== isRulesProgram(stored.checkProgram) || (custom.plan !== undefined && !rulesServe(stored.checkProgram, facts.program)))
          throw other('runs another check program');
        // The check program runs the policy on every payment: its code is the owner's build, as at the creation.
        if (intent.codeHash === undefined || !HASH.test(intent.codeHash)) throw differs('This page names no code hash of your build of the policy, so the code of the wallet cannot be compared with it.');
        const code = await checkCodeRefusal(id, stored.checkProgram, intent.codeHash, send);
        if (code) throw mismatch(code);
        const values = await customValuesRefusal(id, reading.wallet, stored.checkProgram, readU64(held.data, 168), {...custom, mint: facts.mint}, held.slot, send);
        if (values) throw mismatch(values);
      }
    }
    // The state of the wallet is read once: its version, its pause and its roles are checked on the read whose policy
    // is compared below, so that no step passes with the policy of one state and the version of another.
    // A change of values is held to the rules and values that the wallet stores now, as the network holds them: the
    // update keeps those rules in their order and changes a value that the vault stores. An update that changes only a
    // param that the vault does not store, as every update of a Simple wallet does, is held to the wallet's stored
    // settings: they hold the stored values that the network holds, and the change differs from them in a param that
    // the vault does not store. Without them such an update is not signed.
    // A deposit and a resume assert the wallet's settings, and for a Custom wallet its values, as the network holds them
    // when the step was prepared: they are held to the reviewed policy (`vaultStepRefusal`). A close of a Custom wallet
    // of its own check program closes the check state of the reviewed build.
    let review: (VaultExpected & CustomExpected) | null = null;
    if (one.kind === 'update_params') review = {...currentOf(held.data), ...before};
    if ((one.kind === 'fund' || one.kind === 'resume') && kind !== 'custom') {
      await enforced();
      review = expected;
    }
    if ((one.kind === 'fund' || one.kind === 'resume') && kind === 'custom') {
      if (intent.codeHash === undefined || !HASH.test(intent.codeHash)) throw differs('This page names no code hash of your build of the policy, so the code of the wallet cannot be compared with it.');
      review = {...await customExpected(intent, send, differs), codeHash: intent.codeHash, mint: facts.mint};
    }
    if (one.kind === 'close' && intent.codeHash !== undefined) review = {codeHash: intent.codeHash};
    const refusal = await vaultStepRefusal(id, facts, installation, send, kind, review, held.state);
    if (refusal) throw mismatch(refusal);
    return;
  }

  // A Custom wallet's creation, the write of its values and their update.
  const facts = reading.custom, one = facts.step;
  if (intent.walletKind !== 'custom') throw differs(does(id, reading));
  if (facts.mint !== token.id) throw differs(`The step is for a wallet of the token ${facts.mint}, which is not the token of this policy.`);
  const creating = one.kind === 'create_wallet' || one.kind === 'write_values' || one.kind === 'commit_values' || (one.kind === 'stage_values' && intent.action === 'create_wallet');
  if (intent.action !== (creating ? 'create_wallet' : 'update_params')) throw differs(does(id, reading));
  // The label of a step that stages values under a change of values, as the rail's runtime names it.
  const action = creating ? 'create_wallet' : one.kind === 'stage_values' ? 'stage_params' : 'update_params';
  const reviewed = await customExpected(intent, send, differs);
  // A source with a rules plan runs in the shared rules program of the network, and no other source does.
  const plan = reviewed.plan ?? null;
  if ((plan !== null) !== isRulesProgram(facts.checkProgram) || (plan !== null && RULES_PROGRAMS[id] !== facts.checkProgram))
    throw differs(plan !== null ? `The step names the check program ${facts.checkProgram}. The policy that you reviewed runs in the shared rules program of this network.`
      : 'The step names the shared rules program. The policy that you reviewed has no rules plan, and its wallet runs a check program of its own.');
  // Every step of this kind writes values that the check program reads: its code is the owner's build.
  if (intent.codeHash === undefined || !HASH.test(intent.codeHash)) throw differs('This page names no code hash of your build of the policy, so the code of the wallet cannot be compared with it.');
  // The shared rules program is a build that this package knows at its address: a code hash of another build is no
  // review of it.
  if (plan !== null && !rulesCodeOf(facts.checkProgram, intent.codeHash))
    throw differs('This page names a code hash that is not the code of the shared rules program of this network, so the code of the wallet cannot be compared with it.');
  const expected: CustomExpected = {...reviewed, mint: facts.mint, ...(intent.codeHash === undefined ? {} : {codeHash: intent.codeHash})};
  let installation: {wallet: string; agent: string; server: string};
  if (one.kind === 'create_wallet') {
    if (!intent.agent || one.agent !== intent.agent) throw differs(`The step creates a wallet for the agent ${one.agent}: its agent key is not the agent key of this policy.`);
    checkVaultRoles(one.agent, one.server);
    expected.amount = amount(VAULT_DECIMALS, 'the funding');
    if (one.deposit !== expected.amount) throw differs(`The step moves ${plainDecimal(one.deposit, VAULT_DECIMALS)} of the token into the wallet: its funding is not the amount of your request.`);
    if (one.sourceHash !== expected.sourceHash) throw differs('The step writes the hash of another policy source than the one that you reviewed.');
    installation = {wallet: reading.wallet, agent: one.agent, server: one.server};
  } else {
    const held = await vaultOnChain(id, reading.wallet, send);
    if (!held) throw mismatch('This wallet does not exist on the network.');
    installation = {wallet: reading.wallet, agent: intent.agent ?? held.agent, server: held.server};
    // A step that writes another source than the reviewed one is not the request, whatever agent it writes: loading the
    // wallet again would not change it. That cause is named before the agent that the wallet keeps.
    if (one.kind === 'update_params' && one.sourceHash !== expected.sourceHash) throw differs('The step writes the hash of another policy source than the one that you reviewed.');
    if (one.kind === 'update_params' && one.agent !== installation.agent)
      throw intent.agent === undefined ? keepsAgent(held.agent, one.agent) : differs(`The step sets the agent ${one.agent}: its agent key is not the agent key of this policy.`);
    if (one.kind === 'update_params' && one.server !== installation.server) throw differs(`The step sets the server ${one.server}, which is not the server of this wallet on the network.`);
    // A change of values is held to the values that the wallet holds now, as the network holds them: it changes one of
    // them at least, and keeps each param's type, as Core takes an update.
    if (!creating) {
      const current = held.data.length >= 240 ? await customParamsOnChain(id, reading.wallet, facts.checkProgram, readU64(held.data, 168), send) : null;
      if (!current) throw mismatch('The creation of this wallet is not complete: it has no values to update yet.');
      expected.currentParams = current;
    }
  }
  if (!customStepHolds(facts, action, installation, expected))
    throw differs(one.kind === 'create_wallet' ? 'The step creates a wallet that the values that you reviewed do not fit.' : 'The step writes values to the wallet: its set of values is not the values that you reviewed.');
  const refusal = await customStepRefusal(id, facts, installation, expected, action, send);
  if (refusal) throw mismatch(refusal);
}

/**
 * What a Custom wallet of the reviewed policy holds, read from its source: its kind, its source hash, its values, the
 * rules plan of a source that has one and the state keys that the policy keeps on chain.
 */
async function customExpected(intent: OwnerIntent, send: Send | undefined, differs: (what: string) => OwnerStepRefused): Promise<CustomExpected & {plan?: string}> {
  const read = (await translated(intent, send)).custom;
  if ('error' in read) throw differs(`The policy that you reviewed makes no Custom wallet on this network: ${read.error}.`);
  return {kind: 'custom', sourceHash: sourceHash(intent), params: intent.reviewed.params, stateKeys: read.state, ...('plan' in read ? {plan: read.plan} : {})};
}

/** The translator's answer for the reviewed source. A translator that cannot be loaded is a refusal that the owner can retry. */
async function translated(intent: OwnerIntent, send?: Send): Promise<Translated> {
  try {
    return await translate(intent.reviewed.source, send);
  } catch (error) {
    throw new OwnerStepRefused(error instanceof Error ? error.message : String(error), 'network_unavailable');
  }
}

/** The labels that the rail's runtime and a server give the steps of each request of the owner. */
const LABELS: Readonly<Record<OwnerIntentAction, readonly string[]>> = {
  create_wallet: ['create_wallet'], fund: ['fund'], update_params: ['update_params'], pause: ['pause'], resume: ['resume'],
  return: ['return', 'withdraw'], close: ['close'], extend: ['extend'],
};
/**
 * The labels of the step `reading` under the request of `intent`. The setup of a Native wallet is `set_up_wallet`,
 * and only that setup is: a vault's creation is `create_wallet`. Under a change of values, the transaction that
 * stages a part of a Custom wallet's values is `stage_params` and changes nothing that a payment reads; every other
 * transaction is `update_params`, the one that completes the change. A host stops preparing steps after it.
 */
function labelsOf(intent: OwnerIntent, reading: StepReading | null): readonly string[] {
  if (reading?.kind === 'setup') return [SET_UP_WALLET];
  if (intent.action === 'update_params' && reading?.kind === 'custom' && reading.custom.step.kind === 'stage_values') return ['stage_params'];
  return LABELS[intent.action];
}

/**
 * The check that every transaction step passes before the wallet opens: the step is the owner's request. `data.intent`
 * says what the owner asked for; a step without one is not signed. Resolves with the owner's account, which signs.
 * Rejects with `OwnerStepRefused`: `owner_step_differs` with a text that says what the step does and what the owner
 * asked for, `wallet_mismatch` when the wallet on the network does not fit the step, `owner_balance_low` when the
 * owner's account holds less than the step takes, and `network_unavailable` when the network or the translator could
 * not be read. `data.installed` gives the wallet's stored settings before a change
 * of a vault's values (`StoredSettings`), or a read of them: a change of a Simple wallet's values is signed only with
 * them, and a Standard wallet's change is held to them when the page states them. `send` and `now` (Unix seconds) are
 * for tests.
 */
export async function ownerStepCheck(network: string, step: OwnerStep, data: {intent?: unknown; owner?: unknown; installed?: unknown}, send?: Send, now = Math.floor(Date.now() / 1000)): Promise<string> {
  const id = canonicalNetwork(network);
  const intent = ownerIntentOf(data.intent);
  if (!id || !intent) throw new OwnerStepRefused('This page did not say what you asked for with this step, so the step cannot be compared with your request.');
  if (!canSign(intent.owner) || (typeof data.owner === 'string' && data.owner !== intent.owner)) throw new OwnerStepRefused('This step is for another account than the signed-in owner.');
  const request = asked(intent, id);
  if (step.action === APPROVE_POLICY) throw new OwnerStepRefused(`The step asks you to approve a policy with a signed message, and this check reads a transaction. ${request}`);
  const tx = stepMessage(step);
  if (!tx) throw new OwnerStepRefused(`The step is no transaction that your account alone signs, or its bytes are not the bytes of its hash. ${request}`);
  if (tx.owner !== intent.owner) throw new OwnerStepRefused(`The step is a transaction of the account ${tx.owner}, which is not the signed-in owner. ${request}`);
  // The owner pays the fee of the step. The read runs beside the comparison and never fails, so it delays no pause.
  const balance = newestLamports(id, intent.owner, send);
  try {
    await compare(id, step, tx, intent, send, now, data.installed);
    // The bytes are the owner's request. The name of the step is the service's word for it, and must fit them.
    const reading = readStep(id, tx, intent);
    if (!labelsOf(intent, reading).includes(step.action)) throw new OwnerStepRefused(`The step is named ${step.action}. ${request}`);
    const short = await solRefusal(id, intent.owner, reading?.kind === 'setup' ? reading.setup.deposits : 0n, send, balance);
    if (short !== null) throw new OwnerStepRefused(short, OWNER_BALANCE_LOW);
  } catch (error) {
    if (error instanceof OwnerStepRefused) throw error;
    // Anything else is a read that failed: the step was compared with nothing.
    throw new OwnerStepRefused(`${error instanceof Error ? error.message : String(error)} The network could not be read, so this step cannot be compared with your request. Try again.`, 'network_unavailable');
  }
  return intent.owner;
}

/** A policy approval that holds for an intent: the approval, its wallet and the roles that it names. */
export interface ApprovalReading {message: string; approval: PolicyApproval; wallet: string; agent: string; server: string}

/**
 * The approval message of a step, compared with the owner's intent: the owner's approval of the reviewed source and
 * values for the Native wallet of the owner's account, the policy's token and its agent. Every field that the wallet
 * signs is the reviewed one (`approvalHolds`). The server's key is the approval's own: `approvalCheck` holds it to the
 * network. Throws `OwnerStepRefused` for any other message.
 */
export function readApproval(network: string, step: OwnerStep, value: unknown, owner?: unknown): ApprovalReading {
  const id = canonicalNetwork(network), intent = ownerIntentOf(value);
  if (!id || !intent) throw new OwnerStepRefused('This page did not say what you asked for with this step, so the step cannot be compared with your request.');
  if (!canSign(intent.owner) || (typeof owner === 'string' && owner !== intent.owner)) throw new OwnerStepRefused('This step is for another account than the signed-in owner.');
  const request = asked(intent, id), differs = (what: string) => new OwnerStepRefused(`${what} ${request}`);
  if (intent.walletKind !== 'native' || (intent.action !== 'create_wallet' && intent.action !== 'update_params'))
    throw differs('The step asks you to approve a policy with a signed message. Only the creation of a Native wallet and a change of its values take one.');
  const token = heldToken(tokenOf(id, intent));
  if (!token) throw differs('The policy that you reviewed pays in SOL or in a token that this network does not list: a Native wallet holds a listed token, so no approval of it is the policy that you reviewed.');
  const wallet = intent.agent ? walletAddressOf(intent.owner, token.id, intent.agent) : null;
  if (!wallet) throw differs('This page names no agent key of the policy, so the wallet of the approval cannot be told from another wallet.');
  if (intent.wallet !== undefined && intent.wallet !== wallet) throw differs(`This page names the wallet ${intent.wallet}, which is not the wallet of your account and this policy (${wallet}).`);
  // A change of values is of the policy that the wallet has installed: the page states its instance. Only a new setup
  // takes the instance of the wallet's address.
  if (intent.action === 'update_params' && (intent.installation === undefined || !HASH.test(intent.installation)))
    throw differs('This page names no installed policy instance of the wallet, so an approval of a change of its values cannot be held to the policy that the wallet has installed.');
  const message = approvalMessage(step);
  // A fee of more lamports than JSON numbers hold exactly is read as the fee that it is: above the ceiling, or no fee.
  const large = message === null ? null : largeFee(message);
  const approval = policyApproval(large ? large.read : message, id);
  if (message === null || !approval) throw differs('The step is no policy approval of this network.');
  if (approval.wallet !== wallet) throw differs(`The approval is for the wallet ${approval.wallet}, which is not the wallet of your account and this policy.`);
  const server = approval.fields.server;
  if (large || typeof server !== 'string' || !approvalHolds(approval, wallet, intent.reviewed as ReviewedPolicy, {wallet, agent: intent.agent!, server}, intent.installation))
    throw differs(approvalDifference(approval, intent, token.id, large?.literal));
  return {message, approval, wallet, agent: intent.agent!, server};
}

/**
 * The fee of an approval message whose `maxFeeLamports` is a whole number that a JSON number does not hold exactly,
 * such as 9007199254740993: its literal, and the message with a fee that reads as the same cause in its place, the
 * ceiling and one for a positive fee and -1 for a negative one. Null for any other message. Only the top-level field
 * counts: a text in a string, or a field of the values, is not the fee.
 */
const nameOf = (item: string): string | null => {
  try {
    return JSON.parse(item) as string;
  } catch {
    return null;
  }
};
function largeFee(message: string): {literal: string; read: string} | null {
  const at = message.indexOf('\n');
  if (at < 0) return null;
  const text = message.slice(at + 1), token = /"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}[\]:,]|true|false|null|[^]/g;
  let depth = 0, key: string | null = null, colon = false;
  for (let match = token.exec(text); match; match = token.exec(text)) {
    const item = match[0];
    if (item === '{' || item === '[') {depth++; key = null; colon = false; continue;}
    if (item === '}' || item === ']') {depth--; key = null; colon = false; continue;}
    if (depth === 1 && item === ':') {colon = key !== null; continue;}
    if (depth === 1 && colon && key === 'maxFeeLamports' && /^-?\d+$/.test(item) && !Number.isSafeInteger(Number(item))) {
      const stand = item.startsWith('-') ? '-1' : String(MAX_FEE_LAMPORTS + 1);
      return {literal: item, read: `${message.slice(0, at + 1)}${text.slice(0, match.index)}${stand}${text.slice(match.index + item.length)}`};
    }
    key = depth === 1 && !colon && item.startsWith('"') ? nameOf(item) : null;
    colon = false;
  }
  return null;
}

/**
 * What an approval that `approvalHolds` refused differs in from the reviewed policy, in the owner's words. It names
 * the first field that differs; `approvalHolds` stays the one check of the approval.
 */
function approvalDifference(approval: PolicyApproval, intent: OwnerIntent, mint: string, feeLiteral?: string): string {
  const f = approval.fields, {reviewed} = intent;
  const names = (rules: unknown) => Array.isArray(rules) && rules.every(rule => typeof rule === 'string') ? rules.join(', ') || 'no rules' : canonical(rules);
  if (reviewed.tier !== undefined && reviewed.tier !== null)
    return `The policy that you reviewed has the tier ${canonical(reviewed.tier)}. A Native wallet has no tier, so no approval of its policy is the policy that you reviewed.`;
  if (Object.hasOwn(f, 'tier') && f.tier !== null) return `The approval names the tier ${canonical(f.tier)}. A Native wallet has no tier, and the policy that you reviewed has none.`;
  if (reviewed.rules !== undefined && canonical(f.rules) !== canonical(reviewed.rules))
    return `The approval names the rules ${names(f.rules)}, which are not the rules of the policy that you reviewed (${names(reviewed.rules)}).`;
  if (f.source !== reviewed.source || f.sourceHash !== sourceHash(intent)) return 'The approval names another policy source than the one that you reviewed.';
  if (canonical(f.params) !== canonical(reviewed.params) || f.paramsHash !== hex(sha256(utf8(canonical(reviewed.params))))) return 'The approval names other values than the ones that you reviewed.';
  if (f.mint !== mint) return `The approval names the token ${String(f.mint)}, which is not the token of the policy that you reviewed.`;
  if (f.agent !== intent.agent) return `The approval names the agent ${String(f.agent)}, which is not the agent key of this policy.`;
  const instance = intent.installation ?? nativePolicyInstance(approval.network, approval.wallet);
  if (!HASH.test(instance) || f.policyInstance !== instance) return 'The approval must name the policy instance of this wallet.';
  if (typeof f.moduleDigest !== 'string' || !HASH.test(f.moduleDigest)) return 'The approval must name a valid module digest.';
  if (f.server === f.agent) return 'The approval names the agent as its server: the agent alone could then pay.';
  const fee = f.maxFeeLamports, named = feeLiteral ?? canonical(fee);
  // A whole number of lamports above the ceiling names the ceiling, however large it is.
  if (!Number.isInteger(fee) || (fee as number) <= 0) return `The approval allows a network fee of ${named} lamports: the fee is a whole number of lamports above 0.`;
  if ((fee as number) > MAX_FEE_LAMPORTS) return `The approval allows a network fee of ${named} lamports, above the rail's ceiling of ${MAX_FEE_LAMPORTS}.`;
  // The rail takes no installation whose ceiling is below the network's fee of one signature: no payment fits under it.
  if ((fee as number) < MIN_FEE_LAMPORTS)
    return `The approval allows a network fee of ${named} lamports, below the rail's floor of ${MIN_FEE_LAMPORTS}: no payment of the wallet costs less, and the rail takes no such approval.`;
  return 'The approval holds a field or a value that no approval of this wallet holds: a field that the wallet does not sign, a field that it lacks, or a language or a key that is not well formed.';
}

/**
 * The check of the network right before the wallet signs an approval that `readApproval` read: the wallet is the
 * token account of `signer` and of the approval's token, and the delegate that it names on the network is the
 * approval's agent and server, or the address of the pause of that agent and server. A wallet that names neither takes
 * no approval.
 */
export async function approvalCheck(network: string, read: ApprovalReading, signer: string, send?: Send): Promise<void> {
  try {
    const held = await walletOnChain(network, read.wallet, send);
    if (held === 'absent') throw mismatch('This wallet does not exist on the network.');
    if (held === 'foreign') throw mismatch('The wallet\'s address holds an account that is not this wallet\'s token account.');
    if (held.owner !== signer) throw mismatch('This wallet belongs to another owner than the account that signs.');
    // The wallet keeps the server of the delegate that it names. SPL Token keeps the multisig of every server that the
    // owner ever set the wallet up with, so a wallet that names no delegate of its own cannot tell its server from an
    // earlier one: it takes no approval until the owner sets it up again. A paused wallet names its agent and server by
    // the address of its pause: its owner can approve changed values before the wallet pays again.
    if (!held.installation && held.delegateAddress !== undefined) {
      const roles = {owner: held.owner, mint: held.mint, agent: read.agent, server: read.server};
      if (held.delegateAddress === pausedDelegateOf(roles) && await delegateIsSetUp(network, roles, send)) return;
      throw mismatch('The server that the approval names is not the server of this paused wallet on the network, or the wallet names a delegate that is not its own.');
    }
    if (!held.installation) throw mismatch('This wallet names no agent and server on the network: its delegate was revoked, or never approved. Set the wallet up again before you approve its policy.');
    if (held.installation.agent !== read.agent || held.installation.server !== read.server) throw mismatch('The server of this wallet on the network differs from the server that the approval names.');
  } catch (error) {
    if (error instanceof OwnerStepRefused) throw error;
    throw new OwnerStepRefused(`${error instanceof Error ? error.message : String(error)} The network could not be read, so this approval cannot be compared with your request. Try again.`, 'network_unavailable');
  }
}
