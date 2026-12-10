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
import {base58, hex, readU32, sha256, unbase64, utf8} from './bytes.js';
import {customStepHolds, customStepOf, customStepRefusal, describeCustomStep, isRulesProgram, type CustomExpected, type CustomStepFacts} from './custom.js';
import {canSign, readMessage, type Message} from './message.js';
import {APPROVE_POLICY, SET_UP_WALLET, approvalHolds, approvalMessage, delegateIsSetUp, delegateIsTheirs, messageHash, ownerStepsOf, plainDecimal, policyApproval,
  setupOf, units, walletAddressOf, walletOnChain, type OwnerStepsFacts, type PolicyApproval, type SetupFacts} from './native-wallet.js';
import {assets, canonicalNetwork, type AssetInfo} from './networks.js';
import {translate, type Translated} from './policy-translator.js';
import {account, type Send} from './rpc.js';
import {RULE_TYPES, RULES_PROGRAMS, STANDARD_PARAMS, VAULT_DECIMALS, associatedTokenAccount, describeVaultStep, vaultProgram, vaultPrograms, vaultState, vaultStepHolds, vaultStepOf,
  vaultStepRefusal, type VaultExpected, type VaultStepFacts} from './vault.js';

/** The refusal of a step that is not the owner's request, or that the page cannot compare with it. */
export type RefusalCode = 'owner_step_differs' | 'wallet_mismatch' | 'network_unavailable';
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
  const {action, owner, walletKind, wallet, installation, agent, amount, codeHash} = value, {source, params, asset} = value.reviewed;
  if (!ACTIONS.includes(action as OwnerIntentAction) || !KINDS.includes(walletKind as WalletKindId) || !text(owner) || typeof source !== 'string'
    || !object(params) || !optionalText(wallet) || !optionalText(installation) || !optionalText(agent) || !optionalText(amount) || !optionalText(codeHash)) return null;
  if (asset !== undefined && asset !== null && !(object(asset) && text(asset.symbol) && (asset.issuer === null || text(asset.issuer)))) return null;
  let values: OwnerIntent['reviewed']['params'];
  try {
    values = JSON.parse(JSON.stringify(params)) as OwnerIntent['reviewed']['params'];
  } catch {
    return null;
  }
  return {
    action: action as OwnerIntentAction, owner, walletKind: walletKind as WalletKindId,
    reviewed: {source, params: values, ...(object(asset) ? {asset: {symbol: asset.symbol as string, issuer: asset.issuer as string | null}} : {})},
    ...(wallet === undefined ? {} : {wallet}), ...(installation === undefined ? {} : {installation}), ...(agent === undefined ? {} : {agent}),
    ...(amount === undefined ? {} : {amount}), ...(codeHash === undefined ? {} : {codeHash}),
  };
}

/** The message of a transaction step: one that only its fee payer signs, whose hash is the hash of the step. */
export interface StepMessage {bytes: Uint8Array; owner: string; parsed: Message}
export function stepMessage(step: OwnerStep): StepMessage | null {
  const bytes = unbase64(step.payload, 2_048);
  const parsed = bytes ? readMessage(bytes) : null;
  return bytes && parsed && parsed.signers === 1 && messageHash(bytes) === step.hash ? {bytes, owner: parsed.keys[0], parsed} : null;
}

/** The token of the reviewed policy as the rail lists it, `null` when the intent names none, or `'unlisted'`. */
function tokenOf(network: string, intent: OwnerIntent): AssetInfo | null | 'unlisted' {
  const asset = intent.reviewed.asset;
  if (asset === undefined || asset === null) return null;
  return assets(network).find(item => item.symbol !== 'SOL' && item.id === asset.issuer && item.symbol === asset.symbol) ?? 'unlisted';
}

const KIND_NAMES: Readonly<Record<WalletKindId, string>> = {native: 'Native', simple: 'Simple', standard: 'Standard', custom: 'Custom'};
/** What the owner asked for, in the owner's words: the second sentence of a refusal. */
export function asked(intent: OwnerIntent, network: string): string {
  const token = tokenOf(network, intent);
  const unit = token && token !== 'unlisted' ? ` ${token.symbol}` : '';
  const amount = intent.amount === undefined ? '' : ` with ${intent.amount}${unit}`;
  switch (intent.action) {
    case 'create_wallet': return `You asked to create the ${KIND_NAMES[intent.walletKind]} wallet of this policy${intent.agent ? ` for the agent ${intent.agent}` : ''} and to fund it${amount}.`;
    case 'fund': return `You asked to fund the wallet of this policy${amount}.`;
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
      case 'approve': return `Let the wallet's agent and the server spend up to ${amount(step.allowance, step.decimals)} from the wallet ${facts.wallet}. This replaces the earlier allowance and moves no tokens.`;
      case 'stop': return `Stop the wallet ${facts.wallet}: the agent and the server can pay nothing until you approve an allowance again.`;
      case 'recover': return `Move ${amount(step.amount, step.decimals)} from the wallet ${facts.wallet} to the token account ${step.to}.`;
      case 'close': return `Close the empty wallet ${facts.wallet}. Its deposit returns to your account.`;
    }
  }), 'A note that names this request.'];
}

/** The wallets of an intent: the one wallet of a Native policy, or the state address under each vault program. */
function walletsOf(network: string, intent: OwnerIntent, token: AssetInfo | null): {wallet: string; program: string | null}[] {
  if (intent.walletKind === 'native') {
    const wallet = token && intent.agent ? walletAddressOf(intent.owner, token.id, intent.agent) : null;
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
 * The step of `tx`, read for the wallet of `intent`: a Native wallet's setup or owner steps, or the step of a vault
 * at one of the intent's state addresses. Null for bytes that are none of them. It compares nothing with the intent
 * beyond the wallet's address for a vault: `ownerStepCheck` does.
 */
export function readStep(network: string, tx: StepMessage, intent: OwnerIntent): StepReading | null {
  const id = canonicalNetwork(network), token = id ? tokenOf(id, intent) : 'unlisted';
  if (!id || token === 'unlisted') return null;
  if (intent.walletKind === 'native') {
    const setup = setupOf(tx.bytes, tx.parsed);
    if (setup) return {kind: 'setup', wallet: setup.wallet, setup};
    const steps = ownerStepsOf(tx.bytes, tx.parsed, id);
    return steps ? {kind: 'native', wallet: steps.wallet, steps} : null;
  }
  const named = walletsOf(id, intent, token).filter(candidate => intent.wallet === undefined || candidate.wallet === intent.wallet);
  for (const {wallet} of named) {
    const vault = vaultStepOf(tx.bytes, tx.parsed, id, wallet, token?.id ?? null);
    if (vault) return {kind: 'vault', wallet, vault};
    const custom = customStepOf(tx.bytes, tx.parsed, id, wallet, token?.id ?? null);
    if (custom) return {kind: 'custom', wallet, custom};
  }
  return null;
}

/** What a read step does, in the owner's words: one line for each thing that it does. */
export function stepLines(network: string, reading: StepReading): string[] {
  switch (reading.kind) {
    case 'setup': {
      const {setup} = reading, token = assets(network).find(a => a.id === setup.mint && a.decimals === setup.decimals);
      const allowance = token ? `${plainDecimal(setup.allowance, token.decimals)} ${token.symbol}` : `${setup.allowance} base units of the token ${setup.mint}`;
      return [`Set up the wallet ${setup.wallet} for the agent ${setup.agent}, and let that agent and the server ${setup.server} spend up to ${allowance} from it, only together. This step moves no tokens.`];
    }
    case 'native': return describe(reading.steps, network).slice(0, -1);
    case 'vault': return describeVaultStep(reading.vault, network);
    case 'custom': return describeCustomStep(reading.custom, network);
  }
}
/** The first sentence of a refusal: what the step does, as `The step …`. */
function does(network: string, reading: StepReading): string {
  const [first] = stepLines(network, reading);
  return `The step does this: ${first}`;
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

/** A vault's state in the finalized bank: its fixed head (`docs/vault-abi3.md`), or null for anything else. */
interface HeldVault {program: string; kind: number; paused: boolean; version: number; owner: string; agent: string; server: string; mint: string}
async function vaultOnChain(network: string, wallet: string, send?: Send): Promise<HeldVault | null> {
  const state = await account(network, wallet, send);
  if (!state || !vaultPrograms(network).includes(state.owner) || state.data.length < 136 || state.data[0] !== 3) return null;
  const at = (offset: number) => base58(state.data.subarray(offset, offset + 32));
  return {program: state.owner, kind: state.data[2], paused: state.data[3] === 1, version: readU32(state.data, 4), owner: at(8), agent: at(40), server: at(72), mint: at(104)};
}

const sourceHash = (intent: OwnerIntent): string => hex(sha256(utf8(intent.reviewed.source)));
const mismatch = (message: string) => new OwnerStepRefused(message, 'wallet_mismatch');

/** The comparison of one transaction step with the owner's intent. It resolves for the step of the owner's request. */
async function compare(id: string, step: OwnerStep, tx: StepMessage, intent: OwnerIntent, send: Send | undefined, now: number): Promise<void> {
  const request = asked(intent, id);
  const differs = (what: string) => new OwnerStepRefused(`${what} ${request}`);
  const token = tokenOf(id, intent);
  if (token === 'unlisted') throw differs('The policy that you reviewed pays in a token that this network does not list, so no step of it can be compared.');
  if (intent.action === 'extend') throw differs('A wallet on this network has no lifetime to extend.');
  const native = intent.walletKind === 'native';
  if (native && !token) throw differs('This page names no token of the policy, so the wallet of the step cannot be told from another wallet.');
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
    const {setup} = reading, listed = token as AssetInfo;
    if (intent.action !== 'create_wallet') throw differs(does(id, reading));
    if (setup.agent !== intent.agent) throw differs(`The step sets up a wallet for the agent ${setup.agent}: its agent key is not the agent key of this policy.`);
    if (setup.mint !== listed.id || setup.decimals !== listed.decimals) throw differs(`The step sets up a wallet of the token ${setup.mint}, which is not the token of this policy.`);
    if (setup.allowance !== amount(listed.decimals, 'the funding'))
      throw differs(`The step lets the agent and the server spend up to ${plainDecimal(setup.allowance, listed.decimals)} ${listed.symbol}: its funding is not the amount of your request.`);
    // The bytes are sent again until the time that their memo names: the time of the step, and five minutes at most.
    if (setup.validUntil !== step.expiresAt) throw differs('The step is valid until another time than this page states.');
    if (setup.validUntil - now > 300) throw differs('The step stays valid for longer than five minutes.');
    if (!own.some(candidate => candidate.wallet === setup.wallet)) throw otherWallet();
    const roles = {owner: intent.owner, mint: setup.mint, agent: setup.agent, server: setup.server};
    // The server's key is the service's own value. A wallet that the network already holds keeps its server.
    if (!await delegateIsTheirs(id, roles, send)) throw mismatch('The delegate address of this wallet holds an account that is not the two-of-two multisig of this agent and this server.');
    const held = await walletOnChain(id, setup.wallet, send);
    if (held === 'absent') return;
    if (held === 'foreign') throw mismatch('The wallet\'s address holds an account that is not this wallet\'s token account.');
    if (held.owner !== intent.owner || held.mint !== setup.mint) throw mismatch('The account at the wallet\'s address has another owner or another token than this setup names.');
    if (held.installation && (held.installation.agent !== setup.agent || held.installation.server !== setup.server))
      throw mismatch('This wallet exists on the network with another server than the one of this step: a setup would hand its allowance to that other server.');
    if (!held.installation && !await delegateIsSetUp(id, roles, send))
      throw mismatch('This wallet exists on the network and names no agent and server there, and your account never set it up with the server of this step.');
    return;
  }

  if (reading.kind === 'native') {
    const facts = reading.steps, listed = token as AssetInfo;
    if (facts.agent !== intent.agent) throw differs(`The step acts on the wallet of the agent ${facts.agent}: its agent key is not the agent key of this policy.`);
    if (facts.mint !== listed.id) throw differs(`The step acts on a wallet of the token ${facts.mint}, which is not the token of this policy.`);
    if (!own.some(candidate => candidate.wallet === facts.wallet)) throw otherWallet();
    const kinds: Partial<Record<OwnerIntentAction, string>> = {fund: 'approve', pause: 'stop', return: 'recover', close: 'close'};
    const [one] = facts.steps;
    if (facts.steps.length !== 1 || kinds[intent.action] !== one.kind) throw differs(does(id, reading));
    if (one.kind === 'recover') {
      // A return goes to the owner's own token account of the wallet's token, and to no other account.
      const home = associatedTokenAccount(intent.owner, listed.id);
      if (one.to !== home) throw differs(`The step moves the funds to the token account ${one.to}, which is not the token account of your account (${home}).`);
      if (one.decimals !== listed.decimals) throw differs('The step counts the token in other decimals than the network lists.');
    }
    const funding = one.kind === 'approve' ? amount(listed.decimals, 'the funding') : 0n;
    if (one.kind === 'approve' && one.decimals !== listed.decimals) throw differs('The step counts the token in other decimals than the network lists.');
    const roles = {owner: intent.owner, mint: listed.id, agent: facts.agent, server: facts.server};
    const held = await walletOnChain(id, facts.wallet, send);
    if (held === 'absent') throw mismatch('This wallet does not exist on the network.');
    if (held === 'foreign') throw mismatch('The wallet\'s address holds an account that is not this wallet\'s token account.');
    if (held.owner !== intent.owner) throw mismatch('This wallet belongs to another owner than the account that signs.');
    if (held.mint !== listed.id) throw mismatch('This wallet holds another token than the one of this policy.');
    // The wallet's address leaves the server out: the network names it. A wallet that names a delegate keeps that
    // delegate's server. A wallet that names none (stopped, or never approved) takes only a server that the owner's
    // account set the wallet up with before: the delegate account of that server exists by the owner's signature alone.
    if (held.installation ? held.installation.agent !== facts.agent || held.installation.server !== facts.server : !await delegateIsSetUp(id, roles, send))
      throw mismatch(held.installation ? 'The server of this wallet on the network differs from the server that the step names.'
        : 'This wallet names no agent and server on the network, and your account never set it up with the server that the step names.');
    if (one.kind === 'approve') {
      if (!await delegateIsTheirs(id, roles, send)) throw mismatch('The delegate address of this wallet holds an account that is not the two-of-two multisig of this agent and this server.');
      // A refill approves what the wallet's own delegate may still spend and the funding of the request.
      const allowance = (held.installation ? held.allowance : 0n) + funding;
      if (one.allowance !== allowance)
        throw differs(`The step lets the agent and the server spend up to ${plainDecimal(one.allowance, listed.decimals)} ${listed.symbol}. With your funding, the allowance of this wallet is ${plainDecimal(allowance, listed.decimals)} ${listed.symbol}.`);
    }
    return;
  }

  if (reading.kind === 'vault') {
    const facts = reading.vault, kind = intent.walletKind as 'simple' | 'standard' | 'custom';
    if (token && facts.mint !== token.id) throw differs(`The step is for a wallet of the token ${facts.mint}, which is not the token of this policy.`);
    const actions: Partial<Record<VaultStepFacts['step']['kind'], OwnerIntentAction>> =
      {create_wallet: 'create_wallet', fund: 'fund', pause: 'pause', resume: 'resume', withdraw: 'return', close: 'close', update_params: 'update_params'};
    const one = facts.step;
    if (actions[one.kind] !== intent.action) throw differs(does(id, reading));
    const expected: VaultExpected & {kind: string} = {kind, sourceHash: sourceHash(intent), mint: facts.mint};
    if (one.kind === 'create_wallet' || one.kind === 'update_params') {
      // What the wallet enforces is read from the reviewed source: none for a Simple wallet, and the canonical checks
      // that the source keeps on chain for a Standard one, each with its reviewed value.
      let rules: string[] = [];
      if (kind === 'standard') {
        const read = (await translated(intent, send)).standard;
        if ('error' in read) throw differs(`The policy that you reviewed makes no Standard wallet on this network: ${read.error}.`);
        rules = read.rules;
      }
      const values = intent.reviewed.params as Record<string, unknown>;
      expected.rules = rules;
      expected.params = Object.fromEntries(rules.map(rule => [rule, statedValue(RULE_TYPES[STANDARD_PARAMS.indexOf(rule as never)], Object.hasOwn(values, rule) ? values[rule] : undefined)]));
      if (one.policy.sourceHash !== expected.sourceHash) throw differs('The step writes the hash of another policy source than the one that you reviewed.');
      const stored = one.policy.rules.map(rule => STANDARD_PARAMS[rule] ?? `rule ${rule}`);
      if (stored.length !== rules.length || stored.some((rule, i) => rule !== rules[i]))
        throw differs(`The step makes the wallet enforce ${stored.join(', ') || 'no rules'}: its set of rules is not the one of the policy that you reviewed (${rules.join(', ') || 'no rules'}).`);
    }
    if (one.kind === 'create_wallet') {
      if (one.walletKind !== kind) throw differs(`The step creates a ${KIND_NAMES[one.walletKind]} wallet.`);
      if (!intent.agent || one.agent !== intent.agent) throw differs(`The step creates a wallet for the agent ${one.agent}: its agent key is not the agent key of this policy.`);
      expected.amount = amount(VAULT_DECIMALS, 'the funding');
      if (one.deposit !== expected.amount) throw differs(`The step moves ${plainDecimal(one.deposit, VAULT_DECIMALS)} of the token into the wallet: its funding is not the amount of your request.`);
      // The server's key is the service's own value at a creation.
      if (!vaultStepHolds(facts, 'create_wallet', {wallet: reading.wallet, agent: one.agent, server: one.server}, expected))
        throw differs('The step creates a wallet with values: its set of values is not the values that you reviewed.');
      return;
    }
    const held = await vaultOnChain(id, reading.wallet, send);
    if (!held) throw mismatch('This wallet does not exist on the network.');
    // An installed wallet keeps its server: the network names it, and a change of values writes it again.
    const installation = {wallet: reading.wallet, agent: intent.agent ?? held.agent, server: held.server};
    if (one.kind === 'update_params' && one.agent !== installation.agent) throw differs(`The step sets the agent ${one.agent}: its agent key is not the agent key of this policy.`);
    if (one.kind === 'update_params' && one.server !== installation.server) throw differs(`The step sets the server ${one.server}, which is not the server of this wallet on the network.`);
    if (one.kind === 'fund') expected.amount = amount(VAULT_DECIMALS, 'the funding');
    if (one.kind === 'fund' && one.amount !== expected.amount) throw differs(does(id, reading));
    if (one.kind === 'withdraw') {
      // A return goes to the owner's own token account of the wallet's token. Its amount is the step's.
      expected.recipient = associatedTokenAccount(intent.owner, facts.mint);
      if (one.to !== expected.recipient) throw differs(`The step moves the funds to the token account ${one.to}, which is not the token account of your account (${expected.recipient}).`);
    }
    if (!vaultStepHolds(facts, one.kind, installation, expected))
      throw differs(one.kind === 'update_params' ? 'The step writes values to the wallet: its set of values is not the values that you reviewed.' : does(id, reading));
    const refusal = await vaultStepRefusal(id, facts, installation, send, kind);
    if (refusal) throw mismatch(refusal);
    return;
  }

  // A Custom wallet's creation, the write of its values and their update.
  const facts = reading.custom, one = facts.step;
  if (intent.walletKind !== 'custom') throw differs(does(id, reading));
  if (token && facts.mint !== token.id) throw differs(`The step is for a wallet of the token ${facts.mint}, which is not the token of this policy.`);
  const creating = one.kind === 'create_wallet' || one.kind === 'write_values' || one.kind === 'commit_values' || (one.kind === 'stage_values' && intent.action === 'create_wallet');
  if (intent.action !== (creating ? 'create_wallet' : 'update_params')) throw differs(does(id, reading));
  // The label of a step that stages values under a change of values, as the rail's runtime names it.
  const action = creating ? 'create_wallet' : one.kind === 'stage_values' ? 'stage_params' : 'update_params';
  const read = (await translated(intent, send)).custom;
  if ('error' in read) throw differs(`The policy that you reviewed makes no Custom wallet on this network: ${read.error}.`);
  // A source with a rules plan runs in the shared rules program of the network, and no other source does.
  const plan = 'plan' in read ? read.plan : null;
  if ((plan !== null) !== isRulesProgram(facts.checkProgram) || (plan !== null && RULES_PROGRAMS[id] !== facts.checkProgram))
    throw differs(plan !== null ? `The step names the check program ${facts.checkProgram}. The policy that you reviewed runs in the shared rules program of this network.`
      : 'The step names the shared rules program. The policy that you reviewed has no rules plan, and its wallet runs a check program of its own.');
  if (creating && (intent.codeHash === undefined || !HASH.test(intent.codeHash))) throw differs('This page names no code hash of your build of the policy, so the code of the wallet cannot be compared with it.');
  const expected: CustomExpected = {kind: 'custom', sourceHash: sourceHash(intent), params: intent.reviewed.params, mint: facts.mint,
    ...(plan === null ? {} : {plan}), ...(intent.codeHash === undefined ? {} : {codeHash: intent.codeHash})};
  let installation: {wallet: string; agent: string; server: string};
  if (one.kind === 'create_wallet') {
    if (!intent.agent || one.agent !== intent.agent) throw differs(`The step creates a wallet for the agent ${one.agent}: its agent key is not the agent key of this policy.`);
    expected.amount = amount(VAULT_DECIMALS, 'the funding');
    if (one.deposit !== expected.amount) throw differs(`The step moves ${plainDecimal(one.deposit, VAULT_DECIMALS)} of the token into the wallet: its funding is not the amount of your request.`);
    if (one.sourceHash !== expected.sourceHash) throw differs('The step writes the hash of another policy source than the one that you reviewed.');
    installation = {wallet: reading.wallet, agent: one.agent, server: one.server};
  } else {
    const held = await vaultOnChain(id, reading.wallet, send);
    if (!held) throw mismatch('This wallet does not exist on the network.');
    installation = {wallet: reading.wallet, agent: intent.agent ?? held.agent, server: held.server};
    if (one.kind === 'update_params' && one.agent !== installation.agent) throw differs(`The step sets the agent ${one.agent}: its agent key is not the agent key of this policy.`);
    if (one.kind === 'update_params' && one.server !== installation.server) throw differs(`The step sets the server ${one.server}, which is not the server of this wallet on the network.`);
    if (one.kind === 'update_params' && one.sourceHash !== expected.sourceHash) throw differs('The step writes the hash of another policy source than the one that you reviewed.');
  }
  if (!customStepHolds(facts, action, installation, expected))
    throw differs(one.kind === 'create_wallet' ? 'The step creates a wallet that the values that you reviewed do not fit.' : 'The step writes values to the wallet: its set of values is not the values that you reviewed.');
  const refusal = await customStepRefusal(id, facts, installation, expected, action, send);
  if (refusal) throw mismatch(refusal);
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
  create_wallet: ['create_wallet', SET_UP_WALLET], fund: ['fund'], update_params: ['update_params', 'stage_params'], pause: ['pause'], resume: ['resume'],
  return: ['return', 'withdraw'], close: ['close'], extend: ['extend'],
};

/**
 * The check that every transaction step passes before the wallet opens: the step is the owner's request. `data.intent`
 * says what the owner asked for; a step without one is not signed. Resolves with the owner's account, which signs.
 * Rejects with `OwnerStepRefused`: `owner_step_differs` with a text that says what the step does and what the owner
 * asked for, `wallet_mismatch` when the wallet on the network does not fit the step, and `network_unavailable` when
 * the network or the translator could not be read. `send` and `now` (Unix seconds) are for tests.
 */
export async function ownerStepCheck(network: string, step: OwnerStep, data: {intent?: unknown; owner?: unknown}, send?: Send, now = Math.floor(Date.now() / 1000)): Promise<string> {
  const id = canonicalNetwork(network);
  const intent = ownerIntentOf(data.intent);
  if (!id || !intent) throw new OwnerStepRefused('This page did not say what you asked for with this step, so the step cannot be compared with your request.');
  if (!canSign(intent.owner) || (typeof data.owner === 'string' && data.owner !== intent.owner)) throw new OwnerStepRefused('This step is for another account than the signed-in owner.');
  const request = asked(intent, id);
  if (step.action === APPROVE_POLICY) throw new OwnerStepRefused(`The step asks you to approve a policy with a signed message, and this check reads a transaction. ${request}`);
  const tx = stepMessage(step);
  if (!tx) throw new OwnerStepRefused(`The step is no transaction that your account alone signs, or its bytes are not the bytes of its hash. ${request}`);
  if (tx.owner !== intent.owner) throw new OwnerStepRefused(`The step is a transaction of the account ${tx.owner}, which is not the signed-in owner. ${request}`);
  try {
    await compare(id, step, tx, intent, send, now);
    // The bytes are the owner's request. The name of the step is the service's word for it, and must fit them.
    if (!LABELS[intent.action].includes(step.action)) throw new OwnerStepRefused(`The step is named ${step.action}. ${request}`);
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
  const token = tokenOf(id, intent);
  const wallet = token && token !== 'unlisted' && intent.agent ? walletAddressOf(intent.owner, token.id, intent.agent) : null;
  if (!wallet) throw differs('This page names no listed token or no agent key of the policy, so the wallet of the approval cannot be told from another wallet.');
  if (intent.wallet !== undefined && intent.wallet !== wallet) throw differs(`This page names the wallet ${intent.wallet}, which is not the wallet of your account and this policy (${wallet}).`);
  const message = approvalMessage(step), approval = policyApproval(message, id);
  if (message === null || !approval) throw differs('The step is no policy approval of this network.');
  if (approval.wallet !== wallet) throw differs(`The approval is for the wallet ${approval.wallet}, which is not the wallet of your account and this policy.`);
  const server = approval.fields.server;
  if (typeof server !== 'string' || !approvalHolds(approval, wallet, intent.reviewed as ReviewedPolicy, {wallet, agent: intent.agent!, server}))
    throw differs('The approval names another policy source, other values, another token or another agent than the ones that you reviewed.');
  return {message, approval, wallet, agent: intent.agent!, server};
}

/**
 * The check of the network right before the wallet signs an approval that `readApproval` read: the wallet is the
 * token account of `signer` and of the approval's token, and its server on the network is the approval's. A wallet
 * that names no delegate takes only a server that the owner's account set it up with before.
 */
export async function approvalCheck(network: string, read: ApprovalReading, signer: string, send?: Send): Promise<void> {
  try {
    const held = await walletOnChain(network, read.wallet, send);
    if (held === 'absent') throw mismatch('This wallet does not exist on the network.');
    if (held === 'foreign') throw mismatch('The wallet\'s address holds an account that is not this wallet\'s token account.');
    if (held.owner !== signer) throw mismatch('This wallet belongs to another owner than the account that signs.');
    const roles = {owner: held.owner, mint: held.mint, agent: read.agent, server: read.server};
    if (held.installation ? held.installation.agent !== read.agent || held.installation.server !== read.server : !await delegateIsSetUp(network, roles, send))
      throw mismatch(held.installation ? 'The server of this wallet on the network differs from the server that the approval names.'
        : 'This wallet names no agent and server on the network, and your account never set it up with the server that the approval names.');
  } catch (error) {
    if (error instanceof OwnerStepRefused) throw error;
    throw new OwnerStepRefused(`${error instanceof Error ? error.message : String(error)} The network could not be read, so this approval cannot be compared with your request. Try again.`, 'network_unavailable');
  }
}
