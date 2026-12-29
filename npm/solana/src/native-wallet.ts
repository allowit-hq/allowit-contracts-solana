/**
 * The Native wallet of an agent on Solana: the owner's token account of one mint for one agent, with an SPL Token
 * multisig of the agent and the server, two of two, as its delegate. The owner opens both accounts from its own key,
 * funds the wallet from its associated token account of the mint and approves the delegate for an allowance, with one
 * signed transaction. No Allowit program runs.
 *
 * The setup moves the amount of the request into the wallet and approves the same amount, and a refill moves its amount
 * into the wallet and raises the allowance by it. The wallet pays from what its token account holds, up to the
 * allowance. Only the owner stops, refills, recovers and closes it. SPL Token closes
 * no multisig: the delegate's deposit stays when the wallet is closed, and a later wallet of the same agent and server
 * reuses the delegate.
 *
 * This module builds the setup exactly as the rail crate does (`crates/allowit-solana/src/native.rs`), reads signed
 * setup bytes back, and returns the installation document that the server registers. `tests/vectors.json` holds what
 * the crate makes, and the tests compare every byte. The SDK's owner workflow keeps the signed setup and decides when
 * to send it again or replace it.
 */
import type {ReviewedPolicy, WalletAsset} from '@allowit/core';
import {base58, base64, concat, equal, hex, readU64, sha256, u32, u64, unbase64, utf8} from './bytes.js';
import {MAX_TRANSACTION_BYTES, address, canSign, compileOwnerStep, ownerStepInstructions, messageBytes, programAddress, readMessage, readWire, verify, withSeed, type Instruction, type Message} from './message.js';
import {assets, canonicalNetwork} from './networks.js';
import {account, accountAt, blockHeight, deposit, freshBlockhash, leastLamports, newestLamports, sendRaw, status, type Send} from './rpc.js';
import {approvalFinalizedAt, approving} from './approvals.js';
import {remember} from './signatures.js';

/** The action of the owner step that sets up the agent's wallet. */
export const SET_UP_WALLET = 'set_up_wallet';
/**
 * The action of the owner step that approves the policy of a wallet. It signs a message and moves nothing. Its
 * payload is the base64 text of the message, as UTF-8, and its hash is the SHA-256 of those bytes.
 */
export const APPROVE_POLICY = 'approve_policy';
export const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const SYSTEM_PROGRAM = '11111111111111111111111111111111';
export const ASSOCIATED_TOKEN_PROGRAM = 'ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL';
export function associatedTokenAccount(holder: string, mint: string): string {
  const owner = address(holder), token = address(TOKEN_PROGRAM)!, asset = address(mint);
  if (!owner || !asset) throw new Error('An associated token account needs a holder and mint.');
  return programAddress([owner, token, asset], ASSOCIATED_TOKEN_PROGRAM).address;
}

export function openOwnerTokenAccount(owner: string, mint: string): Instruction {
  return {program: ASSOCIATED_TOKEN_PROGRAM, data: Uint8Array.of(1),
    accounts: [ws(owner), w(associatedTokenAccount(owner, mint)), r(owner), r(mint), r(SYSTEM_PROGRAM), r(TOKEN_PROGRAM)]};
}
/** SPL Memo, the version that x402 facilitators accept. */
export const MEMO_PROGRAM = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
export const LIGHTHOUSE_PROGRAM = 'L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95';
/** The size of an SPL Token account and of an SPL Token multisig. */
export const TOKEN_ACCOUNT_LEN = 165;
export const MULTISIG_LEN = 355;
/** The most that the network takes for a payment of the wallet, in lamports: the ceiling that an approval may state. */
export const MAX_FEE_LAMPORTS = 20_000;
/**
 * The least fee ceiling that an approval may state, in lamports: the network's fee of one signature. The rail takes no
 * installation whose ceiling is lower (`MIN_FEE_LAMPORTS` of the crate's `config.rs`), since no payment fits under it.
 */
export const MIN_FEE_LAMPORTS = 5_000;
/** The most that one setup approves, in base units of the wallet's token. */
const MAX_ALLOWANCE = 0xffff_ffff_ffff_ffffn;

const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v);

/** The roles of one wallet: the owner's account of `mint` for `agent`, with the delegate of `agent` and `server`. */
export interface Roles {owner: string; mint: string; agent: string; server: string}
/** The addresses that the roles give: the wallet's token account and its delegate, each with its seed. */
export interface WalletAddresses {tokenSeed: string; delegateSeed: string; tokenAccount: string; delegate: string}

/** The off-curve delegate marker that binds a paused allowance to its installation. */
export function pausedDelegateOf({owner, mint, agent, server}: Roles): string {
  return programAddress([utf8('allowit-native-paused-v1'), ...[owner, mint, agent, server].map(key => address(key)!)], TOKEN_PROGRAM).address;
}

/** A `createAccountWithSeed` seed: 32 characters, from a domain tag and the parts that it binds. */
function seed(tag: string, parts: string[]): string {
  const digest = sha256(concat(utf8('allowit-native-v1\0'), utf8(tag), ...parts.map(part => address(part)!)));
  return `${tag[0]}:${hex(digest.subarray(0, 15))}`;
}

/**
 * Checks the roles and derives the wallet's addresses. The owner, the agent and the server are three keys that can
 * sign: with one key as both agent and server, one signature would meet the two-of-two delegate.
 */
export function walletOf({owner, mint, agent, server}: Roles): WalletAddresses {
  for (const [name, key] of [['owner', owner], ['agent', agent], ['server', server]] as const)
    if (!canSign(key)) throw new Error(`The ${name} key is not a key that can sign.`);
  if (!address(mint)) throw new Error('The wallet token is invalid.');
  if (new Set([owner, agent, server]).size !== 3) throw new Error('The owner, the agent and the server are three different keys.');
  // The token account's seed leaves the server out: a new server delegate keeps the account.
  const tokenSeed = seed('token', [mint, agent]), delegateSeed = seed('delegate', [agent, server]);
  return {tokenSeed, delegateSeed, tokenAccount: withSeed(owner, tokenSeed, TOKEN_PROGRAM), delegate: withSeed(owner, delegateSeed, TOKEN_PROGRAM)};
}

/**
 * The wallet address of an owner, a token and an agent, or null for keys that make none: the owner's token account,
 * whose seed leaves the server out. So the owner's account, the token and the agent's key of a request name one wallet.
 */
export function walletAddressOf(owner: string, mint: string, agent: string): string | null {
  if (!canSign(owner) || !canSign(agent) || owner === agent || !address(mint)) return null;
  return withSeed(owner, seed('token', [mint, agent]), TOKEN_PROGRAM);
}

/** What a setup finds at one of the wallet's two addresses. */
export type Found =
  /** No account: create it with its deposit, in lamports. */
  | {nothing: bigint}
  /** A System account with lamports and no data, such as one that someone funded: add the missing deposit and allocate it. */
  | {funded: bigint}
  /** The account is already the one that the wallet needs: reuse it. */
  | 'ready';

const w = (at: string) => ({address: at, signer: false, writable: true});
const r = (at: string) => ({address: at, signer: false, writable: false});
const rs = (at: string) => ({address: at, signer: true, writable: false});
const ws = (at: string) => ({address: at, signer: true, writable: true});
const token = (tag: number, accounts: Instruction['accounts'], rest: Uint8Array | number[] = []): Instruction =>
  ({program: TOKEN_PROGRAM, accounts, data: concat([tag], rest)});
const seedBytes = (text: string) => concat(u64(BigInt(text.length)), utf8(text));

/** The System instructions that open a seeded SPL Token account as `found` requires. */
function open(owner: string, at: string, seedText: string, space: number, found: Found): Instruction[] {
  const [base, program] = [address(owner)!, address(TOKEN_PROGRAM)!];
  if (found === 'ready') return [];
  if ('nothing' in found)
    // CreateAccountWithSeed: base, seed, lamports, space, program; the funder and the base sign.
    return [{program: SYSTEM_PROGRAM, accounts: [ws(owner), w(at), rs(owner)], data: concat(u32(3), base, seedBytes(seedText), u64(found.nothing), u64(BigInt(space)), program)}];
  const out: Instruction[] = [];
  // Transfer of the missing deposit.
  if (found.funded > 0n) out.push({program: SYSTEM_PROGRAM, accounts: [ws(owner), w(at)], data: concat(u32(2), u64(found.funded))});
  // AllocateWithSeed: base, seed, space, program; the base signs.
  out.push({program: SYSTEM_PROGRAM, accounts: [w(at), rs(owner)], data: concat(u32(9), base, seedBytes(seedText), u64(BigInt(space)), program)});
  return out;
}

/**
 * The terms of one setup: the roles, the allowance in base units, what the ledger holds, the memo and the blockhash.
 * `funding`, in base units, moves from the owner's associated token account of the mint into the wallet: 0 or absent
 * moves nothing.
 */
export interface SetupTerms extends Roles {allowance: bigint; decimals: number; token: Found; delegate: Found; tag: string; blockhash: string; funding?: bigint}

/**
 * The setup message: each account that is not ready, with its deposit, then the funding of the wallet from the owner's
 * associated token account, then the approval of the allowance to the delegate, then the memo (the crate's
 * `funded_setup_tagged`, or `setup_tagged` without funding). Only the owner signs, and the owner pays the fee and the
 * deposits.
 */
export function setupMessage(terms: SetupTerms, priced = true): Message {
  const {owner, mint, agent, server, allowance, decimals} = terms;
  const own = walletOf(terms);
  if (allowance < 0n || allowance > MAX_ALLOWANCE || !Number.isInteger(decimals) || decimals < 0 || decimals > 255) throw new Error('The allowance is out of range.');
  const funding = terms.funding ?? 0n;
  if (funding < 0n || funding > MAX_ALLOWANCE) throw new Error('The funding is out of range.');
  const memo = utf8(terms.tag);
  if (memo.length === 0 || memo.length > 256) throw new Error('A transaction tag has 1 to 256 bytes.');
  const ixs = open(owner, own.tokenAccount, own.tokenSeed, TOKEN_ACCOUNT_LEN, terms.token);
  // InitializeAccount3: the owner is in the data, so the instruction needs no signer and no rent account.
  if (terms.token !== 'ready') ixs.push(token(18, [w(own.tokenAccount), r(mint)], address(owner)!));
  ixs.push(...open(owner, own.delegate, own.delegateSeed, MULTISIG_LEN, terms.delegate));
  // InitializeMultisig2: the agent and the server, two of two.
  if (terms.delegate !== 'ready') ixs.push(token(19, [w(own.delegate), r(agent), r(server)], [2]));
  // ApproveChecked: the allowance replaces an earlier one.
  // TransferChecked: the wallet's first tokens, from the owner's associated token account.
  if (funding > 0n) ixs.push(token(12, [w(associatedTokenAccount(owner, mint)), r(mint), w(own.tokenAccount), rs(owner)], concat(u64(funding), [decimals])));
  ixs.push(token(13, [w(own.tokenAccount), r(mint), r(own.delegate), rs(owner)], concat(u64(allowance), [decimals])));
  ixs.push({program: MEMO_PROGRAM, accounts: [], data: memo});
  const message = compileOwnerStep(ixs, owner, terms.blockhash, priced);
  if (1 + 64 * message.signers + messageBytes(message).length > MAX_TRANSACTION_BYTES) throw new Error('The setup transaction is too large.');
  return message;
}

/** The memo of a setup that this package prepares: it names the agent, the server and the time until which the same bytes are sent again. */
const setupTag = (agent: string, server: string, validUntil: number) => `allowit:setup:${agent}:${server}:${validUntil}`;
const SETUP_TAG = /^allowit:setup:([1-9A-HJ-NP-Za-km-z]{32,44}):([1-9A-HJ-NP-Za-km-z]{32,44}):([1-9][0-9]{9})$/;

/** What a setup message does, read from its bytes. */
export interface SetupFacts extends Roles {
  /** The wallet address: the owner's token account. */
  wallet: string;
  delegate: string;
  /** What the delegate may spend, in base units of the token. */
  allowance: bigint;
  /** What the setup moves from the owner's associated token account into the wallet, in base units: 0 for none. */
  funding: bigint;
  decimals: number;
  /** The deposits that the owner pays for accounts that the setup opens, in lamports. */
  deposits: bigint;
  /** What the setup opens at the wallet's address and at its delegate's: the step's own account of the ledger. */
  opens: {token: Found; delegate: Found};
  /** Until when, as a Unix time, the same signed bytes are sent again. The blockhash decides whether they can still run. */
  validUntil: number;
  blockhash: string;
}

/**
 * Reads a setup message. The memo names the agent, the server and the time bound; the approval names the owner, the
 * token, the wallet and the delegate. The bytes are a setup only when the setup builder makes exactly them from what
 * was read: the wallet and the delegate are then the addresses of those roles, and the message holds nothing else.
 */
export function setupOf(messageBytesIn: Uint8Array, parsed: Message): SetupFacts | null {
  try {
    const {instructions: ixs, priced} = ownerStepInstructions(parsed);
    const memo = ixs.at(-1), approve = ixs.at(-2);
    if (parsed.signers !== 1 || !memo || !approve || memo.program !== MEMO_PROGRAM || memo.accounts.length !== 0
      || approve.program !== TOKEN_PROGRAM || approve.data.length !== 10 || approve.data[0] !== 13 || approve.accounts.length !== 4) return null;
    const tag = new TextDecoder('utf-8', {fatal: true}).decode(memo.data);
    const named = SETUP_TAG.exec(tag);
    if (!named) return null;
    const [, agent, server, until] = named;
    const [wallet, mint, delegate, owner] = approve.accounts.map(a => a.address);
    const roles = {owner, mint, agent, server};
    const own = walletOf(roles);
    if (owner !== parsed.keys[0] || own.tokenAccount !== wallet || own.delegate !== delegate) return null;
    // What the setup opens: the kind of each opening and its lamports, by the address that it opens.
    const found = (at: string): Found => {
      const system = ixs.filter(ix => ix.program === SYSTEM_PROGRAM);
      const create = system.find(ix => ix.data.length >= 4 && ix.data[0] === 3 && ix.accounts[1]?.address === at);
      if (create) return {nothing: readU64(create.data, 76)};
      const allocate = system.find(ix => ix.data.length >= 4 && ix.data[0] === 9 && ix.accounts[0]?.address === at);
      if (!allocate) return 'ready';
      const transfer = system.find(ix => ix.data.length === 12 && ix.data[0] === 2 && ix.accounts[1]?.address === at);
      return {funded: transfer ? readU64(transfer.data, 4) : 0n};
    };
    const [tokenFound, delegateFound] = [found(wallet), found(delegate)];
    const allowance = readU64(approve.data, 1), decimals = approve.data[9];
    // The funding, when the instruction before the approval is a token transfer; the rebuilt bytes decide its accounts.
    const fund = ixs.at(-3);
    const funding = fund && fund.program === TOKEN_PROGRAM && fund.data.length === 10 && fund.data[0] === 12 ? readU64(fund.data, 1) : 0n;
    const rebuilt = setupMessage({...roles, allowance, decimals, token: tokenFound, delegate: delegateFound, tag, blockhash: parsed.blockhash, funding}, priced);
    if (!equal(messageBytes(rebuilt), messageBytesIn)) return null;
    const lamports = (f: Found) => f === 'ready' ? 0n : 'nothing' in f ? f.nothing : f.funded;
    return {...roles, wallet, delegate, allowance, funding, decimals, deposits: lamports(tokenFound) + lamports(delegateFound), opens: {token: tokenFound, delegate: delegateFound},
      validUntil: Number(until), blockhash: parsed.blockhash};
  } catch {
    return null;
  }
}

/** One step that the owner takes alone: the crate's `OwnerStep`. */
export type OwnerStepFact =
  /** Approve `allowance` to the wallet's delegate, which replaces the earlier allowance. */
  | {kind: 'approve'; allowance: bigint; decimals: number}
  /**
   * The refill: move `amount` from the owner's associated token account into the wallet and approve the wallet's own
   * delegate for `allowance + amount`. The approval asserts at execution that the wallet names the delegate that it
   * named when the step was prepared (its own multisig, or the address of a pause when `paused`) with `allowance`
   * left. A refill of a paused wallet resumes it.
   */
  | {kind: 'fund'; amount: bigint; allowance: bigint; decimals: number; paused: boolean}
  /** Park the remaining allowance with the owner while the multisig is paused. */
  | {kind: 'pause' | 'resume'; allowance: bigint; decimals: number}
  /** Revoke the delegate: no payment can follow. */
  | {kind: 'stop'}
  | {kind: 'open_owner_token_account'}
  /** Move `amount` from the wallet to the token account `to`. */
  | {kind: 'recover'; to: string; amount: bigint; decimals: number; all?: true}
  /** Close the empty wallet; its deposit returns to the owner. */
  | {kind: 'close'};
/** The most owner steps in one transaction. */
const MAX_OWNER_STEPS = 4;
/** The memo of owner steps: it names the agent and the server of the wallet, then the step's own tag. */
const STEPS_TAG = /^allowit:steps:([1-9A-HJ-NP-Za-km-z]{32,44}):([1-9A-HJ-NP-Za-km-z]{32,44}):([\s\S]+)$/;

/** Require the token balance to equal the quoted amount in the transaction's execution bank. */
export function tokenBalanceGuard(account: string, amount: bigint): Instruction {
  return {program: LIGHTHOUSE_PROGRAM, accounts: [r(account)], data: concat([9, 0, 2], u64(amount), [0])};
}

export function isTokenBalanceGuard(ix: Instruction | undefined): boolean {
  return !!ix && ix.program === LIGHTHOUSE_PROGRAM && ix.data.length === 12
    && ix.data[0] === 9 && ix.data[1] === 0 && ix.data[2] === 2 && ix.data[11] === 0;
}

/**
 * The message of owner steps, as the crate's `Wallet::owner_steps_tagged` makes it: each step on the wallet of
 * `roles`, then a memo that names the agent and the server. Only the owner signs, and the owner pays the fee.
 */
export function ownerStepsMessage(roles: Roles, steps: readonly OwnerStepFact[], tag: string, blockhash: string, priced = true): Message {
  const own = walletOf(roles);
  if (steps.length === 0 || steps.length > MAX_OWNER_STEPS) throw new Error(`An owner transaction has 1 to ${MAX_OWNER_STEPS} steps.`);
  const checked = (value: bigint, decimals: number) => {
    if (value < 0n || value > MAX_ALLOWANCE || !Number.isInteger(decimals) || decimals < 0 || decimals > 255) throw new Error('The amount is out of range.');
    return concat(u64(value), [decimals]);
  };
  const ixs = steps.flatMap((step): Instruction | Instruction[] => {
    switch (step.kind) {
      case 'approve': return token(13, [w(own.tokenAccount), r(roles.mint), r(own.delegate), rs(roles.owner)], checked(step.allowance, step.decimals));
      case 'fund': {
        if (step.amount <= 0n) throw new Error('A refill moves a positive amount.');
        const from = step.paused ? pausedDelegateOf(roles) : own.delegate;
        checked(step.allowance, step.decimals);
        return [
          token(12, [w(associatedTokenAccount(roles.owner, roles.mint)), r(roles.mint), w(own.tokenAccount), rs(roles.owner)], checked(step.amount, step.decimals)),
          {program: LIGHTHOUSE_PROGRAM, accounts: [r(own.tokenAccount)], data: concat([9, 0, 3, 1], address(from)!, [0])},
          {program: LIGHTHOUSE_PROGRAM, accounts: [r(own.tokenAccount)], data: concat([9, 0, 6], u64(step.allowance), [0])},
          token(13, [w(own.tokenAccount), r(roles.mint), r(own.delegate), rs(roles.owner)], checked(step.allowance + step.amount, step.decimals)),
        ];
      }
      case 'pause': case 'resume': {
        const paused = pausedDelegateOf(roles);
        const [from, to] = step.kind === 'pause' ? [own.delegate, paused] : [paused, own.delegate];
        const value = checked(step.allowance, step.decimals);
        // AssertTokenAccount compares the delegate and allowance before the approval that replaces them.
        return [
          {program: LIGHTHOUSE_PROGRAM, accounts: [r(own.tokenAccount)], data: concat([9, 0, 3, 1], address(from)!, [0])},
          {program: LIGHTHOUSE_PROGRAM, accounts: [r(own.tokenAccount)], data: concat([9, 0, 6], u64(step.allowance), [0])},
          token(13, [w(own.tokenAccount), r(roles.mint), r(to), rs(roles.owner)], value),
        ];
      }
      case 'stop': return token(5, [w(own.tokenAccount), rs(roles.owner)]);
      case 'open_owner_token_account': return openOwnerTokenAccount(roles.owner, roles.mint);
      case 'recover': {
        if (!address(step.to) || step.to === own.tokenAccount) throw new Error("A recovery goes to another account than the wallet's own.");
        const toAta = step.to === associatedTokenAccount(roles.owner, roles.mint);
        if (step.all && !toAta) throw new Error("The full balance returns to the owner's associated token account.");
        if (step.amount <= 0n) throw new Error('A recovery moves a positive amount.');
        const transfer = token(12, [w(own.tokenAccount), r(roles.mint), w(step.to), rs(roles.owner)], checked(step.amount, step.decimals));
        if (step.all) return [tokenBalanceGuard(own.tokenAccount, step.amount), transfer];
        if (toAta) return transfer;
        return [{program: LIGHTHOUSE_PROGRAM, accounts: [r(step.to)], data: concat([9, 0, 1], address(roles.owner)!, [0])}, transfer];
      }
      case 'close': return token(9, [w(own.tokenAccount), w(roles.owner), rs(roles.owner)]);
    }
  });
  const memo = utf8(`allowit:steps:${roles.agent}:${roles.server}:${tag}`);
  if (tag.length === 0 || memo.length > 256) throw new Error('A transaction tag has 1 to 256 bytes.');
  ixs.push({program: MEMO_PROGRAM, accounts: [], data: memo});
  return compileOwnerStep(ixs, roles.owner, blockhash, priced);
}

/** What an owner-steps message does, read from its bytes. */
export interface OwnerStepsFacts extends Roles {
  /** The wallet address: the owner's token account. */
  wallet: string;
  delegate: string;
  steps: OwnerStepFact[];
}

/**
 * Reads the owner steps of a wallet of `network`. The memo names the agent and the server; the fee payer is the owner,
 * and the mint is the one that a step names or, for steps that name none, the listed token whose wallet the steps act
 * on. The bytes are owner steps only when `ownerStepsMessage` makes exactly them from what was read: every step then
 * acts on the wallet of those roles and approves only its delegate, and the message holds nothing else.
 */
export function ownerStepsOf(messageBytesIn: Uint8Array, parsed: Message, network: string): OwnerStepsFacts | null {
  try {
    const id = canonicalNetwork(network);
    const {instructions: ixs, priced} = ownerStepInstructions(parsed);
    const memo = ixs.at(-1), body = ixs.slice(0, -1);
    if (!id || parsed.signers !== 1 || !memo || memo.program !== MEMO_PROGRAM || memo.accounts.length !== 0
      || body.length === 0 || body.some(ix => ix.accounts.length === 0)) return null;
    const named = STEPS_TAG.exec(new TextDecoder('utf-8', {fatal: true}).decode(memo.data));
    if (!named) return null;
    const [, agent, server, tag] = named;
    const owner = parsed.keys[0];
    const naming = body.find(ix => ix.program === TOKEN_PROGRAM && (ix.data[0] === 13 || ix.data[0] === 12));
    const mint = naming ? naming.accounts[1]?.address
      : assets(id).find(item => item.symbol !== 'SOL' && walletOf({owner, mint: item.id, agent, server}).tokenAccount === body[0].accounts[0].address)?.id;
    if (!mint) return null;
    const roles = {owner, mint, agent, server};
    const paused = pausedDelegateOf(roles);
    const guarded = body.length === 3 && body[0].program === LIGHTHOUSE_PROGRAM && body[1].program === LIGHTHOUSE_PROGRAM
      && body[2].program === TOKEN_PROGRAM && body[2].data[0] === 13;
    const recoveryGuard = body.findIndex(isTokenBalanceGuard);
    if (recoveryGuard >= 0 && (recoveryGuard > 1 || body.length !== recoveryGuard + 2)) return null;
    const ownerGuard = body.findIndex(ix => ix.program === LIGHTHOUSE_PROGRAM && ix.data[0] === 9 && ix.data[2] === 1);
    // A refill: the transfer from the owner's associated token account, the assertions of the delegate and the
    // allowance that it raises, and the approval. The rebuilt bytes decide every account and value.
    const [fund, delegateGuard, allowanceGuard, approval] = body;
    if (body.length === 4 && fund.program === TOKEN_PROGRAM && fund.data.length === 10 && fund.data[0] === 12
      && delegateGuard.program === LIGHTHOUSE_PROGRAM && delegateGuard.data.length === 37
      && allowanceGuard.program === LIGHTHOUSE_PROGRAM && allowanceGuard.data.length === 12
      && approval.program === TOKEN_PROGRAM && approval.data[0] === 13) {
      const step: OwnerStepFact = {kind: 'fund', amount: readU64(fund.data, 1), allowance: readU64(allowanceGuard.data, 3), decimals: fund.data[9],
        paused: base58(delegateGuard.data.subarray(4, 36)) === paused};
      const rebuilt = ownerStepsMessage(roles, [step], tag, parsed.blockhash, priced);
      if (!equal(messageBytes(rebuilt), messageBytesIn)) return null;
      const own = walletOf(roles);
      return {...roles, wallet: own.tokenAccount, delegate: own.delegate, steps: [step]};
    }
    const steps = (guarded ? body.slice(2) : body.filter((_, i) => i !== recoveryGuard && i !== ownerGuard)).map((ix, index, steps): OwnerStepFact | null => {
      const [kind, length] = [ix.data[0], ix.data.length];
      if (ix.program === ASSOCIATED_TOKEN_PROGRAM && index === 0 && steps[1]?.data[0] === 12) return {kind: 'open_owner_token_account'};
      if (ix.program !== TOKEN_PROGRAM) return null;
      if (kind === 13 && length === 10) {
        const approval = ix.accounts[2]?.address === paused ? 'pause' : guarded ? 'resume' : 'approve';
        return {kind: approval, allowance: readU64(ix.data, 1), decimals: ix.data[9]};
      }
      if (kind === 5 && length === 1) return {kind: 'stop'};
      if (kind === 12 && length === 10 && ix.accounts.length === 4) return {kind: 'recover', to: ix.accounts[2].address,
        amount: readU64(ix.data, 1), decimals: ix.data[9], ...(recoveryGuard === index ? {all: true as const} : {})};
      if (kind === 9 && length === 1) return {kind: 'close'};
      return null;
    });
    if (steps.some(step => step === null)) return null;
    const rebuilt = ownerStepsMessage(roles, steps as OwnerStepFact[], tag, parsed.blockhash, priced);
    if (!equal(messageBytes(rebuilt), messageBytesIn)) return null;
    const own = walletOf(roles);
    return {...roles, wallet: own.tokenAccount, delegate: own.delegate, steps: steps as OwnerStepFact[]};
  } catch {
    return null;
  }
}

/** The token of a wallet as the rail lists it for `network`: an asset with an issuer, which is its mint. SOL is none. */
function listedToken(network: string, asset: WalletAsset | null | undefined): {mint: string; symbol: string; decimals: number} {
  const listed = object(asset) && typeof asset.symbol === 'string' && typeof asset.issuer === 'string'
    ? assets(network).find(item => item.id === asset.issuer && item.symbol === asset.symbol && item.symbol !== 'SOL') : undefined;
  if (!listed) throw new Error('The wallet token is not a token that this network lists. A Solana wallet holds one listed token.');
  return {mint: listed.id, symbol: listed.symbol, decimals: listed.decimals};
}

/** Base units of a decimal amount with at most `decimals` decimals, or null. */
export function units(amount: unknown, decimals: number): bigint | null {
  const match = typeof amount === 'string' ? new RegExp(`^([0-9]{1,15})(?:\\.([0-9]{1,${decimals}}))?$`).exec(amount) : null;
  return match ? BigInt(match[1]) * 10n ** BigInt(decimals) + BigInt((match[2] ?? '').padEnd(decimals, '0')) : null;
}
/** Decimal text of base units as a person writes it: no trailing zeros. */
export function plainDecimal(value: bigint, decimals: number): string {
  const scale = 10n ** BigInt(decimals), fraction = (value % scale).toString().padStart(decimals, '0').replace(/0+$/, '');
  return `${value / scale}${fraction ? `.${fraction}` : ''}`;
}

/**
 * What a setup finds at `at`, for an account of `length` bytes that is ready when `ready` says so: the deposit that
 * the finalized bank asks for an account that is not there, the rest of it for a System account that someone funded,
 * or nothing for the account itself. Null for another account. An unreadable node throws.
 */
async function foundAt(network: string, at: string, length: number, ready: (data: Uint8Array) => boolean, send?: Send, minContextSlot?: number): Promise<Found | null> {
  const [needs, seen] = [await deposit(network, length, send), await accountAt(network, at, minContextSlot, send)];
  if (!seen || (seen.lamports === 0n && seen.data.length === 0)) return {nothing: needs};
  if (seen.owner === SYSTEM_PROGRAM && seen.data.length === 0) return {funded: needs > seen.lamports ? needs - seen.lamports : 0n};
  if (seen.owner === TOKEN_PROGRAM && ready(seen.data)) return 'ready';
  return null;
}
async function find(network: string, at: string, length: number, ready: (data: Uint8Array) => boolean, what: string, send?: Send): Promise<Found> {
  const found = await foundAt(network, at, length, ready, send);
  if (found === null) throw new Error(`The ${what} address holds another account. Nothing was signed.`);
  return found;
}
/**
 * What a setup of `roles` must open at the wallet's address and at its delegate's, as the finalized bank holds them
 * now (`prepareSetup` builds the setup from the same reads). Null at an address that holds another account.
 */
export async function setupFound(network: string, roles: Roles, send?: Send, minContextSlot?: number): Promise<{token: Found | null; delegate: Found | null}> {
  const own = walletOf(roles);
  return {
    token: await foundAt(network, own.tokenAccount, TOKEN_ACCOUNT_LEN, data => isTokenAccount(data, roles.mint, roles.owner), send, minContextSlot),
    delegate: await foundAt(network, own.delegate, MULTISIG_LEN, data => isDelegate(data, roles.agent, roles.server), send),
  };
}
/** Whether two findings ask the same of a setup: the same kind of opening with the same lamports. */
export function sameFound(a: Found | null, b: Found | null): boolean {
  if (a === null || b === null || a === 'ready' || b === 'ready') return a !== null && a === b;
  return 'nothing' in a ? 'nothing' in b && a.nothing === b.nothing : 'funded' in b && a.funded === b.funded;
}
/** Whether this initialized, unfrozen account holds the mint under the owner's token authority. */
export function ownerTokenAccount(data: Uint8Array, mint: string, owner: string): boolean {
  return data.length === TOKEN_ACCOUNT_LEN && data[108] === 1
    && equal(data.subarray(0, 32), address(mint)!) && equal(data.subarray(32, 64), address(owner)!);
}

/** Whether `data` is the wallet's token account, which the owner must also be able to close. */
export function isTokenAccount(data: Uint8Array, mint: string, owner: string): boolean {
  if (!ownerTokenAccount(data, mint, owner)) return false;
  const close = data.subarray(129, 133);
  return equal(close, Uint8Array.of(0, 0, 0, 0))
    || (equal(close, Uint8Array.of(1, 0, 0, 0)) && equal(data.subarray(133, 165), address(owner)!));
}
/** Whether `data` is the wallet's delegate: an initialized multisig of exactly the agent and the server, two of two. */
function isDelegate(data: Uint8Array, agent: string, server: string): boolean {
  return data.length === MULTISIG_LEN && data[0] === 2 && data[1] === 2 && data[2] === 1
    && equal(data.subarray(3, 35), address(agent)!) && equal(data.subarray(35, 67), address(server)!);
}

/** The roles and allowance of a wallet's setup. */
export interface SetupInput {
  network: string;
  /** The owner's key. It pays for the setup and signs it. */
  owner: string;
  agent: string;
  /** The server's key on this network. */
  server: string;
  /** What the agent and the server may spend together, as decimal text in the wallet's token. */
  amount: string;
  /** The token that the wallet holds, from the policy that the owner reviewed: its code and, as its issuer, its mint. */
  asset?: WalletAsset | null | undefined;
  fetch?: Send;
  now?: () => number;
}
/** A setup prepared for the owner's signature. */
export interface PreparedSetup {
  /** The wallet address: the owner's token account. */
  wallet: string;
  /** The step that the owner's wallet signs: its payload is the base64 text of the exact setup message. */
  step: {action: string; payload: string; hash: string; expiresAt: number};
  /** Checks that `ownerSigned` is this transaction with the owner's one signature, and returns the bytes to send. */
  complete(ownerSigned: string): string;
}

/** The hash of a step: the SHA-256 of the message that the owner signs, as lowercase hexadecimal. */
export const messageHash = (message: Uint8Array): string => hex(sha256(message));

/**
 * The refusal of a step whose owner holds less than it takes: Core's `OWNER_BALANCE_LOW`. It is less of the wallet's
 * token than a setup or a refill moves, or less SOL than the network fee and the deposits of the step.
 */
export const OWNER_BALANCE_LOW = 'owner_balance_low';
/** The least lamports that a plain account keeps, at the rate that Solana started with. The network can lower it. */
const LEAST_LAMPORTS = 890_880n;

/**
 * Why the account `owner` cannot pay for a step that costs the network fee of one signature and `deposits` lamports, or
 * null when it can. The same rules as the crate's `owner_sol.rs`: the account must hold what the step takes, and an
 * account at or above the network's minimum for an account stays there or ends at exactly 0. A read that fails refuses
 * nothing: the node decides then. `balance` is a read of `newestLamports` that the caller started already.
 */
export async function solRefusal(network: string, owner: string, deposits: bigint, send?: Send,
  balance: Promise<bigint | null> = newestLamports(network, owner, send)): Promise<string | null> {
  const held = await balance, fee = BigInt(MIN_FEE_LAMPORTS), spent = fee + deposits;
  if (held === null || held >= spent + LEAST_LAMPORTS) return null;
  const least = await leastLamports(network, send);
  if (held >= spent && (least === null || held === spent || held < least || held - spent >= least)) return null;
  const sol = (lamports: bigint) => `${plainDecimal(lamports, 9)} SOL`, kept = least ?? LEAST_LAMPORTS;
  return `Your account holds ${sol(held)}, and this step needs ${sol(spent + kept)} in it: ${deposits > 0n ? `${sol(deposits)} for account deposits, ` : ''}${sol(fee)} for the network fee and ${sol(kept)} that the network requires an account to keep. Add SOL to your account and try again. Nothing was signed.`;
}

/**
 * What the owner's associated token account of `mint` holds, in base units: 0 when it is not open, or holds another
 * account than a token account of the owner and the mint. A setup and a refill move their tokens from it. An
 * unreadable node throws.
 */
export async function ownerTokensOf(network: string, owner: string, mint: string, send?: Send): Promise<bigint> {
  const tokens = await account(network, associatedTokenAccount(owner, mint), send);
  return tokens && tokens.owner === TOKEN_PROGRAM && ownerTokenAccount(tokens.data, mint, owner) ? readU64(tokens.data, 64) : 0n;
}

/**
 * Prepares the setup of the wallet of an agent: one transaction on a confirmed blockhash, built from what the
 * finalized bank holds at the wallet's two addresses. It funds the wallet with `amount` from the owner's associated
 * token account of the token and approves the same amount to the delegate, so the wallet can pay once it is set up.
 * An owner whose associated token account holds less is refused with `OWNER_BALANCE_LOW` before anything is signed, and
 * so is an owner whose account holds less SOL than the fee and the deposits of the setup.
 * Only the owner signs it. The step expires when the blockhash does: the time that it states is the life that is left.
 */
export async function prepareSetup({network, owner, agent, server, amount, asset, fetch: send, now = Date.now}: SetupInput): Promise<PreparedSetup> {
  const id = canonicalNetwork(network);
  if (!id) throw new Error('Select a supported Solana network.');
  const held = listedToken(id, asset);
  const allowance = units(amount, held.decimals);
  if (allowance === null || allowance > MAX_ALLOWANCE) throw new Error(`Enter an amount of ${held.symbol} with at most ${held.decimals} decimals.`);
  const roles = {owner, mint: held.mint, agent, server};
  const own = walletOf(roles);
  const tokenFound = await find(id, own.tokenAccount, TOKEN_ACCOUNT_LEN, data => isTokenAccount(data, held.mint, owner), 'wallet', send);
  const delegateFound = await find(id, own.delegate, MULTISIG_LEN, data => isDelegate(data, agent, server), 'delegate', send);
  if (allowance > 0n) {
    const balance = await ownerTokensOf(id, owner, held.mint, send);
    if (balance < allowance)
      throw Object.assign(new Error(`Your account holds ${plainDecimal(balance, held.decimals)} ${held.symbol}, less than the ${plainDecimal(allowance, held.decimals)} ${held.symbol} that the setup moves into the wallet. Add ${held.symbol} to your account and try again. Nothing was signed.`),
        {code: OWNER_BALANCE_LOW});
  }
  const pays = (opened: Found) => opened === 'ready' ? 0n : 'nothing' in opened ? opened.nothing : opened.funded;
  const short = await solRefusal(id, owner, pays(tokenFound) + pays(delegateFound), send);
  if (short !== null) throw Object.assign(new Error(short), {code: OWNER_BALANCE_LOW});
  const {blockhash, at: validAt, endsAt} = await freshBlockhash(id, now, send);
  const validUntil = Math.floor(endsAt / 1000);
  const message = messageBytes(setupMessage({...roles, allowance, funding: allowance, decimals: held.decimals, token: tokenFound, delegate: delegateFound, tag: setupTag(agent, server, validUntil), blockhash}));
  const hash = messageHash(message);
  return {
    wallet: own.tokenAccount,
    step: {action: SET_UP_WALLET, payload: base64(message), hash, expiresAt: validUntil},
    complete(ownerSigned: string): string {
      const signed = readWire(unbase64(ownerSigned) ?? new Uint8Array());
      if (!signed || signed.signatures.length !== 1 || !equal(signed.message, message)) throw new Error('The wallet returned another transaction. Nothing was sent.');
      if (!verify(owner, message, signed.signatures[0]))
        throw new Error('The wallet signed with another account than the owner. Nothing was saved or sent; sign with the owner account.');
      remember(hash, signed.signatures[0]);
      // A setup approves the wallet's delegate: no other approval of the wallet is signed in this browser until it is
      // final or lapsed (`approvals.ts`).
      approving(id, own.tokenAccount, hash, blockhash, signed.signatures[0], validAt);
      return ownerSigned;
    },
  };
}

/**
 * What signed setup bytes are: their hash, their roles, the token of their wallet, the amount that they move into the
 * wallet (`amount`, the funding: "0" for a setup that funds nothing), as decimal text, and the time until which they
 * are sent again. Null for bytes that are no setup of this network
 * with its owner's signature. The signed bytes decide; saved metadata is unsigned.
 */
export function signedSetupOf(signedPayload: string, network: string): {hash: string; owner: string; wallet: string; agent: string; server: string; validUntil: number; asset: WalletAsset; amount: string; signature: Uint8Array; blockhash: string} | null {
  const id = canonicalNetwork(network);
  const signed = id ? readWire(unbase64(signedPayload) ?? new Uint8Array()) : null;
  const setup = signed ? setupOf(signed.message, signed.parsed) : null;
  if (!id || !signed || !setup || signed.signatures.length !== 1 || !verify(setup.owner, signed.message, signed.signatures[0])) return null;
  const listed = assets(id).find(item => item.id === setup.mint && item.symbol !== 'SOL');
  if (!listed || listed.decimals !== setup.decimals) return null;
  const hash = messageHash(signed.message);
  remember(hash, signed.signatures[0]);
  return {hash, owner: setup.owner, wallet: setup.wallet, agent: setup.agent, server: setup.server, validUntil: setup.validUntil,
    asset: {symbol: listed.symbol, issuer: listed.id}, amount: plainDecimal(setup.funding, listed.decimals), signature: signed.signatures[0], blockhash: setup.blockhash};
}

/**
 * The installation of the wallet of a request, as the host states it: the wallet and the agent and server of its
 * delegate. An owner step or a policy approval is checked against it, never against the roles that the step or the
 * approval names itself: the wallet's address binds its owner, token and agent, and leaves the server out.
 */
export interface Installation {wallet: string; agent: string; server: string}
/** The installation in `value`, or null for anything else: a wallet address and two different keys that can sign. */
export function installationOf(value: unknown): Installation | null {
  if (!object(value)) return null;
  const {wallet, agent, server} = value;
  return typeof wallet === 'string' && address(wallet) && canSign(agent) && canSign(server) && agent !== server
    ? {wallet, agent: agent as string, server: server as string} : null;
}
/**
 * Whether `value` states an installation, valid or not: a host that names a wallet, an agent or a server states one,
 * also with an empty value. Such a value is then held to `installationOf` and never left to the network.
 */
export function statesInstallation(value: unknown): boolean {
  return object(value) && ['wallet', 'agent', 'server'].some(key => key in value);
}
/** An installation as the network holds it, with the owner and the mint of its token account. */
export interface HeldInstallation extends Installation {owner: string; mint: string}

/**
 * The installation of `wallet` as the finalized bank holds it, or null when the bank does not establish one. The
 * wallet is a token account that names its delegate; the delegate is a two-of-two SPL Token multisig, whose signers
 * are the agent and the server. They are the wallet's roles only when the rail's own addresses of the account's owner
 * and mint with that agent and server are this wallet and this delegate: any other delegate is not the wallet's.
 * A wallet without a delegate (never approved, or stopped) names no server, and the bank establishes nothing for it.
 * An unreadable node throws.
 */
export async function installationOnChain(network: string, wallet: string, send?: Send): Promise<HeldInstallation | null> {
  const held = await walletOnChain(network, wallet, send);
  return typeof held === 'object' ? held.installation : null;
}
/**
 * What the finalized bank holds at a wallet's address: nothing (`absent`), an account that is not a wallet's token
 * account as the rail knows it (`foreign`), or the token account with its owner, its mint, whether it names a delegate
 * and the installation that this delegate establishes (`installationOnChain`). A delegate that is not the rail's
 * multisig of an agent and a server establishes none: `delegated` is then true and `installation` null.
 * An unreadable node throws.
 */
export type HeldWallet = 'absent' | 'foreign' | {owner: string; mint: string; delegated: boolean; installation: HeldInstallation | null; delegateAddress?: string;
  /** What the named delegate may still spend, in base units: 0 without a delegate. */
  allowance: bigint;
  /** What the token account holds, in base units. */
  balance: bigint};
/**
 * Whether the delegate address of `roles` is free for them: no account sits there, or the rail's two-of-two multisig
 * of exactly their agent and server. An approval names the delegate by its address alone, so an account there with
 * other signers would get the allowance. An unreadable node throws.
 */
export async function delegateIsTheirs(network: string, roles: Roles, send?: Send): Promise<boolean> {
  const held = await account(network, walletOf(roles).delegate, send);
  return !held || (held.owner === TOKEN_PROGRAM && isDelegate(held.data, roles.agent, roles.server));
}
/**
 * Whether the delegate address of `roles` holds the rail's two-of-two multisig of exactly their agent and server. The
 * address is an account of the owner's key, so only a transaction that the owner signed opened it: the owner set this
 * wallet up with this server before. An unreadable node throws.
 */
export async function delegateIsSetUp(network: string, roles: Roles, send?: Send): Promise<boolean> {
  const held = await account(network, walletOf(roles).delegate, send);
  return !!held && held.owner === TOKEN_PROGRAM && isDelegate(held.data, roles.agent, roles.server);
}
/** Whether `facts` are the owner steps of the action `action` of the request. */
export function stepsAre(facts: OwnerStepsFacts, action: string): boolean {
  const [first, second, third] = facts.steps;
  const toOwner = (step: OwnerStepFact | undefined) =>
    step?.kind === 'recover' && step.to === associatedTokenAccount(facts.owner, facts.mint);
  const guardedReturn = facts.steps.length >= 2 && first.kind === 'open_owner_token_account' && toOwner(second);
  switch (action) {
    // A refill moves a positive amount into the wallet and raises the allowance by it.
    case 'fund': return facts.steps.length === 1 && first.kind === 'fund' && first.amount > 0n;
    case 'pause': case 'resume': return facts.steps.length === 1 && first.kind === action;
    // Idempotent ATA creation also checks its existing authority and mint at execution.
    case 'return': return facts.steps.length === 2 && guardedReturn;
    case 'withdraw': return facts.steps.length === 1 && first.kind === 'recover' && !toOwner(first)
      || facts.steps.length === 2 && guardedReturn;
    case 'close': return facts.steps.length === 1 && first.kind === 'close'
      || facts.steps.length === 3 && guardedReturn && third.kind === 'close';
    default: return false;
  }
}

/** Check the token authority of the recovery destination. A guarded return may create the owner's ATA. */
export async function checkReturnAccount(network: string, facts: OwnerStepsFacts, send?: Send): Promise<void> {
  const recover = facts.steps.find(step => step.kind === 'recover');
  if (!recover) return;
  const held = await account(network, recover.to, send);
  if (facts.steps[0].kind === 'open_owner_token_account'
    && (!held || (held.owner === SYSTEM_PROGRAM && held.data.length === 0))) return;
  if (!held || held.owner !== TOKEN_PROGRAM || !ownerTokenAccount(held.data, facts.mint, facts.owner)) {
    throw Object.assign(new Error("The destination token account does not belong to this owner. Nothing was signed."), {code: 'wallet_mismatch'});
  }
}

/** Check the allowance on the owner's endpoint just before a pause or resume signature. */
export async function checkPauseAllowance(network: string, facts: OwnerStepsFacts, action: string, send?: Send): Promise<void> {
  const step = facts.steps[0];
  if (action !== 'pause' && action !== 'resume') return;
  if (step.kind !== action) throw new Error('This step does not preserve the allowance.');
  const held = await account(network, facts.wallet, send);
  const delegate = action === 'pause' ? facts.delegate : pausedDelegateOf(facts);
  if (!held || held.owner !== TOKEN_PROGRAM || !isTokenAccount(held.data, facts.mint, facts.owner)
    || !equal(held.data.subarray(72, 76), Uint8Array.of(1, 0, 0, 0))
    || base58(held.data.subarray(76, 108)) !== delegate || readU64(held.data, 121) !== step.allowance) {
    throw new Error("The wallet's saved allowance changed. Prepare this step again.");
  }
  if (action === 'pause') return;
  const multisig = await account(network, facts.delegate, send);
  if (!multisig || multisig.owner !== TOKEN_PROGRAM || !isDelegate(multisig.data, facts.agent, facts.server)) {
    throw new Error("The wallet's multisig differs from its installed roles.");
  }
}
export async function walletOnChain(network: string, wallet: string, send?: Send): Promise<HeldWallet> {
  if (!address(wallet)) return 'foreign';
  const held = await accountAt(network, wallet, approvalFinalizedAt(network, wallet), send);
  if (!held) return 'absent';
  if (held.owner !== TOKEN_PROGRAM || held.data.length !== TOKEN_ACCOUNT_LEN) return 'foreign';
  const [mint, owner, delegate] = [base58(held.data.subarray(0, 32)), base58(held.data.subarray(32, 64)), base58(held.data.subarray(76, 108))];
  // The wallet's token account as the rail knows it: initialized, not frozen, and closable by its owner alone.
  if (!isTokenAccount(held.data, mint, owner)) return 'foreign';
  const delegated = equal(held.data.subarray(72, 76), Uint8Array.of(1, 0, 0, 0));
  const none = {owner, mint, delegated, installation: null, allowance: delegated ? readU64(held.data, 121) : 0n, balance: readU64(held.data, 64)};
  if (!delegated) return none;
  const signers = await account(network, delegate, send);
  if (!signers || signers.owner !== TOKEN_PROGRAM || signers.data.length !== MULTISIG_LEN
    || signers.data[0] !== 2 || signers.data[1] !== 2 || signers.data[2] !== 1) return {...none, delegateAddress: delegate};
  const [agent, server] = [base58(signers.data.subarray(3, 35)), base58(signers.data.subarray(35, 67))];
  if (!canSign(agent) || !canSign(server) || agent === server) return none;
  const own = walletOf({owner, mint, agent, server});
  return own.tokenAccount === wallet && own.delegate === delegate ? {...none, installation: {wallet, agent, server, owner, mint}} : none;
}

/** Whether owner steps act on the wallet of `installation`, with its agent and server: their delegate is then its delegate. */
export function stepsHold(facts: OwnerStepsFacts, installation: unknown): boolean {
  const stated = installationOf(installation);
  return stated !== null && facts.wallet === stated.wallet && facts.agent === stated.agent && facts.server === stated.server;
}

/**
 * The refill step of a wallet, as the server builds it: owner steps of one refill, which moves tokens from the owner's
 * associated token account into the wallet that the memo's roles name and raises the allowance of its own delegate.
 * Null for any other payload, an approval of another delegate or of another token account among them. The payload is
 * the base64 text of the message.
 */
function refillOf(payload: string, network: string): OwnerStepsFacts | null {
  const bytes = unbase64(payload);
  const parsed = bytes ? readMessage(bytes) : null;
  const facts = bytes && parsed ? ownerStepsOf(bytes, parsed, network) : null;
  return facts && facts.steps.length === 1 && facts.steps[0].kind === 'fund' ? facts : null;
}
const assetLabel = (asset: {symbol: string; issuer: string | null}) => asset.issuer === null ? asset.symbol : `${asset.symbol} (mint ${asset.issuer})`;

/**
 * Checks the token of a wallet's bytes against `asset`, the token of the reviewed policy: Core's
 * `keypairSetup.checkAsset`. `payload` is signed setup bytes, which must set up a wallet of that token, or the refill
 * step that the server prepared, which must approve it. Throws an error whose `code` is `asset_mismatch` otherwise,
 * for a payload that is neither, and when `asset` is no token that the network lists. A refill step must approve the
 * delegate of the wallet that its memo names, on that wallet (`ownerStepsOf`), and that wallet, agent and server must
 * be the ones of `installation`, the wallet of the request: without it, no refill step holds.
 */
export function checkAsset(payload: string, network: string, asset?: WalletAsset | null, installation?: Installation | null): void {
  const refused = (message: string) => Object.assign(new Error(message), {code: 'asset_mismatch'});
  const id = canonicalNetwork(network);
  let expected: ReturnType<typeof listedToken>;
  try {
    if (!id) throw new Error();
    expected = listedToken(id, asset);
  } catch {
    throw refused('The asset of the reviewed policy is not a token that this Solana network lists. Nothing was signed; a saved setup stays saved.');
  }
  const want = {symbol: expected.symbol, issuer: expected.mint};
  const setup = signedSetupOf(payload, network);
  if (setup) {
    if (setup.asset.issuer !== expected.mint)
      throw refused(`The signed wallet setup is for ${assetLabel(setup.asset)}, and the reviewed policy pays in ${assetLabel(want)}. It stays saved; resume the policy of that setup.`);
    return;
  }
  const refill = refillOf(payload, network);
  if (!refill) throw refused('These bytes are neither a signed wallet setup nor a wallet refill step of this network, so their token cannot be read. Nothing was signed; a saved setup stays saved.');
  if (!installationOf(installation))
    throw refused('The installation of this policy (its wallet, agent and server) was not given, so the refill step that the Allowit server prepared cannot be checked against it. Nothing was signed.');
  if (!stepsHold(refill, installation))
    throw refused(`The refill step that the Allowit server prepared names the wallet ${refill.wallet} with the agent ${refill.agent} and the server ${refill.server}, which is not the installation of this policy. Nothing was signed; prepare the refill again.`);
  if (refill.mint !== expected.mint) throw refused(`The refill step moves the token ${refill.mint}, and the reviewed policy pays in ${assetLabel(want)}. Nothing was signed.`);
}

/**
 * Sends signed setup bytes and waits until the finalized bank holds them. The ledger of the successful transaction (the
 * block height of its block), or
 * null without a certain answer: a refused send, a failed transaction and a wait that ends early are all null, and the
 * workflow settles them from the saved bytes.
 */
export async function sendSetup(network: string, signedPayload: string, hash: string, send?: Send, wait: (ms: number) => Promise<void> = ms => new Promise(done => setTimeout(done, ms))): Promise<number | null> {
  const setup = signedSetupOf(signedPayload, network);
  if (!setup || setup.hash !== hash) return null;
  const signature = base58(setup.signature);
  // A refusal proves nothing: the node may already hold the transaction. The status below decides.
  await sendRaw(network, signedPayload, send).catch(() => null);
  for (let attempt = 0; attempt < 30; attempt++) {
    const seen = await status(network, signature, send).catch(() => null);
    if (seen?.status?.finalized) {
      if (seen.status.failed) return null;
      // The ledger of the setup is the block height of its block, as the server's receipts name a ledger.
      const ledger = await blockHeight(network, seen.status.slot, send).catch(() => null);
      if (ledger !== null) return ledger;
    }
    await wait(2_000);
  }
  return null;
}

/**
 * The installation document of a wallet, as the server registers it: the document of the rail crate's own setup
 * (`owner_client::installation`). It names the roles and the token and holds no policy yet; the server binds the
 * owner's approved policy to it. The server reads the wallet from the ledger and refuses a document that it does not
 * match.
 */
export function walletConfiguration(network: string, wallet: string, owner: string, agent: string, server: string, asset?: WalletAsset | null): Record<string, unknown> {
  const id = canonicalNetwork(network);
  if (!id) throw new Error('Select a supported Solana network.');
  const held = listedToken(id, asset);
  if (walletOf({owner, mint: held.mint, agent, server}).tokenAccount !== wallet) throw new Error('The wallet is not the token account of these roles.');
  return {
    network: id, policyInstance: nativePolicyInstance(id, wallet), wallet, owner, agent, server, route: 'native',
    mint: held.mint, assetSymbol: held.symbol, decimals: held.decimals, policySource: '', sourceHash: hex(sha256(new Uint8Array())),
    moduleDigest: hex(new Uint8Array(32)), params: {}, maxFeeLamports: MAX_FEE_LAMPORTS,
  };
}
/** The name of a wallet's installation: of its network and its address, so a second setup of the wallet names the same one. */
export const nativePolicyInstance = (network: string, wallet: string): string =>
  hex(sha256(concat(utf8('allowit-solana-installation-v1\0'), utf8(network), [0], address(wallet)!)));

/** Canonical text of a JSON value: object keys in code-unit order at every level. */
export function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (object(value)) return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  return JSON.stringify(value) ?? 'null';
}

const APPROVAL_TITLE = 'Allowit: I approve this policy source for my wallet.';
/** What a policy approval message approves: the policy and its revision, the wallet, the source and the values. */
export interface PolicyApproval {policyId: string; revision: number; network: string; wallet: string; source: string; sourceHash: string; paramsHash: string;
  params: Record<string, unknown>;
  /** Every field of the message, as the owner's wallet signs it. */
  fields: Record<string, unknown>}

/**
 * Reads the exact text of a policy approval of `network`: its title line, then the JSON of the approval, with no
 * space and no key twice. Any other text is null: another title, a text that is not the plain form of its own
 * content, another network or route, or a source or values whose hash differs from the hash that the message states.
 */
export function policyApproval(message: unknown, network: string): PolicyApproval | null {
  const id = canonicalNetwork(network);
  if (typeof message !== 'string' || !id || message.length > 262_144) return null;
  const at = message.indexOf('\n');
  if (at < 0 || message.slice(0, at) !== APPROVAL_TITLE) return null;
  const text = message.slice(at + 1);
  // The text is its own content written once: the server's key order is kept, and nothing else is.
  if (!plainJson(text)) return null;
  let value: unknown;
  try {value = JSON.parse(text);} catch {return null;}
  if (!object(value)) return null;
  const {policyId, revision, wallet, source, sourceHash, paramsHash, params} = value;
  if (value.route !== 'native' || value.network !== id || typeof policyId !== 'string' || !policyId || policyId.length > 128
    || !Number.isSafeInteger(revision) || (revision as number) <= 0 || typeof wallet !== 'string' || !address(wallet)
    || typeof source !== 'string' || typeof sourceHash !== 'string' || hex(sha256(utf8(source))) !== sourceHash
    || typeof paramsHash !== 'string' || !object(params) || hex(sha256(utf8(canonical(params)))) !== paramsHash) return null;
  return {policyId, revision: revision as number, network: id, wallet, source, sourceHash, paramsHash, params, fields: value};
}

/**
 * Whether `text` is the plain form of a JSON value: no space, every string and number written as `JSON.stringify`
 * writes it, and no key twice in an object. The keys of an object stand in any order: the rail writes them in the
 * order of their code units, `"10"` before `"2"`, and `JSON.stringify` writes keys that are whole numbers first and
 * by their value, so writing a parsed value again does not give the rail's own text back.
 */
export function plainJson(text: string): boolean {
  const string = /"(?:[^"\\]|\\.)*"/y, number = /-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/y, word = /true|false|null/y;
  let at = 0;
  /** The token of `pattern` at the place of the read, if it is the plain form of its own value. */
  const token = (pattern: RegExp): string | null => {
    pattern.lastIndex = at;
    const found = pattern.exec(text)?.[0];
    if (found === undefined) return null;
    try {
      if (JSON.stringify(JSON.parse(found)) !== found) return null;
    } catch {
      return null;
    }
    at += found.length;
    return found;
  };
  const take = (char: string): boolean => text[at] === char && (at++, true);
  // The rail's reader takes at most 128 levels, and no approval comes near it.
  const value = (depth: number): boolean => {
    if (depth > 128) return false;
    if (take('[')) {
      if (take(']')) return true;
      do if (!value(depth + 1)) return false; while (take(','));
      return take(']');
    }
    if (take('{')) {
      if (take('}')) return true;
      const keys = new Set<string>();
      do {
        const key = token(string);
        if (key === null || keys.has(key) || !take(':') || !value(depth + 1)) return false;
        keys.add(key);
      } while (take(','));
      return take('}');
    }
    return token(string) !== null || token(number) !== null || token(word) !== null;
  };
  return value(0) && at === text.length;
}

const HASH32 = /^[0-9a-f]{64}$/;
/**
 * Whether a policy approval of `wallet` is exactly what the owner reviewed. Every field that the wallet signs is
 * checked. The policy and its revision come from the service. The source, rules, values and tier must be the reviewed
 * ones, and a Native wallet has no tier. The network, wallet and route must be the wallet's own, the token must be the
 * token of the reviewed policy, and the fee ceiling is within the rail's bounds. The agent and the server must be the ones of
 * `installation`, the installation of `wallet` that the host states: the wallet address binds the agent and leaves
 * the server out, so an approval's own agent and server prove nothing. Without the installation, no approval holds.
 * An installed policy can name its own instance. For a new setup the instance defaults to the wallet-derived one;
 * a change of the values of an installed policy states its instance (`readApproval` refuses one that states none).
 * The rail checks the module digest against the installation when it validates the signed approval.
 * Any other field, or any other value, is refused.
 */
export function approvalHolds(approval: PolicyApproval, wallet: string, reviewed: ReviewedPolicy, installation?: Installation | null, policyInstance?: string): boolean {
  let held: ReturnType<typeof listedToken>;
  try {
    held = listedToken(approval.network, reviewed.asset);
  } catch {
    return false;
  }
  const stated = installationOf(installation);
  if (!stated || stated.wallet !== wallet) return false;
  const f = approval.fields;
  const instance = policyInstance ?? nativePolicyInstance(approval.network, wallet);
  if (!HASH32.test(instance) || typeof f.moduleDigest !== 'string' || !HASH32.test(f.moduleDigest)) return false;
  const expected: Record<string, unknown> = {
    policyId: approval.policyId, revision: approval.revision, network: approval.network, wallet, route: 'native', mint: held.mint,
    policyInstance: instance, moduleDigest: f.moduleDigest,
    source: reviewed.source, sourceHash: hex(sha256(utf8(reviewed.source))), params: reviewed.params,
    paramsHash: hex(sha256(utf8(canonical(reviewed.params)))), rules: reviewed.rules === undefined ? f.rules : reviewed.rules,
    tier: null, language: f.language, agent: stated.agent, server: stated.server, maxFeeLamports: f.maxFeeLamports,
  };
  const keys = Object.keys(f).filter(key => key !== 'irHash');
  // Only the fields of `expected` itself count: a name that every object inherits is no field of an approval.
  return keys.length === Object.keys(expected).length && keys.every(key => Object.hasOwn(expected, key) && canonical(f[key]) === canonical(expected[key]))
    && (reviewed.tier === undefined || reviewed.tier === null)
    && typeof f.language === 'string' && /^[a-z0-9-]{1,64}$/.test(f.language) && canSign(f.agent) && canSign(f.server) && f.agent !== f.server
    && Number.isSafeInteger(f.maxFeeLamports) && (f.maxFeeLamports as number) >= MIN_FEE_LAMPORTS && (f.maxFeeLamports as number) <= MAX_FEE_LAMPORTS;
}

/** The messages of the approval steps of this page, by their hash: a signature is checked over the message itself. */
const MESSAGES = new Map<string, Uint8Array>();
/** The step that asks the owner's wallet to approve a policy. It signs the message and moves nothing. */
export function approvalStep(message: string, now = Date.now()): {action: string; payload: string; hash: string; expiresAt: number} {
  const bytes = utf8(message), hash = messageHash(bytes);
  MESSAGES.set(hash, bytes);
  return {action: APPROVE_POLICY, payload: base64(bytes), hash, expiresAt: Math.floor(now / 1000) + 300};
}
/** The message of an approval step, or null when the payload is no UTF-8 text or differs from the step's hash. */
export function approvalMessage(step: {payload: string; hash: string}): string | null {
  try {
    const bytes = unbase64(step.payload, 400_000);
    // Preserve a leading BOM as text so that the exact-title check can refuse it.
    return bytes && messageHash(bytes) === step.hash ? new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes) : null;
  } catch {
    return null;
  }
}
/**
 * Whether `signature` is the signature of `signer` over the message of the approval step with `hash`. A Solana wallet
 * signs the message itself, so the step must be one that `approvalStep` made in this page.
 */
export function approvalSignedBy(signer: string, hash: string, signature: readonly number[]): boolean {
  const message = MESSAGES.get(hash);
  return message !== undefined && verify(signer, message, Uint8Array.from(signature));
}

/** The owner of a wallet: the owner of its token account in the finalized bank, or null. */
export async function walletOwner(network: string, wallet: string, send?: Send): Promise<string | null> {
  const seen = await account(network, wallet, send).catch(() => null);
  return seen && seen.owner === TOKEN_PROGRAM && seen.data.length === TOKEN_ACCOUNT_LEN && seen.data[108] === 1 ? base58(seen.data.subarray(32, 64)) : null;
}
