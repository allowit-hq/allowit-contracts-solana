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
import type { ReviewedPolicy, WalletAsset } from '@allowit/core';
import { type Instruction, type Message } from './message.js';
import { type Send } from './rpc.js';
/** The action of the owner step that sets up the agent's wallet. */
export declare const SET_UP_WALLET = "set_up_wallet";
/**
 * The action of the owner step that approves the policy of a wallet. It signs a message and moves nothing. Its
 * payload is the base64 text of the message, as UTF-8, and its hash is the SHA-256 of those bytes.
 */
export declare const APPROVE_POLICY = "approve_policy";
export declare const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export declare const SYSTEM_PROGRAM = "11111111111111111111111111111111";
export declare const ASSOCIATED_TOKEN_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export declare function associatedTokenAccount(holder: string, mint: string): string;
export declare function openOwnerTokenAccount(owner: string, mint: string): Instruction;
/** SPL Memo, the version that x402 facilitators accept. */
export declare const MEMO_PROGRAM = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
export declare const LIGHTHOUSE_PROGRAM = "L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95";
/** The size of an SPL Token account and of an SPL Token multisig. */
export declare const TOKEN_ACCOUNT_LEN = 165;
export declare const MULTISIG_LEN = 355;
/** The most that the network takes for a payment of the wallet, in lamports: the ceiling that an approval may state. */
export declare const MAX_FEE_LAMPORTS = 20000;
/**
 * The least fee ceiling that an approval may state, in lamports: the network's fee of one signature. The rail takes no
 * installation whose ceiling is lower (`MIN_FEE_LAMPORTS` of the crate's `config.rs`), since no payment fits under it.
 */
export declare const MIN_FEE_LAMPORTS = 5000;
/** The roles of one wallet: the owner's account of `mint` for `agent`, with the delegate of `agent` and `server`. */
export interface Roles {
    owner: string;
    mint: string;
    agent: string;
    server: string;
}
/** The addresses that the roles give: the wallet's token account and its delegate, each with its seed. */
export interface WalletAddresses {
    tokenSeed: string;
    delegateSeed: string;
    tokenAccount: string;
    delegate: string;
}
/** The off-curve delegate marker that binds a paused allowance to its installation. */
export declare function pausedDelegateOf({ owner, mint, agent, server }: Roles): string;
/**
 * Checks the roles and derives the wallet's addresses. The owner, the agent and the server are three keys that can
 * sign: with one key as both agent and server, one signature would meet the two-of-two delegate.
 */
export declare function walletOf({ owner, mint, agent, server }: Roles): WalletAddresses;
/**
 * The wallet address of an owner, a token and an agent, or null for keys that make none: the owner's token account,
 * whose seed leaves the server out. So the owner's account, the token and the agent's key of a request name one wallet.
 */
export declare function walletAddressOf(owner: string, mint: string, agent: string): string | null;
/** What a setup finds at one of the wallet's two addresses. */
export type Found = 
/** No account: create it with its deposit, in lamports. */
{
    nothing: bigint;
}
/** A System account with lamports and no data, such as one that someone funded: add the missing deposit and allocate it. */
 | {
    funded: bigint;
}
/** The account is already the one that the wallet needs: reuse it. */
 | 'ready';
/**
 * The terms of one setup: the roles, the allowance in base units, what the ledger holds, the memo and the blockhash.
 * `funding`, in base units, moves from the owner's associated token account of the mint into the wallet: 0 or absent
 * moves nothing.
 */
export interface SetupTerms extends Roles {
    allowance: bigint;
    decimals: number;
    token: Found;
    delegate: Found;
    tag: string;
    blockhash: string;
    funding?: bigint;
}
/**
 * The setup message: each account that is not ready, with its deposit, then the funding of the wallet from the owner's
 * associated token account, then the approval of the allowance to the delegate, then the memo (the crate's
 * `funded_setup_tagged`, or `setup_tagged` without funding). Only the owner signs, and the owner pays the fee and the
 * deposits.
 */
export declare function setupMessage(terms: SetupTerms, priced?: boolean): Message;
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
    opens: {
        token: Found;
        delegate: Found;
    };
    /** Until when, as a Unix time, the same signed bytes are sent again. The blockhash decides whether they can still run. */
    validUntil: number;
    blockhash: string;
}
/**
 * Reads a setup message. The memo names the agent, the server and the time bound; the approval names the owner, the
 * token, the wallet and the delegate. The bytes are a setup only when the setup builder makes exactly them from what
 * was read: the wallet and the delegate are then the addresses of those roles, and the message holds nothing else.
 */
export declare function setupOf(messageBytesIn: Uint8Array, parsed: Message): SetupFacts | null;
/** One step that the owner takes alone: the crate's `OwnerStep`. */
export type OwnerStepFact = 
/** Approve `allowance` to the wallet's delegate, which replaces the earlier allowance. */
{
    kind: 'approve';
    allowance: bigint;
    decimals: number;
}
/**
 * The refill: move `amount` from the owner's associated token account into the wallet and approve the wallet's own
 * delegate for `allowance + amount`. The approval asserts at execution that the wallet names the delegate that it
 * named when the step was prepared (its own multisig, or the address of a pause when `paused`) with `allowance`
 * left. A refill of a paused wallet resumes it.
 */
 | {
    kind: 'fund';
    amount: bigint;
    allowance: bigint;
    decimals: number;
    paused: boolean;
}
/** Park the remaining allowance with the owner while the multisig is paused. */
 | {
    kind: 'pause' | 'resume';
    allowance: bigint;
    decimals: number;
}
/** Revoke the delegate: no payment can follow. */
 | {
    kind: 'stop';
} | {
    kind: 'open_owner_token_account';
}
/** Move `amount` from the wallet to the token account `to`. */
 | {
    kind: 'recover';
    to: string;
    amount: bigint;
    decimals: number;
    all?: true;
}
/** Close the empty wallet; its deposit returns to the owner. */
 | {
    kind: 'close';
};
/** Require the token balance to equal the quoted amount in the transaction's execution bank. */
export declare function tokenBalanceGuard(account: string, amount: bigint): Instruction;
export declare function isTokenBalanceGuard(ix: Instruction | undefined): boolean;
/**
 * The message of owner steps, as the crate's `Wallet::owner_steps_tagged` makes it: each step on the wallet of
 * `roles`, then a memo that names the agent and the server. Only the owner signs, and the owner pays the fee.
 */
export declare function ownerStepsMessage(roles: Roles, steps: readonly OwnerStepFact[], tag: string, blockhash: string, priced?: boolean): Message;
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
export declare function ownerStepsOf(messageBytesIn: Uint8Array, parsed: Message, network: string): OwnerStepsFacts | null;
/** Base units of a decimal amount with at most `decimals` decimals, or null. */
export declare function units(amount: unknown, decimals: number): bigint | null;
/** Decimal text of base units as a person writes it: no trailing zeros. */
export declare function plainDecimal(value: bigint, decimals: number): string;
/**
 * What a setup of `roles` must open at the wallet's address and at its delegate's, as the finalized bank holds them
 * now (`prepareSetup` builds the setup from the same reads). Null at an address that holds another account.
 */
export declare function setupFound(network: string, roles: Roles, send?: Send, minContextSlot?: number): Promise<{
    token: Found | null;
    delegate: Found | null;
}>;
/** Whether two findings ask the same of a setup: the same kind of opening with the same lamports. */
export declare function sameFound(a: Found | null, b: Found | null): boolean;
/** Whether this initialized, unfrozen account holds the mint under the owner's token authority. */
export declare function ownerTokenAccount(data: Uint8Array, mint: string, owner: string): boolean;
/** Whether `data` is the wallet's token account, which the owner must also be able to close. */
export declare function isTokenAccount(data: Uint8Array, mint: string, owner: string): boolean;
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
    step: {
        action: string;
        payload: string;
        hash: string;
        expiresAt: number;
    };
    /** Checks that `ownerSigned` is this transaction with the owner's one signature, and returns the bytes to send. */
    complete(ownerSigned: string): string;
}
/** The hash of a step: the SHA-256 of the message that the owner signs, as lowercase hexadecimal. */
export declare const messageHash: (message: Uint8Array) => string;
/**
 * The refusal of a step whose owner holds less than it takes: Core's `OWNER_BALANCE_LOW`. It is less of the wallet's
 * token than a setup or a refill moves, or less SOL than the network fee and the deposits of the step.
 */
export declare const OWNER_BALANCE_LOW = "owner_balance_low";
/**
 * Why the account `owner` cannot pay for a step that costs the network fee of one signature and `deposits` lamports, or
 * null when it can. The same rules as the crate's `owner_sol.rs`: the account must hold what the step takes, and an
 * account at or above the network's minimum for an account stays there or ends at exactly 0. A read that fails refuses
 * nothing: the node decides then. `balance` is a read of `newestLamports` that the caller started already.
 */
export declare function solRefusal(network: string, owner: string, deposits: bigint, send?: Send, balance?: Promise<bigint | null>): Promise<string | null>;
/**
 * What the owner's associated token account of `mint` holds, in base units: 0 when it is not open, or holds another
 * account than a token account of the owner and the mint. A setup and a refill move their tokens from it. An
 * unreadable node throws.
 */
export declare function ownerTokensOf(network: string, owner: string, mint: string, send?: Send): Promise<bigint>;
/**
 * Prepares the setup of the wallet of an agent: one transaction on a confirmed blockhash, built from what the
 * finalized bank holds at the wallet's two addresses. It funds the wallet with `amount` from the owner's associated
 * token account of the token and approves the same amount to the delegate, so the wallet can pay once it is set up.
 * An owner whose associated token account holds less is refused with `OWNER_BALANCE_LOW` before anything is signed, and
 * so is an owner whose account holds less SOL than the fee and the deposits of the setup.
 * Only the owner signs it. The step expires when the blockhash does: the time that it states is the life that is left.
 */
export declare function prepareSetup({ network, owner, agent, server, amount, asset, fetch: send, now }: SetupInput): Promise<PreparedSetup>;
/**
 * What signed setup bytes are: their hash, their roles, the token of their wallet, the amount that they move into the
 * wallet (`amount`, the funding: "0" for a setup that funds nothing), as decimal text, and the time until which they
 * are sent again. Null for bytes that are no setup of this network
 * with its owner's signature. The signed bytes decide; saved metadata is unsigned.
 */
export declare function signedSetupOf(signedPayload: string, network: string): {
    hash: string;
    owner: string;
    wallet: string;
    agent: string;
    server: string;
    validUntil: number;
    asset: WalletAsset;
    amount: string;
    signature: Uint8Array;
    blockhash: string;
} | null;
/**
 * The installation of the wallet of a request, as the host states it: the wallet and the agent and server of its
 * delegate. An owner step or a policy approval is checked against it, never against the roles that the step or the
 * approval names itself: the wallet's address binds its owner, token and agent, and leaves the server out.
 */
export interface Installation {
    wallet: string;
    agent: string;
    server: string;
}
/** The installation in `value`, or null for anything else: a wallet address and two different keys that can sign. */
export declare function installationOf(value: unknown): Installation | null;
/**
 * Whether `value` states an installation, valid or not: a host that names a wallet, an agent or a server states one,
 * also with an empty value. Such a value is then held to `installationOf` and never left to the network.
 */
export declare function statesInstallation(value: unknown): boolean;
/** An installation as the network holds it, with the owner and the mint of its token account. */
export interface HeldInstallation extends Installation {
    owner: string;
    mint: string;
}
/**
 * The installation of `wallet` as the finalized bank holds it, or null when the bank does not establish one. The
 * wallet is a token account that names its delegate; the delegate is a two-of-two SPL Token multisig, whose signers
 * are the agent and the server. They are the wallet's roles only when the rail's own addresses of the account's owner
 * and mint with that agent and server are this wallet and this delegate: any other delegate is not the wallet's.
 * A wallet without a delegate (never approved, or stopped) names no server, and the bank establishes nothing for it.
 * An unreadable node throws.
 */
export declare function installationOnChain(network: string, wallet: string, send?: Send): Promise<HeldInstallation | null>;
/**
 * What the finalized bank holds at a wallet's address: nothing (`absent`), an account that is not a wallet's token
 * account as the rail knows it (`foreign`), or the token account with its owner, its mint, whether it names a delegate
 * and the installation that this delegate establishes (`installationOnChain`). A delegate that is not the rail's
 * multisig of an agent and a server establishes none: `delegated` is then true and `installation` null.
 * An unreadable node throws.
 */
export type HeldWallet = 'absent' | 'foreign' | {
    owner: string;
    mint: string;
    delegated: boolean;
    installation: HeldInstallation | null;
    delegateAddress?: string;
    /** What the named delegate may still spend, in base units: 0 without a delegate. */
    allowance: bigint;
    /** What the token account holds, in base units. */
    balance: bigint;
};
/**
 * Whether the delegate address of `roles` is free for them: no account sits there, or the rail's two-of-two multisig
 * of exactly their agent and server. An approval names the delegate by its address alone, so an account there with
 * other signers would get the allowance. An unreadable node throws.
 */
export declare function delegateIsTheirs(network: string, roles: Roles, send?: Send): Promise<boolean>;
/**
 * Whether the delegate address of `roles` holds the rail's two-of-two multisig of exactly their agent and server. The
 * address is an account of the owner's key, so only a transaction that the owner signed opened it: the owner set this
 * wallet up with this server before. An unreadable node throws.
 */
export declare function delegateIsSetUp(network: string, roles: Roles, send?: Send): Promise<boolean>;
/** Whether `facts` are the owner steps of the action `action` of the request. */
export declare function stepsAre(facts: OwnerStepsFacts, action: string): boolean;
/** Check the token authority of the recovery destination. A guarded return may create the owner's ATA. */
export declare function checkReturnAccount(network: string, facts: OwnerStepsFacts, send?: Send): Promise<void>;
/** Check the allowance on the owner's endpoint just before a pause or resume signature. */
export declare function checkPauseAllowance(network: string, facts: OwnerStepsFacts, action: string, send?: Send): Promise<void>;
export declare function walletOnChain(network: string, wallet: string, send?: Send): Promise<HeldWallet>;
/** Whether owner steps act on the wallet of `installation`, with its agent and server: their delegate is then its delegate. */
export declare function stepsHold(facts: OwnerStepsFacts, installation: unknown): boolean;
/**
 * Checks the token of a wallet's bytes against `asset`, the token of the reviewed policy: Core's
 * `keypairSetup.checkAsset`. `payload` is signed setup bytes, which must set up a wallet of that token, or the refill
 * step that the server prepared, which must approve it. Throws an error whose `code` is `asset_mismatch` otherwise,
 * for a payload that is neither, and when `asset` is no token that the network lists. A refill step must approve the
 * delegate of the wallet that its memo names, on that wallet (`ownerStepsOf`), and that wallet, agent and server must
 * be the ones of `installation`, the wallet of the request: without it, no refill step holds.
 */
export declare function checkAsset(payload: string, network: string, asset?: WalletAsset | null, installation?: Installation | null): void;
/**
 * Sends signed setup bytes and waits until the finalized bank holds them. The ledger of the successful transaction (the
 * block height of its block), or
 * null without a certain answer: a refused send, a failed transaction and a wait that ends early are all null, and the
 * workflow settles them from the saved bytes.
 */
export declare function sendSetup(network: string, signedPayload: string, hash: string, send?: Send, wait?: (ms: number) => Promise<void>): Promise<number | null>;
/**
 * The installation document of a wallet, as the server registers it: the document of the rail crate's own setup
 * (`owner_client::installation`). It names the roles and the token and holds no policy yet; the server binds the
 * owner's approved policy to it. The server reads the wallet from the ledger and refuses a document that it does not
 * match.
 */
export declare function walletConfiguration(network: string, wallet: string, owner: string, agent: string, server: string, asset?: WalletAsset | null): Record<string, unknown>;
/** The name of a wallet's installation: of its network and its address, so a second setup of the wallet names the same one. */
export declare const nativePolicyInstance: (network: string, wallet: string) => string;
/** Canonical text of a JSON value: object keys in code-unit order at every level. */
export declare function canonical(value: unknown): string;
/** What a policy approval message approves: the policy and its revision, the wallet, the source and the values. */
export interface PolicyApproval {
    policyId: string;
    revision: number;
    network: string;
    wallet: string;
    source: string;
    sourceHash: string;
    paramsHash: string;
    params: Record<string, unknown>;
    /** Every field of the message, as the owner's wallet signs it. */
    fields: Record<string, unknown>;
}
/**
 * Reads the exact text of a policy approval of `network`: its title line, then the JSON of the approval, with no
 * space and no key twice. Any other text is null: another title, a text that is not the plain form of its own
 * content, another network or route, or a source or values whose hash differs from the hash that the message states.
 */
export declare function policyApproval(message: unknown, network: string): PolicyApproval | null;
/**
 * Whether `text` is the plain form of a JSON value: no space, every string and number written as `JSON.stringify`
 * writes it, and no key twice in an object. The keys of an object stand in any order: the rail writes them in the
 * order of their code units, `"10"` before `"2"`, and `JSON.stringify` writes keys that are whole numbers first and
 * by their value, so writing a parsed value again does not give the rail's own text back.
 */
export declare function plainJson(text: string): boolean;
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
export declare function approvalHolds(approval: PolicyApproval, wallet: string, reviewed: ReviewedPolicy, installation?: Installation | null, policyInstance?: string): boolean;
/** The step that asks the owner's wallet to approve a policy. It signs the message and moves nothing. */
export declare function approvalStep(message: string, now?: number): {
    action: string;
    payload: string;
    hash: string;
    expiresAt: number;
};
/** The message of an approval step, or null when the payload is no UTF-8 text or differs from the step's hash. */
export declare function approvalMessage(step: {
    payload: string;
    hash: string;
}): string | null;
/**
 * Whether `signature` is the signature of `signer` over the message of the approval step with `hash`. A Solana wallet
 * signs the message itself, so the step must be one that `approvalStep` made in this page.
 */
export declare function approvalSignedBy(signer: string, hash: string, signature: readonly number[]): boolean;
/** The owner of a wallet: the owner of its token account in the finalized bank, or null. */
export declare function walletOwner(network: string, wallet: string, send?: Send): Promise<string | null>;
