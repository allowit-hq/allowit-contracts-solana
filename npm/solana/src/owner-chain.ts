/**
 * What the SDK's owner workflows read from Solana and check with its keys: Core's `OwnerChain` contract. The SDK holds
 * the workflows, their journal and their recovery rules; these hooks build, send and read Solana transactions and
 * check Solana signatures.
 *
 * A step is named by the SHA-256 of its message. The network names a transaction by its signature, which the rail
 * remembers from the signed bytes that it reads (`signatures.ts`).
 */
import type {OwnerChain} from '@allowit/core';
import {approvalValidAt} from './approvals.js';
import {base58, unbase64} from './bytes.js';
import {readWire} from './message.js';
import {canonicalNetwork} from './networks.js';
import {approvalHolds, approvalSignedBy, approvalStep, checkAsset, messageHash, policyApproval, prepareSetup, sendSetup,
  signedSetupOf, walletConfiguration, walletOwner, type PolicyApproval} from './native-wallet.js';
import {blockHeight, blockTime, blockhashValid, firstBlock, status, type Send} from './rpc.js';
import {remember, signatureOf} from './signatures.js';

/**
 * The record of the step with `hash`: its ledger and whether it succeeded once the finalized bank holds it, `'missing'`
 * when the node holds no transaction of its signature, and null without a clear answer: a transaction that is not
 * finalized yet, a node that cannot be read, or a hash whose signed bytes this browser never saw.
 *
 * The ledger of a transaction on this rail is the block height of the block that holds it: the height that the
 * server's receipt names (`ReceiptInfo::observed_height` of the crate) and that the rail's reads of the bank count in.
 * The slot that the signature's status names is another count: the rail reads the height of that slot's block.
 */
export async function transaction(network: string, hash: string, send?: Send): ReturnType<OwnerChain['transaction']> {
  const signature = canonicalNetwork(network) ? signatureOf(hash) : null;
  if (!signature) return null;
  const seen = await status(network, signature, send).catch(() => null);
  if (!seen) return null;
  if (!seen.status) return 'missing';
  if (!seen.status.finalized) return null;
  const ledger = await blockHeight(network, seen.status.slot, send).catch(() => null);
  return ledger === null ? null : {hash, ledger, successful: !seen.status.failed};
}

/** The longest time bound of a setup, and how far the clock of the browser that signed it may be off, in seconds. */
const SETUP_LIFETIME_SECS = 300, CLOCK_ERROR_SECS = 600;

/**
 * For signed bytes past their time bound: the ledger (the block height, as `transaction` reads it) when they ran
 * successfully, or null when they can never take
 * effect. They can never take effect when the finalized bank holds them as failed, or when their blockhash is no
 * longer valid at the finalized bank and a node at that bank or past it holds no transaction of their signature.
 * Anything else throws, and the SDK keeps the step: a transaction that is not finalized, a blockhash that is still
 * valid, or a node that is behind.
 *
 * A bank older than the blockhash never saw it, and calls it invalid too. A setup moves funds, so a second one after a
 * setup that landed would fund the wallet twice: its bank must be past the one that accepted the blockhash when this
 * browser signed the setup, or, for a setup that this browser holds no such slot of, past the setup's time bound.
 * The node's history must also reach back to before the setup: a node that dropped those blocks can miss one that landed.
 * A time bound comes from the clock of the browser that signed, so it counts with `CLOCK_ERROR_SECS` on both sides.
 */
export async function expiredRecord(network: string, hash: string, signedPayload: string, send?: Send): Promise<{ledger: number} | null> {
  const signed = canonicalNetwork(network) ? readWire(unbase64(signedPayload) ?? new Uint8Array()) : null;
  if (!signed || messageHash(signed.message) !== hash || signed.signatures[0].every(byte => byte === 0)) throw new Error('The signed bytes are not the step of this hash.');
  remember(hash, signed.signatures[0]);
  // The blockhash is read first: once it is invalid at a finalized bank, no later block can hold the transaction.
  const lapsed = await blockhashValid(network, signed.parsed.blockhash, send);
  const seen = await status(network, base58(signed.signatures[0]), send);
  if (seen.status) {
    if (!seen.status.finalized) throw new Error('The transaction is not finalized yet.');
    return seen.status.failed ? null : {ledger: await blockHeight(network, seen.status.slot, send)};
  }
  if (lapsed.valid) throw new Error('The transaction can still run: its blockhash is valid.');
  if (seen.at < lapsed.at) throw new Error('The node that read the signature is behind the finalized bank.');
  const setup = signedSetupOf(signedPayload, network);
  if (setup) {
    const validAt = approvalValidAt(canonicalNetwork(network)!, setup.wallet, hash);
    const past = validAt !== undefined ? lapsed.at > validAt : await blockTime(network, lapsed.at, send) >= setup.validUntil + CLOCK_ERROR_SECS;
    if (!past) throw new Error('The node\'s finalized bank can be older than the blockhash of the transaction.');
    const first = await firstBlock(network, send);
    const covered = validAt !== undefined ? first <= validAt
      : first === 0 || await blockTime(network, first, send) <= setup.validUntil - SETUP_LIFETIME_SECS - CLOCK_ERROR_SECS;
    if (!covered) throw new Error('The node\'s history can start after the transaction.');
  }
  return null;
}

/** The hooks of the SDK's owner workflows. */
export const ownerChain: OwnerChain = Object.freeze({
  transaction: (network: string, hash: string) => transaction(network, hash),
  expiredRecord: (network: string, hash: string, signedPayload: string) => expiredRecord(network, hash, signedPayload),
  /**
   * A Native wallet: one owner signature opens it and approves its delegate. The SDK keeps the signed setup in its
   * journal and decides when to send it again or replace it.
   */
  keypairSetup: Object.freeze({
    prepare: (input: Parameters<NonNullable<OwnerChain['keypairSetup']>['prepare']>[0]) => prepareSetup(input),
    read: (signedPayload: string, network: string) => {
      const setup = signedSetupOf(signedPayload, network);
      return setup && {hash: setup.hash, owner: setup.owner, wallet: setup.wallet, agent: setup.agent, server: setup.server, validUntil: setup.validUntil, asset: setup.asset, amount: setup.amount};
    },
    checkAsset,
    send: (network: string, signedPayload: string, hash: string): Promise<number | null> => sendSetup(network, signedPayload, hash),
    configuration: walletConfiguration,
  }),
  /** The owner's approval of a Native policy: one message signature, and no transaction. */
  approval: Object.freeze({
    read: (message: unknown, network: string): PolicyApproval | null => policyApproval(message, network),
    /**
     * `installation` is the installation of `wallet` that the host states: its agent and server. Without it, no approval
     * holds. The approval's `policyInstance` is the server's name of the installation, which the policy's own record
     * holds (Core's `OwnerIntent.installation`), not a value that the owner reviews: it is held to the one that
     * `installation.policyInstance` states, and else only to its form. The owner-sign element holds it to the intent's
     * `installation` before the wallet signs the approval.
     */
    holds: (fields: unknown, wallet: string, reviewed: Parameters<typeof approvalHolds>[2], installation?: Parameters<typeof approvalHolds>[3] & {policyInstance?: unknown}): boolean => {
      const approval = fields as PolicyApproval;
      const stated = installation?.policyInstance, own = approval?.fields?.policyInstance;
      return approvalHolds(approval, wallet, reviewed, installation,
        typeof stated === 'string' ? stated : stated === undefined && typeof own === 'string' ? own : '');
    },
    step: (message: string) => approvalStep(message),
    walletOwner: (network: string, wallet: string) => walletOwner(network, wallet),
    signedBy: approvalSignedBy,
  }),
});
