/**
 * What the SDK's owner workflows read from Solana and check with its keys: Core's `OwnerChain` contract. The SDK holds
 * the workflows, their journal and their recovery rules; these hooks build, send and read Solana transactions and
 * check Solana signatures.
 *
 * A step is named by the SHA-256 of its message. The network names a transaction by its signature, which the rail
 * remembers from the signed bytes that it reads (`signatures.ts`).
 */
import type { OwnerChain } from '@allowit/core';
import { type Send } from './rpc.js';
/**
 * The record of the step with `hash`: its ledger and whether it succeeded once the finalized bank holds it, `'missing'`
 * when the node holds no transaction of its signature, and null without a clear answer: a transaction that is not
 * finalized yet, a node that cannot be read, or a hash whose signed bytes this browser never saw.
 *
 * The ledger of a transaction on this rail is the block height of the block that holds it: the height that the
 * server's receipt names (`ReceiptInfo::observed_height` of the crate) and that the rail's reads of the bank count in.
 * The slot that the signature's status names is another count: the rail reads the height of that slot's block.
 */
export declare function transaction(network: string, hash: string, send?: Send): ReturnType<OwnerChain['transaction']>;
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
 * That bank then decides by the wallet itself. Without a wallet at the address, no setup holds funds there: the setup never
 * landed, or the owner closed the wallet since and has its funds back. With one, the setup may be what opened or filled
 * it: the wallet's own history decides. It must reach back, in the answers that lack the signature, to a transaction from
 * before the setup; a history that ends earlier may have dropped the setup, and the step stays saved.
 * A time bound comes from the clock of the browser that signed, so it counts with `CLOCK_ERROR_SECS` on both sides.
 */
export declare function expiredRecord(network: string, hash: string, signedPayload: string, send?: Send): Promise<{
    ledger: number;
} | null>;
/** The hooks of the SDK's owner workflows. */
export declare const ownerChain: OwnerChain;
