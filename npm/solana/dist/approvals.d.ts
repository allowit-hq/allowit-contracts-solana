import { type Send } from './rpc.js';
/** Keep the approval of `wallet` with `hash`, its owner's `signature` and its `blockhash`, which the owner signed. */
export declare function approving(network: string, wallet: string, hash: string, blockhash: string, signature: Uint8Array): void;
/**
 * Why the approval of `wallet` with `hash` may not be signed now, or null: another approval of the wallet that this
 * browser signed can still land after it. The approvals that can no longer land are forgotten. A node that cannot be
 * read throws.
 */
export declare function earlierApproval(network: string, wallet: string, hash: string, send?: Send): Promise<string | null>;
