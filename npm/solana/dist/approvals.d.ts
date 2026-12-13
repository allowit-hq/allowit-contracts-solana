import { type Send } from './rpc.js';
/** Reserve this wallet from its ledger check through the recording of its signature. */
export declare function withApprovalPrompt<T>(network: string, wallet: string, prompt: () => Promise<T>): Promise<T>;
/** Keep the approval of `wallet` and the finalized slot that accepted its blockhash before signing. */
export declare function approving(network: string, wallet: string, hash: string, blockhash: string, signature: Uint8Array, validAt: number): void;
/**
 * Why the approval of `wallet` with `hash` may not be signed now, or null: another approval of the wallet that this
 * browser signed can still land after it. The approvals that can no longer land are forgotten. A node that cannot be
 * read throws.
 */
export declare function earlierApproval(network: string, wallet: string, hash: string, send?: Send): Promise<string | null>;
