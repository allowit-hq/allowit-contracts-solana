import { type Send } from './rpc.js';
/** The earliest bank that can be used to read the wallet after this browser observed its approval settle. */
export declare function approvalFinalizedAt(network: string, wallet: string): number | undefined;
/** The finalized slot that accepted the blockhash of the approval `hash` of `wallet` before this browser signed it. */
export declare function approvalValidAt(network: string, wallet: string, hash: string): number | undefined;
/** Reserve this wallet from its ledger check through the recording of its signature. */
export declare function withApprovalPrompt<T>(network: string, wallet: string, prompt: () => Promise<T>): Promise<T>;
/** Keep the approval of `wallet` and the finalized slot that accepted its blockhash before signing. */
export declare function approving(network: string, wallet: string, hash: string, blockhash: string, signature: Uint8Array, validAt: number): void;
/**
 * Why the approval of `wallet` with `hash` may not be signed now, or null: another approval of the wallet that this
 * browser signed can still land after it. When a successful approval settles, keep its slot even after forgetting
 * its signature, so a later check cannot read a wallet from before the approval. An unreadable node throws.
 */
export declare function earlierApproval(network: string, wallet: string, hash: string, send?: Send): Promise<string | null>;
