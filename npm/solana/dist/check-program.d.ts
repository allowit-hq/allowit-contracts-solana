import { type Account, type Send } from './rpc.js';
export declare const UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111";
export declare const PROGRAM_LEN = 36, BUFFER_HEAD = 37, PROGRAM_DATA_HEAD = 45;
export declare const MAX_CODE = 390000;
/** The check program derived from the Custom wallet's owner and instance. */
export declare const checkProgramOf: (owner: string, instance: Uint8Array) => string;
/** An account in the finalized bank, including the full bytes of a program or buffer. */
export declare function wholeAccount(network: string, at: string, send?: Send): Promise<Account | null>;
/** The digest of the immutable executable at the pinned address, or its availability. */
export declare function checkProgramDigest(network: string, at: string, send?: Send): Promise<{
    digest: string;
} | 'absent' | 'unreadable' | 'mutable'>;
