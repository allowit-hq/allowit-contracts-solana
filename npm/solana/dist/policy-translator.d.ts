/** What a wallet of one policy source enforces on chain. */
export interface Translated {
    /** The canonical checks that a Standard wallet enforces, in source order; or why the source makes none. */
    standard: {
        rules: string[];
    } | {
        error: string;
    };
    /**
     * The rules plan of a Custom wallet, in its stored form as hexadecimal text, with the params that it reads; `refusal`
     * for a source without a plan, whose wallet takes a check program of its own; or why the source makes no wallet.
     * `kept` is the number of bytes that the wallet's check state holds after the owner's values: the length of the
     * state that the policy keeps on chain and its room. `state` names the state keys that the policy keeps on chain.
     */
    custom: {
        plan: string;
        keys: string[];
        kept: number;
        state: string[];
    } | {
        refusal: string;
        kept: number;
        state: string[];
    } | {
        error: string;
    };
}
/**
 * What a wallet of the policy `source` enforces on chain, as the rail crate reads the source. Throws when the
 * translator cannot be loaded (code `network_unavailable`), is not the reviewed build, or gives no answer.
 */
export declare function translate(source: string, send?: typeof fetch): Promise<Translated>;
