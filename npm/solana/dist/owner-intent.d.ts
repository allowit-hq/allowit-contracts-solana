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
import type { OwnerIntent, OwnerStep } from '@allowit/core';
import { type CustomStepFacts } from './custom.js';
import { type Message } from './message.js';
import { type OwnerStepsFacts, type PolicyApproval, type SetupFacts } from './native-wallet.js';
import { type Send } from './rpc.js';
import { type VaultStepFacts } from './vault.js';
/** The refusal of a step that is not the owner's request, or that the page cannot compare with it. */
export type RefusalCode = 'owner_step_differs' | 'wallet_mismatch' | 'network_unavailable' | 'owner_balance_low';
export declare class OwnerStepRefused extends Error {
    readonly code: RefusalCode;
    constructor(message: string, code?: RefusalCode);
}
/**
 * The owner's intent of host data, copied once: the element compares and signs for this copy, whatever the host does
 * to its object later. Null for data that is no intent.
 */
export declare function ownerIntentOf(value: unknown): OwnerIntent | null;
/**
 * The settings that a vault wallet holds before a change of its values, as the service stores them for the wallet and
 * the page shows them for the review (`data.installed` of `owner-sign`): the wallet, the revision of the wallet that
 * they are of (the vault's version on the network when they were stored), and every installed param by its name, on
 * chain and off chain, in Core's form (`{Int: "10"}`). A vault stores none of a Simple wallet's params and only the
 * canonical checks of a Standard one, so the values before a change of a param that the vault does not store are read
 * here; the values that the vault stores are read from the network and must be these.
 */
export interface StoredSettings {
    wallet: string;
    revision: number;
    params: Record<string, unknown>;
}
/** A copy of stored settings, taken once, or null for a value that is no such settings. */
export declare function storedSettingsOf(value: unknown): StoredSettings | null;
/** The message of a transaction step: one that only its fee payer signs, whose hash is the hash of the step. */
export interface StepMessage {
    bytes: Uint8Array;
    owner: string;
    parsed: Message;
}
export declare function stepMessage(step: OwnerStep): StepMessage | null;
/** What the owner asked for, in the owner's words: the second sentence of a refusal. */
export declare function asked(intent: OwnerIntent, network: string): string;
/**
 * What each owner step of a Native wallet does, in the owner's words, for steps that `ownerStepsOf` read: every step
 * acts on the wallet of the roles that the memo names, and an approval names only that wallet's delegate.
 */
export declare function describe(facts: OwnerStepsFacts, network: string): string[];
/** What a step is, read from its bytes for the wallet of an intent. */
export type StepReading = {
    kind: 'setup';
    wallet: string;
    setup: SetupFacts;
} | {
    kind: 'native';
    wallet: string;
    steps: OwnerStepsFacts;
} | {
    kind: 'vault';
    wallet: string;
    vault: VaultStepFacts;
} | {
    kind: 'custom';
    wallet: string;
    custom: CustomStepFacts;
};
/**
 * Whether a step approves the delegate of a Native wallet: a setup, a refill, a pause or a resume. SPL Token sets the delegate and
 * the allowance anew with each approval, so the approval that lands last decides (`approvals.ts`).
 */
export declare const approvesDelegate: (reading: StepReading | null) => reading is Extract<StepReading, {
    kind: "setup" | "native";
}>;
/**
 * The step of `tx`, read for the wallet of `intent`: a Native wallet's setup or owner steps, or the step of a vault
 * at one of the intent's state addresses. Null for bytes that are none of them. It compares nothing with the intent
 * beyond the wallet's address for a vault: `ownerStepCheck` does.
 */
export declare function readStep(network: string, tx: StepMessage, intent: OwnerIntent): StepReading | null;
/** What a read step does, in the owner's words: one line for each thing that it does. */
export declare function stepLines(network: string, reading: StepReading): string[];
/**
 * The check that every transaction step passes before the wallet opens: the step is the owner's request. `data.intent`
 * says what the owner asked for; a step without one is not signed. Resolves with the owner's account, which signs.
 * Rejects with `OwnerStepRefused`: `owner_step_differs` with a text that says what the step does and what the owner
 * asked for, `wallet_mismatch` when the wallet on the network does not fit the step, `owner_balance_low` when the
 * owner's account holds less than the step takes, and `network_unavailable` when the network or the translator could
 * not be read. `data.installed` gives the wallet's stored settings before a change
 * of a vault's values (`StoredSettings`), or a read of them: a change of a Simple wallet's values is signed only with
 * them, and a Standard wallet's change is held to them when the page states them. `send` and `now` (Unix seconds) are
 * for tests.
 */
export declare function ownerStepCheck(network: string, step: OwnerStep, data: {
    intent?: unknown;
    owner?: unknown;
    installed?: unknown;
}, send?: Send, now?: number): Promise<string>;
/** A policy approval that holds for an intent: the approval, its wallet and the roles that it names. */
export interface ApprovalReading {
    message: string;
    approval: PolicyApproval;
    wallet: string;
    agent: string;
    server: string;
}
/**
 * The approval message of a step, compared with the owner's intent: the owner's approval of the reviewed source and
 * values for the Native wallet of the owner's account, the policy's token and its agent. Every field that the wallet
 * signs is the reviewed one (`approvalHolds`). The server's key is the approval's own: `approvalCheck` holds it to the
 * network. Throws `OwnerStepRefused` for any other message.
 */
export declare function readApproval(network: string, step: OwnerStep, value: unknown, owner?: unknown): ApprovalReading;
/**
 * The check of the network right before the wallet signs an approval that `readApproval` read: the wallet is the
 * token account of `signer` and of the approval's token, and the delegate that it names on the network is the
 * approval's agent and server, or the address of the pause of that agent and server. A wallet that names neither takes
 * no approval.
 */
export declare function approvalCheck(network: string, read: ApprovalReading, signer: string, send?: Send): Promise<void>;
