import { base64, unbase64 } from '../bytes.js';
import { address, canSign, readWire } from '../message.js';
import { canonicalNetwork } from '../networks.js';
import { APPROVE_POLICY } from '../native-wallet.js';
import { approving, withApprovalPrompt } from '../approvals.js';
import { isRulesProgram } from '../custom.js';
import { OwnerStepRefused, approvalCheck, approvesDelegate, describe, ownerIntentOf, ownerStepCheck, readApproval, readStep, stepLines, stepMessage, storedSettingsOf } from '../owner-intent.js';
import { reviewAnswer } from '../review-answer.js';
import { blockhashConfirmed, onRateLimited } from '../rpc.js';
import { signInAccount } from '../sign-in.js';
import { remember } from '../signatures.js';
import { base, emit, expiry, h } from './base.js';
import { formatUnits, link } from './display.js';
export { describe, stepMessage };
const failure = (error, code) => ({ code: String(error?.code ?? code), message: error instanceof Error ? error.message : String(error) });
const sol = (lamports) => `${formatUnits(lamports.toString(), 9)} SOL`;
/** What the owner reads while a read that the network's node limited waits for its next attempt. */
export const rateLimitNotice = (waitMs) => `The Solana network node limits the requests of this page. The check tries again in ${Math.max(1, Math.ceil(waitMs / 1_000))} s; nothing is signed yet.`;
export function ownerStep(value) {
    if (!value || typeof value !== 'object')
        return null;
    const v = value;
    const expiresAt = Number(v.expiresAt ?? v.expires_at);
    if (typeof v.action !== 'string' || typeof v.payload !== 'string' || typeof v.hash !== 'string' || !/^[0-9a-f]{64}$/.test(v.hash)
        || !Number.isSafeInteger(expiresAt) || expiresAt <= 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(v.payload) || v.payload.length > 400_000)
        return null;
    return { action: v.action, payload: v.payload, hash: v.hash, expiresAt, explorer: typeof v.explorer === 'string' ? v.explorer : null };
}
function button(text, onClick) {
    const node = h('button', { type: 'button' }, text);
    node.addEventListener('click', onClick);
    return node;
}
export function walletSignInElement() {
    return class extends base() {
        render() {
            const { network } = (this.data ?? {});
            const id = canonicalNetwork(network);
            const status = h('p', { class: 'status', role: 'status' });
            const pending = this.data?.message;
            // Two phases: without a message the element only connects and reports the address; with the
            // server's address-bound message it signs that message.
            const go = button(typeof pending === 'string' ? 'Approve the sign-in message' : 'Sign in with a Solana wallet', async () => {
                const message = this.data?.message;
                go.disabled = true;
                status.textContent = 'Waiting for the wallet…';
                try {
                    if (!id || (message != null && typeof message !== 'string'))
                        throw Object.assign(new Error('The sign-in request is invalid.'), { code: 'invalid' });
                    // The wallet signs only the server's whole sign-in text for this site, inside its time. The check runs
                    // before the wallet opens: for any other text the wallet is asked for nothing.
                    const refused = () => Object.assign(new Error('This is not the sign-in message of this site, or it is outside its time. Start the sign-in again.'), { code: 'invalid' });
                    if (message != null && signInAccount(message, location.origin, Date.now()) === null)
                        throw refused();
                    const { connectWallet, signWalletMessage } = await import('../wallet.js');
                    const account = await connectWallet(id);
                    if (message == null) {
                        status.textContent = '';
                        emit(this, 'allowit-signed-in', { address: account });
                        return;
                    }
                    // The owner can take any time to open the wallet: the check runs again at the time of the signature. The
                    // message signs in the account that it names, so the wallet's account must be that account.
                    const named = signInAccount(message, location.origin, Date.now());
                    if (named === null)
                        throw refused();
                    if (account !== named)
                        throw Object.assign(new Error('The sign-in message names another account than the wallet account. Select that account in the wallet, then start the sign-in again.'), { code: 'invalid' });
                    const signature = await signWalletMessage(message, account, id);
                    status.textContent = '';
                    emit(this, 'allowit-signed-in', { address: account, signature });
                }
                catch (error) {
                    status.textContent = error instanceof Error ? error.message : String(error);
                    emit(this, 'allowit-error', failure(error, 'wallet'));
                }
                finally {
                    go.disabled = false;
                }
            });
            go.disabled = !id;
            this.replaceChildren(go, status);
        }
    };
}
/**
 * The review that each owner-sign element shows now. Every render is a new review: a host that replaces `.data`, or
 * removes and adds the element again, ends the review that was shown before, and a signature that it started opens no
 * wallet and reports nothing.
 */
const reviews = new WeakMap();
/**
 * A Solana step lives 28 to 34 seconds from the moment that it is prepared, and an owner often reads for longer. So a
 * click on a step with little life left asks the host for a fresh one (`allowit-renew`) and goes on with that.
 *
 * `FLOOR_SECS`: the least life for which the wallet opens. The owner reads and confirms in the wallet (about 10 s), and
 * the host then sends the bytes, which the rail refuses for a step that is about to expire.
 * `ENOUGH_SECS`: the least life at the click. It is the floor and about 7 s for the check of the step and for the
 * wallet to connect. It stays below the 28 s of a fresh step: a click right after the preparation renews nothing.
 */
const FLOOR_SECS = 15, ENOUGH_SECS = 22;
/** The most fresh steps of one click: a clock that runs ahead makes every step look short. */
const RENEWALS = 2;
/**
 * The hashes of the transactions that this page asked a wallet to sign. Such a step is never replaced: its signature
 * can still come, and a second step beside it could run the same request twice.
 */
const offered = new Set();
/** Ends an attempt whose step has too little life left before the wallet opens. `fresh` is the host's answer. */
class Stale extends Error {
    fresh;
    constructor(fresh) {
        super('This owner step is about to expire.');
        this.fresh = fresh;
    }
}
export function ownerSignElement() {
    return class extends base() {
        render() {
            const data = (this.data ?? {});
            const review = {};
            reviews.set(this, review);
            /** Whether the review that this render shows is still the element's own, on the page. */
            const live = () => this.isConnected && reviews.get(this) === review;
            const id = canonicalNetwork(data.network), given = ownerStep(data.step);
            const summary = Array.isArray(data.summary) ? data.summary : [];
            const invalid = () => this.replaceChildren(h('p', { class: 'invalid' }, 'This owner step is invalid.'));
            if (!id || !given) {
                invalid();
                return;
            }
            /** The step that this review shows now. Only `renewed` below changes it. */
            let step = given;
            const summaryRows = () => summary.flatMap(row => [h('dt', {}, String(row.label ?? '')), h('dd', {}, String(row.value ?? ''))]);
            /** Whether the owner cancelled the click that runs now: it opens no wallet after that, whatever the host does. */
            let cancelled = false;
            const cancel = button('Cancel', () => { cancelled = true; emit(this, 'allowit-cancel'); });
            const status = h('p', { class: 'status', role: 'status' });
            const named = typeof data.owner === 'string' && canSign(data.owner) ? data.owner : null;
            const expired = () => Object.assign(new Error('This owner step expired. Prepare it again.'), { code: 'expired' });
            const lapsed = () => step.expiresAt <= Date.now() / 1000;
            /** Whether the wallet was opened: its window can still be open when the step expires, and blocks the next step. */
            let opened = false;
            const outOfTime = () => opened ? Object.assign(new Error('This owner step expired. Close the open request in your wallet, then prepare the step again.'), { code: 'expired' }) : expired();
            /** Ends the click that runs now with an error, while the wallet's prompt can still be open. */
            let end = () => { };
            /**
             * `work`, or the expiry of the step `of` where that comes first. When the wallet was already asked to sign, the
             * expiry ends the click instead, and `work` goes on until the prompt closes: it can hold the wallet's reservation
             * until then. What the wallet answers later is reported nowhere.
             */
            const inTime = (work, of) => {
                let timer;
                const late = new Promise((_, reject) => {
                    const wait = () => {
                        const left = of.expiresAt * 1000 - Date.now();
                        if (left <= 0)
                            (offered.has(of.hash) ? end : reject)(outOfTime());
                        // A timer holds at most 2^31-1 ms.
                        else
                            timer = setTimeout(wait, Math.min(left, 2_147_483_647));
                    };
                    wait();
                });
                return Promise.race([work, late]).finally(() => clearTimeout(timer));
            };
            /**
             * Whether the wallet may open its prompt now: the review is still shown, and the step is still in its time. The
             * wallet can take the owner's time to connect first; a step that expired in between opens no prompt.
             */
            const open = () => {
                if (!live())
                    return false;
                if (lapsed())
                    throw expired();
                return true;
            };
            /**
             * A refusal of the comparison says of this step only that it was not signed: an earlier step of the same request
             * can have been signed. A network that could not be read says so itself.
             */
            const refused = (error) => error instanceof OwnerStepRefused && error.code !== 'network_unavailable'
                ? Object.assign(new Error(`${error.message} This step was not signed.`), { code: error.code }) : error;
            /**
             * A signing button: it runs `sign`, reports the signed payload, and shows a failure as the wallet states it. A
             * wallet's prompt can stay open while the host replaces the review: a signature that the owner gives there after
             * is of a review that the element no longer shows, and it is reported nowhere. `sign` gives null when it signed
             * nothing and there is nothing to report.
             */
            const signer = (label, sign) => {
                const node = button(label, async () => {
                    node.disabled = true;
                    opened = false;
                    cancelled = false;
                    status.textContent = 'Checking the step…';
                    // A read that the network's node limits is asked again after a wait: the owner reads why nothing happens.
                    const quiet = onRateLimited(({ waitMs }) => {
                        if (live())
                            status.textContent = rateLimitNotice(waitMs);
                    });
                    try {
                        const ended = new Promise((_, reject) => { end = reject; });
                        const signed = await Promise.race([sign(), ended]);
                        if (!live())
                            return;
                        if (signed === null) {
                            status.textContent = '';
                            return;
                        }
                        // A signature that the wallet returns after the step's time is of no step that the host can still use.
                        if (lapsed())
                            throw expired();
                        status.textContent = 'Signed.';
                        emit(this, 'allowit-signed', signed);
                    }
                    catch (error) {
                        // A review that the host replaced reports nothing: its failure is not one of the step that is shown now.
                        if (!live())
                            return;
                        const shown = refused(error);
                        status.textContent = shown instanceof Error ? shown.message : String(shown);
                        emit(this, 'allowit-error', failure(shown, 'sign'));
                    }
                    finally {
                        quiet();
                        node.disabled = false;
                    }
                });
                return node;
            };
            if (step.action === APPROVE_POLICY) {
                // This step signs a message, never a transaction: the owner's approval of the exact source and values of
                // one policy on one wallet. Every field of the approval is compared with the policy that the owner reviewed,
                // `data.intent`, for the wallet of the owner's account, the policy's token and its agent; an approval without
                // an intent is not signed. The comparison is made once, for the data as it is now; a step that differs shows
                // what the page states of it and is refused when the owner asks to sign.
                // An approval message has no blockhash and lives for minutes, so it is never renewed.
                const rows = summaryRows();
                let read = null, problem = null;
                try {
                    read = readApproval(id, step, data.intent, data.owner);
                }
                catch (error) {
                    problem = error;
                }
                if (read) {
                    rows.push(h('dt', {}, 'Wallet'), h('dd', {}, link(id, 'address', read.wallet, read.wallet)));
                    rows.push(h('dt', {}, 'Agent'), h('dd', {}, link(id, 'address', read.agent, read.agent)));
                    rows.push(h('dt', {}, 'Server'), h('dd', {}, link(id, 'address', read.server, read.server)));
                    rows.push(h('dt', {}, 'Wallet check'), h('dd', {}, 'Checked on the network right before you sign: the server of the wallet must be this server.'));
                    rows.push(h('dt', {}, 'Policy source hash'), h('dd', { class: 'mono' }, read.approval.sourceHash));
                    rows.push(h('dt', {}, 'Values hash'), h('dd', { class: 'mono' }, read.approval.paramsHash));
                    rows.push(h('dt', {}, 'What you sign'), h('dd', {}, 'A message that approves this policy for the wallet. The server then checks every payment of your agent against it. It moves no funds.'));
                }
                const approve = async () => {
                    if (!read)
                        throw problem;
                    const { connectWallet, signWalletMessage } = await import('../wallet.js');
                    const account = named ?? await connectWallet(id);
                    await approvalCheck(id, read, account);
                    if (!open())
                        return null;
                    opened = true;
                    status.textContent = 'Waiting for the wallet…';
                    const signature = await signWalletMessage(read.message, account, id, open);
                    return live() ? { signedPayload: signature, hash: step.hash } : null;
                };
                const sign = signer('Sign the approval', async () => {
                    if (lapsed())
                        throw expired();
                    return inTime(approve(), step);
                });
                this.replaceChildren(h('dl', { class: 'owner-step' }, ...rows), h('div', { class: 'actions' }, sign, cancel), status);
                return;
            }
            // Every other step is a transaction that only the owner signs, with the hash of the reviewed step.
            // The owner reads what the step does before the wallet opens, where its bytes are a step of the wallet of the
            // owner's request. The comparison with that request is made when the owner asks to sign, with the network's own
            // word on the wallet: `ownerStepCheck`. A step that differs is refused there, and the wallet is not asked.
            // The intent is copied once, here: the step is shown, compared and signed for this copy, and a host that changes
            // its object later changes none of them. A step shown without an intent is signed without one: never.
            const intent = ownerIntentOf(data.intent);
            // The wallet's stored settings before a change of its values, `data.installed`, are copied here too; a read of
            // them (a function) runs when the owner asks to sign. Settings that are no settings are kept as such, and refused.
            const installed = typeof data.installed === 'function' ? data.installed
                : data.installed === undefined || data.installed === null ? undefined : storedSettingsOf(data.installed) ?? { unreadable: true };
            const stated = { intent: intent ?? undefined, owner: typeof data.owner === 'string' ? data.owner : undefined, installed };
            /** What the page shows of `of`, or null when it is no transaction that the owner alone signs. */
            const factsOf = (of) => {
                const tx = stepMessage(of);
                if (!tx || (named !== null && named !== tx.owner))
                    return null;
                const rows = summaryRows();
                const reading = intent ? readStep(id, tx, intent) : null;
                if (reading) {
                    const server = reading.kind === 'setup' ? reading.setup.server : reading.kind === 'native' ? reading.steps.server
                        : reading.kind === 'vault' ? (reading.vault.step.kind === 'create_wallet' || reading.vault.step.kind === 'update_params' ? reading.vault.step.server : null)
                            : reading.custom.step.kind === 'create_wallet' || reading.custom.step.kind === 'update_params' ? reading.custom.step.server : null;
                    const policy = reading.kind === 'vault' && (reading.vault.step.kind === 'create_wallet' || reading.vault.step.kind === 'update_params') ? reading.vault.step.policy.sourceHash
                        : reading.kind === 'custom' && (reading.custom.step.kind === 'create_wallet' || reading.custom.step.kind === 'update_params') ? reading.custom.step.sourceHash : null;
                    rows.push(h('dt', {}, 'Wallet'), h('dd', {}, link(id, 'address', reading.wallet, reading.wallet)));
                    if (intent?.agent)
                        rows.push(h('dt', {}, 'Agent'), h('dd', {}, link(id, 'address', intent.agent, intent.agent)));
                    if (server)
                        rows.push(h('dt', {}, 'Server'), h('dd', {}, link(id, 'address', server, server)));
                    rows.push(h('dt', {}, 'What you sign'), h('dd', {}, h('ul', {}, ...[...stepLines(id, reading), 'A note that names this request.'].map(line => h('li', {}, line)))));
                    if (policy)
                        rows.push(h('dt', {}, 'Policy source hash'), h('dd', { class: 'mono' }, policy));
                    if (reading.kind === 'custom' && intent?.codeHash)
                        rows.push(h('dt', {}, 'Check program code hash'), h('dd', { class: 'mono' }, intent.codeHash));
                    const deposits = reading.kind === 'setup' ? reading.setup.deposits : null;
                    // The close of a Custom wallet closes the account of its values: the shared rules program does, and so does a
                    // check program of the wallet's own that this package writes values to. A close without that instruction is
                    // of an own program of an earlier build, which keeps the account and its deposit. An own program itself stays.
                    const cleaned = reading.kind === 'vault' && reading.vault.step.kind === 'close' ? reading.vault.step.check?.program : undefined;
                    const ownProgram = reading.kind === 'custom' ? !isRulesProgram(reading.custom.checkProgram) : cleaned !== undefined && !isRulesProgram(cleaned);
                    const keepsValues = reading.kind === 'vault' && reading.vault.step.kind === 'close' && intent?.walletKind === 'custom' && !reading.vault.step.check;
                    const opensDelegate = reading.kind === 'setup' && reading.setup.opens.delegate !== 'ready';
                    const delegateStays = opensDelegate ? ' The deposit of the account that names the agent and the server together stays on the network: no step returns it.' : '';
                    rows.push(h('dt', {}, 'You pay'), h('dd', {}, deposits !== null && deposits > 0n
                        ? `${sol(deposits)} that the network locks in the accounts that this step opens, and the network fee of ${sol(5000n)}. Closing the wallet returns the deposit of its token account.${delegateStays}`
                        : reading.kind === 'custom' || (reading.kind === 'vault' && (reading.vault.step.kind === 'create_wallet' || reading.vault.step.kind === 'update_params' || reading.vault.step.kind === 'close'))
                            ? `The network fee of ${sol(5000n)}, and the deposits of the accounts that this step opens or enlarges. ${keepsValues
                                ? 'Closing the wallet returns the deposits of the wallet\'s token account and state only. The deposit of the account that holds your values stays with the wallet\'s own check program, and so does the deposit of that program: the close returns neither.'
                                : ownProgram ? 'Closing the wallet returns the deposits of its accounts, the account that holds your values included. The deposit of the wallet\'s own check program stays with that program.'
                                    : 'Closing the wallet returns the deposits of its accounts.'}`
                            : `The network fee of ${sol(5000n)}.${delegateStays}`));
                    rows.push(h('dt', {}, 'Checked before you sign'), h('dd', {}, 'This step is compared with your request and with the wallet as the network holds it. A step that differs is not signed.'));
                }
                return { step: of, tx, approves: approvesDelegate(reading) ? reading.wallet : null, rows, text: rows.map(row => row.textContent).join('\n') };
            };
            const first = factsOf(given);
            if (!first) {
                invalid();
                return;
            }
            /** The step that a click signs, and the facts that the owner reads. They differ only while a fresh step is checked. */
            let current = first, shown = first.text;
            // The time left counts down while this review is shown. It is the time of the step that a click signs.
            const left = h('dd', {});
            const list = h('dl', { class: 'owner-step' });
            const show = (facts) => {
                shown = facts.text;
                left.textContent = expiry(facts.step.expiresAt);
                list.replaceChildren(...facts.rows, h('dt', {}, 'Expires'), left);
            };
            show(first);
            const tick = setInterval(() => {
                if (live())
                    left.textContent = expiry(step.expiresAt);
                else
                    clearInterval(tick);
            }, 1_000);
            // Outside a browser a timer is an object that would hold its process.
            tick.unref?.();
            const lifeLeft = (of) => of.expiresAt - Date.now() / 1000;
            const signTransaction = async () => {
                let renewals = 0, asked = false;
                /** Whether this click may still open the wallet. */
                const going = () => live() && !cancelled;
                /**
                 * Asks the host for a fresh step in place of the current one. Null when none may replace it or no host answers:
                 * the step is then used as it is, for as long as it lives. A host answers with `respond` while the event runs.
                 */
                const renewal = () => {
                    if (offered.has(step.hash) || renewals >= RENEWALS)
                        return null;
                    let answer = null;
                    emit(this, 'allowit-renew', { hash: step.hash, respond: (fresh) => { answer ??= Promise.resolve(fresh); } });
                    const given = answer;
                    if (!given)
                        return null;
                    renewals++;
                    // The answer is awaited a few turns later; a refusal that comes sooner is not left unhandled.
                    given.catch(() => { });
                    return given;
                };
                /** Takes the host's fresh step. It is only read here: each attempt below checks its step in full. */
                const renewed = async (answer) => {
                    status.textContent = 'Checking the step…';
                    const fresh = ownerStep(await answer);
                    if (!going())
                        return;
                    const facts = fresh && fresh.action === step.action ? factsOf(fresh) : null;
                    if (!facts)
                        throw new OwnerStepRefused('The service prepared another step than the one that you reviewed.');
                    current = facts;
                    step = facts.step;
                };
                /** The wallet's access, asked once in a click: an attempt that follows waits for the window that is open. */
                let access;
                const attempt = async (mine) => {
                    /** `open`, for this attempt: a fresh step that came in between ends it. */
                    const usable = () => going() && current === mine && open();
                    // The step is compared with what the owner asked for before the wallet opens. The owner's account of that
                    // request signs: the wallet must hold it.
                    const owner = await ownerStepCheck(id, mine.step, stated);
                    let validAt;
                    if (mine.approves !== null) {
                        const bank = await blockhashConfirmed(id, mine.tx.parsed.blockhash).catch(() => {
                            throw new OwnerStepRefused('The network could not check the blockhash of this step. Try again.', 'network_unavailable');
                        });
                        if (!bank.valid)
                            throw new OwnerStepRefused('The network does not accept the blockhash of this step. Try again or prepare a fresh step.', 'wallet_mismatch');
                        validAt = bank.at;
                    }
                    // The read of the network took time: the step is not signed past its expiry, and an element that its host
                    // removed or gave other data in between opens no wallet.
                    if (!usable())
                        return null;
                    // A fresh step with other facts is a new decision: the owner reads it and clicks again.
                    if (mine.text !== shown) {
                        show(mine);
                        return null;
                    }
                    opened = true;
                    status.textContent = 'Waiting for the wallet…';
                    const { connectWallet, signWalletTransaction } = await import('../wallet.js');
                    await (access ??= connectWallet(id));
                    if (!usable())
                        return null;
                    // This runs in the turn that opens the prompt. The step counts as offered from here on.
                    const prompt = () => {
                        if (!usable())
                            return false;
                        const fresh = lifeLeft(mine.step) < FLOOR_SECS ? renewal() : null;
                        if (fresh)
                            throw new Stale(fresh);
                        // A host can replace or remove the review while it hears the event.
                        if (!usable())
                            return false;
                        asked = true;
                        offered.add(mine.step.hash);
                        return true;
                    };
                    const signedPayload = await signWalletTransaction(mine.tx.bytes, owner, id, prompt);
                    if (!open())
                        return null;
                    const signed = readWire(unbase64(signedPayload) ?? new Uint8Array());
                    if (signed) {
                        remember(mine.step.hash, signed.signatures[0]);
                        if (mine.approves !== null && validAt !== undefined)
                            approving(id, mine.approves, mine.step.hash, mine.tx.parsed.blockhash, signed.signatures[0], validAt);
                    }
                    return { signedPayload, hash: mine.step.hash };
                };
                let fresh = lifeLeft(step) < ENOUGH_SECS ? renewal() : null;
                for (;;) {
                    try {
                        // A host that cannot prepare a fresh step says why: that ends the click.
                        if (fresh)
                            await renewed(fresh);
                    }
                    catch (error) {
                        if (!going())
                            return null;
                        throw error;
                    }
                    if (!going())
                        return null;
                    try {
                        if (lapsed())
                            throw expired();
                        return await inTime(attempt(current), step);
                    }
                    catch (error) {
                        if (!going() && !asked)
                            return null;
                        // A step that expired before any wallet was asked to sign it is renewed, where a host answers.
                        fresh = error instanceof Stale ? error.fresh : error?.code === 'expired' ? renewal() : null;
                        if (!fresh)
                            throw error;
                    }
                }
            };
            const sign = signer('Sign in wallet', async () => {
                // A step that a wallet was asked to sign gets no fresh one: past its time there is nothing to wait for.
                if (lapsed() && offered.has(step.hash))
                    throw expired();
                const { approves } = current;
                // One reservation of the wallet holds for the whole click, fresh steps included. A fresh step of another wallet
                // has other facts, so this click never signs it.
                return approves !== null ? withApprovalPrompt(id, approves, signTransaction) : signTransaction();
            });
            this.replaceChildren(list, h('div', { class: 'actions' }, sign, cancel), status);
        }
    };
}
/**
 * Signs the owner's answer to a held request with the wallet's message signature. It signs only an owner review
 * answer message of this network, with the account `owner`, and shows the fields of the message that it signs.
 */
export function ownerAnswerElement() {
    return class extends base() {
        render() {
            const data = (this.data ?? {});
            // The text that was validated and shown is the text that the wallet signs: a later change of `data` is not.
            const message = typeof data.message === 'string' ? data.message : null;
            const owner = typeof data.owner === 'string' ? data.owner : '';
            const id = canonicalNetwork(data.network), fields = reviewAnswer(message);
            if (!id || message === null || !fields || fields.network !== id || !canSign(owner)) {
                this.replaceChildren(h('p', { class: 'invalid' }, 'This answer is invalid.'));
                return;
            }
            const rows = [
                h('dt', {}, 'Answer'), h('dd', {}, fields.answer === 'allow' ? 'Allow this one request' : 'Deny this one request'),
                h('dt', {}, 'Request'), h('dd', {}, `${fields.operation} ${fields.amount}`),
                h('dt', {}, 'To'), h('dd', { class: 'mono' }, fields.to),
                h('dt', {}, 'Policy'), h('dd', {}, fields.policy),
                ...(fields.question !== undefined ? [h('dt', {}, 'Question'), h('dd', {}, fields.question)] : [h('dt', {}, 'Lookup'), h('dd', {}, fields.lookup ?? '')]),
                h('dt', {}, 'Score'), h('dd', {}, fields.score),
                h('dt', {}, 'Snapshot'), h('dd', { class: 'mono' }, fields.snapshot),
            ];
            const status = h('p', { class: 'status', role: 'status' });
            const sign = button('Sign the answer', async () => {
                sign.disabled = true;
                status.textContent = 'Waiting for the wallet…';
                try {
                    const { connectWallet, signWalletMessage } = await import('../wallet.js');
                    const account = await connectWallet(id);
                    if (account !== owner)
                        throw Object.assign(new Error('The wallet account is not the owner of this policy. Nothing was signed.'), { code: 'mismatch' });
                    const signature = await signWalletMessage(message, account, id);
                    status.textContent = 'Signed.';
                    emit(this, 'allowit-signed', { signature, answer: fields.answer, snapshot: fields.snapshot });
                }
                catch (error) {
                    status.textContent = error instanceof Error ? error.message : String(error);
                    emit(this, 'allowit-error', failure(error, 'sign'));
                }
                finally {
                    sign.disabled = false;
                }
            });
            const cancel = button('Cancel', () => emit(this, 'allowit-cancel'));
            this.replaceChildren(h('dl', { class: 'owner-step' }, ...rows), h('div', { class: 'actions' }, sign, cancel), status);
        }
    };
}
/** Checks an installation's shape and identities, and reports the result. The host keeps the server checks. */
export function bindingReviewElement() {
    return class extends base() {
        render() {
            const data = (this.data ?? {});
            const id = canonicalNetwork(data.network);
            const installation = (data.installation ?? {});
            const owner = typeof installation.owner === 'string' ? installation.owner : '';
            const wallet = typeof installation.wallet === 'string' ? installation.wallet : '';
            const ok = !!id && installation.network === id && canSign(owner) && !!address(wallet)
                && /^[a-f0-9]{64}$/.test(String(installation.sourceHash)) && installation.state === 'installed';
            const rows = [
                h('dt', {}, 'Wallet'), h('dd', {}, id && wallet ? link(id, 'address', wallet, wallet) : wallet),
                h('dt', {}, 'Owner'), h('dd', {}, id && owner ? link(id, 'address', owner, owner) : owner),
                h('dt', {}, 'Result'), h('dd', {}, ok ? 'The installation matches this network and policy source.' : 'The installation does not match.'),
            ];
            this.replaceChildren(h('dl', { class: 'binding-review' }, ...rows));
            queueMicrotask(() => emit(this, 'allowit-verified', { ok, detail: ok ? 'installed' : 'mismatch' }));
        }
    };
}
export { base64 };
