import { base64, statedUnits, unbase64 } from '../bytes.js';
import { MAX_TRANSACTION_BYTES, address, canSign, readMessage, readWire } from '../message.js';
import { assets, canonicalNetwork } from '../networks.js';
import { APPROVE_POLICY, SET_UP_WALLET, approvalMessage, checkPauseAllowance, checkReturnAccount, delegateIsTheirs, installationOf, installationOnChain, messageHash, stepsAre, walletOnChain, ownerStepsOf, pausedDelegateOf, plainDecimal, policyApproval, setupOf, statesInstallation, stepsHold } from '../native-wallet.js';
import { reviewAnswer } from '../review-answer.js';
import { signInAccount } from '../sign-in.js';
import { remember } from '../signatures.js';
import { customStepHolds, customStepOf, customStepRefusal, describeCustomStep } from '../custom.js';
import { describeVaultStep, vaultStepHolds, vaultStepOf, vaultStepRefusal } from '../vault.js';
import { base, emit, expiry, h } from './base.js';
import { formatUnits, link } from './display.js';
const failure = (error, code) => ({ code: String(error?.code ?? code), message: error instanceof Error ? error.message : String(error) });
const sol = (lamports) => `${formatUnits(lamports.toString(), 9)} SOL`;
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
/**
 * The message of a transaction step, or null: the payload must be a legacy message that only its fee payer signs and
 * whose hash is the hash of the reviewed step. The owner signs nothing else.
 */
export function stepMessage(step) {
    const bytes = unbase64(step.payload, 2_048);
    // A one-signer transaction has a one-byte signature count and the owner's 64-byte signature.
    if (!bytes || bytes.length + 1 + 64 > MAX_TRANSACTION_BYTES)
        return null;
    const parsed = readMessage(bytes);
    return parsed && parsed.signers === 1 && messageHash(bytes) === step.hash ? { bytes, owner: parsed.keys[0], parsed } : null;
}
/**
 * What each owner step does, in the owner's words, for steps that `ownerStepsOf` read: every step acts on the wallet
 * of the roles that the memo names, and an approval names only that wallet's delegate.
 */
export function describe(facts, network) {
    const listed = assets(network).find(a => a.id === facts.mint);
    const amount = (value, decimals) => listed && listed.decimals === decimals
        ? `${plainDecimal(value, listed.decimals)} ${listed.symbol}` : `${value} base units of the token ${facts.mint}`;
    return [...facts.steps.map(step => {
            switch (step.kind) {
                case 'approve': return `Let the wallet's agent and the server spend up to ${amount(step.allowance, step.decimals)} from the wallet ${facts.wallet}. This replaces the earlier allowance and moves no tokens.`;
                case 'pause': return `Pause the wallet ${facts.wallet}. Keep the remaining allowance of ${amount(step.allowance, step.decimals)} with the owner for Resume.`;
                case 'resume': return `Resume the wallet ${facts.wallet} with its saved allowance of ${amount(step.allowance, step.decimals)}.`;
                case 'open_owner_token_account': return 'Open your associated token account if needed. You pay its account deposit.';
                case 'stop': return `Stop the wallet ${facts.wallet}: the agent and the server can pay nothing until you approve an allowance again.`;
                // The destination is the one that the request named; this page cannot tell whose account it is.
                case 'recover': return `Move ${amount(step.amount, step.decimals)} from the wallet ${facts.wallet} to the token account ${step.to}.`
                    + (step.all ? ' The return fails if the wallet balance has changed.' : '');
                case 'close': return `Close the empty wallet ${facts.wallet}. Its deposit returns to your account.`;
            }
        }), 'A note that names this request.'];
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
export function ownerSignElement() {
    return class extends base() {
        render() {
            const data = (this.data ?? {});
            const id = canonicalNetwork(data.network), step = ownerStep(data.step);
            const summary = Array.isArray(data.summary) ? data.summary : [];
            const invalid = () => this.replaceChildren(h('p', { class: 'invalid' }, 'This owner step is invalid.'));
            if (!id || !step) {
                invalid();
                return;
            }
            const rows = summary.flatMap(row => [h('dt', {}, String(row.label ?? '')), h('dd', {}, String(row.value ?? ''))]);
            const cancel = button('Cancel', () => emit(this, 'allowit-cancel'));
            const status = h('p', { class: 'status', role: 'status' });
            const named = typeof data.owner === 'string' && canSign(data.owner) ? data.owner : null;
            const expired = () => Object.assign(new Error('This owner step expired. Prepare it again.'), { code: 'expired' });
            /** A signing button: it runs `sign`, reports the signed payload, and shows a failure as the wallet states it. */
            const signer = (label, sign) => {
                const node = button(label, async () => {
                    node.disabled = true;
                    status.textContent = 'Waiting for the wallet…';
                    try {
                        if (step.expiresAt <= Date.now() / 1000)
                            throw expired();
                        const signedPayload = await sign();
                        status.textContent = 'Signed.';
                        emit(this, 'allowit-signed', { signedPayload, hash: step.hash });
                    }
                    catch (error) {
                        status.textContent = error instanceof Error ? error.message : String(error);
                        emit(this, 'allowit-error', failure(error, 'sign'));
                    }
                    finally {
                        node.disabled = false;
                    }
                });
                return node;
            };
            /**
             * The check of a step whose host states no installation: right before the wallet signs, the wallet's delegate
             * in the finalized bank must be the multisig of the agent and the server that the step names and the owner
             * read. The wallet's address leaves the server out, so the network, not the step, says who it is.
             */
            const mismatch = (text) => Object.assign(new Error(`${text} Nothing was signed.`), { code: 'wallet_mismatch' });
            const heldBy = (wallet, agent, server, mint) => async (signer) => {
                const held = await installationOnChain(id, wallet);
                if (!held)
                    throw mismatch('The network names no agent and server for this wallet: it has no delegate yet, or it is stopped. The page that asks for this step must state the wallet\'s installation.');
                if (held.agent !== agent || held.server !== server)
                    throw mismatch('The agent or the server of this wallet on the network differs from the ones shown.');
                if (held.owner !== signer)
                    throw mismatch('This wallet belongs to another owner than the account that signs.');
                if (mint !== undefined && held.mint !== mint)
                    throw mismatch('This wallet holds another token than the one that is named.');
            };
            /** The delegate address of the roles must hold no account of other signers: an approval names it by address alone. */
            const delegateFree = async (roles) => {
                if (!await delegateIsTheirs(id, roles))
                    throw mismatch('The delegate address of this wallet holds an account that is not the two-of-two multisig of this agent and this server.');
            };
            const unstated = 'Checked on the network right before you sign: the wallet\'s delegate must be this agent and this server.';
            /**
             * The check of a step whose host states the installation: the host names the roles, the network names the
             * holder. Right before the wallet signs, the wallet's token account in the finalized bank must belong to the
             * account that signs and hold the named token, and a delegate that it names must be the stated agent's and
             * server's. A wallet without a delegate (stopped, or not approved yet) passes on the host's word, which is all
             * that names its server. A transaction acts on an account that exists; only an approval message may come first.
             */
            const ownedBy = (wallet, agent, server, mint, mayBeAbsent) => async (signer) => {
                const held = await walletOnChain(id, wallet);
                if (held === 'absent') {
                    if (mayBeAbsent)
                        return;
                    throw mismatch('This wallet does not exist on the network.');
                }
                if (held === 'foreign')
                    throw mismatch('The wallet\'s address holds an account that is not this wallet\'s token account.');
                if (held.owner !== signer)
                    throw mismatch('This wallet belongs to another owner than the account that signs.');
                if (mint !== undefined && mint !== null && held.mint !== mint)
                    throw mismatch('This wallet holds another token than the one that is named.');
                const parked = held.delegateAddress === pausedDelegateOf({ owner: held.owner, mint: held.mint, agent, server });
                if (held.delegated && !parked && (!held.installation || held.installation.agent !== agent || held.installation.server !== server))
                    throw mismatch('The agent or the server of this wallet on the network differs from the ones shown.');
                await delegateFree({ owner: held.owner, mint: held.mint, agent, server });
            };
            if (step.action === APPROVE_POLICY) {
                // This step signs a message, never a transaction: the owner's approval of the exact source and values of
                // one policy on one wallet. Only an approval message of this network is signed, and the owner reads what it
                // names. `data.expected` binds it to the policy that the page reviewed and to the installation of the request:
                // its wallet, agent and server, which the approval must name.
                const message = approvalMessage(step), fields = policyApproval(message, id);
                const expected = data.expected && typeof data.expected === 'object' ? data.expected : null;
                // A host that states no installation leaves it to the network: the approval's own agent and server are
                // shown, and the wallet's delegate must be theirs right before the wallet signs.
                const stated = statesInstallation(expected) ? installationOf(expected) : null;
                const stepNames = fields && !statesInstallation(expected) && typeof fields.fields.agent === 'string' && typeof fields.fields.server === 'string'
                    ? { wallet: fields.wallet, agent: fields.fields.agent, server: fields.fields.server } : null;
                const roles = stated ?? stepNames;
                // The approval is held to the review on both paths: the host states the hashes of the reviewed source and
                // values, and the approval must name exactly them. Without them the element would show hashes that nothing
                // ties to what the owner read.
                const differs = (key) => expected?.[key] !== undefined && expected[key] !== fields?.[key];
                const reviewed = typeof expected?.sourceHash === 'string' && typeof expected.paramsHash === 'string';
                if (message === null || !fields || !roles || !reviewed || differs('policyId') || differs('sourceHash') || differs('paramsHash')
                    || fields.wallet !== roles.wallet || fields.fields.agent !== roles.agent || fields.fields.server !== roles.server) {
                    invalid();
                    return;
                }
                const check = stated ? ownedBy(roles.wallet, roles.agent, roles.server, fields.fields.mint ?? null, true)
                    : heldBy(roles.wallet, roles.agent, roles.server, fields.fields.mint ?? null);
                rows.push(h('dt', {}, 'Wallet'), h('dd', {}, link(id, 'address', fields.wallet, fields.wallet)));
                rows.push(h('dt', {}, 'Agent'), h('dd', {}, link(id, 'address', roles.agent, roles.agent)));
                rows.push(h('dt', {}, 'Server'), h('dd', {}, link(id, 'address', roles.server, roles.server)));
                if (!stated)
                    rows.push(h('dt', {}, 'Wallet check'), h('dd', {}, unstated));
                rows.push(h('dt', {}, 'Policy source hash'), h('dd', { class: 'mono' }, fields.sourceHash));
                rows.push(h('dt', {}, 'Values hash'), h('dd', { class: 'mono' }, fields.paramsHash));
                rows.push(h('dt', {}, 'What you sign'), h('dd', {}, 'A message that approves this policy for the wallet. The server then checks every payment of your agent against it. It moves no funds.'));
                const sign = signer('Sign the approval', async () => {
                    const { connectWallet, signWalletMessage } = await import('../wallet.js');
                    const account = named ?? await connectWallet(id);
                    await check(account);
                    if (step.expiresAt <= Date.now() / 1000)
                        throw expired();
                    return signWalletMessage(message, account, id);
                });
                this.replaceChildren(h('dl', { class: 'owner-step' }, ...rows), h('div', { class: 'actions' }, sign, cancel), status);
                return;
            }
            // Every other step is a transaction that only the owner signs, with the hash of the reviewed step.
            const tx = stepMessage(step);
            if (!tx || (named !== null && named !== tx.owner)) {
                invalid();
                return;
            }
            /** A check of the network that a step needs right before the wallet signs it; it throws to refuse. */
            let before = null;
            if (step.action === SET_UP_WALLET) {
                // The owner reads what this step sets up before the wallet opens: the agent's wallet, its delegate, the token
                // that it holds and the allowance. Any other transaction under this action is refused.
                const setup = setupOf(tx.bytes, tx.parsed);
                const token = setup ? assets(id).find(a => a.id === setup.mint && a.decimals === setup.decimals) : undefined;
                // A setup approves the delegate of the agent and the server that it names, also on a wallet that exists
                // already. A host that states an installation holds the setup to it; and a wallet that the network holds
                // with a delegate keeps that delegate's agent and server: a setup never moves a wallet to another server.
                const stated = statesInstallation(data.expected) ? installationOf(data.expected) : null;
                if (!setup || !token || (statesInstallation(data.expected)
                    && (!stated || stated.wallet !== setup.wallet || stated.agent !== setup.agent || stated.server !== setup.server))) {
                    invalid();
                    return;
                }
                before = async (signer) => {
                    await delegateFree({ owner: signer, mint: setup.mint, agent: setup.agent, server: setup.server });
                    const held = await walletOnChain(id, setup.wallet);
                    if (held === 'absent')
                        return;
                    if (held === 'foreign')
                        throw mismatch('The wallet\'s address holds an account that is not this wallet\'s token account.');
                    if (held.owner !== signer || held.mint !== setup.mint)
                        throw mismatch('The account at the wallet\'s address has another owner or another token than this setup names.');
                    if (held.installation && (held.installation.agent !== setup.agent || held.installation.server !== setup.server))
                        throw mismatch('This wallet exists on the network with another server than the one shown: a setup would hand its allowance to that other server.');
                    // An account that exists and names no agent and server (it is stopped, or its delegate is not the rail's)
                    // gives the network no word on its server. The setup's own roles prove nothing, so the host must hold them.
                    if (!held.installation && !stated)
                        throw mismatch('This wallet exists on the network and names no agent and server there: it is stopped, or its delegate is not this wallet\'s. The page that asks for this step must state the wallet\'s installation.');
                };
                rows.push(h('dt', {}, 'Wallet'), h('dd', {}, link(id, 'address', setup.wallet, setup.wallet)));
                rows.push(h('dt', {}, 'Agent'), h('dd', {}, link(id, 'address', setup.agent, setup.agent)));
                rows.push(h('dt', {}, 'Server'), h('dd', {}, link(id, 'address', setup.server, setup.server)));
                rows.push(h('dt', {}, 'Token'), h('dd', {}, `${token.symbol}, mint `, link(id, 'address', setup.mint, setup.mint)));
                rows.push(h('dt', {}, 'Allowance'), h('dd', {}, `Your agent and the server may spend up to ${plainDecimal(setup.allowance, token.decimals)} ${token.symbol} from the wallet, only together. This step moves no ${token.symbol}: send ${token.symbol} to the wallet address to fund it. The wallet is your own token account, and only you can stop it, take the ${token.symbol} back or close it.`));
                rows.push(h('dt', {}, 'You pay'), h('dd', {}, setup.deposits > 0n
                    ? `${sol(setup.deposits)} that the network locks in the accounts that this step opens, and the network fee of ${sol(5000n)}. Closing the wallet returns the deposit of its token account.`
                    : `The network fee of ${sol(5000n)}. The accounts of this wallet exist already.`));
            }
            else {
                // Every other transaction is owner steps on the wallet that its memo names, and nothing else. That wallet, its
                // agent and its server must be the installation of the request, `data.expected`: the memo's own roles prove
                // nothing, since the wallet's address leaves the server out.
                // A host that states no installation leaves it to the network: the wallet's delegate there must be the
                // multisig of the memo's agent and server right before the wallet signs.
                const steps = ownerStepsOf(tx.bytes, tx.parsed, id);
                const given = statesInstallation(data.expected);
                // A vault's step is read for the wallet of the request only, which the host states, and must be the action
                // of the request: the creation and the update also write the agent and the server, which must be the
                // installation's.
                const stated = given ? installationOf(data.expected) : null;
                const expected = data.expected && typeof data.expected === 'object' ? data.expected : null;
                const vault = steps || !stated ? null : vaultStepOf(tx.bytes, tx.parsed, id, stated.wallet, typeof expected?.mint === 'string' ? expected.mint : null);
                // A Custom wallet's creation, the write of its values and their update are transactions of their own.
                const custom = steps || vault || !stated ? null : customStepOf(tx.bytes, tx.parsed, id, stated.wallet, typeof expected?.mint === 'string' ? expected.mint : null);
                // The steps must be the action of the request: a return of tokens is never signed as a refill.
                if (steps && stepsAre(steps, step.action) && (!given || stepsHold(steps, data.expected))) {
                    if (step.action === 'return' || step.action === 'withdraw') {
                        const amount = expected?.amount;
                        const recipient = step.action === 'withdraw' ? expected?.recipient : undefined;
                        if (!steps.steps.some(recover => recover.kind === 'recover'
                            && (amount == null ? recover.all : recover.amount === statedUnits(amount))
                            && (recipient == null || recover.to === recipient))) {
                            invalid();
                            return;
                        }
                    }
                    const check = given ? ownedBy(steps.wallet, steps.agent, steps.server, steps.mint, false) : heldBy(steps.wallet, steps.agent, steps.server, steps.mint);
                    before = async (signer) => {
                        await check(signer);
                        await checkPauseAllowance(id, steps, step.action);
                        await checkReturnAccount(id, steps);
                    };
                    rows.push(h('dt', {}, 'Wallet'), h('dd', {}, link(id, 'address', steps.wallet, steps.wallet)));
                    rows.push(h('dt', {}, 'Agent'), h('dd', {}, link(id, 'address', steps.agent, steps.agent)));
                    rows.push(h('dt', {}, 'Server'), h('dd', {}, link(id, 'address', steps.server, steps.server)));
                    if (!given)
                        rows.push(h('dt', {}, 'Wallet check'), h('dd', {}, unstated));
                    rows.push(h('dt', {}, 'What you sign'), h('dd', {}, h('ul', {}, ...describe(steps, id).map(line => h('li', {}, line)))));
                    rows.push(h('dt', {}, 'You pay'), h('dd', {}, `The network fee of ${sol(5000n)}.`));
                }
                else if (vault && stated && vaultStepHolds(vault, step.action, stated, expected)) {
                    rows.push(h('dt', {}, 'Wallet'), h('dd', {}, link(id, 'address', vault.wallet, vault.wallet)));
                    rows.push(h('dt', {}, 'Agent'), h('dd', {}, link(id, 'address', stated.agent, stated.agent)));
                    rows.push(h('dt', {}, 'Server'), h('dd', {}, link(id, 'address', stated.server, stated.server)));
                    rows.push(h('dt', {}, 'What you sign'), h('dd', {}, h('ul', {}, ...[...describeVaultStep(vault, id), 'A note that names this request.'].map(line => h('li', {}, line)))));
                    if (vault.step.kind === 'create_wallet' || vault.step.kind === 'update_params')
                        rows.push(h('dt', {}, 'Policy source hash'), h('dd', { class: 'mono' }, vault.step.policy.sourceHash));
                    rows.push(h('dt', {}, 'You pay'), h('dd', {}, vault.step.kind === 'create_wallet'
                        ? `The deposits that the network locks in the wallet's two accounts, and the network fee of ${sol(5000n)}. Closing the wallet returns the deposits.`
                        : vault.step.kind === 'update_params'
                            ? `The network fee of ${sol(5000n)}. Rules and values that take more room than the stored ones also add to the deposit of the wallet's account, and ones that take less return part of it.`
                            : `The network fee of ${sol(5000n)}.`));
                    // A step on an existing vault is signed only for the vault that the network holds: of this owner and
                    // token, with the agent and the server that are shown.
                    before = async () => {
                        const refusal = await vaultStepRefusal(id, vault, stated, undefined, expected?.kind, expected);
                        if (refusal)
                            throw Object.assign(new Error(`${refusal} Nothing was signed.`), { code: 'wallet_mismatch' });
                    };
                }
                else if (custom && stated && expected && customStepHolds(custom, step.action, stated, expected)) {
                    rows.push(h('dt', {}, 'Wallet'), h('dd', {}, link(id, 'address', custom.wallet, custom.wallet)));
                    rows.push(h('dt', {}, 'Agent'), h('dd', {}, link(id, 'address', stated.agent, stated.agent)));
                    rows.push(h('dt', {}, 'Server'), h('dd', {}, link(id, 'address', stated.server, stated.server)));
                    rows.push(h('dt', {}, 'What you sign'), h('dd', {}, h('ul', {}, ...[...describeCustomStep(custom, id), 'A note that names this request.'].map(line => h('li', {}, line)))));
                    if (custom.step.kind === 'create_wallet' || custom.step.kind === 'update_params')
                        rows.push(h('dt', {}, 'Policy source hash'), h('dd', { class: 'mono' }, custom.step.sourceHash));
                    rows.push(h('dt', {}, 'Check program code hash'), h('dd', { class: 'mono' }, String(expected.codeHash)));
                    rows.push(h('dt', {}, 'You pay'), h('dd', {}, `The deposits that this step names, and the network fee of ${sol(5000n)}.`));
                    // The code of the check program and the deposits are not in the bytes: the network must hold the reviewed
                    // code, in the buffer that this step deploys or in the program that the wallet pins.
                    before = async () => {
                        const refusal = await customStepRefusal(id, custom, stated, expected, step.action);
                        if (refusal)
                            throw Object.assign(new Error(`${refusal} Nothing was signed.`), { code: 'wallet_mismatch' });
                    };
                }
                else {
                    invalid();
                    return;
                }
            }
            rows.push(h('dt', {}, 'Expires'), h('dd', {}, expiry(step.expiresAt)));
            const sign = signer('Sign in wallet', async () => {
                const { connectWallet, signWalletTransaction } = await import('../wallet.js');
                const owner = named ?? await connectWallet(id);
                if (owner !== tx.owner)
                    throw Object.assign(new Error('The wallet account is not the owner of this step. Nothing was signed.'), { code: 'wallet_wrong_account' });
                if (before)
                    await before(owner);
                // The read of the network took time: the step is not signed past its expiry.
                if (step.expiresAt <= Date.now() / 1000)
                    throw expired();
                const signedPayload = await signWalletTransaction(tx.bytes, owner, id);
                const signed = readWire(unbase64(signedPayload) ?? new Uint8Array());
                if (signed)
                    remember(step.hash, signed.signatures[0]);
                return signedPayload;
            });
            this.replaceChildren(h('dl', { class: 'owner-step' }, ...rows), h('div', { class: 'actions' }, sign, cancel), status);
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
