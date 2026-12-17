// The plugin object and its elements, with a minimal DOM and a wallet that registers through the Wallet Standard.
import assert from 'node:assert/strict';
import test from 'node:test';
import {ed25519} from '@noble/curves/ed25519';
import {keccak_256} from '@noble/hashes/sha3';
import {base58, base64, unbase64, utf8} from '../dist/bytes.js';
import {compile, instructionsOf, messageBytes, readWire, verify, wire} from '../dist/message.js';
import {approvalStep, canonical, installationOnChain, messageHash, ownerStepsMessage, ownerStepsOf, prepareSetup, walletOf} from '../dist/native-wallet.js';
import {address} from '../dist/message.js';
import {signatureOf} from '../dist/signatures.js';
import {associatedTokenAccount} from '../dist/vault.js';
import {USDC, creationGuard, forgedRefill, installation, node, roles, snapshot, v} from './helpers.mjs';

class FakeNode extends EventTarget {
  constructor(tag) {
    super();
    this.localName = tag;
    this.attributes = new Map();
    this.children = [];
    this.isConnected = false;
    this.disabled = false;
    this._text = null;
  }
  setAttribute(name, value) {this.attributes.set(name, String(value));}
  append(...nodes) {this.children.push(...nodes);}
  replaceChildren(...nodes) {this.children = nodes;}
  set textContent(value) {this._text = String(value); this.children = [];}
  get textContent() {return this._text ?? this.children.map(child => typeof child === 'string' ? child : child.textContent).join('');}
  /** Every descendant with `tag`. */
  all(tag) {return this.children.flatMap(child => typeof child === 'string' ? [] : [...(child.localName === tag ? [child] : []), ...child.all(tag)]);}
}
const defined = new Map();
globalThis.HTMLElement = FakeNode;
globalThis.document = {createElement: tag => new FakeNode(tag)};
globalThis.customElements = {get: tag => defined.get(tag), define: (tag, ctor) => void defined.set(tag, ctor)};
globalThis.window = new EventTarget();
globalThis.location = {host: 'app.example.test', origin: 'https://app.example.test'};
// The network of a page whose test sets none: no account exists there yet, as before a wallet's first setup.
globalThis.fetch = node({getAccountInfo: {context: {slot: 10}, value: null}});

const {default: plugin} = await import('../dist/plugin.js');
const {describe, ownerStep, stepMessage} = await import('../dist/elements/signing.js');
const {formatUnits} = await import('../dist/elements/display.js');
const network = plugin.test.network, {fixtures} = plugin.test;

/** An element of `kind` with `data`, connected. */
function element(kind, data) {
  plugin.define();
  const node = new (customElements.get(plugin.elements[kind]))(plugin.elements[kind]);
  node.data = data;
  node.isConnected = true;
  node.connectedCallback();
  return node;
}
const events = (node, ...types) => {
  const seen = [];
  for (const type of types) node.addEventListener(type, event => seen.push([type, event.detail]));
  return seen;
};
const click = async (node, label) => {
  const button = node.all('button').find(b => b.textContent === label);
  assert.ok(button, `a button "${label}" among ${node.all('button').map(b => b.textContent)}`);
  button.dispatchEvent(new Event('click'));
  // The handler disables its button while it works and enables it when it is done.
  for (let i = 0; i < 2_000 && (i < 2 || button.disabled); i++) await new Promise(done => setImmediate(done));
};

const secret = Uint8Array.from({length: 32}, (_, i) => 200 - i);
const owner = base58(ed25519.getPublicKey(secret));
/** A wallet of the page. `tamper` changes what it returns for a transaction. */
function wallet({chains = ['solana:devnet'], key = secret, tamper = null, onConnect = null} = {}) {
  const publicKey = ed25519.getPublicKey(key);
  const account = {address: base58(publicKey), publicKey, chains, features: []};
  const asked = [], connects = [];
  const standard = {
    name: 'Test Wallet', chains, accounts: [],
    features: {
      'standard:connect': {connect: async () => (connects.push(1), onConnect?.(), {accounts: [account]})},
      'solana:signMessage': {signMessage: async input => (asked.push(['message', input]), [{signedMessage: input.message, signature: ed25519.sign(input.message, key)}])},
      'solana:signTransaction': {signTransaction: async input => {
        asked.push(['transaction', input]);
        const {message} = readWire(input.transaction);
        const signed = wire([ed25519.sign(message, key)], message);
        return [{signedTransaction: tamper ? tamper(signed, key) : signed}];
      }},
    },
  };
  const announce = event => event.detail.register(standard);
  window.addEventListener('wallet-standard:app-ready', announce);
  return {asked, connects, address: account.address, remove: () => window.removeEventListener('wallet-standard:app-ready', announce)};
}

test('the plugin names its rail, its networks, its elements and its fixtures', () => {
  assert.equal(plugin.id, 'solana');
  for (const n of plugin.networks) assert.match(n.id, /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/);
  assert.ok(plugin.networks.some(n => n.id === network && n.testnet));
  for (const tag of Object.values(plugin.elements)) assert.ok(tag.startsWith('allowit-solana-'));
  assert.deepEqual(Object.keys(plugin.elements), ['address', 'explorer-link', 'amount', 'wallet-sign-in', 'owner-sign', 'owner-answer', 'receipt', 'binding-review']);
  for (const account of [fixtures.address, ...fixtures.accounts]) assert.equal(plugin.validateAddress(network, account), true);
  assert.equal(new Set([fixtures.address, ...fixtures.accounts]).size, 3);
  assert.equal(plugin.validateAddress(network, fixtures.invalidAddress), false);
  assert.equal(plugin.validateAddress('unknown:none', fixtures.address), false);
  assert.equal(plugin.validateAddress(network, fixtures.txHash), false, 'a signature is no address');
  for (const reason of Object.values(plugin.test.skips)) assert.ok(reason.length > 0);
});

test('explorer links name the id and the cluster, and refuse an id of another length', () => {
  assert.equal(plugin.explorerUrl(network, 'address', fixtures.address), `https://explorer.solana.com/address/${fixtures.address}?cluster=devnet`);
  assert.equal(plugin.explorerUrl(network, 'tx', fixtures.txHash), `https://explorer.solana.com/tx/${fixtures.txHash}?cluster=devnet`);
  assert.equal(plugin.explorerUrl(network, 'contract', fixtures.address), `https://explorer.solana.com/address/${fixtures.address}?cluster=devnet`);
  assert.equal(plugin.explorerUrl(network, 'tx', fixtures.address), null);
  assert.equal(plugin.explorerUrl(network, 'address', fixtures.txHash), null);
  assert.equal(plugin.explorerUrl(network, 'address', '../x?y='), null);
  assert.equal(plugin.explorerUrl('unknown:none', 'tx', fixtures.txHash), null);
});

test('assets, units and wallet kinds', () => {
  const list = plugin.assets(network);
  assert.deepEqual(list.map(a => [a.symbol, a.decimals, a.stablecoin]), [['SOL', 9, false], ['USDC', 6, true]]);
  assert.ok(list.some(a => a.id === fixtures.asset));
  assert.deepEqual(plugin.assets('unknown:none'), []);
  assert.deepEqual(plugin.nativeAsset(network), {symbol: 'SOL', decimals: 9, name: 'Solana', native: true});
  assert.equal(plugin.nativeAsset('unknown:none'), null);
  for (const asset of list) assert.deepEqual([plugin.assetDisplay(network, asset.id).symbol, plugin.assetDisplay(network, asset.symbol).decimals], [asset.symbol, asset.decimals]);
  assert.equal(plugin.assetDisplay(network, 'native').symbol, 'SOL');
  assert.equal(plugin.assetDisplay(network, fixtures.address), null, 'an unlisted mint has no unit');
  assert.equal(plugin.assetDisplay(network, fixtures.invalidAddress), null);
  // The kinds of the rail crate's `wallet_kinds`.
  assert.deepEqual(plugin.walletKinds(network), ['native', 'simple', 'standard', 'custom']);
  assert.deepEqual(plugin.walletKinds('unknown:none'), []);
  assert.equal(plugin.walletKind(v.configuration), 'native');
  assert.equal(plugin.walletKind({runtime: {instanceBinding: {route: 'native'}}}), 'native');
  assert.equal(plugin.walletKind({config: {route: 'native', tier: 'simple'}}), null);
  // A vault's document is read as its kind.
  assert.equal(plugin.walletKind({route: 'vault', tier: 'simple'}), 'simple');
  assert.equal(plugin.walletKind({config: {route: 'vault', tier: 'common'}}), 'standard');
  assert.equal(plugin.walletKind({route: 'vault'}), null);
  // The draft of a new vault names its route as the crate's client requires it.
  assert.equal(plugin.walletKind({runtime: {instanceBinding: {route: 'policyWallet', template: true, tier: 'common'}}}), 'standard');
  assert.equal(plugin.walletKind({route: 'policyWallet', tier: 'simple'}), 'simple');
  assert.equal(plugin.walletKind({route: 'policyWallet'}), null);
  assert.equal(plugin.walletKind({route: 'vault', tier: 'custom'}), 'custom');
  assert.equal(plugin.walletKind({runtime: {instanceBinding: {route: 'policyWallet', template: true, tier: 'custom'}}}), 'custom');
  assert.equal(plugin.walletKind({route: 'vault', tier: 'other'}), null);
  assert.equal(plugin.walletKind({}), null);
  assert.equal(plugin.walletKind(null), null);
});

test('a review link opens on the rail network and its amounts count in the asset of the policy', () => {
  const proposal = {network, revision: 1, title: 'Pay', explanation: '', code: 'fn policy() {}', sourceHash: 'ab'.repeat(32), paramsHash: 'cd'.repeat(32), params: {}};
  const encode = envelope => plugin.review.fragment + Buffer.from(JSON.stringify(envelope)).toString('base64url');
  const link = plugin.review.parseLink(encode({proposal, workPrompt: 'Do the work.', agent: fixtures.address, amount: '5', walletKind: 'native'}));
  assert.deepEqual(link, {proposal, workPrompt: 'Do the work.', agent: fixtures.address, amount: '5', walletKind: 'native'});
  assert.throws(() => plugin.review.parseLink(encode({proposal: {...proposal, network: 'other:testnet'}, workPrompt: 'w'})), /invalid/);
  assert.throws(() => plugin.review.parseLink(encode({proposal, workPrompt: 'w', extra: 1})), /invalid/);
  const prompt = plugin.review.agentPrompt(link, 'https://example.test', 'policy-1', v.tokenAccount, fixtures.address);
  assert.match(prompt, /^Do the work\./);
  assert.match(prompt, /Solana Devnet policy: policy-1/);
  assert.ok(prompt.includes(`--rail ${network}`) && prompt.includes('wallet import allowit-solana-profile.json'));
  assert.deepEqual(plugin.review.paramLines({}, network), []);
  assert.equal(plugin.review.paramLines({payment_limit: {Int: '1000000000'}}, network)[0].value, '1 SOL');
  // With the policy's token rule the same param counts in that token.
  const usdc = plugin.review.paramLines({payment_limit: {Int: '2500000'}, tokens: {List: [{Addr: v.mint}]}}, network);
  assert.equal(usdc.find(line => line.key === 'payment_limit').value, '2.5 USDC');
  assert.equal(usdc.find(line => line.key === 'tokens').value, 'USDC');
});

test('display elements show an address, a link, an amount and a receipt', () => {
  const [anchor] = element('address', {network, address: fixtures.address}).children;
  assert.deepEqual([anchor.localName, anchor.attributes.get('href'), anchor.textContent], ['a', plugin.explorerUrl(network, 'address', fixtures.address), 'AKnL…RSZ9']);
  assert.equal(element('address', {network, address: 'nope'}).children[0].attributes.get('class'), 'invalid');
  assert.equal(element('explorer-link', {network, kind: 'tx', id: fixtures.txHash}).children[0].attributes.get('href'), plugin.explorerUrl(network, 'tx', fixtures.txHash));
  assert.equal(element('amount', {network, asset: v.mint, units: '1234500000'}).textContent, '1,234.5 USDC');
  assert.equal(element('amount', {network, asset: 'SOL', units: '5000'}).textContent, '0.000005 SOL');
  // An unlisted token stays in base units: no decimals are guessed.
  assert.equal(element('amount', {network, asset: fixtures.address, units: '7'}).textContent, `7 ${fixtures.address}`);
  assert.equal(formatUnits('-1500000', 6), '-1.5');
  const receipt = element('receipt', {network, receipt: {hash: fixtures.txHash, status: 'settled', fee: {native: '5001', charged: '0.0004 USDC'}, debits: [{asset: v.mint, units: '250000'}]}});
  assert.match(receipt.textContent, /settled.*0\.000005001 SOL.*0\.0004 USDC.*0\.25 USDC/);
});

/** The server's sign-in message, with the parts that a case changes. */
function signIn({site = 'app.example.test', account = owner, statement = 'Sign in to AllowIt. This does not authorize spending or move funds.', uri = 'https://app.example.test', version = '1', nonce = 'ab'.repeat(32), issued = Date.now(), lifetime = 300_000, tail = ''} = {}) {
  const at = Math.floor(issued / 1000) * 1000, iso = time => new Date(time).toISOString().replace(/\.\d{3}Z$/, 'Z');
  return `${site} wants you to sign in with your wallet account:\n${account}\n\n${statement}\n\nURI: ${uri}\nVersion: ${version}\nNonce: ${nonce}\nIssued At: ${iso(at)}\nExpiration Time: ${iso(at + lifetime)}${tail}`;
}

test('the sign-in element connects, then signs only the whole sign-in message of this site and account', async () => {
  const page = wallet();
  try {
    const first = element('wallet-sign-in', {network});
    const seen = events(first, 'allowit-signed-in', 'allowit-error');
    await click(first, 'Sign in with a Solana wallet');
    assert.deepEqual(seen, [['allowit-signed-in', {address: owner}]]);
    const message = signIn();
    const second = element('wallet-sign-in', {network, message});
    const signed = events(second, 'allowit-signed-in', 'allowit-error');
    await click(second, 'Approve the sign-in message');
    assert.equal(signed[0][0], 'allowit-signed-in', JSON.stringify(signed[0][1]));
    // The signature is over the message bytes, as the server verifies it.
    assert.equal(verify(owner, utf8(message), unbase64(signed[0][1].signature)), true);
    const opening = `app.example.test wants you to sign in with your wallet account:\n${owner}\n\n`, now = Date.now();
    const refused = {
      // TASK-1395: the first two lines are right and the other text is not the sign-in text.
      'another body': `${opening}I approve the payment of 500 USDC to ${v.agent}.`,
      'the statement with more text': signIn({statement: 'Sign in to AllowIt. This does not authorize spending or move funds. I approve the policy 7.'}),
      'another statement': signIn({statement: 'Approve payment.'}),
      'a line before the address of the site': signIn({statement: 'Sign in to AllowIt. This does not authorize spending or move funds.\n\nI approve the payment of 500 USDC.'}),
      'a line after the expiry': signIn({tail: '\nResources:\n- I approve the payment of 500 USDC.'}),
      'another site in the address': signIn({uri: 'https://other.example.test'}),
      'another version': signIn({version: '2'}),
      'a nonce that is no digest': signIn({nonce: 'approve-payment'}),
      'no nonce and no times': `${opening}Sign in to AllowIt. This does not authorize spending or move funds.\n\nURI: https://app.example.test`,
      'another label of the account': signIn().replace('your wallet account:', 'your payments account:'),
      'another site': signIn({site: 'evil.example'}),
      'no account': signIn({account: ''}),
      'an account that is no account address': signIn({account: 'the owner'}),
      'expired': signIn({issued: now - 301_000}),
      'issued more than five minutes after this clock': signIn({issued: now + 400_000}),
      'valid for longer than five minutes': signIn({lifetime: 3_600_000}),
      'an expiry before its issue': signIn({issued: now + 10_000, lifetime: -60_000}),
      'a time that is no time': signIn().replace(/Issued At: [^\n]*/, 'Issued At: now'),
    };
    for (const [name, other] of Object.entries(refused)) {
      const element_ = element('wallet-sign-in', {network, message: other});
      const errors = events(element_, 'allowit-signed-in', 'allowit-error');
      const before = [page.asked.length, page.connects.length];
      await click(element_, 'Approve the sign-in message');
      // The check runs before the wallet opens: the wallet is asked neither to connect nor to sign.
      assert.deepEqual([errors[0][0], errors[0][1].code, page.asked.length, page.connects.length], ['allowit-error', 'invalid', ...before], name);
    }
    // The whole sign-in text of another account: the wallet connects, names its own account and is not asked to sign.
    const foreign = element('wallet-sign-in', {network, message: signIn({account: v.agent})});
    const errors = events(foreign, 'allowit-signed-in', 'allowit-error');
    const before = page.asked.length;
    await click(foreign, 'Approve the sign-in message');
    assert.deepEqual([errors[0][0], errors[0][1].code, page.asked.length], ['allowit-error', 'invalid', before]);
    // The server's clock can differ from the browser's: a message issued a minute after this clock, and one issued
    // four minutes before it, are signed.
    for (const issued of [Date.now() + 60_000, Date.now() - 240_000]) {
      const shifted = element('wallet-sign-in', {network, message: signIn({issued})});
      const answers = events(shifted, 'allowit-signed-in', 'allowit-error');
      await click(shifted, 'Approve the sign-in message');
      assert.equal(answers[0][0], 'allowit-signed-in', JSON.stringify(answers[0][1]));
    }
  } finally {page.remove();}
  // The message runs out while the owner opens the wallet: the check at the time of the signature refuses it.
  const clock = Date.now;
  const slow = wallet({onConnect: () => {const later = clock() + 301_000; Date.now = () => later;}});
  try {
    const late = element('wallet-sign-in', {network, message: signIn()});
    const errors = events(late, 'allowit-signed-in', 'allowit-error');
    await click(late, 'Approve the sign-in message');
    assert.deepEqual([errors[0][0], errors[0][1].code, slow.connects.length, slow.asked.length], ['allowit-error', 'invalid', 1, 0]);
  } finally {Date.now = clock; slow.remove();}
  // Without a wallet of the network the element reports that none is available.
  const none = element('wallet-sign-in', {network});
  const errors = events(none, 'allowit-error');
  await click(none, 'Sign in with a Solana wallet');
  assert.equal(errors[0][1].code, 'wallet_unavailable');
});

/** A setup of `owner` as the workflow prepares it. */
async function setup(now = Date.now()) {
  const fetch = node({
    getMinimumBalanceForRentExemption: ([length]) => length === 165 ? 1_488_440 : 2_810_840,
    getAccountInfo: {context: {slot: 10}, value: null},
    getLatestBlockhash: {context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: 400}},
  });
  return prepareSetup({network, owner, agent: v.agent, server: v.server, amount: '5', asset: USDC, fetch, now: () => now});
}

test('the owner reads what a setup does and signs exactly its message', async () => {
  const prepared = await setup();
  const page = wallet();
  try {
    const node = element('owner-sign', {network, step: prepared.step, summary: [{label: 'Policy', value: 'Pay for data'}], owner});
    const text = node.textContent;
    assert.match(text, /Policy.*Pay for data/);
    assert.ok(text.includes(prepared.wallet) && text.includes(v.agent) && text.includes('USDC, mint'));
    assert.match(text, /spend up to 5 USDC from the wallet, only together\. This step moves no USDC/);
    assert.match(text, /0\.00429928 SOL that the network locks/);
    const seen = events(node, 'allowit-signed', 'allowit-error');
    await click(node, 'Sign in wallet');
    assert.equal(seen[0][0], 'allowit-signed', JSON.stringify(seen));
    assert.equal(seen[0][1].hash, prepared.step.hash);
    // The wallet got the transaction without a signature, and the workflow's `complete` takes what it signed.
    const [, input] = page.asked.find(([kind]) => kind === 'transaction');
    assert.equal(input.chain, 'solana:devnet');
    assert.ok(readWire(input.transaction).signatures[0].every(b => b === 0));
    assert.equal(prepared.complete(seen[0][1].signedPayload), seen[0][1].signedPayload);
    assert.equal(signatureOf(prepared.step.hash), base58(unbase64(seen[0][1].signedPayload).subarray(1, 65)));
    // Cancel reports and signs nothing.
    const cancelled = events(node, 'allowit-cancel');
    await click(node, 'Cancel');
    assert.equal(cancelled.length, 1);
  } finally {page.remove();}
});

test('a setup under another owner, an expired step and a changed transaction are not signed', async () => {
  const prepared = await setup();
  const invalid = data => assert.equal(element('owner-sign', data).textContent, 'This owner step is invalid.');
  invalid({network, step: prepared.step, summary: [], owner: v.agent});
  invalid({network, step: {...prepared.step, hash: 'ab'.repeat(32)}, summary: []});
  invalid({network: 'unknown:none', step: prepared.step, summary: []});
  invalid({network, step: {...prepared.step, payload: 'AAAA'}, summary: []});
  // A transaction that is no setup is refused under the setup action.
  invalid({network, step: {...prepared.step, payload: v.refill.message, hash: v.refill.hash}, summary: []});
  const sign = async (data, options) => {
    const page = wallet(options);
    try {
      const node = element('owner-sign', data);
      const seen = events(node, 'allowit-signed', 'allowit-error');
      await click(node, 'Sign in wallet');
      return {seen, asked: page.asked};
    } finally {page.remove();}
  };
  const old = await setup(1_700_000_000_000);
  const expired = await sign({network, step: old.step, summary: [], owner});
  assert.deepEqual([expired.seen[0][0], expired.seen[0][1].code, expired.asked.length], ['allowit-error', 'expired', 0]);
  // A wallet that adds an instruction returns another message: nothing is reported as signed.
  const added = await sign({network, step: prepared.step, summary: [], owner}, {tamper: (signed, key) => {
    const {parsed} = readWire(signed);
    const message = messageBytes(compile([], parsed.keys[0], parsed.blockhash));
    return wire([ed25519.sign(message, key)], message);
  }});
  assert.deepEqual([added.seen[0][0], added.seen[0][1].code], ['allowit-error', 'wallet_signed_other_transaction']);
  // A wallet whose account is another key is refused before it signs.
  const other = await sign({network, step: prepared.step, summary: [], owner}, {key: Uint8Array.from({length: 32}, () => 5)});
  assert.deepEqual([other.seen[0][0], other.seen[0][1].code, other.asked.length], ['allowit-error', 'wallet_wrong_account', 0]);
  // A wallet that offers only another cluster is not asked.
  const mainnet = await sign({network, step: prepared.step, summary: [], owner}, {chains: ['solana:mainnet']});
  assert.equal(mainnet.seen[0][1].code, 'wallet_unavailable');
});

test('a step that the server prepared is described instruction by instruction', () => {
  const step = ownerStep({action: 'fund', payload: v.refill.message, hash: v.refill.hash, expiresAt: Math.floor(Date.now() / 1000) + 60});
  const tx = stepMessage(step);
  assert.equal(tx.owner, v.owner);
  assert.deepEqual(describe(ownerStepsOf(tx.bytes, tx.parsed, network), network), [
    `Let the wallet's agent and the server spend up to 7 USDC from the wallet ${v.tokenAccount}. This replaces the earlier allowance and moves no tokens.`,
    'A note that names this request.',
  ]);
  const text = element('owner-sign', {network, step, summary: [], expected: installation}).textContent;
  assert.match(text, /spend up to 7 USDC/);
  assert.equal(stepMessage({...step, hash: 'ab'.repeat(32)}), null);
  assert.equal(ownerStep({...step, hash: 'AB'.repeat(32)}), null);
  assert.equal(ownerStep({...step, expiresAt: 0}), null);
  // An approval message is no transaction.
  assert.equal(stepMessage(approvalStep('text')), null);
});

test('an owner step is shown only when every instruction acts on the wallet that its memo names', async () => {
  const later = Math.floor(Date.now() / 1000) + 60;
  const shown = (payload, expected = installation, action = 'fund') => element('owner-sign', {network, step: {action, payload, hash: messageHash(unbase64(payload)), expiresAt: later}, summary: [], owner: v.owner, expected}).textContent;
  const invalid = 'This owner step is invalid.';
  assert.match(shown(await forgedRefill()), /spend up to 7 USDC/);
  // An approval of another delegate on the wallet, or of the wallet's delegate on another token account of the owner.
  assert.equal(shown(await forgedRefill({delegate: v.recipient})), invalid);
  assert.equal(shown(await forgedRefill({account: v.recipient})), invalid);
  // A memo that names no roles, or roles whose delegate the approval does not name.
  assert.equal(shown(await forgedRefill({memo: 'allowit:owner:fund'})), invalid);
  assert.equal(shown(await forgedRefill({memo: `allowit:steps:${v.agent}:${v.recipient}:allowit:owner:fund`})), invalid);
  // The crate's other steps are shown with the wallet and its agent; a recovery names its destination without
  // calling it the owner's.
  // Each step is shown under the action that the rail's runtime gives it, and under no other: a return of tokens is
  // never signed as a refill. The runtime makes one step for an action, so several steps in one are no action here.
  const actions = ['pause', 'withdraw', 'close'];
  const pauseMessage = ownerStepsMessage(roles, [{kind: 'pause', allowance: 3_000_000n, decimals: 6}], 'allowit:owner:pause', v.blockhash);
  const pause = shown(base64(messageBytes(pauseMessage)), installation, 'pause');
  assert.equal(shown(v.ownerSteps[0].message, installation, 'pause'), invalid);
  const recover = shown(v.ownerSteps[1].message, {...installation, amount: '2500000'}, 'withdraw');
  const close = shown(v.ownerSteps[2].message, installation, 'close');
  for (const step of v.ownerSteps.slice(0, 3)) assert.equal(shown(step.message), invalid);
  assert.equal(shown((await forgedRefill()), installation, 'withdraw'), invalid);
  assert.equal(shown((await forgedRefill()), installation, 'refill'), invalid);
  for (const action of ['fund', ...actions]) assert.equal(shown(v.ownerSteps[3].message, installation, action), invalid);
  for (const text of [pause, recover, close]) assert.ok(text.includes(v.tokenAccount) && text.includes(v.agent), text);
  assert.match(pause, /remaining allowance of 3 USDC/);
  assert.match(recover, new RegExp(`Move 2\.5 USDC from the wallet ${v.tokenAccount} to the token account ${v.recipient}\.`));
  assert.doesNotMatch(recover, /your token account/);
  assert.match(close, /Close the empty wallet/);
});

test('native_withdraw_refuses_wrong_requested_recipient', () => {
  const payload = v.ownerSteps[1].message;
  const step = {action: 'withdraw', payload, hash: messageHash(unbase64(payload)), expiresAt: Math.floor(Date.now() / 1000) + 60};
  const shown = recipient => element('owner-sign', {
    network, step, owner: v.owner, expected: {...installation, amount: '2500000', recipient},
  }).textContent;
  assert.match(shown(v.recipient), /Move 2\.5 USDC/);
  assert.equal(shown(associatedTokenAccount(v.owner, v.mint)), 'This owner step is invalid.');
});

test('an owner step is shown only for the wallet, the agent and the server of the installation of the request', () => {
  const later = Math.floor(Date.now() / 1000) + 60;
  const shown = (payload, expected) => element('owner-sign', {network, step: {action: 'fund', payload, hash: messageHash(unbase64(payload)), expiresAt: later}, summary: [], owner: v.owner, expected}).textContent;
  const built = changed => base64(messageBytes(ownerStepsMessage({...roles, ...changed}, [{kind: 'approve', allowance: 7_000_000n, decimals: 6}], 'allowit:owner:fund', v.blockhash)));
  const invalid = 'This owner step is invalid.';
  // The true refill names the wallet, its agent and its server, which the owner reads before signing.
  const text = shown(v.refill.message, installation);
  assert.ok(text.includes(v.tokenAccount) && text.includes(v.agent) && text.includes(v.server), text);
  assert.match(text, /Server/);
  // H1: another server X on the real wallet; H2: another agent X, whose wallet is another wallet of the owner.
  assert.equal(shown(built({server: v.recipient}), installation), invalid);
  assert.equal(shown(built({agent: v.recipient}), installation), invalid);
  // With another installation, or one that is not whole, nothing is shown for signing.
  assert.equal(shown(v.refill.message, {wallet: v.tokenAccount}), invalid);
  assert.equal(shown(v.refill.message, {agent: v.agent}), invalid);
  // A host that names an installation with empty values states one too: it is refused, never left to the network.
  assert.equal(shown(v.refill.message, {wallet: null}), invalid);
  assert.equal(shown(v.refill.message, {wallet: null, agent: null, server: null}), invalid);
  // A host that states none leaves the check to the network: the step is shown with the roles that it names, and
  // the owner is told that the wallet's delegate is checked before signing.
  const unstated = shown(v.refill.message, undefined);
  assert.ok(unstated.includes(v.agent) && unstated.includes(v.server), unstated);
  assert.match(unstated, /Checked on the network right before you sign/);
  assert.doesNotMatch(text, /Checked on the network/);
  assert.equal(shown(v.refill.message, {...installation, server: v.recipient}), invalid);
  assert.equal(shown(v.refill.message, {...installation, wallet: v.delegate}), invalid);
});

test('native_return_checks_requested_amount', () => {
  const shown = (expected, all) => {
    const payload = base64(messageBytes(ownerStepsMessage(roles, [
      {kind: 'open_owner_token_account'},
      {kind: 'recover', amount: 7n, to: associatedTokenAccount(v.owner, v.mint), decimals: 6, all},
    ], 'allowit:owner:return', v.blockhash)));
    const step = {action: 'return', payload, hash: messageHash(unbase64(payload)), expiresAt: Math.floor(Date.now() / 1000) + 60};
    return element('owner-sign', {network, step, summary: [], owner: v.owner, expected}).textContent;
  };
  const invalid = 'This owner step is invalid.';
  assert.equal(shown({...installation, amount: '10'}), invalid);
  assert.equal(shown({amount: '10'}), invalid);
  assert.equal(shown({...installation, amount: 'invalid'}), invalid);
  assert.notEqual(shown({...installation, amount: '7'}), invalid);
  assert.equal(shown(installation), invalid);
  assert.match(shown(installation, true), /fails if the wallet balance has changed/);
});

async function nativeRecovery({authority, closeAuthority, guard = true, executionGuard = true, action = 'return',
  destination = associatedTokenAccount(owner, v.mint)}) {
  const mine = {...roles, owner};
  const recover = {kind: 'recover', amount: 7n, decimals: 6, to: destination};
  const original = globalThis.fetch;
  const source = ledger(mine);
  const page = wallet();
  try {
    const data = new Uint8Array(165);
    data.set(address(v.mint), 0);
    data.set(address(authority), 32);
    data[108] = 1;
    if (closeAuthority) {
      data[129] = 1;
      data.set(address(closeAuthority), 133);
    }
    const answer = {value: {lamports: 2_039_280, owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', data: [base64(data), 'base64']}};
    const destinationRpc = node({getAccountInfo: answer});
    globalThis.fetch = (url, init) => (JSON.parse(init.body).params[0] === destination ? destinationRpc : source)(url, init);
    const instructions = guard ? [{kind: 'open_owner_token_account'}, recover] : [recover];
    const transaction = ownerStepsMessage(mine, instructions, `allowit:owner:${action}`, v.blockhash);
    const bytes = messageBytes(executionGuard ? transaction : compile(instructionsOf(transaction).slice(1), owner, v.blockhash));
    const step = {action, payload: base64(bytes), hash: messageHash(bytes), expiresAt: Math.floor(Date.now() / 1000) + 60};
    const expected = {wallet: walletOf(mine).tokenAccount, agent: v.agent, server: v.server, amount: '7', recipient: destination};
    const elementNode = element('owner-sign', {network, step, summary: [], owner, expected});
    if (elementNode.textContent === 'This owner step is invalid.') return {invalid: true};
    const seen = events(elementNode, 'allowit-signed', 'allowit-error');
    await click(elementNode, 'Sign in wallet');
    return {seen, signed: page.asked.filter(([kind]) => kind === 'transaction').length};
  } finally {globalThis.fetch = original; page.remove();}
}

test('native_guarded_return_checks_the_destination_token_authority_before_signing', async () => {
  assert.deepEqual(await nativeRecovery({authority: v.recipient, guard: false}), {invalid: true});
  const refused = await nativeRecovery({authority: v.recipient});
  assert.equal(refused.seen[0][1].code, 'wallet_mismatch');
  assert.equal(refused.signed, 0);
  const accepted = await nativeRecovery({authority: owner});
  assert.equal(accepted.seen[0][0], 'allowit-signed');
  assert.equal(accepted.signed, 1);
});

test('native_withdraw_requires_owner_token_authority', async () => {
  const withdraw = {action: 'withdraw', guard: false, destination: v.recipient};
  assert.deepEqual(await nativeRecovery({...withdraw, authority: owner, executionGuard: false}), {invalid: true});
  const refused = await nativeRecovery({...withdraw, authority: v.agent});
  assert.equal(refused.seen[0][1].code, 'wallet_mismatch');
  assert.equal(refused.signed, 0);
  const accepted = await nativeRecovery({...withdraw, authority: owner});
  assert.equal(accepted.seen[0][0], 'allowit-signed');
  assert.equal(accepted.signed, 1);
});

test('native_return_accepts_owner_ata_with_separate_close_authority', async () => {
  const accepted = await nativeRecovery({authority: owner, closeAuthority: v.recipient});
  assert.equal(accepted.seen[0][0], 'allowit-signed');
  assert.equal(accepted.signed, 1);
});

function resumeGuards(wallet, state) {
  return [[0, state.subarray(0, 240)], [312, state.subarray(312)]].map(([start, bytes]) => ({
    account: wallet, start, length: bytes.length, digest: Buffer.from(keccak_256(bytes)).toString('hex'),
  }));
}

test('browser_standard_resume_refuses_stale_payment_limit', async () => {
  const {vaultState, vaultStepMessage} = await import('../dist/vault.js');
  const {concat, u32, u64} = await import('../dist/bytes.js');
  const instance = Uint8Array.from(Buffer.from(v.vault.instance, 'hex'));
  const program = v.vault.program, held = vaultState(program, owner, instance);
  const head = new Uint8Array(312);
  head.set([3, v.vault.bump, 2, 1, ...u32(7)]);
  [owner, v.agent, v.server, v.mint].forEach((key, i) => head.set(address(key), 8 + 32 * i));
  head.set(instance, 136);
  head.set(Buffer.from(v.vault.sourceHash, 'hex'), 176);
  const stateWith = limit => concat(head, u32(1), [0], u32(1), [0], u64(limit), u64(0n));
  const guards = resumeGuards(held, stateWith(1_000_000n));
  const bytes = messageBytes(vaultStepMessage({program, wallet: held, owner, mint: v.mint}, {kind: 'resume', version: 8, guards}, v.vault.tag, v.blockhash));
  const step = {action: 'resume', payload: base64(bytes), hash: messageHash(bytes), expiresAt: Math.floor(Date.now() / 1000) + 60};
  const run = async (limit, created = 0n) => {
    const state = stateWith(limit);
    state.set(u64(created), 168);
    const page = wallet(), original = globalThis.fetch;
    globalThis.fetch = node({getAccountInfo: {value: {lamports: 2_000_000, owner: program, data: [base64(state), 'base64']}}});
    try {
      const expected = {wallet: held, agent: v.agent, server: v.server, kind: 'standard', sourceHash: v.vault.sourceHash,
        rules: ['payment_limit'], params: {payment_limit: '1000000'}};
      const made = element('owner-sign', {network, step, summary: [], owner, expected});
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign in wallet');
      return {seen, signed: page.asked.filter(([kind]) => kind === 'transaction').length};
    } finally {globalThis.fetch = original; page.remove();}
  };
  const stale = await run(5_000_000n);
  assert.equal(stale.seen[0][1].code, 'wallet_mismatch');
  assert.match(stale.seen[0][1].message, /policy.*reviewed/);
  assert.equal(stale.signed, 0);
  const replaced = await run(1_000_000n, 9n);
  assert.match(replaced.seen[0][1].message, /different wallet settings/);
  assert.equal(replaced.signed, 0);
  const accepted = await run(1_000_000n);
  assert.equal(accepted.seen[0][0], 'allowit-signed');
  assert.equal(accepted.signed, 1);
});

test('browser_custom_resume_refuses_stale_settings', async () => {
  const {checkProgramOf, checkStateOf, storedValues, UPGRADEABLE_LOADER} = await import('../dist/custom.js');
  const {programAddress, vaultState, vaultStepMessage} = await import('../dist/vault.js');
  const {concat, hex, sha256, u32, u64} = await import('../dist/bytes.js');
  const hashBytes = hash => Uint8Array.from(Buffer.from(hash, 'hex'));
  const instance = hashBytes(v.vault.instance);
  const program = v.vault.program, held = vaultState(program, owner, instance), check = checkProgramOf(owner, instance);
  const dataAt = programAddress([address(check)], UPGRADEABLE_LOADER).address;
  const code = Uint8Array.of(1, 2, 3);
  const state = new Uint8Array(320);
  state.set([3, 255, 3, 1, ...u32(7)]);
  [owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  state.set(instance, 136);
  state.set(u64(6n), 168);
  state.set(hashBytes(v.vault.sourceHash), 176);
  state.set(address(check), 208);
  const params = amount => ({cap: {Int: amount}});
  const rpcAccount = (owner, bytes) => ({value: {lamports: 2_000_000, owner, data: [base64(bytes), 'base64']}});
  const checkAt = checkStateOf(held, check);
  const valuesAt = installed => {
    const values = storedValues(params(installed));
    return concat([3], address(held), u64(6n), [values.length, 0], values);
  };
  const bound = valuesAt('1000000');
  const guards = [...resumeGuards(held, state), {account: checkAt, start: 0, length: bound.length, digest: hex(keccak_256(bound))}];
  const bytes = messageBytes(vaultStepMessage({program, wallet: held, owner, mint: v.mint}, {kind: 'resume', version: 8, guards}, v.vault.tag, v.blockhash));
  const step = {action: 'resume', payload: base64(bytes), hash: messageHash(bytes), expiresAt: Math.floor(Date.now() / 1000) + 60};
  const run = async (installed, codeHash = hex(sha256(code))) => {
    const accounts = {
      [held]: rpcAccount(program, state),
      [check]: rpcAccount(UPGRADEABLE_LOADER, concat(u32(2), address(dataAt))),
      [dataAt]: rpcAccount(UPGRADEABLE_LOADER, concat(u32(3), u64(0n), new Uint8Array(33), code)),
      [checkAt]: rpcAccount(check, concat(valuesAt(installed), [2, 0, 0, 0])),
    };
    const page = wallet(), original = globalThis.fetch;
    globalThis.fetch = node({getAccountInfo: ([at]) => accounts[at] ?? {value: null}});
    try {
      const expected = {wallet: held, agent: v.agent, server: v.server, kind: 'custom', sourceHash: v.vault.sourceHash, codeHash, params: params('1000000')};
      const made = element('owner-sign', {network, step, summary: [], owner, expected});
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign in wallet');
      return {seen, signed: page.asked.filter(([kind]) => kind === 'transaction').length};
    } finally {globalThis.fetch = original; page.remove();}
  };
  const stale = await run('5000000');
  assert.equal(stale.seen[0][1].code, 'wallet_mismatch');
  assert.match(stale.seen[0][1].message, /values.*reviewed/);
  assert.equal(stale.signed, 0);
  const otherCode = await run('1000000', '00'.repeat(32));
  assert.equal(otherCode.seen[0][1].code, 'wallet_mismatch');
  assert.match(otherCode.seen[0][1].message, /code that was reviewed/);
  assert.equal(otherCode.signed, 0);
  const accepted = await run('1000000');
  assert.equal(accepted.seen[0][0], 'allowit-signed');
  assert.equal(accepted.signed, 1);
});

test('the approval step signs the approval message of the reviewed policy', async () => {
  const source = 'pub fn execute() {}', params = {payment_limit: {Int: '1000000'}};
  const {sha256, hex} = await import('../dist/bytes.js');
  const json = v.consent.message.slice(v.consent.message.indexOf('\n') + 1);
  const fields = {...JSON.parse(json), source, sourceHash: hex(sha256(utf8(source))), params, paramsHash: hex(sha256(utf8(canonical(params))))};
  const message = `Allowit: I approve this policy source for my wallet.\n${JSON.stringify(fields)}`;
  const step = approvalStep(message);
  // What the host states of the review: the hashes of the reviewed source and values. An approval is held to both.
  const reviewed = {sourceHash: fields.sourceHash, paramsHash: fields.paramsHash};
  const page = wallet();
  const fetchBefore = globalThis.fetch;
  // The wallet of the vectors belongs to another owner than the account that signs here: the host states the
  // installation, and the network has no account at the wallet's address yet, which an approval may precede.
  globalThis.fetch = node({getAccountInfo: {context: {slot: 10}, value: null}});
  try {
    const node = element('owner-sign', {network, step, summary: [], owner, expected: {policyId: 'policy-1', ...reviewed, ...installation}});
    assert.match(node.textContent, /It moves no funds\./);
    // The owner reads the agent and the server that the approval names.
    assert.ok(node.textContent.includes(v.agent) && node.textContent.includes(v.server), node.textContent);
    const seen = events(node, 'allowit-signed', 'allowit-error');
    await click(node, 'Sign the approval');
    assert.equal(seen[0][0], 'allowit-signed');
    assert.equal(verify(owner, utf8(message), unbase64(seen[0][1].signedPayload)), true);
    assert.equal(plugin.ownerChain.approval.signedBy(owner, step.hash, Array.from(unbase64(seen[0][1].signedPayload))), true);
    assert.equal(messageHash(utf8(message)), step.hash);
  } finally {globalThis.fetch = fetchBefore; page.remove();}
  // With the installation stated, the wallet on the network must still belong to the account that signs: the wallet
  // of the vectors has another owner, and nothing reaches the wallet.
  {
    const page = wallet();
    globalThis.fetch = ledger(roles);
    try {
      const node = element('owner-sign', {network, step, summary: [], owner, expected: {policyId: 'policy-1', ...reviewed, ...installation}});
      const seen = events(node, 'allowit-signed', 'allowit-error');
      await click(node, 'Sign the approval');
      assert.equal(seen[0][0], 'allowit-error', JSON.stringify(seen));
      assert.equal(seen[0][1].code, 'wallet_mismatch');
      assert.match(seen[0][1].message, /another owner than the account that signs/);
      assert.equal(page.asked.filter(([kind]) => kind === 'message').length, 0);
    } finally {globalThis.fetch = fetchBefore; page.remove();}
  }
  // Another policy than the page reviewed, or a text that is no approval, is not shown for signing.
  const invalid = data => assert.equal(element('owner-sign', data).textContent, 'This owner step is invalid.');
  const stated = {...installation, ...reviewed};
  assert.notEqual(element('owner-sign', {network, step, summary: [], expected: stated}).textContent, 'This owner step is invalid.');
  invalid({network, step, summary: [], expected: {...stated, policyId: 'policy-2'}});
  invalid({network, step, summary: [], expected: {...stated, wallet: v.delegate}});
  invalid({network, step: approvalStep('Send all funds'), summary: [], expected: stated});
  invalid({network, step: {...step, payload: base64(utf8(`${message} `))}, summary: [], expected: stated});
  // Without the hashes of the review, or with other ones, an approval is not shown: on either path.
  invalid({network, step, summary: [], expected: installation});
  invalid({network, step, summary: [], expected: {...installation, sourceHash: fields.sourceHash}});
  invalid({network, step, summary: [], expected: {...installation, paramsHash: fields.paramsHash}});
  invalid({network, step, summary: [], expected: {...stated, paramsHash: 'ab'.repeat(32)}});
  invalid({network, step, summary: [], expected: {...stated, sourceHash: 'ab'.repeat(32)}});
  invalid({network, step, summary: [], expected: {policyId: 'policy-1'}});
  // An approval is shown only for the installation of the request: another one, one that is not whole, or an
  // approval that names another server T or another agent on the real wallet is not shown for signing.
  invalid({network, step, summary: [], expected: {policyId: 'policy-1', ...reviewed, wallet: v.tokenAccount}});
  // A host that states no installation leaves the check to the network.
  assert.match(element('owner-sign', {network, step, summary: [], expected: {policyId: 'policy-1', ...reviewed}}).textContent, /Checked on the network right before you sign/);
  invalid({network, step, summary: [], expected: {...stated, server: v.recipient}});
  for (const change of [{server: v.recipient}, {agent: v.recipient}]) {
    const other = `Allowit: I approve this policy source for my wallet.
${JSON.stringify({...fields, ...change})}`;
    invalid({network, step: approvalStep(other), summary: [], expected: stated});
  }
});

test('the binding review reports whether an installation is of this network', async () => {
  const report = async installation => {
    const node = element('binding-review', {network, installation});
    const seen = events(node, 'allowit-verified');
    node.render();
    await new Promise(done => setImmediate(done));
    return seen.at(-1)[1];
  };
  const installed = {network, owner: v.owner, wallet: v.tokenAccount, sourceHash: 'ab'.repeat(32), state: 'installed'};
  assert.deepEqual(await report(installed), {ok: true, detail: 'installed'});
  assert.deepEqual(await report({...installed, network: 'other:testnet'}), {ok: false, detail: 'mismatch'});
  assert.deepEqual(await report({...installed, owner: v.tokenAccount}), {ok: false, detail: 'mismatch'});
  assert.deepEqual(await report({...installed, state: 'draft'}), {ok: false, detail: 'mismatch'});
});

/** The accounts of a wallet as the ledger holds them: its token account with `delegate`, and that delegate's multisig. */
function ledger(roles, {delegate = walletOf(roles).delegate, signers = [roles.agent, roles.server], stopped = false, threshold = 2, closer = null, state = 1} = {}) {
  const own = walletOf(roles);
  const token = new Uint8Array(165);
  token.set(address(roles.mint), 0);
  token.set(address(roles.owner), 32);
  if (!stopped) {token.set([1, 0, 0, 0], 72); token.set(address(delegate), 76);}
  token[108] = state;
  if (closer) {token.set([1, 0, 0, 0], 129); token.set(address(closer), 133);}
  const multisig = new Uint8Array(355);
  multisig.set([threshold, signers.length, 1]);
  signers.forEach((key, i) => multisig.set(address(key), 3 + 32 * i));
  const held = data => ({context: {slot: 10}, value: {lamports: 2_039_280, owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', data: [base64(data), 'base64'], executable: false}});
  return node({getAccountInfo: ([at]) => at === own.tokenAccount ? held(token) : at === delegate ? held(multisig) : {context: {slot: 10}, value: null}});
}

test('the installation of a wallet is read from its delegate on the network', async () => {
  const held = {wallet: v.tokenAccount, agent: v.agent, server: v.server, owner: v.owner, mint: v.mint};
  assert.deepEqual(await installationOnChain(network, v.tokenAccount, ledger(roles)), held);
  // A stopped wallet names no delegate, and an address without an account names nothing.
  assert.equal(await installationOnChain(network, v.tokenAccount, ledger(roles, {stopped: true})), null);
  assert.equal(await installationOnChain(network, v.recipient, ledger(roles)), null);
  // A delegate that is not the rail's multisig of its own signers: another server T approved under the wallet, a
  // multisig at another address, one of one signature, and one with a third signer.
  const other = {...roles, server: v.recipient};
  assert.equal(await installationOnChain(network, v.tokenAccount, ledger(roles, {delegate: v.recipient})), null);
  assert.equal(await installationOnChain(network, v.tokenAccount, ledger(roles, {delegate: walletOf(other).delegate, signers: [v.agent, v.server]})), null);
  assert.equal(await installationOnChain(network, v.tokenAccount, ledger(roles, {threshold: 1})), null);
  assert.equal(await installationOnChain(network, v.tokenAccount, ledger(roles, {signers: [v.agent, v.server, v.recipient]})), null);
  // The wallet's delegate with another server is that server's installation: the network says who the server is.
  assert.deepEqual(await installationOnChain(network, v.tokenAccount, ledger(roles, {delegate: walletOf(other).delegate, signers: [v.agent, v.recipient]})),
    {...held, server: v.recipient});
  // A token account that another key may close, and a frozen one, are not the rail's wallet.
  assert.equal(await installationOnChain(network, v.tokenAccount, ledger(roles, {closer: v.recipient})), null);
  assert.equal(await installationOnChain(network, v.tokenAccount, ledger(roles, {state: 2})), null);
  // A node that cannot be read is an error, never an absence.
  await assert.rejects(installationOnChain(network, v.tokenAccount, node({})));
});

test('without a stated installation an owner step is signed only for the delegate that the network holds', async () => {
  const mine = {...roles, owner};
  const own = walletOf(mine);
  const refill = (server = v.server) => {
    const payload = base64(messageBytes(ownerStepsMessage({...mine, server}, [{kind: 'approve', allowance: 7_000_000n, decimals: 6}], 'allowit:owner:fund', v.blockhash)));
    return {action: 'fund', payload, hash: messageHash(unbase64(payload)), expiresAt: Math.floor(Date.now() / 1000) + 60};
  };
  const run = async (step, fetch) => {
    const page = wallet();
    const before = globalThis.fetch;
    globalThis.fetch = fetch;
    try {
      const node = element('owner-sign', {network, step, summary: [], owner});
      const seen = events(node, 'allowit-signed', 'allowit-error');
      await click(node, 'Sign in wallet');
      return {seen, asked: page.asked, text: node.textContent};
    } finally {globalThis.fetch = before; page.remove();}
  };
  // The wallet's delegate on the network is the agent and the server of the step: it is signed.
  const signed = await run(refill(), ledger(mine));
  assert.equal(signed.seen[0][0], 'allowit-signed', JSON.stringify(signed.seen));
  assert.equal(signed.asked.filter(([kind]) => kind === 'transaction').length, 1);
  // A step that names another server T, whose multisig it would approve: the network holds the real server, so
  // nothing reaches the wallet.
  const forged = await run(refill(v.recipient), ledger(mine));
  assert.equal(forged.seen[0][0], 'allowit-error');
  assert.equal(forged.seen[0][1].code, 'wallet_mismatch');
  assert.match(forged.seen[0][1].message, /differs from the ones shown\. Nothing was signed/);
  assert.equal(forged.asked.filter(([kind]) => kind === 'transaction').length, 0);
  // A stopped wallet names no server on the network, and a node that cannot be read proves nothing: not signed.
  const stopped = await run(refill(), ledger(mine, {stopped: true}));
  assert.equal(stopped.seen[0][1].code, 'wallet_mismatch');
  assert.match(stopped.seen[0][1].message, /must state the wallet's installation/);
  assert.equal(stopped.asked.filter(([kind]) => kind === 'transaction').length, 0);
  const unread = await run(refill(), node({}));
  assert.equal(unread.seen[0][0], 'allowit-error');
  assert.equal(unread.asked.filter(([kind]) => kind === 'transaction').length, 0);
  assert.equal(own.tokenAccount.length > 0, true);
});

test('without a stated installation an approval is signed only for the delegate that the network holds', async () => {
  const {sha256, hex} = await import('../dist/bytes.js');
  const mine = {...roles, owner};
  const source = 'pub fn execute() {}', params = {payment_limit: {Int: '1000000'}};
  const json = v.consent.message.slice(v.consent.message.indexOf('\n') + 1);
  const fields = {...JSON.parse(json), wallet: walletOf(mine).tokenAccount, source, sourceHash: hex(sha256(utf8(source))), params, paramsHash: hex(sha256(utf8(canonical(params))))};
  const stepOf = change => approvalStep(`Allowit: I approve this policy source for my wallet.\n${JSON.stringify({...fields, ...change})}`);
  const run = async (step, fetch) => {
    const page = wallet();
    const before = globalThis.fetch;
    globalThis.fetch = fetch;
    try {
      const node = element('owner-sign', {network, step, summary: [], owner, expected: {policyId: 'policy-1', sourceHash: fields.sourceHash, paramsHash: fields.paramsHash}});
      if (node.textContent === 'This owner step is invalid.') return {invalid: true};
      const seen = events(node, 'allowit-signed', 'allowit-error');
      await click(node, 'Sign the approval');
      return {seen, signed: page.asked.filter(([kind]) => kind === 'message').length};
    } finally {globalThis.fetch = before; page.remove();}
  };
  const refused = async (step, fetch, text) => {
    const {seen, signed} = await run(step, fetch);
    assert.equal(seen[0][0], 'allowit-error', JSON.stringify(seen));
    assert.equal(seen[0][1].code, 'wallet_mismatch');
    assert.match(seen[0][1].message, text);
    assert.equal(signed, 0);
  };
  const signed = await run(stepOf({}), ledger(mine));
  assert.equal(signed.seen[0][0], 'allowit-signed', JSON.stringify(signed.seen));
  // An approval that names another server T for the real wallet: the network holds the real server.
  await refused(stepOf({server: v.recipient}), ledger(mine), /differs from the ones shown/);
  // A wallet without a delegate names no server, so the host must state the installation.
  await refused(stepOf({}), ledger(mine, {stopped: true}), /must state the wallet's installation/);
  // The wallet of another owner than the account that signs, and another token than the wallet holds.
  await refused(stepOf({wallet: v.tokenAccount}), ledger(roles), /another owner than the account that signs/);
  await refused(stepOf({mint: v.recipient}), ledger(mine), /another token/);
  // An approval whose agent or server is no text names no roles to hold it to.
  assert.ok((await run(stepOf({server: 7}), ledger(mine))).invalid);
  assert.ok((await run(stepOf({agent: null}), ledger(mine))).invalid);
});

test('a setup never moves a wallet that exists to another server', async () => {
  // The wallet of the test owner exists on the network with its agent and the server of the vectors.
  const mine = {...roles, owner};
  const existing = options => {
    const accounts = ledger(mine, options);
    return node({
      getMinimumBalanceForRentExemption: ([length]) => length === 165 ? 1_488_440 : 2_810_840,
      getAccountInfo: async params => (await (await accounts('', {body: JSON.stringify({method: 'getAccountInfo', params})})).json()).result,
      getLatestBlockhash: {context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: 400}},
    });
  };
  const sign = async (server, expected, options, preparedOn = options) => {
    const fetch = existing(options);
    const before = globalThis.fetch;
    globalThis.fetch = fetch;
    const page = wallet();
    try {
      const prepared = await prepareSetup({network, owner, agent: v.agent, server, amount: '5', asset: USDC, fetch: existing(preparedOn), now: () => Date.now()});
      const node = element('owner-sign', {network, step: prepared.step, summary: [], owner, expected});
      if (node.textContent === 'This owner step is invalid.') return {invalid: true};
      assert.ok(node.textContent.includes(server), 'the setup shows its server');
      const seen = events(node, 'allowit-signed', 'allowit-error');
      await click(node, 'Sign in wallet');
      return {seen, signed: page.asked.filter(([kind]) => kind === 'transaction').length};
    } finally {globalThis.fetch = before; page.remove();}
  };
  // The same server as the network holds: the setup is signed.
  const same = await sign(v.server);
  assert.equal(same.seen[0][0], 'allowit-signed', JSON.stringify(same.seen));
  // Another server T on the existing wallet: its allowance would go to T's delegate. Not signed.
  const other = await sign(v.recipient);
  assert.equal(other.seen[0][0], 'allowit-error', JSON.stringify(other.seen));
  assert.equal(other.seen[0][1].code, 'wallet_mismatch');
  assert.equal(other.signed, 0);
  // A host that states the installation holds the setup to it before anything is shown.
  const stated = {wallet: walletOf(mine).tokenAccount, agent: v.agent, server: v.server};
  assert.ok((await sign(v.recipient, stated)).invalid);
  // A wallet that exists and names no agent and server on the network: it is stopped, or its delegate is not the
  // rail's. The network gives no word on its server, so a setup is signed only when the host states the installation.
  for (const options of [{stopped: true}, {delegate: v.recipient}]) {
    const unnamed = await sign(v.server, undefined, options);
    assert.equal(unnamed.seen[0][0], 'allowit-error', JSON.stringify(unnamed.seen));
    assert.equal(unnamed.seen[0][1].code, 'wallet_mismatch');
    assert.match(unnamed.seen[0][1].message, /must state the wallet's installation/);
    assert.equal(unnamed.signed, 0);
    const held = await sign(v.server, stated, options);
    assert.equal(held.seen[0][0], 'allowit-signed', JSON.stringify(held.seen));
  }
  // An account at the wallet's address that is frozen after the setup was prepared is not the wallet's token account:
  // not signed on either path.
  for (const expected of [undefined, stated]) {
    const frozen = await sign(v.server, expected, {state: 2}, {});
    assert.equal(frozen.seen[0][1].code, 'wallet_mismatch');
    assert.match(frozen.seen[0][1].message, /not this wallet's token account/);
    assert.equal(frozen.signed, 0);
  }
});

test('with a stated installation an owner step is signed only for the wallet that the network holds', async () => {
  const mine = {...roles, owner};
  const own = walletOf(mine);
  const stated = {wallet: own.tokenAccount, agent: v.agent, server: v.server};
  const later = Math.floor(Date.now() / 1000) + 60;
  const run = async (fetch, expected = stated) => {
    const page = wallet();
    const before = globalThis.fetch;
    globalThis.fetch = fetch;
    try {
      const payload = base64(messageBytes(ownerStepsMessage(mine, [{kind: 'approve', allowance: 7_000_000n, decimals: 6}], v.tag, v.blockhash)));
      const node = element('owner-sign', {network, step: {action: 'fund', payload, hash: messageHash(unbase64(payload)), expiresAt: later}, summary: [], owner, expected});
      assert.notEqual(node.textContent, 'This owner step is invalid.');
      const seen = events(node, 'allowit-signed', 'allowit-error');
      await click(node, 'Sign in wallet');
      return {seen, signed: page.asked.filter(([kind]) => kind === 'transaction').length};
    } finally {globalThis.fetch = before; page.remove();}
  };
  const refused = async (fetch, text) => {
    const {seen, signed} = await run(fetch);
    assert.equal(seen[0][0], 'allowit-error', JSON.stringify(seen));
    assert.equal(seen[0][1].code, 'wallet_mismatch');
    assert.match(seen[0][1].message, text);
    assert.equal(signed, 0);
  };
  // The wallet as the host states it, and a stopped wallet, whose server only the host names: both are signed.
  assert.equal((await run(ledger(mine))).seen[0][0], 'allowit-signed');
  assert.equal((await run(ledger(mine, {stopped: true}))).seen[0][0], 'allowit-signed');
  // The network holds another server's delegate on the wallet than the host states, or a delegate that is no
  // multisig of the rail: the host's word does not stand against the network.
  await refused(ledger({...mine, server: v.recipient}, {delegate: walletOf({...mine, server: v.recipient}).delegate}), /differs from the ones shown/);
  await refused(ledger(mine, {delegate: v.recipient}), /differs from the ones shown/);
  // A stopped wallet whose delegate address holds a multisig of other signers: the approval names the delegate by
  // its address alone, so that account would get the allowance. Not signed, though the host states the roles.
  await refused(ledger(mine, {stopped: true, signers: [v.agent, v.recipient]}), /delegate address of this wallet holds an account/);
  await refused(ledger(mine, {stopped: true, threshold: 1}), /delegate address of this wallet holds an account/);
  // No account, an account that is not the wallet's token account, and a node that cannot be read.
  await refused(node({getAccountInfo: {context: {slot: 10}, value: null}}), /does not exist on the network/);
  await refused(ledger(mine, {state: 2}), /not this wallet's token account/);
  const unread = await run(node({}));
  assert.equal(unread.seen[0][0], 'allowit-error');
  assert.equal(unread.signed, 0);
});

test('a vault step is shown in the words of its owner, only as the action and for the installation of the request', () => {
  const later = Math.floor(Date.now() / 1000) + 60;
  const installed = {wallet: v.vault.wallet, agent: v.agent, server: v.server, sourceHash: v.vault.sourceHash};
  const [standard, simple, fund, pause, resume, withdraw, close, update] = v.vault.steps;
  // What the host states of each reviewed request beside the installation: the kind, the rules with their values and
  // the amount that moves in.
  const reviews = new Map([
    [standard, {kind: 'standard', amount: '200000', rules: ['payment_limit', 'call_limit', 'destinations', 'expires_at', 'operations'],
      params: {payment_limit: '100000', call_limit: '25', destinations: [v.recipient, v.agent], expires_at: '1900000000', operations: ['transfer']}}],
    [simple, {kind: 'simple', amount: '0', rules: [], params: {}}],
    [fund, {amount: '1500000'}],
    [withdraw, {amount: '2500000'}],
    [update, {rules: ['daily_spending_limit', 'operations'], params: {daily_spending_limit: '8000000', operations: '*'}}],
  ]);
  const stated = installed;
  const shown = (made, action = made.action, expected = stated) =>
    element('owner-sign', {network, step: {action, payload: made.message, hash: made.hash, expiresAt: later}, summary: [], owner: v.owner,
      expected: expected && {...reviews.get(made), ...expected}}).textContent;
  const invalid = 'This owner step is invalid.';
  const created = shown(standard);
  assert.match(created, /Create the Standard wallet/);
  assert.ok(created.includes(v.vault.wallet) && created.includes(v.agent) && created.includes(v.server), created);
  // Every stored rule is shown with its value, and the deposit with the account that it leaves.
  for (const line of ['payment_limit: 0.1 USDC', 'call_limit: 25', `destinations: ${v.recipient}, ${v.agent}`,
    'expires_at: 1900000000 (2030-03-17T17:46:40.000Z)', 'operations: transfer', `Move 0.2 USDC from your token account ${v.vault.ownerTokenAccount}`]) assert.ok(created.includes(line), line);
  assert.match(created, /The deposits that the network locks/);
  assert.match(shown(simple), /Create the Simple wallet .* stores no rules/);
  // A creation names the token that the wallet holds, also without a deposit.
  for (const text of [created, shown(simple)]) assert.ok(text.includes(`The wallet holds USDC (mint ${v.mint}) and no other token`), text);
  for (const made of [pause, resume]) assert.match(shown(made), /prepared before this step is refused/);
  assert.match(shown(fund), /Move 1\.5 USDC from your token account/);
  assert.match(shown(pause), /Pause the wallet/);
  assert.match(shown(resume), /Resume the wallet/);
  assert.ok(shown(withdraw).includes(`Move 2.5 USDC from the wallet ${v.vault.wallet} to the token account ${v.recipient}`));
  assert.match(shown(close), /Close the wallet .* whole balance moves to your token account/);
  const updated = shown(update);
  for (const line of ['Replace the rules of the wallet', 'daily_spending_limit: 8 USDC', 'operations: any operation', `Policy source hash${v.vault.sourceHash}`,
    'take more room than the stored ones also add to the deposit', 'prepared before this step is refused']) assert.ok(updated.includes(line), line);
  assert.ok(created.includes(`Policy source hash${v.vault.sourceHash}`));
  // A creation or an update is shown only for the reviewed policy source; a withdrawal only to the stated recipient.
  assert.equal(shown(standard, 'create_wallet', {...stated, sourceHash: 'ab'.repeat(32)}), invalid);
  assert.equal(shown(update, 'update_params', {...stated, sourceHash: undefined}), invalid);
  // Neither is shown for another kind, first deposit or value than the reviewed one, nor a deposit of another amount.
  assert.equal(shown(standard, 'create_wallet', {...stated, kind: 'simple'}), invalid);
  assert.equal(shown(standard, 'create_wallet', {...stated, amount: '0'}), invalid);
  assert.equal(shown(standard, 'create_wallet', {...stated, params: {...reviews.get(standard).params, payment_limit: '200000'}}), invalid);
  assert.equal(shown(update, 'update_params', {...stated, params: undefined}), invalid);
  assert.equal(shown(fund, 'fund', {...stated, amount: '1'}), invalid);
  assert.equal(shown(fund, 'fund', {...stated, amount: undefined}), invalid);
  assert.equal(shown(withdraw, 'withdraw', {...stated, recipient: v.agent}), invalid);
  assert.ok(shown(withdraw, 'withdraw', {...stated, recipient: v.recipient}).includes('Move 2.5 USDC'));
  // The step must be the action of the request: a pause is never signed as a resume, nor a withdrawal as a funding.
  assert.equal(shown(pause, 'resume'), invalid);
  assert.equal(shown(withdraw, 'fund'), invalid);
  assert.equal(shown(close, 'withdraw'), invalid);
  // It must act on the wallet of the installation, and a creation or an update must write its agent and server.
  assert.equal(shown(pause, 'pause', {...stated, wallet: v.tokenAccount}), invalid);
  assert.equal(shown(pause, 'pause', null), invalid);
  assert.equal(shown(standard, 'create_wallet', {...stated, agent: v.recipient}), invalid);
  assert.equal(shown(update, 'update_params', {...stated, server: v.recipient}), invalid);
  // Another account than the owner of the step is refused.
  assert.equal(element('owner-sign', {network, step: {action: 'pause', payload: pause.message, hash: pause.hash, expiresAt: later}, summary: [], owner: v.agent, expected: stated}).textContent, invalid);
});

test('refuses_oversize_standard_update_before_signing', async () => {
  const {vaultStepMessage} = await import('../dist/vault.js');
  const {program, wallet, sourceHash, tag} = v.vault;
  const shown = count => {
    const destinations = Array.from({length: count}, (_, i) => base58(Uint8Array.from({length: 32}, () => i + 1)));
    const policy = {sourceHash, checkProgram: '11111111111111111111111111111111', rules: [5],
      params: [{type: 'addresses', value: destinations}]};
    const step = {kind: 'update_params', version: 5, agent: v.agent, server: v.server, policy, creation: creationGuard(wallet)};
    const bytes = messageBytes(vaultStepMessage({program, wallet, owner: v.owner, mint: v.mint}, step, tag, v.blockhash));
    const size = wire([new Uint8Array(64)], bytes).length;
    const expected = {wallet, agent: v.agent, server: v.server, kind: 'standard', sourceHash,
      rules: ['destinations'], params: {destinations}};
    const page = element('owner-sign', {network, owner: v.owner, expected, step: {
      action: step.kind, payload: base64(bytes), hash: messageHash(bytes), expiresAt: Math.floor(Date.now() / 1000) + 60,
    }});
    return {page, size, messageSize: bytes.length};
  };
  // The assertion of the creation takes room: 20 destinations fit the packet, 21 do not.
  const valid = shown(20);
  assert.ok(valid.size <= 1_232);
  assert.ok(valid.page.all('button').some(button => button.textContent === 'Sign in wallet'));
  const over = shown(21);
  assert.ok(over.messageSize <= 1_232 && over.size > 1_232);
  const large = shown(30);
  assert.equal(large.size, 1_531);
  for (const {page} of [over, large]) {
    assert.equal(page.textContent, 'This owner step is invalid.');
    assert.ok(!page.all('button').some(button => button.textContent === 'Sign in wallet'));
  }
});

test('a step of a Custom wallet is shown, and signed only for the code and the wallet that the network holds', async () => {
  const {UPGRADEABLE_LOADER, checkProgramOf, checkStateOf, customStepMessage, storedValues} = await import('../dist/custom.js');
  const {programAddress, vaultState} = await import('../dist/vault.js');
  const {concat, hex, sha256, u32} = await import('../dist/bytes.js');
  // The Custom wallet of the page's own account: the write of its values, the second transaction of its creation.
  const instance = Uint8Array.from(v.vault.instance.match(/../g), byte => parseInt(byte, 16));
  const program = v.vault.program, held = vaultState(program, owner, instance), checkProgram = checkProgramOf(owner, instance);
  const params = {daily_spending_limit: {Int: '5000000'}, note: {Str: 'a note'}};
  const code = Uint8Array.from({length: 300}, (_, i) => i % 251);
  const payload = base64(messageBytes(customStepMessage({program, wallet: held, owner, mint: v.mint, checkProgram},
    {kind: 'write_values', first: {notOwned: true}, funding: 1_000_000n, created: 7n, version: 1, values: storedValues(params)}, v.vault.tag, v.blockhash)));
  const stated = {wallet: held, agent: v.agent, server: v.server, kind: 'custom', sourceHash: v.vault.sourceHash, codeHash: hex(sha256(code)), params, stateKeys: []};
  const later = Math.floor(Date.now() / 1000) + 60;
  const shown = (expected = stated, action = 'create_wallet') =>
    element('owner-sign', {network, step: {action, payload, hash: messageHash(unbase64(payload)), expiresAt: later}, summary: [], owner, expected});

  const text = shown().textContent;
  for (const part of [held, v.agent, v.server, `Check program code hash${stated.codeHash}`, 'A note that names this request.']) assert.ok(text.includes(part), `${part} in ${text}`);
  // Shown only as a step of the creation, for the reviewed values, the Custom kind and the wallet of the request.
  const invalid = 'This owner step is invalid.';
  assert.equal(shown(stated, 'update_params').textContent, invalid);
  assert.equal(shown({...stated, params: {...params, note: {Str: 'another note'}}}).textContent, invalid);
  assert.equal(shown({...stated, kind: 'standard'}).textContent, invalid);
  assert.equal(shown({...stated, wallet: v.vault.wallet}).textContent, invalid);
  assert.equal(shown({...stated, codeHash: undefined}).textContent, invalid);
  // A wallet of its own program is reviewed with the state keys that its policy keeps.
  assert.equal(shown({...stated, stateKeys: undefined}).textContent, invalid);

  // The network: the program at the wallet's own address without an upgrade authority, and the Custom vault.
  const account = (of, data, lamports = 2_000_000) => ({value: {lamports, owner: of, data: [base64(data), 'base64']}});
  const dataAt = programAddress([address(checkProgram)], UPGRADEABLE_LOADER).address;
  const state = new Uint8Array(240);
  state.set([3, 255, 3, 0, 1, 0, 0, 0]);
  [owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  state.set(address(checkProgram), 208);
  // The slot of the vault's creation, which the step names, and the source that it runs.
  state[168] = 7;
  state.set(Uint8Array.from(v.vault.sourceHash.match(/../g), byte => parseInt(byte, 16)), 176);
  const whole = (deployed = code) => ({
    [checkProgram]: account(UPGRADEABLE_LOADER, concat(u32(2), address(dataAt))),
    [dataAt]: account(UPGRADEABLE_LOADER, concat(u32(3), new Uint8Array(8), [0], new Uint8Array(32), deployed)),
    [held]: account(program, state),
  });
  const run = async accounts => {
    const page = wallet();
    const before = globalThis.fetch;
    // The deposit of the check state is the 1,000,000 lamports that the write sends.
    const read = ([at]) => accounts[at] ?? {value: null};
    globalThis.fetch = node({getAccountInfo: read, getMultipleAccounts: snapshot(read), getMinimumBalanceForRentExemption: 1_000_000});
    try {
      const made = shown();
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign in wallet');
      return {seen, signed: page.asked.filter(([kind]) => kind === 'transaction')};
    } finally {globalThis.fetch = before; page.remove();}
  };
  const refused = async (accounts, words) => {
    const {seen, signed} = await run(accounts);
    assert.equal(seen[0][0], 'allowit-error', JSON.stringify(seen));
    assert.equal(seen[0][1].code, 'wallet_mismatch');
    assert.match(seen[0][1].message, words);
    assert.equal(signed.length, 0);
  };
  // The wallet signs exactly the message of the step.
  const done = await run(whole());
  assert.equal(done.seen[0][0], 'allowit-signed', JSON.stringify(done.seen));
  assert.equal(done.signed.length, 1);
  assert.deepEqual(readWire(done.signed[0][1].transaction).message, unbase64(payload));
  // Another code than the reviewed one, no vault, and a wallet that has its values already: nothing is signed.
  await refused(whole(code.subarray(1)), /not the code that was reviewed/);
  await refused({...whole(), [held]: undefined}, /does not exist/);
  const written = new Uint8Array(300);
  written[0] = 4;
  written.set(address(held), 1);
  written[33] = 7;
  await refused({...whole(), [checkStateOf(held, checkProgram)]: account(checkProgram, written)}, /has its values already/);
  await refused({}, /not on the network/);
});

test('every step of a Custom wallet is signed through the element, only for the network that holds what it goes on with', async () => {
  const {UPGRADEABLE_LOADER, checkBufferOf, checkProgramOf, checkStagingOf, checkStateOf, customStepMessage, storedValues} = await import('../dist/custom.js');
  const {programAddress, vaultState} = await import('../dist/vault.js');
  const {concat, hex, sha256, u32, u64} = await import('../dist/bytes.js');
  // The Custom wallet of the page's own account, with values that take more than one transaction.
  const instance = Uint8Array.from(v.vault.instance.match(/../g), byte => parseInt(byte, 16));
  const program = v.vault.program, held = vaultState(program, owner, instance), checkProgram = checkProgramOf(owner, instance);
  const notes = length => Object.fromEntries([0, 1, 2, 3].map(i => [`note_${i}`, {Str: 'n'.repeat(length)}]));
  const params = {daily_spending_limit: {Int: '5000000'}, ...notes(225)};
  const stored = storedValues(params), id = hex(sha256(stored)), half = 760;
  assert.ok(stored.length > half && stored.length < 2 * half);
  const code = Uint8Array.from({length: 300}, (_, i) => i % 251);
  const ids = {program, wallet: held, owner, mint: v.mint, checkProgram};
  const currentParams = {...params, daily_spending_limit: {Int: '4000000'}};
  const stated = {wallet: held, agent: v.agent, server: v.server, kind: 'custom', sourceHash: v.vault.sourceHash, codeHash: hex(sha256(code)), params, currentParams, stateKeys: [], amount: '1000000'};
  const later = Math.floor(Date.now() / 1000) + 60;
  const RENT = 20_000_000;

  // The accounts of the network, by what the wallet has reached.
  const account = (of, data, lamports = 2_000_000) => ({value: {lamports, owner: of, data: [base64(data), 'base64']}});
  const dataAt = programAddress([address(checkProgram)], UPGRADEABLE_LOADER).address;
  const buffer = checkBufferOf(owner, v.server, instance);
  const deployed = (with_ = code) => ({
    [checkProgram]: account(UPGRADEABLE_LOADER, concat(u32(2), address(dataAt))),
    [dataAt]: account(UPGRADEABLE_LOADER, concat(u32(3), new Uint8Array(8), [0], new Uint8Array(32), with_)),
  });
  const vaultAt = (version = 1) => {
    const state = new Uint8Array(240);
    state.set([3, 255, 3, 0, ...u32(version)]);
    [owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
    state.set(address(checkProgram), 208);
    // The slot of the vault's creation, which every later step names, and the source that it runs.
    state[168] = 7;
    state.set(Uint8Array.from(v.vault.sourceHash.match(/../g), byte => parseInt(byte, 16)), 176);
    return {[held]: account(program, state)};
  };
  // The installed values: the params of the installation, or their stored bytes.
  const valuesWritten = (installed = currentParams) => {
    const bytes = installed instanceof Uint8Array ? installed : storedValues(installed);
    const values = new Uint8Array(47 + bytes.length + 4);
    values[0] = 4;
    values.set(address(held), 1);
    values[33] = 7;
    values.set(concat([bytes.length & 0xff, bytes.length >> 8], bytes, [2, 0]), 45);
    return {[checkStateOf(held, checkProgram)]: account(checkProgram, values)};
  };
  const staged = (written, of = id) => {
    const staging = new Uint8Array(44 + stored.length);
    staging.set(u64(7n), 0);
    staging.set(Uint8Array.from(of.match(/../g), byte => parseInt(byte, 16)), 8);
    staging.set([stored.length & 0xff, stored.length >> 8, written & 0xff, written >> 8], 40);
    staging.set(stored.subarray(0, written), 44);
    return {[checkStagingOf(held, checkProgram)]: account(checkProgram, staging)};
  };

  const run = async (step, action, accounts, expected = stated) => {
    const payload = base64(messageBytes(customStepMessage(ids, step, v.vault.tag, v.blockhash)));
    const page = wallet();
    const before = globalThis.fetch;
    // The deposits: of the staging, of the program account, and of a check state, which the wallet's accounts hold.
    const read = ([at]) => accounts[at] ?? {value: null};
    globalThis.fetch = node({getAccountInfo: read, getMultipleAccounts: snapshot(read),
      getMinimumBalanceForRentExemption: ([length]) => length === 44 + stored.length ? 3_000_000 : length === 36 ? RENT : 1_000_000});
    try {
      const made = element('owner-sign', {network, step: {action, payload, hash: messageHash(unbase64(payload)), expiresAt: later}, summary: [], owner, expected});
      const text = made.textContent;
      const seen = events(made, 'allowit-signed', 'allowit-error');
      if (text === 'This owner step is invalid.') return {text, seen, signed: []};
      await click(made, 'Sign in wallet');
      return {text, seen, signed: page.asked.filter(([kind]) => kind === 'transaction'), payload};
    } finally {globalThis.fetch = before; page.remove();}
  };
  const signs = async (step, action, accounts) => {
    const {text, seen, signed, payload} = await run(step, action, accounts);
    assert.notEqual(text, 'This owner step is invalid.', step.kind);
    assert.equal(seen[0]?.[0], 'allowit-signed', `${step.kind} ${action}: ${JSON.stringify(seen)}`);
    assert.equal(signed.length, 1);
    assert.deepEqual(readWire(signed[0][1].transaction).message, unbase64(payload));
    return text;
  };
  const refused = async (step, action, accounts, words) => {
    const {seen, signed} = await run(step, action, accounts);
    assert.equal(seen[0]?.[0], 'allowit-error', `${step.kind} ${action}: ${JSON.stringify(seen)}`);
    assert.equal(seen[0][1].code, 'wallet_mismatch');
    assert.match(seen[0][1].message, words);
    assert.equal(signed.length, 0);
  };
  const invalid = async (step, action, expected) => assert.equal((await run(step, action, {}, expected)).text, 'This owner step is invalid.');

  // 1. The creation that deploys the check program from the buffer that the server wrote.
  const bufferHeld = (with_ = code, lamports = 9_000_000, holder = owner, hasAuthority = 1) =>
    ({[buffer]: account(UPGRADEABLE_LOADER, concat(u32(1), [hasAuthority], address(holder), with_), lamports)});
  const deployment = {codeLength: BigInt(code.length), bufferDeposit: 9_000_000n, programDeposit: BigInt(RENT)};
  const create = {kind: 'create_wallet', instance: v.vault.instance, agent: v.agent, server: v.server, sourceHash: v.vault.sourceHash, deposit: 1_000_000n, deployment};
  const shown = await signs(create, 'create_wallet', bufferHeld());
  assert.ok(shown.includes(held) && shown.includes(v.agent) && shown.includes(v.server), shown);
  await refused(create, 'create_wallet', {}, /has not written the check program/);
  await refused(create, 'create_wallet', bufferHeld(code.subarray(1)), /not the code that was reviewed/);
  await refused(create, 'create_wallet', bufferHeld(code, 9_000_000, v.server), /buffer is not yours/);
  // A buffer without an authority: anyone's code could be in it.
  await refused(create, 'create_wallet', bufferHeld(code, 9_000_000, owner, 0), /buffer is not yours/);
  await refused(create, 'create_wallet', bufferHeld(code, 8_000_000), /does not deploy the code as the network holds it/);
  await refused({...create, deployment: {...deployment, programDeposit: BigInt(RENT + 1)}}, 'create_wallet', bufferHeld(), /another deposit/);
  // Without a deployment, once the program is on the network.
  await signs({...create, deployment: null}, 'create_wallet', deployed());
  await invalid(create, 'create_wallet', {...stated, amount: '0'});
  await invalid(create, 'update_params');

  // 2. The values in parts while the creation completes: the first part, the next one, the commit.
  const part = (offset, end, funding = offset === 0 ? 3_000_000n : 0n) =>
    ({kind: 'stage_values', funding, created: 7n, id, total: stored.length, offset, part: stored.subarray(offset, end)});
  const created = {...deployed(), ...vaultAt()};
  // The creation's first part asserts that the check program holds no check state: it locks the staging deposit.
  // The assertion takes room in the transaction, so that part is shorter.
  const lead = 632;
  const firstPart = (funding) => ({...part(0, lead, funding), first: {notOwned: true}});
  await signs(firstPart(), 'create_wallet', created);
  await invalid(part(0, lead), 'create_wallet');
  await refused(firstPart(), 'create_wallet', {...created, ...valuesWritten()}, /has its values already/);
  await signs(part(lead, stored.length), 'create_wallet', {...created, ...staged(lead)});
  await refused(part(lead, stored.length), 'create_wallet', created, /not the ones that this step goes on with/);
  await refused(part(lead, stored.length), 'create_wallet', {...created, ...staged(lead - 1)}, /not the ones that this step goes on with/);
  await refused(part(lead, stored.length), 'create_wallet', {...created, ...staged(lead, 'cd'.repeat(32))}, /not the ones that this step goes on with/);
  await refused(firstPart(BigInt(RENT + 1)), 'create_wallet', created, /deposit lacks/);
  const commit = {kind: 'commit_values', first: {notOwned: true}, funding: 1_000_000n, created: 7n, version: 1, id};
  await signs(commit, 'create_wallet', {...created, ...staged(stored.length)});
  await refused(commit, 'create_wallet', {...created, ...staged(half)}, /not the ones that this step goes on with/);
  // Values there already: the creation's own write is over.
  await refused(commit, 'create_wallet', {...created, ...staged(stored.length), ...valuesWritten()}, /has its values already/);
  // A step of another creation of the wallet at this address, and a commit for another version of the vault.
  await refused({...commit, created: 8n}, 'create_wallet', {...created, ...staged(stored.length)}, /another creation/);
  await refused({...commit, version: 2}, 'create_wallet', {...created, ...staged(stored.length)}, /another state of the wallet/);

  // 3. An update of values that take parts: `stage_params` steps, then `update_params` that commits.
  const live = {...created, ...valuesWritten()};
  await signs(part(0, half), 'stage_params', live);
  await signs(part(half, stored.length), 'stage_params', {...live, ...staged(half)});
  await refused(part(0, half), 'stage_params', created, /no values to update yet/);
  await refused(part(0, half), 'stage_params', {...created, ...valuesWritten(params)}, /values on the network differ/);
  const update = {kind: 'update_params', version: 2, agent: v.agent, server: v.server, sourceHash: v.vault.sourceHash, funding: 0n, created: 7n, write: {commit: id}};
  await signs(update, 'update_params', {...live, ...staged(stored.length)});
  await refused(update, 'update_params', {...live, ...vaultAt(2), ...staged(stored.length)}, /another state of the wallet/);
  await refused(update, 'update_params', {...live, ...staged(half)}, /not the ones that this step goes on with/);
  await refused(update, 'update_params', {...created, ...staged(stored.length)}, /no values to update yet/);
  await invalid(update, 'stage_params');
  await invalid(update, 'update_params', {...stated, agent: v.recipient});
  // An update of values that fit one instruction writes them directly.
  const small = {daily_spending_limit: {Int: '6000000'}, ...notes(20)};
  const direct = {...update, write: {values: storedValues(small)}};
  // The installed values have the same keys and types: an update keeps them.
  const smallInstalled = {...small, daily_spending_limit: {Int: '5000000'}};
  const smallReview = {...stated, params: small, currentParams: smallInstalled};
  const smallWallet = {...created, ...valuesWritten(storedValues(smallInstalled))};
  const {seen, signed} = await run(direct, 'update_params', smallWallet, smallReview);
  assert.equal(seen[0]?.[0], 'allowit-signed', JSON.stringify(seen));
  assert.equal(signed.length, 1);
  await invalid(direct, 'update_params');
});
