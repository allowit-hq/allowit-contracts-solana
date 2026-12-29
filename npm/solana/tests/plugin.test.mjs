// The plugin object and its elements, with a minimal DOM and a wallet that registers through the Wallet Standard.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {ed25519} from '@noble/curves/ed25519';
import {keccak_256} from '@noble/hashes/sha3';
import {base58, base64, unbase64, utf8} from '../dist/bytes.js';
import {compile, compileOwnerStep, instructionsOf, messageBytes, ownerStepInstructions, readMessage, readWire, verify, wire} from '../dist/message.js';
import {approvalStep, canonical, installationOnChain, messageHash, ownerStepsMessage, ownerStepsOf, prepareSetup, walletOf} from '../dist/native-wallet.js';
import {address} from '../dist/message.js';
import {signatureOf} from '../dist/signatures.js';
import {associatedTokenAccount} from '../dist/vault.js';
import {USDC, creationGuard, fixture, forgedRefill, honest, installation, ledger as fixtureLedger, node, roles, snapshot, v, withOwnerTokens} from './helpers.mjs';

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
const {ownerIntentOf, readStep} = await import('../dist/owner-intent.js');
const network = plugin.test.network, {fixtures} = plugin.test;

test('the registered browser close capability matches the server wallet kinds', () => {
  const server = JSON.parse(readFileSync(new URL('./fixtures/one-step-policy-wallet-close.json', import.meta.url)));
  assert.deepEqual(fixtures.oneStepPolicyWalletClose, server);
  for (const {id, aliases} of plugin.networks) {
    for (const kind of plugin.walletKinds(id)) {
      const expected = server[id]?.includes(kind) ?? false;
      for (const network of [id, ...aliases]) {
        assert.equal(plugin.closesPolicyWalletInOneStep(network, kind), expected, `${network} ${kind}`);
      }
    }
  }
  assert.equal(plugin.closesPolicyWalletInOneStep('unknown:none', 'simple'), false);
});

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
// The real clock and timer: a test can replace the page's.
const realTimeout = globalThis.setTimeout, clock = performance.now.bind(performance), SETTLE_MS = 10_000;
/** Waits until the handler of `button` is done: it disables its button while it works and enables it when it is done. */
const settled = async (button, label = button.textContent) => {
  const end = clock() + SETTLE_MS;
  // The handler can take a turn before it disables the button.
  for (let i = 0; i < 2; i++) await new Promise(done => setImmediate(done));
  while (button.disabled) {
    if (clock() > end) throw new Error(`The handler of "${label}" did not finish in ${SETTLE_MS} ms.`);
    await new Promise(done => realTimeout(done, 1));
  }
};
const click = async (node, label) => {
  const button = node.all('button').find(b => b.textContent === label);
  assert.ok(button, `a button "${label}" among ${node.all('button').map(b => b.textContent)}`);
  button.dispatchEvent(new Event('click'));
  await settled(button, label);
};

const secret = Uint8Array.from({length: 32}, (_, i) => 200 - i);
const owner = base58(ed25519.getPublicKey(secret));
/** A wallet of the page. `tamper` changes what it returns for a transaction. */
function wallet({chains = ['solana:devnet'], key = secret, tamper = null, onConnect = null, onSign = null, onTransaction = null} = {}) {
  const publicKey = ed25519.getPublicKey(key);
  const account = {address: base58(publicKey), publicKey, chains, features: []};
  const asked = [], connects = [];
  const standard = {
    name: 'Test Wallet', chains, accounts: [],
    features: {
      'standard:connect': {connect: async () => (connects.push(1), onConnect?.(), {accounts: [account]})},
      'solana:signMessage': {signMessage: async input => (asked.push(['message', input]), onSign?.(), [{signedMessage: input.message, signature: ed25519.sign(input.message, key)}])},
      'solana:signTransaction': {signTransaction: async input => {
        asked.push(['transaction', input]);
        onTransaction?.();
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
  // The draft of a new vault names the route of a vault, as the server writes it.
  assert.equal(plugin.walletKind({runtime: {instanceBinding: {route: 'vault', template: true, tier: 'common'}}}), 'standard');
  assert.equal(plugin.walletKind({route: 'vault', tier: 'custom'}), 'custom');
  assert.equal(plugin.walletKind({runtime: {instanceBinding: {route: 'vault', template: true, tier: 'custom'}}}), 'custom');
  // Another route is no vault of this rail.
  assert.equal(plugin.walletKind({runtime: {instanceBinding: {route: 'policyWallet', template: true, tier: 'common'}}}), null);
  assert.equal(plugin.walletKind({route: 'policyWallet', tier: 'simple'}), null);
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

/** The network of a setup: no account at the wallet's addresses yet, and the owner's USDC that the setup moves in. */
const setupNode = node(withOwnerTokens({
  getMinimumBalanceForRentExemption: ([length]) => length === 165 ? 1_488_440 : 2_810_840,
  getAccountInfo: {context: {slot: 10}, value: null},
  getLatestBlockhash: {context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: 400}},
  isBlockhashValid: {context: {slot: 10}, value: true},
}, owner));
/** A setup of `owner` as the workflow prepares it. */
async function setup(now = Date.now()) {
  return prepareSetup({network, owner, agent: v.agent, server: v.server, amount: '5', asset: USDC, fetch: setupNode, now: () => now});
}

test('an approval step without the owner\'s intent is not signed', async () => {
  const source = 'pub fn execute() {}', params = {payment_limit: {Int: '1000000'}};
  const {sha256, hex} = await import('../dist/bytes.js');
  const json = v.consent.message.slice(v.consent.message.indexOf('\n') + 1);
  const fields = {...JSON.parse(json), source, sourceHash: hex(sha256(utf8(source))), params, paramsHash: hex(sha256(utf8(canonical(params))))};
  const step = approvalStep(`Allowit: I approve this policy source for my wallet.\n${JSON.stringify(fields)}`);
  // What a host states in `expected` is no intent: the hashes of a review and an installation do not bind the rules,
  // the tier or the fee ceiling of the message, which the intent's comparison holds (`approvalHolds`).
  const page = wallet();
  try {
    for (const expected of [undefined, {policyId: 'policy-1', sourceHash: fields.sourceHash, paramsHash: fields.paramsHash, ...installation}]) {
      const made = element('owner-sign', {network, step, summary: [], owner, ...(expected ? {expected} : {})});
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign the approval');
      assert.deepEqual(seen.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'owner_step_differs']]);
      assert.match(seen[0][1].message, /did not say what you asked for with this step.*This step was not signed\./);
    }
    assert.equal(page.asked.length, 0);
  } finally {page.remove();}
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

// The owner-sign element with the owner's intent. The steps are the crate's (`tests/fixtures/owner-steps.json`); the
// network answers what the fixture states for the reads of each step, and the wallet returns the fixture's signed
// bytes of the step that it is asked to sign, as a host's browser test does.
/**
 * A wallet of the fixture's owner: it returns the signed bytes of the honest step whose message it is asked to sign, or
 * what `signs` makes of the message.
 */
function fixtureWallet({onConnect = null, onSign = null, signs = null} = {}) {
  const asked = [];
  const publicKey = address(fixture.owner);
  const account = {address: fixture.owner, publicKey, chains: ['solana:devnet'], features: []};
  const standard = {
    name: 'Fixture Wallet', chains: ['solana:devnet'], accounts: [],
    features: {
      'standard:connect': {connect: async () => (await onConnect?.(), {accounts: [account]})},
      'solana:signMessage': {signMessage: async () => {throw new Error('The fixture wallet signs no message.');}},
      'solana:signTransaction': {signTransaction: async input => {
        const payload = base64(readWire(input.transaction).message);
        asked.push(payload);
        // The owner can take any time in the wallet's prompt: the page goes on meanwhile.
        await onSign?.(payload);
        if (signs) return [{signedTransaction: unbase64(signs(payload), 4_096)}];
        const entry = fixture.cases.find(c => c.step.payload === payload && c.signed);
        if (!entry) throw new Error('The fixture wallet signs no such transaction.');
        return [{signedTransaction: unbase64(entry.signed, 4_096)}];
      }},
    },
  };
  const announce = event => event.detail.register(standard);
  window.addEventListener('wallet-standard:app-ready', announce);
  return {asked, remove: () => window.removeEventListener('wallet-standard:app-ready', announce)};
}
const COMPUTE_BUDGET = 'ComputeBudget111111111111111111111111111111';
/**
 * The message as a wallet with a priority fee of its own signs it, as Phantom 26.49.0 does: a message that names a
 * compute-unit price stays as it is, and any other gets a unit limit and a price first.
 */
function withWalletFee(payload) {
  const message = readMessage(unbase64(payload)), instructions = instructionsOf(message);
  if (instructions.some(ix => ix.program === COMPUTE_BUDGET && ix.data[0] === 3)) return payload;
  const budget = data => ({program: COMPUTE_BUDGET, accounts: [], data: Uint8Array.from(data)});
  return base64(messageBytes(compile([budget([2, 64, 13, 3, 0]), budget([3, 160, 134, 1, 0, 0, 0, 0, 0]), ...instructions], message.keys[0], message.blockhash)));
}
/**
 * Runs `run` at the time of the fixture, with the network of `entry`. The network also holds each honest step of the
 * fixture as settled, as a host's ledger does once the step that it signed settled: an approval of a Native wallet that
 * an earlier test signed is final there.
 */
async function atFixture(reads, run, wallet = {}) {
  const [fetchBefore, nowBefore] = [globalThis.fetch, Date.now];
  globalThis.fetch = fixtureLedger([...reads, ...fixture.cases.flatMap(c => c.settled ?? [])]);
  Date.now = () => fixture.now * 1000;
  const page = fixtureWallet(wallet);
  try {
    return await run(page);
  } finally {
    page.remove();
    globalThis.fetch = fetchBefore;
    Date.now = nowBefore;
  }
}
const ownerSign = (entry, more = {}) => element('owner-sign', {network, step: entry.step, summary: [{label: 'Policy', value: 'Pay for data'}], owner: fixture.owner, intent: entry.intent,
  ...(entry.installed ? {installed: entry.installed} : {}), ...more});

test('the plugin states that owner-sign compares every step with the owner\'s intent', () => {
  assert.equal(plugin.ownerSignComparesIntent, true);
});

test('owner-sign signs every honest step of the crate for its intent, and shows what the step does', async () => {
  for (const entry of fixture.cases.filter(c => !c.refusal)) {
    await atFixture(entry.reads, async page => {
      const made = ownerSign(entry);
      const text = made.textContent;
      assert.match(text, /Policy.*Pay for data/, entry.name);
      assert.ok(text.includes(entry.intent.wallet ?? 'wallet') && text.includes(entry.intent.agent) && text.includes('What you sign'), `${entry.name}: ${text}`);
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign in wallet');
      assert.deepEqual(seen, [['allowit-signed', {signedPayload: entry.signed, hash: entry.step.hash}]], `${entry.name}: ${JSON.stringify(seen)}`);
      assert.deepEqual(page.asked, [entry.step.payload], entry.name);
      // The network names the settled step by the signature that the element remembered.
      assert.equal(signatureOf(entry.step.hash), entry.settled[0].body.params[0][0], entry.name);
    });
  }
});

test('the settled reads of each honest fixture step give its record, at the ledger that the fixture names', async () => {
  const {ownerChain} = await import('../dist/owner-chain.js');
  const settled = fixture.cases.filter(c => !c.refusal);
  assert.ok(settled.length > 0);
  for (const entry of settled) {
    assert.ok(Number.isSafeInteger(entry.ledger) && entry.ledger !== entry.settled[0].reply.result.value[0].slot, entry.name);
    await atFixture(entry.reads, async () => {
      await click(ownerSign(entry), 'Sign in wallet');
      // A host serves only these reads once the step settled.
      globalThis.fetch = fixtureLedger(entry.settled);
      const record = await ownerChain.transaction(network, entry.step.hash);
      assert.deepEqual(record, {hash: entry.step.hash, ledger: entry.ledger, successful: true}, entry.name);
    });
  }
});

test('owner-sign tells the owner when the network node limits its reads, waits and asks again', async () => {
  const {setRateLimitPause} = await import('../dist/rpc.js');
  const entry = honest('standard pause');
  await atFixture(entry.reads, async page => {
    // The node refuses the first two reads of the check with HTTP 429; the element then shows why nothing happens.
    const ledger = globalThis.fetch;
    let limited = 0;
    // The read of the owner's SOL runs beside the check and is not repeated.
    globalThis.fetch = async (url, init) => JSON.parse(init.body).method !== 'getBalance' && limited++ < 2
      ? {ok: false, status: 429, headers: {get: () => null}, json: async () => ({jsonrpc: '2.0', id: 1, error: {code: 429, message: 'Too many requests'}})}
      : ledger(url, init);
    const made = ownerSign(entry);
    const shown = [];
    const previous = setRateLimitPause(async ms => void shown.push([ms, made.all('p').find(p => p.attributes.get('role') === 'status').textContent]));
    try {
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign in wallet');
      assert.deepEqual(shown.map(([ms]) => ms), [1_000, 2_000]);
      for (const [ms, text] of shown)
        assert.equal(text, `The Solana network node limits the requests of this page. The check tries again in ${ms / 1_000} s; nothing is signed yet.`);
      assert.deepEqual(seen, [['allowit-signed', {signedPayload: entry.signed, hash: entry.step.hash}]]);
      assert.deepEqual(page.asked, [entry.step.payload]);
    } finally {
      setRateLimitPause(previous);
    }
  });
});

test('owner-sign says that the network node limits its reads once the waits are spent, and signs nothing', async () => {
  const {setRateLimitPause} = await import('../dist/rpc.js');
  const entry = honest('standard pause');
  await atFixture(entry.reads, async page => {
    globalThis.fetch = async () => ({ok: false, status: 429, headers: {get: () => null}, json: async () => null});
    const previous = setRateLimitPause(async () => {});
    try {
      const made = ownerSign(entry);
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign in wallet');
      assert.equal(seen.length, 1);
      assert.equal(seen[0][0], 'allowit-error');
      assert.match(seen[0][1].message, /limits the requests of this page/);
      assert.match(made.textContent, /Wait a minute, then try again/);
      assert.deepEqual(page.asked, []);
    } finally {
      setRateLimitPause(previous);
    }
  });
});

test('dedicated_custom_write_discloses_retained_program_deposit', async () => {
  // The close of a Custom wallet returns the deposit of the account of its values. A check program of the wallet's own
  // cannot close, and its deposit stays: the review says so before the owner pays.
  const {checkProgramOf, customStepMessage, isRulesProgram} = await import('../dist/custom.js');
  const {vaultStepMessage} = await import('../dist/vault.js');
  const written = honest('custom create_wallet values'), reading = readStep(network, stepMessage(written.step), ownerIntentOf(written.intent));
  assert.equal(reading.custom.step.kind, 'write_values');
  const instance = Uint8Array.from(Buffer.from(written.intent.installation, 'hex'));
  const ids = {program: reading.custom.program, wallet: reading.wallet, owner: reading.custom.owner, mint: reading.custom.mint, checkProgram: checkProgramOf(reading.custom.owner, instance)};
  assert.equal(isRulesProgram(ids.checkProgram), false);
  const funding = 1_500_000n;
  const bytes = messageBytes(customStepMessage(ids, {...reading.custom.step, funding}, `allowit:owner:${'ef'.repeat(32)}`, v.blockhash));
  const step = {action: 'create_wallet', payload: base64(bytes), hash: messageHash(bytes), expiresAt: fixture.now + 240};
  await atFixture(written.reads, async () => {
    const own = ownerSign({step, intent: written.intent}).textContent;
    assert.match(own, /Pay 0\.0015 SOL of deposit for the account that holds your values\./);
    assert.match(own, /Closing the wallet returns the deposits of its accounts, the account that holds your values included\. The deposit of the wallet's own check program stays with that program\./);
    assert.doesNotMatch(own, /the close returns neither/);
    // The shared rules program closes the account of the values with the wallet: its deposit returns.
    const shared = ownerSign(written).textContent;
    assert.match(shared, /Closing the wallet returns the deposits of its accounts\./);
    assert.doesNotMatch(shared, /the close returns neither|own check program/);
    for (const name of ['standard create_wallet', 'simple close', 'custom close'])
      assert.match(ownerSign(honest(name)).textContent, /Closing the wallet returns the deposits of its accounts\./, name);
    // The close itself says so too.
    const close = honest('custom close'), closing = readStep(network, stepMessage(close.step), ownerIntentOf(close.intent)).vault;
    const {step: old, ...vaultIds} = closing;
    const ownClose = messageBytes(vaultStepMessage(vaultIds, {...old, check: {...old.check, program: ids.checkProgram}}, `allowit:owner:${'ef'.repeat(32)}`, v.blockhash));
    assert.match(ownerSign({step: {...close.step, payload: base64(ownClose), hash: messageHash(ownClose)}, intent: close.intent}).textContent,
      /own check program stays with that program\./);
  });
});

test('owner-sign refuses every changed step before the wallet opens', async () => {
  for (const entry of fixture.cases.filter(c => c.refusal)) {
    await atFixture(entry.reads, async page => {
      const made = ownerSign(entry);
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign in wallet');
      assert.equal(seen.length, 1, entry.name);
      const [type, detail] = seen[0];
      assert.equal(type, 'allowit-error', entry.name);
      assert.equal(detail.code, 'owner_step_differs', `${entry.name}: ${detail.message}`);
      assert.ok(detail.message.includes(entry.refusal) && detail.message.includes('You asked to ') && detail.message.endsWith('This step was not signed.'), `${entry.name}: ${detail.message}`);
      assert.match(made.textContent, /This step was not signed\./, entry.name);
      assert.deepEqual(page.asked, [], entry.name);
    });
  }
});

test('owner-sign reads the wallet\'s stored settings for a change of a Simple wallet\'s values, and signs nothing without them', async () => {
  const entry = honest('simple update_params');
  const run = data => atFixture(entry.reads, async page => {
    const made = ownerSign(entry, data);
    const seen = events(made, 'allowit-signed', 'allowit-error');
    await click(made, 'Sign in wallet');
    return {seen: seen.map(([type, detail]) => [type, detail.code ?? null]), asked: page.asked.length};
  });
  // A read of the settings runs when the owner asks to sign; a record is copied when the step is shown.
  let reads = 0;
  assert.deepEqual(await run({installed: async () => {reads++; return entry.installed;}}), {seen: [['allowit-signed', null]], asked: 1});
  assert.equal(reads, 1);
  const shown = {...entry.installed, params: {...entry.installed.params}};
  assert.deepEqual(await atFixture(entry.reads, async () => {
    const made = ownerSign(entry, {installed: shown});
    shown.params.payment_limit = {Int: '2000000'};
    const seen = events(made, 'allowit-signed', 'allowit-error');
    await click(made, 'Sign in wallet');
    return seen.map(([type]) => type);
  }), ['allowit-signed']);
  for (const [installed, code] of [[undefined, 'owner_step_differs'], [async () => {throw new Error('down');}, 'network_unavailable'],
    [{...entry.installed, revision: 0}, 'wallet_mismatch'], [{...entry.installed, wallet: 'nope'}, 'network_unavailable']]) {
    assert.deepEqual(await run({installed}), {seen: [['allowit-error', code]], asked: 0}, String(installed));
  }
});

test('owner-sign signs no transaction step without an intent, past its time or for another wallet state', async () => {
  const entry = honest('standard pause');
  const refused = async (data, reads, code, word) => atFixture(reads, async page => {
    const made = element('owner-sign', {network, step: entry.step, summary: [], owner: fixture.owner, intent: entry.intent, ...data});
    const seen = events(made, 'allowit-signed', 'allowit-error');
    await click(made, 'Sign in wallet');
    assert.deepEqual(seen.map(([type, detail]) => [type, detail.code]), [['allowit-error', code]], JSON.stringify(seen));
    assert.match(seen[0][1].message, word);
    assert.deepEqual(page.asked, []);
  });
  await refused({intent: undefined}, entry.reads, 'owner_step_differs', /did not say what you asked for with this step.*This step was not signed\./);
  // What a host states in `expected` is no intent: nothing of a transaction step is read from it.
  await refused({intent: undefined, expected: {wallet: entry.intent.wallet, agent: entry.intent.agent, server: v.server, kind: 'standard'}}, entry.reads, 'owner_step_differs', /did not say what you asked for/);
  await refused({step: {...entry.step, expiresAt: fixture.now - 1}}, entry.reads, 'expired', /expired/);
  await refused({}, honest('standard resume').reads, 'wallet_mismatch', /This step was not signed\./);
  await refused({}, [], 'network_unavailable', /could not be read.*Try again\.$/);
  // Bytes that are no message of one signer, a hash of other bytes and another signed-in owner than the fee payer.
  const invalid = data => assert.equal(element('owner-sign', {network, step: entry.step, summary: [], intent: entry.intent, ...data}).textContent, 'This owner step is invalid.');
  invalid({step: {...entry.step, hash: 'ab'.repeat(32)}});
  invalid({step: {...entry.step, payload: base64(utf8('no message'))}});
  invalid({owner: v.agent});
  invalid({network: 'solana:mainnet'});
  // A wallet that holds another account than the owner signs nothing.
  const [fetchBefore, nowBefore] = [globalThis.fetch, Date.now];
  globalThis.fetch = fixtureLedger(entry.reads);
  Date.now = () => fixture.now * 1000;
  const page = wallet();
  try {
    const made = ownerSign(entry);
    const seen = events(made, 'allowit-signed', 'allowit-error');
    await click(made, 'Sign in wallet');
    assert.deepEqual(seen.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'wallet_wrong_account']]);
    assert.deepEqual(page.asked.filter(([kind]) => kind === 'transaction'), []);
    const cancelled = events(made, 'allowit-cancel');
    await click(made, 'Cancel');
    assert.equal(cancelled.length, 1);
  } finally {
    page.remove();
    globalThis.fetch = fetchBefore;
    Date.now = nowBefore;
  }
});

test('owner-sign signs for the intent that it showed, and only while it shows it', async () => {
  const fund = honest('standard fund'), pause = honest('standard pause');
  // A host that adds an intent to its object after the step was shown without one: the step is not signed.
  await atFixture(fund.reads, async page => {
    const data = {network, step: fund.step, summary: [], owner: fixture.owner};
    const made = element('owner-sign', data);
    assert.ok(!made.textContent.includes('What you sign'), made.textContent);
    data.intent = fund.intent;
    const seen = events(made, 'allowit-signed', 'allowit-error');
    await click(made, 'Sign in wallet');
    assert.deepEqual(seen.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'owner_step_differs']]);
    assert.match(seen[0][1].message, /did not say what you asked for with this step/);
    assert.deepEqual(page.asked, []);
  });
  // A host that changes the intent in place after the step was shown: the step is compared with the intent shown.
  await atFixture(fund.reads, async page => {
    const data = {network, step: fund.step, summary: [], owner: fixture.owner, intent: structuredClone(fund.intent)};
    const made = element('owner-sign', data);
    data.intent.amount = '99';
    const seen = events(made, 'allowit-signed', 'allowit-error');
    await click(made, 'Sign in wallet');
    assert.deepEqual(seen, [['allowit-signed', {signedPayload: fund.signed, hash: fund.step.hash}]], JSON.stringify(seen));
    assert.deepEqual(page.asked, [fund.step.payload]);
  });
  // A host that replaces the data while the network is read, or while the wallet connects: the old step opens no
  // wallet and reports nothing, and the element shows the new step. A host that replaces it while the wallet's prompt
  // is open: the signature that the owner gives there is reported nowhere.
  for (const when of ['read', 'connect', 'prompt']) {
    let made = null, replaced = false;
    const replace = () => {
      if (replaced) return;
      replaced = true;
      made.data = {network, step: pause.step, summary: [], owner: fixture.owner, intent: pause.intent};
    };
    await atFixture([...fund.reads, ...pause.reads], async page => {
      if (when === 'read') {
        const send = globalThis.fetch;
        globalThis.fetch = async (url, init) => {
          if (made && JSON.parse(init.body).method === 'getAccountInfo') replace();
          return send(url, init);
        };
      }
      made = ownerSign(fund);
      const first = made.all('button').find(b => b.textContent === 'Sign in wallet');
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign in wallet').catch(() => {});
      await settled(first, 'Sign in wallet');
      assert.ok(replaced, when);
      assert.deepEqual(seen, [], `${when}: ${JSON.stringify(seen)}`);
      assert.deepEqual(page.asked, when === 'prompt' ? [fund.step.payload] : [], when);
      assert.ok(made.textContent.includes('Pause the wallet') && !made.textContent.includes('Move 1.5 USDC'), `${when}: ${made.textContent}`);
    }, when === 'connect' ? {onConnect: () => replace()} : when === 'prompt' ? {onSign: () => replace()} : {});
  }
});

test('owner-sign signs no approval of a Native wallet while a refill that it signed can still land', async () => {
  const fund = honest('native fund USDC'), pause = honest('native pause USDC');
  const settled = fund.settled[0], blockhash = stepMessage(fund.step).parsed.blockhash;
  // The network of both steps; the refill's signature is answered as `held`, its blockhash as still valid.
  const run = async (entry, held, walletDisappears = false) => {
    const [fetchBefore, nowBefore] = [globalThis.fetch, Date.now];
    // An approval that an earlier test signed is final, as in `atFixture`.
    const reads = fixtureLedger([...fund.reads, ...pause.reads, ...fixture.cases.flatMap(c => c.settled ?? [])]);
    let refillFinalized = false;
    globalThis.fetch = async (url, init) => {
      const {method, params} = JSON.parse(init.body);
      if (method === 'getSignatureStatuses' && params[0][0] === settled.body.params[0][0]) {
        refillFinalized = held;
        return {ok: true, json: async () => ({jsonrpc: '2.0', id: 1, result: held ? settled.reply.result : {context: {slot: 5_000}, value: [null]}})};
      }
      if (walletDisappears && refillFinalized && method === 'getAccountInfo' && params[0] === v.tokenAccount)
        return {ok: true, json: async () => ({jsonrpc: '2.0', id: 1, result: {context: {slot: 5_001}, value: null}})};
      if (method === 'isBlockhashValid' && params[0] === blockhash) return {ok: true, json: async () => ({jsonrpc: '2.0', id: 1, result: {context: {slot: 5_000}, value: true}})};
      return reads(url, init);
    };
    Date.now = () => fixture.now * 1000;
    const page = fixtureWallet();
    try {
      const made = ownerSign(entry);
      const seen = events(made, 'allowit-signed', 'allowit-error');
      await click(made, 'Sign in wallet');
      return {seen: seen.map(([type, detail]) => [type, detail.code ?? detail.hash, detail.message]), asked: page.asked};
    } finally {
      page.remove();
      globalThis.fetch = fetchBefore;
      Date.now = nowBefore;
    }
  };
  // The owner signs a refill; the host has it, and it has not reached the network yet. A pause is not signed then.
  assert.deepEqual((await run(fund, false)).seen, [['allowit-signed', fund.step.hash, undefined]]);
  const refused = await run(pause, false);
  assert.deepEqual(refused.seen.map(([type, code]) => [type, code]), [['allowit-error', 'wallet_mismatch']], JSON.stringify(refused.seen));
  assert.match(refused.seen[0][2], /can still reach the network.*This step was not signed\.$/);
  assert.deepEqual(refused.asked, []);
  // Once the refill is final, the pause is signed after it.
  assert.deepEqual((await run(pause, true)).seen, [['allowit-signed', pause.step.hash, undefined]]);
  // Finalization can advance the bank during the check. Read the wallet after the earlier signature's status.
  assert.deepEqual((await run(fund, false)).seen, [['allowit-signed', fund.step.hash, undefined]]);
  const closed = await run(pause, true, true);
  assert.deepEqual(closed.asked, []);
  assert.match(closed.seen[0][2], /wallet does not exist on the network/);
});

test('owner-sign refuses a concurrent pause while the refill prompt is open', async () => {
  const fund = honest('native fund USDC'), pause = honest('native pause USDC');
  const refillPrompt = Promise.withResolvers(), finishRefill = Promise.withResolvers();
  await atFixture([...fund.reads, ...pause.reads], async page => {
    const refill = ownerSign(fund), stop = ownerSign(pause);
    const signed = events(refill, 'allowit-signed', 'allowit-error');
    const refused = events(stop, 'allowit-signed', 'allowit-error');
    const pending = click(refill, 'Sign in wallet');
    try {
      await refillPrompt.promise;
      await click(stop, 'Sign in wallet');
      assert.equal(page.asked.length, 1, 'the pause must not open a second wallet prompt');
      assert.deepEqual(refused.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'wallet_mismatch']]);
    } finally {
      finishRefill.resolve();
      await pending;
    }
    assert.deepEqual(signed.map(([type, detail]) => [type, detail.hash]), [['allowit-signed', fund.step.hash]]);
    // When the refill is finalized, as the fixture bank reports, the reservation has been released and pause can sign.
    await click(stop, 'Sign in wallet');
    assert.deepEqual(page.asked, [fund.step.payload, pause.step.payload]);
    assert.deepEqual(refused.at(-1), ['allowit-signed', {signedPayload: pause.signed, hash: pause.step.hash}]);
  }, {onSign: payload => {
    if (payload === fund.step.payload) {
      refillPrompt.resolve();
      return finishRefill.promise;
    }
  }});
});

test('Native approval prompts share a reservation and signature records across tabs', async () => {
  const firstTab = await import('../dist/approvals.js?first-tab');
  const secondTab = await import('../dist/approvals.js?second-tab');
  const fund = honest('native fund USDC'), pause = honest('native pause USDC');
  const {blockhash} = stepMessage(fund.step).parsed;
  const {signatures: [signature]} = readWire(unbase64(fund.signed));
  const storage = new Map(), locked = new Set(), enter = Promise.withResolvers(), finish = Promise.withResolvers();
  const storageBefore = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const navigatorBefore = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'localStorage', {configurable: true, value: {
    getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value), removeItem: key => storage.delete(key),
  }});
  Object.defineProperty(globalThis, 'navigator', {configurable: true, value: {locks: {
    request: async (key, options, callback) => {
      assert.equal(options.ifAvailable, true);
      if (locked.has(key)) return callback(null);
      locked.add(key);
      try {
        return await callback({name: key});
      } finally {
        locked.delete(key);
      }
    },
  }}});
  const {wallet} = installation;
  const read = (valid = true, slot = 5_000) => secondTab.earlierApproval(network, wallet, pause.step.hash, node({
    getSignatureStatuses: {context: {slot}, value: [null]},
    isBlockhashValid: {context: {slot}, value: valid},
  }));
  let signing;
  try {
    signing = firstTab.withApprovalPrompt(network, wallet, async () => {
      enter.resolve();
      await finish.promise;
      firstTab.approving(network, wallet, fund.step.hash, blockhash, signature, 5_000);
    });
    // The other tab has already read this wallet and must see records written since then.
    assert.equal(await read(), null);
    await enter.promise;
    await assert.rejects(secondTab.withApprovalPrompt(network, wallet, async () => assert.fail('overlapping prompt')),
      {code: 'wallet_mismatch'});
    finish.resolve();
    await signing;
    assert.match(await secondTab.withApprovalPrompt(network, wallet, () => read(false, 4_999)), /can still reach the network/);
    assert.equal(await secondTab.withApprovalPrompt(network, wallet, () => read(false, 5_200)), null);
    // The SDK may still hold the lapsed step: its signing slot outlives the record of the signature.
    assert.equal(firstTab.approvalValidAt(network, wallet, fund.step.hash), 5_000);
    storage.clear();

    // A record made by the previous package version needs a positive observation before it can prove expiry.
    storage.set(`allowit-solana:approving:${network}:${wallet}`, JSON.stringify([
      {hash: fund.step.hash, signature: base58(signature), blockhash},
    ]));
    assert.match(await read(false, 4_999), /can still reach the network/);
    assert.match(await read(), /can still reach the network/);
    assert.match(await read(false, 4_999), /can still reach the network/);
    assert.equal(await read(false, 5_200), null);
    // The slot of that observation is no signing slot: the step may have landed before it.
    assert.equal(firstTab.approvalValidAt(network, wallet, fund.step.hash), undefined);

    // A node that forgot a landed signature answers as here: the wallet is read past every bank that could take it.
    assert.equal(firstTab.approvalFinalizedAt(network, wallet), 5_200);
    storage.clear();

    firstTab.approving(network, wallet, fund.step.hash, blockhash, signature, 5_000);
    assert.equal(await secondTab.earlierApproval(network, wallet, pause.step.hash, node({
      getSignatureStatuses: {context: {slot: 5_200}, value: [{slot: 5_001, err: null, confirmationStatus: 'finalized'}]},
    })), null);
    assert.equal(firstTab.approvalFinalizedAt(network, wallet), 5_001);
    assert.equal(await read(), null);
  } finally {
    finish.resolve();
    try {
      await signing;
    } finally {
      if (storageBefore) Object.defineProperty(globalThis, 'localStorage', storageBefore);
      else delete globalThis.localStorage;
      if (navigatorBefore) Object.defineProperty(globalThis, 'navigator', navigatorBefore);
      else delete globalThis.navigator;
    }
  }
});

test('owner-sign signs the setup of a Native wallet for the intent of its creation, and no other setup', async () => {
  const prepared = await setup();
  const intent = {action: 'create_wallet', owner, walletKind: 'native', reviewed: {source: 'pub fn execute() {}', params: {}, asset: USDC}, agent: v.agent, amount: '5'};
  // The element reads the deposits of the wallet's accounts from the network that the setup was prepared on.
  const fetchBefore = globalThis.fetch;
  globalThis.fetch = setupNode;
  const page = wallet();
  try {
    const made = element('owner-sign', {network, step: prepared.step, summary: [{label: 'Policy', value: 'Pay for data'}], owner, intent});
    const text = made.textContent;
    assert.ok(text.includes(prepared.wallet) && text.includes(v.agent) && text.includes(v.server), text);
    assert.match(text, /spend up to 5 USDC from it, only together\. This step moves 5 USDC from your account's token account \S+ into the wallet\./);
    assert.match(text, /0\.00429928 SOL that the network locks/);
    assert.match(text, /returns the deposit of its token account\. The deposit of the account that names the agent and the server together stays on the network: no step returns it\./);
    const seen = events(made, 'allowit-signed', 'allowit-error');
    await click(made, 'Sign in wallet');
    assert.equal(seen[0][0], 'allowit-signed', JSON.stringify(seen));
    assert.equal(seen[0][1].hash, prepared.step.hash);
    // The wallet got the transaction without a signature, and the workflow's `complete` takes what it signed.
    const [, input] = page.asked.find(([kind]) => kind === 'transaction');
    assert.equal(input.chain, 'solana:devnet');
    assert.ok(readWire(input.transaction).signatures[0].every(b => b === 0));
    assert.equal(prepared.complete(seen[0][1].signedPayload), seen[0][1].signedPayload);
    assert.equal(signatureOf(prepared.step.hash), base58(unbase64(seen[0][1].signedPayload).subarray(1, 65)));
    // The same setup under a request for another amount is not signed, and the wallet is not asked again.
    const other = element('owner-sign', {network, step: prepared.step, summary: [], owner, intent: {...intent, amount: '6'}});
    const refused = events(other, 'allowit-signed', 'allowit-error');
    await click(other, 'Sign in wallet');
    assert.deepEqual(refused.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'owner_step_differs']]);
    assert.match(refused[0][1].message, /its funding is not the amount of your request\. You asked to create the Native wallet.*with 6 USDC\. This step was not signed\./);
    assert.equal(page.asked.filter(([kind]) => kind === 'transaction').length, 1);
    // A wallet that adds a priority fee of its own returns this step as it is: the step names a price of zero.
    page.remove();
    const adding = wallet({tamper: (signed, key) => {
      const message = unbase64(withWalletFee(base64(readWire(signed).message)));
      return wire([ed25519.sign(message, key)], message);
    }});
    try {
      const again = element('owner-sign', {network, step: prepared.step, summary: [], owner, intent});
      const got = events(again, 'allowit-signed', 'allowit-error');
      await click(again, 'Sign in wallet');
      assert.deepEqual(got.map(([type, detail]) => [type, detail.hash]), [['allowit-signed', prepared.step.hash]], JSON.stringify(got));
    } finally {adding.remove();}
    // A wallet that changes the transaction is refused.
    const tampering = wallet({tamper: (signed, key) => {
      const {message} = readWire(signed);
      const changed = Uint8Array.from(message);
      changed[changed.length - 1] ^= 1;
      return wire([ed25519.sign(changed, key)], changed);
    }});
    try {
      const again = element('owner-sign', {network, step: prepared.step, summary: [], owner, intent});
      const got = events(again, 'allowit-signed', 'allowit-error');
      await click(again, 'Sign in wallet');
      assert.deepEqual(got.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'wallet_signed_other_transaction']]);
    } finally {tampering.remove();}
  } finally {page.remove(); globalThis.fetch = fetchBefore;}
});

test('owner-sign signs the approval of a Native policy for the intent, and refuses an approval of other values', async () => {
  const source = 'pub fn execute() {}', params = {payment_limit: {Int: '1000000'}};
  const {sha256, hex} = await import('../dist/bytes.js');
  const json = v.consent.message.slice(v.consent.message.indexOf('\n') + 1);
  const fields = {...JSON.parse(json), source, sourceHash: hex(sha256(utf8(source))), params, paramsHash: hex(sha256(utf8(canonical(params))))};
  const message = `Allowit: I approve this policy source for my wallet.\n${JSON.stringify(fields)}`;
  const step = approvalStep(message);
  // The wallet of the vectors is the wallet of the fixture's owner, token and agent: the fixture's network holds it
  // with the delegate of the agent and the server that the approval names.
  const entry = honest('native fund USDC');
  const intent = {action: 'create_wallet', owner: fixture.owner, walletKind: 'native', agent: v.agent, reviewed: {source, params, asset: USDC}};
  const [fetchBefore, key] = [globalThis.fetch, Uint8Array.from({length: 32}, () => 1)];
  globalThis.fetch = fixtureLedger(entry.reads);
  // The owner of the fixture is the key of the seed of 32 bytes 1.
  const page = wallet({key});
  try {
    assert.equal(base58(ed25519.getPublicKey(key)), fixture.owner);
    const made = element('owner-sign', {network, step, summary: [], owner: fixture.owner, intent});
    assert.match(made.textContent, /It moves no funds\./);
    assert.ok(made.textContent.includes(v.tokenAccount) && made.textContent.includes(v.agent) && made.textContent.includes(v.server) && made.textContent.includes(fields.sourceHash), made.textContent);
    const seen = events(made, 'allowit-signed', 'allowit-error');
    await click(made, 'Sign the approval');
    assert.equal(seen[0][0], 'allowit-signed', JSON.stringify(seen));
    assert.ok(verify(fixture.owner, utf8(message), unbase64(seen[0][1].signedPayload)));
    // The approval of other values than the reviewed ones is not signed.
    const other = element('owner-sign', {network, step, summary: [], owner: fixture.owner, intent: {...intent, reviewed: {...intent.reviewed, params: {payment_limit: {Int: '2000000'}}}}});
    const refused = events(other, 'allowit-signed', 'allowit-error');
    await click(other, 'Sign the approval');
    assert.deepEqual(refused.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'owner_step_differs']]);
    assert.match(refused[0][1].message, /other values.*You asked to create the Native wallet.*This step was not signed\./);
    assert.equal(page.asked.filter(([kind]) => kind === 'message').length, 1);
  } finally {
    page.remove();
    globalThis.fetch = fetchBefore;
  }
  // A host that replaces the approval while the wallet's prompt is open: the signature that the owner gives there is
  // of a review that the element no longer shows, and it is reported nowhere.
  const pause = honest('native pause USDC');
  let made = null;
  globalThis.fetch = fixtureLedger([...entry.reads, ...pause.reads]);
  const prompt = wallet({key, onSign: () => {made.data = {network, step: pause.step, summary: [], owner: fixture.owner, intent: pause.intent};}});
  try {
    made = element('owner-sign', {network, step, summary: [], owner: fixture.owner, intent});
    const first = made.all('button').find(b => b.textContent === 'Sign the approval');
    const seen = events(made, 'allowit-signed', 'allowit-error');
    first.dispatchEvent(new Event('click'));
    await settled(first, 'Sign the approval');
    assert.equal(prompt.asked.filter(([kind]) => kind === 'message').length, 1);
    assert.deepEqual(seen, [], JSON.stringify(seen));
    assert.ok(made.textContent.includes('Pause the wallet'), made.textContent);
  } finally {
    prompt.remove();
    globalThis.fetch = fetchBefore;
  }
});

test('the wallet opens its prompt in the turn of the check that the review is still shown', async () => {
  // A host replaces the review, or the step's time ends, in any turn after the check: nothing that the page awaits may
  // come between the check and the prompt, or the prompt would show a review that is no longer the page's.
  const {signWalletTransaction} = await import('../dist/wallet.js');
  const message = messageBytes(compile([{program: 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr', accounts: [{address: owner, signer: true, writable: true}], data: utf8('allowit')}], owner, owner));
  let replaced = false, atPrompt = null, checks = 0;
  const page = wallet({onTransaction: () => {atPrompt = replaced;}});
  try {
    const shown = () => {
      checks++;
      if (replaced) return false;
      // The host replaces the review in the next turn.
      queueMicrotask(() => {replaced = true;});
      setImmediate(() => {replaced = true;});
      return true;
    };
    const signed = await signWalletTransaction(message, owner, network, shown);
    assert.equal(checks, 1);
    assert.equal(atPrompt, false, 'the prompt opened after the review was replaced');
    assert.ok(readWire(unbase64(signed)).signatures[0].some(byte => byte !== 0));
    // A review that is no longer shown at the check opens no prompt.
    replaced = true;
    atPrompt = null;
    await assert.rejects(signWalletTransaction(message, owner, network, shown), error => error.code === 'review_replaced');
    assert.equal(atPrompt, null);
  } finally {
    page.remove();
  }
});

test('a wallet that adds a priority fee of its own leaves every owner step of the crate as it is', () => {
  const steps = fixture.cases.filter(entry => entry.signed && entry.step.action !== 'approve_policy');
  assert.ok(steps.length > 10, `${steps.length} steps`);
  for (const entry of steps) {
    assert.equal(withWalletFee(entry.step.payload), entry.step.payload, entry.name);
    // The same step without its price of zero is what such a wallet changes: the owner's signature is of another step.
    const message = readMessage(unbase64(entry.step.payload));
    const {instructions, priced} = ownerStepInstructions(message);
    assert.equal(priced, true, entry.name);
    const plain = base64(messageBytes(compileOwnerStep(instructions, fixture.owner, message.blockhash, false)));
    assert.notEqual(plain, entry.step.payload, entry.name);
    assert.notEqual(withWalletFee(plain), plain, entry.name);
  }
});

test('owner-sign tells the owner that the step expired while the wallet prompt is still open, and counts the time down', async () => {
  const fund = honest('standard fund');
  const [real, nowBefore] = [Date.now, Date.now], began = real();
  // A step with 1.3 s left on a clock that runs, and a wallet whose prompt nobody answers.
  const clock = () => fund.step.expiresAt * 1000 - 1_300 + (real() - began);
  Date.now = clock;
  try {
    await atFixture(fund.reads, async page => {
      Date.now = clock;
      const made = ownerSign(fund);
      const seen = events(made, 'allowit-signed', 'allowit-error');
      assert.match(made.textContent, /\(1 s left\)/);
      const clicked = click(made, 'Sign in wallet');
      await new Promise(resolve => setTimeout(resolve, 2_300));
      assert.deepEqual(seen.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'expired']], JSON.stringify(seen));
      assert.deepEqual(page.asked, [fund.step.payload]);
      assert.match(made.textContent, /\(expired\)/);
      assert.match(made.textContent, /This owner step expired\. Close the open request in your wallet, then prepare the step again\./);
      await clicked;
    }, {onSign: () => new Promise(() => {})});
  } finally {
    Date.now = nowBefore;
  }
});

test('owner-sign opens no wallet prompt for a step that expires while the wallet connects, and reports no late signature', async () => {
  // A transaction step one second before its end, and a wallet that takes two seconds to connect: nothing is asked.
  const fund = honest('standard fund');
  let now = (fund.step.expiresAt - 1) * 1000;
  const late = async (step, button, connecting, signing) => {
    const nowBefore = Date.now;
    Date.now = () => now;
    try {
      return await atFixture(fund.reads, async page => {
        Date.now = () => now;
        const made = ownerSign(fund, {step});
        const seen = events(made, 'allowit-signed', 'allowit-error');
        await click(made, button);
        return {seen, page};
      }, {onConnect: connecting, onSign: signing});
    } finally {
      Date.now = nowBefore;
    }
  };
  const connected = await late(fund.step, 'Sign in wallet', () => {now += 2_000;});
  assert.deepEqual(connected.seen.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'expired']], JSON.stringify(connected.seen));
  assert.deepEqual(connected.page.asked, []);
  // A wallet whose prompt the owner answers after the step's end: the signature is reported nowhere as a signed step.
  now = (fund.step.expiresAt - 1) * 1000;
  const answered = await late(fund.step, 'Sign in wallet', null, () => {now += 2_000;});
  assert.deepEqual(answered.seen.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'expired']], JSON.stringify(answered.seen));
  assert.deepEqual(answered.page.asked, [fund.step.payload]);
  // The approval of a Native policy, as the review found it: one second left, two seconds to connect, no prompt.
  const source = 'pub fn execute() {}', params = {payment_limit: {Int: '1000000'}};
  const {sha256, hex} = await import('../dist/bytes.js');
  const json = v.consent.message.slice(v.consent.message.indexOf('\n') + 1);
  const fields = {...JSON.parse(json), source, sourceHash: hex(sha256(utf8(source))), params, paramsHash: hex(sha256(utf8(canonical(params))))};
  const message = `Allowit: I approve this policy source for my wallet.\n${JSON.stringify(fields)}`;
  const entry = honest('native fund USDC'), key = Uint8Array.from({length: 32}, () => 1);
  const intent = {action: 'update_params', owner: fixture.owner, walletKind: 'native', agent: v.agent, installation: fields.policyInstance, reviewed: {source, params, asset: USDC}};
  const [fetchBefore, nowBefore] = [globalThis.fetch, Date.now];
  globalThis.fetch = fixtureLedger(entry.reads);
  now = fixture.now * 1000;
  Date.now = () => now;
  const step = {...approvalStep(message, now), expiresAt: fixture.now + 1};
  const page = wallet({key, onConnect: () => {now += 2_000;}});
  try {
    const made = element('owner-sign', {network, step, summary: [], owner: fixture.owner, intent});
    const seen = events(made, 'allowit-signed', 'allowit-error');
    await click(made, 'Sign the approval');
    assert.deepEqual(seen.map(([type, detail]) => [type, detail.code]), [['allowit-error', 'expired']], JSON.stringify(seen));
    assert.deepEqual(page.asked, []);
  } finally {
    page.remove();
    globalThis.fetch = fetchBefore;
    Date.now = nowBefore;
  }
});

test('the time of a step is in English, whatever the locale of the browser is', async () => {
  const {expiry} = await import('../dist/elements/base.js');
  // The day and the time are those of the machine's timezone. The month name and the order are English in each one.
  const at = new Date(Date.UTC(2026, 11, 15, 12)), two = value => String(value).padStart(2, '0');
  const local = `${at.getDate()} Dec 2026, ${[at.getHours(), at.getMinutes(), at.getSeconds()].map(two).join(':')} (`;
  assert.equal(expiry(at.getTime() / 1000, 0).slice(0, local.length), local);
  assert.match(expiry(1_000 + 7_200, 1_000_000), /2 h 0 min left/);
  assert.match(expiry(1, 10_000), /expired/);
});

// A step with little life left: the element asks its host for a fresh one inside the click (`allowit-renew`).
const fixtureKey = Uint8Array.from({length: 32}, () => 1);
const signedBy = payload => {
  const message = unbase64(payload);
  return base64(wire([ed25519.sign(message, fixtureKey)], message));
};
let prepared = 0;
/** The step of `entry` as the service prepares it once more: the same instructions on another blockhash, `life` seconds long. */
function again(entry, life, now = Date.now()) {
  const {instructions, priced} = ownerStepInstructions(readMessage(unbase64(entry.step.payload)));
  const blockhash = base58(keccak_256(utf8(`blockhash ${prepared++}`)));
  const bytes = messageBytes(compileOwnerStep(instructions, fixture.owner, blockhash, priced));
  return {...entry.step, payload: base64(bytes), hash: messageHash(bytes), expiresAt: Math.floor(now / 1000) + life};
}
/**
 * Runs `run` with a clock that the test moves, the network of `entries` (each blockhash is valid there) and a wallet
 * that signs every message. `sign` shows a step, with a host that answers each `allowit-renew` with `host(n, detail)`.
 */
async function renewing(entries, run, hooks = {}) {
  const time = {now: fixture.now * 1000};
  return atFixture(entries.flatMap(entry => entry.reads), async page => {
    Date.now = () => time.now;
    const reads = globalThis.fetch;
    globalThis.fetch = async (url, init) => init && JSON.parse(init.body).method === 'isBlockhashValid'
      ? {ok: true, json: async () => ({jsonrpc: '2.0', id: 1, result: {context: {slot: 5_000}, value: true}})} : reads(url, init);
    const sign = (step, host = null, entry = entries[0]) => {
      const made = ownerSign(entry, {step}), renews = [];
      const seen = events(made, 'allowit-signed', 'allowit-error');
      if (host) made.addEventListener('allowit-renew', ({detail}) => {
        renews.push(detail.hash);
        detail.respond(host(renews.length, detail));
      });
      return {made, seen, renews};
    };
    return run({page, time, sign, fresh: (life, entry = entries[0]) => again(entry, life, time.now)});
  }, {signs: signedBy, ...hooks});
}
const signedStep = step => ['allowit-signed', {signedPayload: signedBy(step.payload), hash: step.hash}];
const codes = seen => seen.map(([type, detail]) => [type, detail.code]);

test('owner-sign asks the host for a fresh step when the shown one is short or expired, and signs only the fresh one', async () => {
  for (const life of [21, 1, 0, -300]) {
    await renewing([honest('standard fund')], async ({page, sign, fresh}) => {
      const old = fresh(life), next = fresh(30);
      const {made, seen, renews} = sign(old, async () => next);
      const button = made.all('button').find(b => b.textContent === 'Sign in wallet');
      await click(made, 'Sign in wallet');
      assert.deepEqual(renews, [old.hash], `${life} s`);
      assert.deepEqual(page.asked, [next.payload], `${life} s`);
      assert.deepEqual(seen, [signedStep(next)], `${life} s`);
      // The same review goes on: the owner's button stays, and the time left is the time of the fresh step.
      assert.equal(made.all('button').find(b => b.textContent === 'Sign in wallet'), button);
    });
  }
  // A step with enough life left is signed as it is.
  await renewing([honest('standard fund')], async ({page, sign, fresh}) => {
    const step = fresh(22);
    const {made, seen, renews} = sign(step, () => assert.fail('no fresh step is needed'));
    await click(made, 'Sign in wallet');
    assert.deepEqual([renews, page.asked, seen], [[], [step.payload], [signedStep(step)]]);
  });
});

test('owner-sign renews a step that runs short while the wallet connects', async () => {
  for (const passes of [20_000, 45_000]) {
    let connects = 0, clock = null;
    await renewing([honest('standard fund')], async ({page, time, sign, fresh}) => {
      clock = time;
      const old = fresh(30);
      const {made, seen, renews} = sign(old, () => fresh(30));
      await click(made, 'Sign in wallet');
      assert.deepEqual([renews, page.asked.length], [[old.hash], 1], `${passes} ms`);
      assert.notEqual(page.asked[0], old.payload);
      assert.equal(seen[0][0], 'allowit-signed', JSON.stringify(seen));
      assert.equal(seen[0][1].signedPayload, signedBy(page.asked[0]));
      assert.notEqual(seen[0][1].hash, old.hash);
    }, {onConnect: () => {if (connects++ === 0) clock.now += passes;}});
  }
});

test('owner-sign waits for one connect window while the step expires, and asks for access once', async () => {
  const connected = Promise.withResolvers();
  let connects = 0;
  await renewing([honest('standard fund')], async ({page, time, sign, fresh}) => {
    // The clock runs: the first step ends 200 ms after the click, while the wallet waits for the owner's access.
    const began = clock(), from = time.now;
    const old = fresh(23), renewed = Promise.withResolvers();
    time.now = from;
    const next = fresh(60);
    Date.now = () => from + 22_800 * Number(connects > 0) + (clock() - began);
    const {made, seen, renews} = sign(old, () => {renewed.resolve(); return next;});
    // The connect window opens before the timer of the first step is armed anew, so the page's own timer must end it.
    const timer = globalThis.setTimeout;
    globalThis.setTimeout = (run, ms, ...rest) => timer(run, Math.min(ms, 250), ...rest);
    try {
      const done = click(made, 'Sign in wallet');
      await renewed.promise;
      assert.equal(connects, 1);
      for (let i = 0; i < 20; i++) await new Promise(turn => setImmediate(turn));
      assert.equal(connects, 1, 'a second window beside the open one');
      connected.resolve();
      await done;
    } finally {globalThis.setTimeout = timer;}
    assert.deepEqual([renews, page.asked, seen], [[old.hash], [next.payload], [signedStep(next)]]);
  }, {onConnect: () => {connects++; return connected.promise;}});
});

test('owner-sign never replaces a step that a wallet was asked to sign', async () => {
  // The step expires with the prompt open: the owner reads today's text, and no click asks for another step.
  let time = null;
  await renewing([honest('standard fund')], async ({page, time: clock, sign, fresh}) => {
    time = clock;
    const step = fresh(30);
    const {made, seen, renews} = sign(step, () => fresh(30));
    await click(made, 'Sign in wallet');
    assert.deepEqual(codes(seen), [['allowit-error', 'expired']]);
    await click(made, 'Sign in wallet');
    assert.deepEqual(codes(seen), [['allowit-error', 'expired'], ['allowit-error', 'expired']]);
    // The same step in a new review is the same step: its signature can still come.
    const later = sign(step, () => fresh(30));
    await click(later.made, 'Sign in wallet');
    assert.deepEqual(codes(later.seen), [['allowit-error', 'expired']]);
    assert.deepEqual([renews, later.renews, page.asked], [[], [], [step.payload]]);
  }, {onSign: () => {time.now += 31_000;}});
  // The owner declines in the wallet: the refusal is reported, and a later click past the expiry renews nothing.
  await renewing([honest('standard fund')], async ({page, time: clock, sign, fresh}) => {
    const step = fresh(30);
    const {made, seen, renews} = sign(step, () => fresh(30));
    await click(made, 'Sign in wallet');
    assert.deepEqual(seen.map(([type, detail]) => [type, detail.message]), [['allowit-error', 'The owner declined.']]);
    clock.now += 31_000;
    await click(made, 'Sign in wallet');
    assert.deepEqual([codes(seen).at(-1), renews, page.asked], [['allowit-error', 'expired'], [], [step.payload]]);
  }, {onSign: () => {throw new Error('The owner declined.');}});
});

test('owner-sign tells the owner at the expiry to close the open prompt, with a host that answers', async () => {
  const closed = Promise.withResolvers();
  await renewing([honest('standard fund')], async ({page, time, sign, fresh}) => {
    const step = fresh(30), from = time.now;
    let began = null;
    const {made, seen, renews} = sign(step, () => fresh(30));
    Date.now = () => page.asked.length === 0 ? from : from + 29_900 + (clock() - (began ??= clock()));
    const timer = globalThis.setTimeout;
    globalThis.setTimeout = (run, ms, ...rest) => timer(run, Math.min(ms, 50), ...rest);
    try {
      await click(made, 'Sign in wallet');
    } finally {globalThis.setTimeout = timer;}
    assert.deepEqual([renews, page.asked, codes(seen)], [[], [step.payload], [['allowit-error', 'expired']]]);
    assert.match(made.textContent, /Close the open request in your wallet, then prepare the step again\./);
    // The owner answers the old prompt now: that is reported nowhere.
    closed.resolve();
    for (let i = 0; i < 20; i++) await new Promise(turn => setImmediate(turn));
    assert.equal(seen.length, 1);
  }, {onSign: () => closed.promise});
});

test('owner-sign refuses a fresh step that is another step than the owner asked for', async () => {
  for (const entry of fixture.cases.filter(c => c.refusal && (c.name.startsWith('standard fund:') || c.name.startsWith('native fund USDC:')))) {
    const base = honest(entry.name.split(':')[0]);
    await renewing([base, entry], async ({page, sign, fresh}) => {
      const {made, seen, renews} = sign(fresh(5), () => fresh(30, entry));
      const before = made.all('dl')[0].textContent;
      for (let clicks = 1; clicks <= 2; clicks++) {
        await click(made, 'Sign in wallet');
        // A step of another action is never taken: the next click asks again.
        const asked = entry.step.action === base.step.action ? 1 : clicks;
        assert.deepEqual([renews.length, page.asked, codes(seen).at(-1), seen.length], [asked, [], ['allowit-error', 'owner_step_differs'], clicks], entry.name);
      }
      assert.match(seen[0][1].message, /This step was not signed\.$/);
      assert.equal(made.all('dl')[0].textContent.split('Expires')[0], before.split('Expires')[0], 'a refused step is not shown');
    });
  }
  // No step at all, a step of another name, and a host that fails.
  for (const [answer, code] of [[() => null, 'owner_step_differs'], [step => ({...step, action: 'close'}), 'owner_step_differs'],
    [() => Promise.reject(Object.assign(new Error('The service is down.'), {code: 'expired'})), 'expired']]) {
    await renewing([honest('standard fund')], async ({page, sign, fresh}) => {
      const {made, seen, renews} = sign(fresh(5), () => answer(fresh(30)));
      await click(made, 'Sign in wallet');
      assert.deepEqual([renews.length, page.asked, codes(seen)], [1, [], [['allowit-error', code]]]);
    });
  }
});

test('owner-sign shows a fresh step whose facts changed, and signs it only after a new click', async () => {
  // A return without an amount in the request: how much moves is a fact of the step.
  const entry = honest('standard return');
  const message = readMessage(unbase64(entry.step.payload)), {instructions, priced} = ownerStepInstructions(message);
  const {vaultStepMessage} = await import('../dist/vault.js');
  const {step: old, ...ids} = readStep(network, stepMessage(entry.step), ownerIntentOf(entry.intent)).vault;
  assert.ok(instructions.length > 0 && priced && typeof old.amount === 'bigint', JSON.stringify(Object.keys(old)));
  const less = messageBytes(vaultStepMessage(ids, {...old, amount: old.amount - 1_000_000n}, `allowit:owner:${'ef'.repeat(32)}`, v.blockhash));
  await renewing([entry], async ({page, time, sign, fresh}) => {
    const next = {...entry.step, payload: base64(less), hash: messageHash(less), expiresAt: Math.floor(time.now / 1000) + 30};
    const {made, seen, renews} = sign(fresh(5), () => next);
    assert.match(made.textContent, /7 USDC/);
    await click(made, 'Sign in wallet');
    assert.deepEqual([renews.length, page.asked, seen], [1, [], []]);
    assert.match(made.textContent, /6 USDC.*\(30 s left\)/);
    assert.doesNotMatch(made.textContent, /7 USDC/);
    assert.equal(made.all('p').at(-1).textContent, '');
    await click(made, 'Sign in wallet');
    assert.deepEqual([renews.length, page.asked, seen], [1, [next.payload], [signedStep(next)]]);
  });
});

test('owner-sign opens no wallet and reports nothing when the owner or the host ends the review during a renewal', async () => {
  const pause = honest('standard pause');
  for (const how of ['cancel', 'data', 'removed']) for (const fails of [false, true]) {
    await renewing([honest('standard fund'), pause], async ({page, sign, fresh}) => {
      const answer = Promise.withResolvers(), heard = Promise.withResolvers();
      const {made, seen} = sign(fresh(5), () => {heard.resolve(); return answer.promise;});
      const button = made.all('button').find(b => b.textContent === 'Sign in wallet');
      button.dispatchEvent(new Event('click'));
      await heard.promise;
      if (how === 'cancel') await click(made, 'Cancel');
      else if (how === 'data') made.data = {network, step: pause.step, summary: [], owner: fixture.owner, intent: pause.intent};
      else made.isConnected = false;
      if (fails) answer.reject(new Error('too late'));
      else answer.resolve(fresh(30));
      await settled(button, 'Sign in wallet');
      assert.deepEqual([page.asked, seen], [[], []], `${how} ${fails}`);
      if (how !== 'cancel' || fails) return;
      // The element still works after a cancel that its host ignored.
      await click(made, 'Sign in wallet');
      assert.deepEqual([page.asked.length, codes(seen)], [1, [['allowit-signed', undefined]]]);
    });
  }
});

test('owner-sign without a host that answers uses a short step for what is left of it, and says when it expired', async () => {
  await renewing([honest('standard fund')], async ({page, sign, fresh}) => {
    const short = fresh(3), {made, seen} = sign(short);
    await click(made, 'Sign in wallet');
    assert.deepEqual([page.asked, seen], [[short.payload], [signedStep(short)]]);
    const old = sign(fresh(0));
    await click(old.made, 'Sign in wallet');
    assert.deepEqual([page.asked.length, codes(old.seen)], [1, [['allowit-error', 'expired']]]);
    assert.match(old.made.textContent, /This owner step expired\. Prepare it again\./);
  });
});

test('owner-sign asks for at most two fresh steps in one click', async () => {
  await renewing([honest('standard fund')], async ({page, sign, fresh}) => {
    // A clock that runs ahead makes each step look short: the last one is used for what is left of it.
    const steps = [fresh(5), fresh(6), fresh(7)];
    const {made, seen, renews} = sign(steps[0], n => steps[n]);
    await click(made, 'Sign in wallet');
    assert.deepEqual([renews, page.asked, seen], [[steps[0].hash, steps[1].hash], [steps[2].payload], [signedStep(steps[2])]]);
  });
  await renewing([honest('standard fund')], async ({page, sign, fresh}) => {
    const {made, seen, renews} = sign(fresh(0), () => fresh(0));
    await click(made, 'Sign in wallet');
    assert.deepEqual([renews.length, page.asked, codes(seen)], [2, [], [['allowit-error', 'expired']]]);
  });
});

test('a renewed Native refill holds one reservation of the wallet and leaves one record, of the step that was signed', async () => {
  const fund = honest('native fund USDC');
  const storage = new Map(), locks = [];
  const saved = ['localStorage', 'navigator'].map(name => [name, Object.getOwnPropertyDescriptor(globalThis, name)]);
  Object.defineProperty(globalThis, 'localStorage', {configurable: true, value: {
    getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value), removeItem: key => storage.delete(key),
  }});
  Object.defineProperty(globalThis, 'navigator', {configurable: true, value: {locks: {request: async (key, _options, run) => {
    locks.push(['taken', key]);
    try {return await run({name: key});} finally {locks.push(['released', key]);}
  }}}});
  try {
    let connects = 0, clock = null;
    await renewing([fund], async ({page, time, sign, fresh}) => {
      clock = time;
      // Short at the click, and short again after the wallet connected.
      const steps = [fresh(5), fresh(30)];
      const {made, seen, renews} = sign(steps[0], n => steps[n] ??= fresh(30));
      await click(made, 'Sign in wallet');
      const signed = steps[2];
      assert.deepEqual([renews, page.asked, seen], [[steps[0].hash, steps[1].hash], [signed.payload], [signedStep(signed)]]);
      const key = `allowit-solana:approving:${network}:${v.tokenAccount}`;
      assert.deepEqual(locks, [['taken', key], ['released', key]]);
      const {pending} = JSON.parse(storage.get(key));
      assert.deepEqual(pending.map(item => [item.hash, item.blockhash]), [[signed.hash, stepMessage(signed).parsed.blockhash]]);
    }, {onConnect: () => {if (connects++ === 0) clock.now += 20_000;}});
  } finally {
    for (const [name, before] of saved) {
      if (before) Object.defineProperty(globalThis, name, before);
      else delete globalThis[name];
    }
  }
});

test('an expired Native approval keeps its reservation while its prompt is open', async () => {
  const fund = honest('native fund USDC'), pause = honest('native pause USDC');
  const closed = Promise.withResolvers();
  await renewing([fund, pause], async ({page, time, sign, fresh}) => {
    const step = fresh(30), stop = fresh(300, pause), from = time.now;
    let began = null;
    const {made, seen} = sign(step, () => assert.fail('the wallet was asked'));
    Date.now = () => page.asked.length === 0 ? from : from + 29_900 + (clock() - (began ??= clock()));
    const timer = globalThis.setTimeout;
    globalThis.setTimeout = (run, ms, ...rest) => timer(run, Math.min(ms, 50), ...rest);
    try {
      await click(made, 'Sign in wallet');
    } finally {globalThis.setTimeout = timer;}
    assert.deepEqual(codes(seen), [['allowit-error', 'expired']]);
    const other = sign(stop, null, pause);
    await click(other.made, 'Sign in wallet');
    assert.deepEqual(codes(other.seen), [['allowit-error', 'wallet_mismatch']]);
    assert.match(other.seen[0][1].message, /Another step for this wallet is being signed/);
    closed.resolve();
    for (let i = 0; i < 20; i++) await new Promise(turn => setImmediate(turn));
    await click(other.made, 'Sign in wallet');
    assert.deepEqual([page.asked, codes(other.seen).at(-1)], [[step.payload, stop.payload], ['allowit-signed', undefined]]);
  }, {onSign: () => closed.promise});
});
