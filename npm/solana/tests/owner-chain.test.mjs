// The hooks of the SDK's owner workflows, with an owner key that signs and a fake RPC node.
import assert from 'node:assert/strict';
import test from 'node:test';
import {ed25519} from '@noble/curves/ed25519';
import {approvalFinalizedAt, approving, earlierApproval} from '../dist/approvals.js';
import {base58, base64, unbase64} from '../dist/bytes.js';
import {readWire, wire} from '../dist/message.js';
import {checkAsset, messageHash, prepareSetup, sendSetup, signedSetupOf} from '../dist/native-wallet.js';
import {expiredRecord, ownerChain, transaction} from '../dist/owner-chain.js';
import {signatureOf} from '../dist/signatures.js';
import {USDC, forgedRefill, freshBank, installation, node, roles, v, withOwnerTokens} from './helpers.mjs';

const secret = Uint8Array.from({length: 32}, (_, i) => i + 1);
const owner = base58(ed25519.getPublicKey(secret));
const NOW = 1_800_000_000_000;

/** A setup of `owner`, prepared against an empty ledger and signed as a wallet signs it. */
async function signedSetup({elsewhere = false, ...input} = {}) {
  const fetch = node(withOwnerTokens({
    getMinimumBalanceForRentExemption: ([length]) => length === 165 ? 1_488_440 : 2_810_840,
    getAccountInfo: {context: {slot: 10}, value: null},
    getLatestBlockhash: {context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: 400}},
    ...freshBank,
  }, owner));
  const setup = await prepareSetup({network: v.network, owner, agent: v.agent, server: v.server, amount: '5', asset: USDC, fetch, now: () => NOW, ...input});
  const message = unbase64(setup.step.payload);
  const sign = key => base64(wire([ed25519.sign(message, key)], message));
  return {setup, message, sign, signed: elsewhere ? sign(secret) : setup.complete(sign(secret))};
}

test('complete takes only the reviewed message with the owner signature', async () => {
  const {setup, message, sign, signed} = await signedSetup();
  assert.equal(readWire(unbase64(signed)).signatures.length, 1);
  assert.throws(() => setup.complete(sign(Uint8Array.from({length: 32}, () => 9))), /another account than the owner/);
  const other = await signedSetup({amount: '6'});
  assert.throws(() => setup.complete(other.signed), /another transaction/);
  assert.throws(() => setup.complete(base64(wire([new Uint8Array(64)], message))), /another account than the owner/);
  assert.throws(() => setup.complete('not base64'), /another transaction/);
  assert.throws(() => setup.complete(base64(message)), /another transaction/);
});

test('signed setup bytes state their hash, roles, token, allowance and time bound', async () => {
  const {setup, signed} = await signedSetup({amount: '12.5'});
  const read = ownerChain.keypairSetup.read(signed, v.network);
  assert.deepEqual(read, {hash: setup.step.hash, owner, wallet: setup.wallet, agent: v.agent, server: v.server, validUntil: NOW / 1000 + 34,
    asset: USDC, amount: '12.5'});
  assert.equal(ownerChain.keypairSetup.read(signed, 'solana:other'), null);
  // One changed byte of the message breaks the owner signature; one changed byte of the signature too.
  const bytes = unbase64(signed);
  for (const at of [1, 70, bytes.length - 1]) {
    const changed = bytes.slice();
    changed[at] ^= 1;
    assert.equal(ownerChain.keypairSetup.read(base64(changed), v.network), null, `byte ${at}`);
  }
  // The rail now knows the signature of the step's hash.
  assert.equal(signatureOf(setup.step.hash), base58(bytes.subarray(1, 65)));
  assert.equal(signatureOf('ab'.repeat(32)), null);
});

test('the token of signed setup bytes and of a refill step is checked against the reviewed policy', async () => {
  const {signed} = await signedSetup();
  const mismatch = (run, pattern) => assert.throws(run, error => error.code === 'asset_mismatch' && pattern.test(error.message));
  ownerChain.keypairSetup.checkAsset(signed, v.network, USDC);
  mismatch(() => checkAsset(signed, v.network, null), /not a token/);
  mismatch(() => checkAsset(signed, v.network, {symbol: 'SOL', issuer: null}), /not a token/);
  mismatch(() => checkAsset(signed, v.network, {symbol: 'USDC', issuer: v.agent}), /not a token/);
  // The refill step that the server prepares is the crate's owner step: a transfer into the wallet, the raised approval
  // and a memo.
  ownerChain.keypairSetup.checkAsset(v.refill.message, v.network, USDC, installation);
  mismatch(() => checkAsset(v.setups[0].message, v.network, USDC, installation), /neither/);
  mismatch(() => checkAsset('AAAA', v.network, USDC, installation), /neither/);
  mismatch(() => checkAsset(signed, 'solana:other', USDC), /not a token/);
});

test('a refill step is checked against the wallet that its memo names, and every other approval is refused', async () => {
  const mismatch = (payload, pattern) => assert.throws(() => checkAsset(payload, v.network, USDC, installation), error => error.code === 'asset_mismatch' && pattern.test(error.message));
  // The forger makes the crate's refill byte for byte, so the cases below differ from it only where they say.
  assert.equal(await forgedRefill(), v.refill.message);
  checkAsset(await forgedRefill(), v.network, USDC, installation);
  // The crate's refill of a paused wallet is a refill too.
  checkAsset(v.pausedRefill.message, v.network, USDC, installation);
  // An approval of another delegate, here a key of the attacker, on the wallet itself.
  mismatch(await forgedRefill({delegate: v.recipient}), /neither/);
  // The same refill into another token account of the owner.
  mismatch(await forgedRefill({account: v.recipient}), /neither/);
  // A memo that names no roles, or another server, whose delegate the approval does not name.
  mismatch(await forgedRefill({memo: 'allowit:owner:fund'}), /neither/);
  mismatch(await forgedRefill({memo: `allowit:steps:${v.agent}:${v.recipient}:allowit:owner:fund`}), /neither/);
  // A stop, a recovery, a close, a pause or a resume is no refill, and neither is an approval alone, which moves no
  // tokens.
  for (const step of v.ownerSteps) mismatch(step.message, /neither/);
  const {ownerStepsMessage} = await import('../dist/native-wallet.js');
  const {base64} = await import('../dist/bytes.js');
  const {messageBytes} = await import('../dist/message.js');
  mismatch(base64(messageBytes(ownerStepsMessage(roles, [{kind: 'approve', allowance: 9_500_000n, decimals: 6}], 'allowit:owner:fund', v.blockhash))), /neither/);
});

test('a refill step holds only for the wallet, the agent and the server of the installation of the request', async () => {
  const {ownerStepsMessage} = await import('../dist/native-wallet.js');
  const {base64} = await import('../dist/bytes.js');
  const {messageBytes} = await import('../dist/message.js');
  const built = changed => base64(messageBytes(ownerStepsMessage({...roles, ...changed}, [{kind: 'fund', amount: 7_000_000n, allowance: 2_500_000n, decimals: 6, paused: false}], 'allowit:owner:fund', v.blockhash)));
  const refused = (payload, stated, pattern) => assert.throws(() => checkAsset(payload, v.network, USDC, stated), error => error.code === 'asset_mismatch' && pattern.test(error.message));
  assert.equal(built({}), v.refill.message);
  // H1: the memo names the real agent and a server X, and the approval names the delegate of {agent, X}. The token
  // account's seed leaves the server out, so the account is the real wallet: the step would replace its delegate.
  refused(built({server: v.recipient}), installation, /installation/);
  // H2: the memo names an agent X and the real server: the approval is on the owner's wallet of agent X.
  refused(built({agent: v.recipient}), installation, /installation/);
  // The installation of another wallet, or none: a refill is checked against the wallet of the request only.
  refused(v.refill.message, {...installation, server: v.recipient}, /installation/);
  refused(v.refill.message, {...installation, wallet: v.delegate}, /installation/);
  refused(v.refill.message, undefined, /installation/);
  refused(v.refill.message, {wallet: v.tokenAccount, agent: v.agent}, /installation/);
});

/**
 * The finalized block of a slot: its height is lower than its slot, as on every cluster where a leader skipped a slot.
 * A ledger is a block height, so a ledger read as the slot differs from the server's receipt.
 */
const SKIPPED = 10;
const block = ([slot, options]) => (options?.commitment === 'finalized' && options.transactionDetails === 'none'
  ? {blockHeight: slot - SKIPPED, blockTime: null, blockhash: v.blockhash, parentSlot: slot - 1} : new Error('a full block'));
/** A node that holds `held` for the setup's signature; `sent` collects what was sent. */
const chain = (held, sent = [], extra = {}) => node({
  sendTransaction: ([bytes]) => (sent.push(bytes), 'ignored'),
  getSignatureStatuses: () => ({context: {slot: 50}, value: [typeof held === 'function' ? held() : held]}),
  getBlock: block,
  ...extra,
});
const finalized = (slot, err = null) => ({slot, confirmations: null, err, confirmationStatus: 'finalized'});

test('a setup is sent once and is done only when the finalized bank holds it without an error', async () => {
  const {setup, signed} = await signedSetup();
  const wait = async () => {};
  const sent = [];
  assert.equal(await sendSetup(v.network, signed, setup.step.hash, chain(finalized(77), sent), wait), 77 - SKIPPED);
  assert.deepEqual(sent, [signed]);
  // A refused send proves nothing: the status decides.
  assert.equal(await sendSetup(v.network, signed, setup.step.hash, chain(finalized(78), [], {sendTransaction: new Error('already processed')}), wait), 78 - SKIPPED);
  // A node that gives no height of the block is no certain answer yet: the wait goes on.
  let heights = 0;
  assert.equal(await sendSetup(v.network, signed, setup.step.hash, chain(finalized(78), [], {getBlock: params => (++heights < 3 ? new Error('slot skipped') : block(params))}), wait), 78 - SKIPPED);
  assert.equal(heights, 3);
  assert.equal(await sendSetup(v.network, signed, setup.step.hash, chain(finalized(79, {InstructionError: [0, 'Custom']})), wait), null);
  // Confirmed and not finalized is not done; a node without an answer is not done.
  let polls = 0;
  assert.equal(await sendSetup(v.network, signed, setup.step.hash, chain(() => (polls++, {slot: 80, err: null, confirmationStatus: 'confirmed'})), wait), null);
  assert.equal(polls, 30);
  assert.equal(await sendSetup(v.network, signed, setup.step.hash, chain(null), wait), null);
  // Bytes of another hash are not sent.
  const other = [];
  assert.equal(await sendSetup(v.network, signed, 'ab'.repeat(32), chain(finalized(81), other), wait), null);
  assert.deepEqual(other, []);
});

test('the record of a step is the block height of its finalized block, missing, or no answer', async () => {
  const {setup} = await signedSetup();
  const hash = setup.step.hash;
  assert.deepEqual(await transaction(v.network, hash, chain(finalized(90))), {hash, ledger: 90 - SKIPPED, successful: true});
  assert.deepEqual(await transaction(v.network, hash, chain(finalized(91, 'AccountInUse'))), {hash, ledger: 91 - SKIPPED, successful: false});
  // Without the height of the block, the record is no clear answer: a slot is never given as the ledger.
  assert.equal(await transaction(v.network, hash, chain(finalized(90), [], {getBlock: new Error('slot skipped')})), null);
  assert.equal(await transaction(v.network, hash, chain(finalized(90), [], {getBlock: {blockHeight: null}})), null);
  assert.equal(await transaction(v.network, hash, chain(null)), 'missing');
  assert.equal(await transaction(v.network, hash, chain({slot: 92, err: null, confirmationStatus: 'confirmed'})), null);
  assert.equal(await transaction(v.network, hash, node({})), null);
  // A hash whose signed bytes this browser never saw has no answer: it is never called missing.
  assert.equal(await transaction(v.network, 'cd'.repeat(32), chain(null)), null);
  assert.equal(await transaction('solana:other', hash, chain(finalized(93))), null);
});

test('past its time bound a step never applied only when its blockhash lapsed and a current node holds no transaction', async () => {
  const {setup, signed} = await signedSetup();
  const hash = setup.step.hash;
  const at = (held, valid, slots = [50, 50], getBlock = block) => node({
    isBlockhashValid: {context: {slot: slots[0]}, value: valid},
    getSignatureStatuses: {context: {slot: slots[1]}, value: [held]},
    getBlock,
    getAccountInfo: {context: {slot: 50}, value: null},
  });
  assert.deepEqual(await expiredRecord(v.network, hash, signed, at(finalized(60), false)), {ledger: 60 - SKIPPED});
  assert.deepEqual(await expiredRecord(v.network, hash, signed, at(finalized(60), true)), {ledger: 60 - SKIPPED});
  // A ran transaction whose block height the node does not give proves nothing yet.
  await assert.rejects(expiredRecord(v.network, hash, signed, at(finalized(60), false, [50, 50], new Error('slot skipped'))), /refused getBlock/);
  // Finalized with an error: it ran, created nothing and can never run again.
  assert.equal(await expiredRecord(v.network, hash, signed, at(finalized(61, 'err'), false)), null);
  assert.equal(await expiredRecord(v.network, hash, signed, at(null, false)), null);
  // Not proven: a valid blockhash, a transaction that is not finalized, a node behind the bank, a silent node.
  await assert.rejects(expiredRecord(v.network, hash, signed, at(null, true)), /can still run/);
  // The finalized bank is behind the block of the blockhash and does not know it. The confirmed bank does.
  const behind = node({
    isBlockhashValid: ([, {commitment}]) => ({context: {slot: 50}, value: commitment === 'confirmed'}),
    getSignatureStatuses: {context: {slot: 50}, value: [null]}, getAccountInfo: {context: {slot: 50}, value: null},
  });
  await assert.rejects(expiredRecord(v.network, hash, signed, behind), /can still run/);
  await assert.rejects(expiredRecord(v.network, hash, signed, at({slot: 62, err: null, confirmationStatus: 'confirmed'}, false)), /not finalized/);
  await assert.rejects(expiredRecord(v.network, hash, signed, at(null, false, [50, 49])), /behind/);
  await assert.rejects(expiredRecord(v.network, hash, signed, node({})), /refused/);
  // Bytes of another hash, or without a signature, are no step of this hash.
  await assert.rejects(expiredRecord(v.network, 'ab'.repeat(32), signed, at(null, false)), /not the step/);
  const unsignedWire = base64(wire([new Uint8Array(64)], unbase64(setup.step.payload)));
  await assert.rejects(expiredRecord(v.network, hash, unsignedWire, at(null, false)), /not the step/);
  assert.equal(messageHash(unbase64(setup.step.payload)), hash);
  assert.ok(signedSetupOf(signed, v.network));
});

// A wallet at the setup's address, and the transactions that the node lists for it.
const WALLET = {context: {slot: 50}, value: {lamports: 2_039_280, owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', data: ['', 'base64'], executable: false}};
const listing = (signature, slot = 20, err = null, blockTime = null) => ({signature, slot, err, blockTime});
const some = byte => base58(new Uint8Array(64).fill(byte));

test('a bank older than the blockhash does not prove that a signed setup lapsed', async () => {
  const {setup, signed} = await signedSetup();
  // The setup was prepared at slot 10. A node at slot 9 or 10 can lack its blockhash, or hold it still.
  for (const slot of [9, 10])
    await assert.rejects(expiredRecord(v.network, setup.step.hash, signed, node({
      isBlockhashValid: {context: {slot}, value: false}, getSignatureStatuses: {context: {slot}, value: [null]},
    })), /can be older than the blockhash/, String(slot));
  // A setup that this browser holds no slot of: the bank's own time must be past the time bound of the setup.
  const other = await signedSetup({amount: '7', elsewhere: true});
  const at = (blockTime, start = 1) => node({
    isBlockhashValid: {context: {slot: 50}, value: false}, getSignatureStatuses: {context: {slot: 50}, value: [null]},
    getBlock: {blockHeight: 47, blockTime}, getAccountInfo: WALLET,
    getSignaturesForAddress: ([, {before}]) => before ? [] : [listing(some(7), 20, null, start)],
  });
  const {validUntil} = signedSetupOf(other.signed, v.network);
  for (const time of [validUntil - 1, validUntil + 86_399, null])
    await assert.rejects(expiredRecord(v.network, other.setup.step.hash, other.signed, at(time)), /can be older than the blockhash|gave no time/, String(time));
  const late = validUntil + 86_400, early = validUntil - 86_700;
  assert.equal(await expiredRecord(v.network, other.setup.step.hash, other.signed, at(late, early)), null);
  await assert.rejects(expiredRecord(v.network, other.setup.step.hash, other.signed, at(late, early + 1)), /does not reach back/);
});

test('a lapsed setup keeps its signing slot after another step of its wallet let it go', async () => {
  const {setup, signed} = await signedSetup({amount: '9'}), hash = setup.step.hash;
  const {wallet} = signedSetupOf(signed, v.network);
  const gone = {isBlockhashValid: {context: {slot: 50}, value: false}, getSignatureStatuses: {context: {slot: 50}, value: [null]}};
  assert.equal(await earlierApproval(v.network, wallet, 'ab'.repeat(32), node(gone)), null);
  // The young wallet's whole history is newer than the clock's margin: only the slot settles the setup.
  assert.equal(await expiredRecord(v.network, hash, signed, node({...gone, getAccountInfo: WALLET,
    getBlock: {blockHeight: 47, blockTime: 1}, getSignaturesForAddress: [listing(some(7), 10)]})), null);
});

test('a slot seen after the signature never proves that a setup lapsed', async t => {
  const storage = new Map(), before = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  Object.defineProperty(globalThis, 'localStorage', {configurable: true, value: {
    getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value), removeItem: key => storage.delete(key)}});
  t.after(() => before ? Object.defineProperty(globalThis, 'localStorage', before) : delete globalThis.localStorage);
  const {setup, signed} = await signedSetup({amount: '8', elsewhere: true}), hash = setup.step.hash;
  const {wallet, validUntil} = signedSetupOf(signed, v.network);
  const own = base58(readWire(unbase64(signed)).signatures[0]);
  // An earlier page saved the signature without its slot. The setup landed at slot 20; a node that misses it accepts
  // the blockhash at slot 40 and calls it lapsed at 60.
  storage.set(`allowit-solana:approving:${v.network}:${wallet}`, JSON.stringify([{hash, signature: own, blockhash: v.blockhash}]));
  const read = (slot, valid) => earlierApproval(v.network, wallet, 'ab'.repeat(32), node({
    isBlockhashValid: {context: {slot}, value: valid}, getSignatureStatuses: {context: {slot}, value: [null]}}));
  assert.match(await read(40, true), /can still reach the network/);
  assert.equal(await read(60, false), null);
  const pages = blockTime => node({
    isBlockhashValid: {context: {slot: 60}, value: false}, getSignatureStatuses: {context: {slot: 60}, value: [null]},
    getAccountInfo: {...WALLET, context: {slot: 60}}, getBlock: {blockHeight: 47, blockTime},
    getSignaturesForAddress: ([, {before: from}]) => from === undefined ? [listing(some(7), 30, null, validUntil)]
      : from === some(7) ? [listing(own, 20, null, validUntil - 100)] : []});
  await assert.rejects(expiredRecord(v.network, hash, signed, pages(validUntil + 1)), /can be older than the blockhash/);
  assert.deepEqual(await expiredRecord(v.network, hash, signed, pages(validUntil + 86_400)), {ledger: 47});
});

test('a page that cannot save keeps what another tab saved', async t => {
  const storage = new Map(), before = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  let full = true;
  Object.defineProperty(globalThis, 'localStorage', {configurable: true, value: {getItem: key => storage.get(key) ?? null,
    setItem: (key, value) => { if (full) throw new Error('full'); storage.set(key, value); }, removeItem: key => storage.delete(key)}});
  t.after(() => before ? Object.defineProperty(globalThis, 'localStorage', before) : delete globalThis.localStorage);
  const wallet = v.tokenAccount, key = `allowit-solana:approving:${v.network}:${wallet}`;
  approving(v.network, wallet, '11'.repeat(32), v.blockhash, new Uint8Array(64).fill(3), 5);
  full = false;
  storage.set(key, JSON.stringify({pending: [], finalizedAt: 30}));
  assert.equal(approvalFinalizedAt(v.network, wallet), 30);
  approving(v.network, wallet, '22'.repeat(32), v.blockhash, new Uint8Array(64).fill(4), 6);
  const saved = JSON.parse(storage.get(key));
  assert.equal(saved.finalizedAt, 30);
  assert.deepEqual(saved.pending.map(item => item.hash), ['11'.repeat(32), '22'.repeat(32)]);
});

test('a page that cannot save does not bring back what another tab ended', async t => {
  const storage = new Map(), before = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  let full = false;
  Object.defineProperty(globalThis, 'localStorage', {configurable: true, value: {getItem: key => storage.get(key) ?? null,
    setItem: (key, value) => { if (full) throw new Error('full'); storage.set(key, value); }, removeItem: key => storage.delete(key)}});
  t.after(() => before ? Object.defineProperty(globalThis, 'localStorage', before) : delete globalThis.localStorage);
  const wallet = v.agent, key = `allowit-solana:approving:${v.network}:${wallet}`;
  approving(v.network, wallet, '44'.repeat(32), v.blockhash, new Uint8Array(64).fill(7), 5);
  full = true;
  approving(v.network, wallet, '55'.repeat(32), v.blockhash, new Uint8Array(64).fill(8), 6);
  // Another tab ends the first approval.
  storage.set(key, JSON.stringify({pending: [], finalizedAt: 30}));
  full = false;
  approving(v.network, wallet, '66'.repeat(32), v.blockhash, new Uint8Array(64).fill(9), 31);
  const saved = JSON.parse(storage.get(key));
  assert.deepEqual(saved.pending.map(item => item.hash), ['55'.repeat(32), '66'.repeat(32)]);
  assert.equal(saved.finalizedAt, 30);
});

test('a page that cannot save the end of an approval does not take it up again', async t => {
  const storage = new Map(), before = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  let full = false;
  Object.defineProperty(globalThis, 'localStorage', {configurable: true, value: {getItem: key => storage.get(key) ?? null,
    setItem: (key, value) => { if (full) throw new Error('full'); storage.set(key, value); }, removeItem: key => storage.delete(key)}});
  t.after(() => before ? Object.defineProperty(globalThis, 'localStorage', before) : delete globalThis.localStorage);
  const wallet = v.recipient, hash = '33'.repeat(32);
  approving(v.network, wallet, hash, v.blockhash, new Uint8Array(64).fill(5), 5);
  full = true;
  const read = (slot, valid) => earlierApproval(v.network, wallet, 'ab'.repeat(32), node({
    isBlockhashValid: {context: {slot}, value: valid}, getSignatureStatuses: {context: {slot}, value: [null]}}));
  assert.equal(await read(60, false), null);
  // A node behind that bank would call it open again.
  assert.equal(await read(4, true), null);
  // The same step signed again is open again.
  approving(v.network, wallet, hash, v.blockhash, new Uint8Array(64).fill(6), 70);
  assert.match(await read(71, true), /can still reach the network/);
});

test('while a wallet is at the address of a setup, only a history from before the setup proves that it lapsed', async () => {
  const {setup, signed} = await signedSetup(), hash = setup.step.hash;
  const asked = [];
  const from = (pages, replies) => node({
    isBlockhashValid: {context: {slot: 50}, value: false}, getSignatureStatuses: {context: {slot: 50}, value: [null]},
    getAccountInfo: WALLET, getBlock: block,
    getSignaturesForAddress: ([at, options]) => {asked.push([at, options.before, options.minContextSlot]); return pages[asked.length - 1] ?? [];}, ...replies,
  });
  const lapsed = (pages, replies = {}) => {asked.length = 0; return expiredRecord(v.network, hash, signed, from(pages, replies));};
  // The blockhash of the setup was accepted at slot 10: a transaction of that slot is from before the setup.
  assert.equal(await lapsed([[listing(some(7)), listing(some(8), 10)]]), null);
  // A newer history alone proves nothing: the check reads on, and keeps the setup when the history ends.
  assert.equal(await lapsed([[listing(some(7))], [listing(some(8), 9)]]), null);
  assert.deepEqual(asked, [[setup.wallet, undefined, 50], [setup.wallet, some(7), 50]]);
  for (const pages of [[], [[listing(some(7), 11)]], Array.from({length: 11}, (_, i) => [listing(some(i + 1), i === 10 ? 9 : 20)])])
    await assert.rejects(lapsed(pages), /does not reach back/);
  assert.equal(asked.length, 10);
  // The wallet's own history names a setup that the status of its signature misses, on any page.
  const own = base58(readWire(unbase64(signed)).signatures[0]);
  assert.deepEqual(await lapsed([[listing(some(7))], [listing(own), listing(some(8), 9)]]), {ledger: 20 - SKIPPED});
  assert.equal(await lapsed([[listing(own, 20, 'err')]]), null);
  await assert.rejects(lapsed([], {getSignaturesForAddress: null}), /no history of the account/);
  // Without a wallet no history is needed: also an account with lamports alone is no wallet. An older bank does not count.
  for (const value of [null, {...WALLET.value, owner: '11111111111111111111111111111111'}])
    assert.equal(await lapsed([], {getAccountInfo: {context: {slot: 50}, value}}), null);
  await assert.rejects(lapsed([], {getAccountInfo: {context: {slot: 49}, value: null}}), /before the required slot/);
});

test('the approval hook takes the server\'s name of the installation and holds it to the one that the host states', async () => {
  const {hex, sha256, utf8} = await import('../dist/bytes.js');
  const {canonical, policyApproval} = await import('../dist/native-wallet.js');
  const at = v.consent.message.indexOf('\n');
  const source = 'pub fn execute() {}', params = {payment_limit: {Int: '1000000'}};
  const approval = change => policyApproval(`${v.consent.message.slice(0, at)}\n${JSON.stringify({...JSON.parse(v.consent.message.slice(at + 1)),
    source, sourceHash: hex(sha256(utf8(source))), params, paramsHash: hex(sha256(utf8(canonical(params)))), ...change})}`, v.network);
  const reviewed = {source, params, asset: USDC};
  const holds = (change, stated) => ownerChain.approval.holds(approval(change), v.tokenAccount, reviewed, stated);
  // The server names the installation of a Native policy as its record does; the SDK states the wallet, agent and server.
  const named = 'ab'.repeat(32);
  assert.equal(holds({policyInstance: named}, installation), true);
  assert.equal(holds({}, installation), true);
  // A host that states the name holds the approval to it.
  assert.equal(holds({policyInstance: named}, {...installation, policyInstance: named}), true);
  assert.equal(holds({policyInstance: named}, {...installation, policyInstance: 'cd'.repeat(32)}), false);
  assert.equal(holds({policyInstance: named}, {...installation, policyInstance: 7}), false);
  // A name of another form, and an approval without the installation of the request, never hold.
  assert.equal(holds({policyInstance: 'AB'.repeat(32)}, installation), false);
  assert.equal(holds({policyInstance: named}, undefined), false);
  // Every other field is still the reviewed policy's.
  assert.equal(holds({policyInstance: named, agent: v.recipient}, installation), false);
  assert.equal(ownerChain.approval.holds(approval({policyInstance: named}), v.tokenAccount, {...reviewed, source: `${source} `}, installation), false);
});
