// The browser package against what the rail crate makes (`tests/vectors.json`, written by the crate's own test).
import assert from 'node:assert/strict';
import test from 'node:test';
import {base58, base64, hex, sha256, unbase58, unbase64, utf8} from '../dist/bytes.js';
import {address, canSign, compile, instructionsOf, messageBytes, readMessage, readWire, verify} from '../dist/message.js';
import {APPROVE_POLICY, SET_UP_WALLET, approvalHolds, approvalMessage, approvalSignedBy, approvalStep, canonical, messageHash,
  associatedTokenAccount, ownerStepsMessage, ownerStepsOf, pausedDelegateOf, policyApproval, prepareSetup,
  setupMessage, setupOf, signedSetupOf, stepsAre, walletConfiguration, walletOf, walletOwner} from '../dist/native-wallet.js';

import {freshBank, USDC, installation, found, node, ownerTokens, roles, v} from './helpers.mjs';

test('native_pause_rejects_revoke_that_discards_allowance', () => {
  const message = ownerStepsMessage(roles, [{kind: 'stop'}], 'owner-step', v.blockhash);
  const facts = ownerStepsOf(messageBytes(message), message, v.network);
  assert.equal(stepsAre(facts, 'pause'), false);
});

test('native_return_refuses_ata_with_different_token_owner', () => {
  const to = associatedTokenAccount(roles.owner, roles.mint);
  const transfer = {kind: 'recover', amount: 7n, decimals: 6, to};
  const accepts = steps => {
    const message = ownerStepsMessage(roles, steps, 'owner-step', v.blockhash);
    return stepsAre(ownerStepsOf(messageBytes(message), message, v.network), 'return');
  };
  // An address alone cannot assert token authority. The associated token program must
  // check it in the same transaction, even when the account already exists.
  assert.equal(accepts([transfer]), false);
  assert.equal(accepts([{kind: 'open_owner_token_account'}, transfer]), true);
});

test('a Native refill moves its amount from the owner and raises the allowance that it asserts, as the crate makes it', () => {
  const read = bytes => ownerStepsOf(bytes, readMessage(bytes), v.network);
  const fund = {kind: 'fund', amount: 7_000_000n, allowance: 2_500_000n, decimals: 6, paused: false};
  const paused = {kind: 'fund', amount: 1_000_000n, allowance: 2_500_000n, decimals: 6, paused: true};
  for (const [vector, step] of [[v.refill, fund], [v.pausedRefill, paused]]) {
    const made = ownerStepsMessage(roles, [step], 'allowit:owner:fund', v.blockhash);
    assert.equal(base64(messageBytes(made)), vector.message);
    const facts = read(unbase64(vector.message));
    assert.deepEqual(facts.steps, [step]);
    assert.equal(stepsAre(facts, 'fund'), true);
    assert.equal(stepsAre(facts, 'resume'), false);
    // The tokens come from the owner's associated token account into the wallet; the wallet's own delegate is approved
    // for what was left and the amount, after the assertions of the delegate that the wallet names and its allowance.
    const [, transfer, delegateGuard, allowanceGuard, approve] = instructionsOf(made);
    assert.deepEqual(transfer.accounts.map(meta => meta.address), [associatedTokenAccount(roles.owner, roles.mint), roles.mint, v.tokenAccount, roles.owner]);
    assert.equal(base58(delegateGuard.data.subarray(4, 36)), step.paused ? pausedDelegateOf(roles) : v.delegate);
    assert.equal(Buffer.from(allowanceGuard.data).readBigUInt64LE(3), step.allowance);
    assert.equal(approve.accounts[2].address, v.delegate);
    assert.equal(Buffer.from(approve.data).readBigUInt64LE(1), step.allowance + step.amount);
  }
  // An approval alone moves no tokens: it is no refill. A refill without its assertions, or that moves nothing, is none.
  const approval = ownerStepsMessage(roles, [{kind: 'approve', allowance: 9_500_000n, decimals: 6}], 'allowit:owner:fund', v.blockhash);
  assert.equal(stepsAre(read(messageBytes(approval)), 'fund'), false);
  const [, transfer, delegateGuard, allowanceGuard, approve, memo] = instructionsOf(ownerStepsMessage(roles, [fund], 'allowit:owner:fund', v.blockhash));
  for (const ixs of [[transfer, approve, memo], [transfer, allowanceGuard, delegateGuard, approve, memo], [transfer, delegateGuard, delegateGuard, approve, memo]]) {
    assert.equal(read(messageBytes(compile(ixs, roles.owner, v.blockhash))), null);
  }
  assert.throws(() => ownerStepsMessage(roles, [{...fund, amount: 0n}], 'allowit:owner:fund', v.blockhash), /positive amount/);
});

test('a Native pause keeps the allowance for the same installation and return pays the owner ATA', () => {
  const read = steps => {
    const message = ownerStepsMessage(roles, steps, 'owner-step', v.blockhash);
    return ownerStepsOf(messageBytes(message), message, v.network);
  };
  assert.equal(canSign(pausedDelegateOf(roles)), false);
  assert.notEqual(pausedDelegateOf(roles), pausedDelegateOf({...roles, server: v.recipient}));
  const pause = {kind: 'pause', allowance: 2_500_000n, decimals: 6};
  const resume = {...pause, kind: 'resume'};
  const fromRust = (vector, step) => {
    const made = ownerStepsMessage(roles, [step], 'allowit:owner:steps', v.blockhash);
    assert.equal(base64(messageBytes(made)), vector.message);
    const bytes = unbase64(vector.message);
    return ownerStepsOf(bytes, readMessage(bytes), v.network);
  };
  const parked = fromRust(v.ownerSteps[4], pause);
  assert.deepEqual(parked.steps, [pause]);
  assert.equal(stepsAre(parked, 'pause'), true);
  assert.equal(stepsAre(parked, 'resume'), false);
  const resumed = fromRust(v.ownerSteps[5], resume);
  assert.equal(stepsAre(resumed, 'resume'), true);
  assert.equal(stepsAre(read([{...pause, kind: 'approve'}]), 'resume'), false);
  const nativePause = ownerStepsMessage(roles, [pause], 'owner-step', v.blockhash);
  const [price, delegate, allowance, approve, memo] = instructionsOf(nativePause);
  // The assertions as the rail makes them are read, with the price of zero and, as an earlier release, without it.
  for (const first of [[price], []]) {
    const same = compile([...first, delegate, allowance, approve, memo], roles.owner, v.blockhash);
    assert.equal(stepsAre(ownerStepsOf(messageBytes(same), same, v.network), 'pause'), true);
  }
  // Another price, a second one, one in another place and a unit limit: none is a step of the rail.
  const budget = (...data) => ({...price, data: Uint8Array.from(data)});
  const body = [delegate, allowance, approve];
  for (const ixs of [[budget(3, 1, 0, 0, 0, 0, 0, 0, 0), ...body, memo], [budget(3, 0, 0, 0, 0, 0, 0, 0, 1), ...body, memo], [price, price, ...body, memo],
    [...body, price, memo], [...body, memo, price], [price, budget(2, 64, 13, 3, 0), ...body, memo], [budget(2, 64, 13, 3, 0), price, ...body, memo], [budget(3, 0), ...body, memo]]) {
    const altered = compile(ixs, roles.owner, v.blockhash);
    assert.equal(ownerStepsOf(messageBytes(altered), altered, v.network), null);
  }
  for (const guards of [[delegate], [allowance], [allowance, delegate], [delegate, {...allowance, data: Uint8Array.of(9, 0, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0)}]]) {
    const altered = compile([price, ...guards, approve, memo], roles.owner, v.blockhash);
    assert.equal(ownerStepsOf(messageBytes(altered), altered, v.network), null);
  }
  const to = associatedTokenAccount(roles.owner, roles.mint);
  const returned = read([{kind: 'open_owner_token_account'}, {kind: 'recover', amount: 5n, decimals: 6, to}]);
  assert.equal(stepsAre(returned, 'return'), true);
  assert.equal(stepsAre(returned, 'close'), false);
  assert.equal(stepsAre(read([{kind: 'recover', amount: 5n, decimals: 6, to: v.recipient}]), 'return'), false);
});

test('base58 and base64 read only the one encoding of their bytes', () => {
  const key = address(v.owner);
  assert.equal(key.length, 32);
  assert.equal(base58(key), v.owner);
  assert.equal(unbase58(`1${v.owner}`, 32), null);
  assert.equal(unbase58(v.owner.replace(/.$/, '0'), 32), null);
  assert.equal(unbase58('1'.repeat(32), 32).every(b => b === 0), true);
  assert.equal(unbase58('1'.repeat(33), 32), null);
  assert.equal(unbase58(v.owner, 64), null);
  assert.equal(base64(unbase64('AQID')), 'AQID');
  assert.equal(unbase64('AQI'), null);
  assert.equal(unbase64('AQJ='), null, 'padding bits must be zero');
  assert.equal(unbase64('AQ I='), null);
});

test('the wallet addresses are the addresses that the crate derives', () => {
  const own = walletOf(roles);
  assert.deepEqual(own, {tokenSeed: v.tokenSeed, delegateSeed: v.delegateSeed, tokenAccount: v.tokenAccount, delegate: v.delegate});
  // One key in two roles, a derived address as a key and an invalid mint are refused.
  assert.throws(() => walletOf({...roles, agent: v.server}), /three different keys/);
  assert.throws(() => walletOf({...roles, agent: v.owner}), /three different keys/);
  assert.throws(() => walletOf({...roles, agent: v.tokenAccount}), /agent key/);
  assert.throws(() => walletOf({...roles, mint: 'not-a-mint'}), /token/);
  assert.equal(canSign(v.owner), true);
  assert.equal(canSign(v.tokenAccount), false, 'a seeded address is no key');
  assert.equal(canSign('11111111111111111111111111111111'), false);
});

test('every setup message is byte for byte the message of the crate', () => {
  for (const vector of v.setups) {
    const terms = {...roles, allowance: BigInt(v.allowance), decimals: 6, token: found(vector.token), delegate: found(vector.delegate), tag: v.tag, blockhash: v.blockhash};
    const bytes = messageBytes(setupMessage(terms));
    assert.equal(base64(bytes), vector.message, JSON.stringify([vector.token, vector.delegate]));
    assert.equal(messageHash(bytes), vector.hash);
    // The message reads back to itself.
    assert.equal(base64(messageBytes(readMessage(bytes))), vector.message);
  }
  assert.throws(() => setupMessage({...roles, allowance: -1n, decimals: 6, token: 'ready', delegate: 'ready', tag: v.tag, blockhash: v.blockhash}), /out of range/);
  assert.throws(() => setupMessage({...roles, allowance: 1n, decimals: 6, token: 'ready', delegate: 'ready', tag: '', blockhash: v.blockhash}), /tag/);
});

test('every funded setup message is byte for byte the message of the crate, and reads back with its funding', () => {
  assert.equal(associatedTokenAccount(v.owner, v.mint), v.ownerTokenAccount);
  assert.ok(v.fundedSetups.length > 0);
  for (const vector of v.fundedSetups) {
    const terms = {...roles, allowance: BigInt(v.allowance), funding: BigInt(vector.funding), decimals: 6, token: found(vector.token), delegate: found(vector.delegate), tag: v.tag, blockhash: v.blockhash};
    const bytes = messageBytes(setupMessage(terms));
    assert.equal(base64(bytes), vector.message, JSON.stringify([vector.token, vector.delegate]));
    assert.equal(messageHash(bytes), vector.hash);
    // The transfer moves the funding from the owner's associated token account into the wallet, right before the approval.
    const ixs = instructionsOf(readMessage(bytes));
    const transfer = ixs.at(-3);
    assert.deepEqual(transfer.accounts.map(a => a.address), [v.ownerTokenAccount, v.mint, v.tokenAccount, v.owner]);
    assert.equal(transfer.data[0], 12);
  }
  assert.throws(() => setupMessage({...roles, allowance: 1n, funding: -1n, decimals: 6, token: 'ready', delegate: 'ready', tag: v.tag, blockhash: v.blockhash}), /funding is out of range/);
});

test('a setup is refused before any signature when the owner holds less than it moves into the wallet', async () => {
  const low = error => error.code === 'owner_balance_low' && /holds 4\.5 USDC, less than the 5 USDC/.test(error.message);
  await assert.rejects(prepared({accounts: {[v.ownerTokenAccount]: ownerTokens(v.owner, v.mint, 4_500_000n).value}}), low);
  await assert.rejects(prepared({accounts: {[v.ownerTokenAccount]: null}}), error => error.code === 'owner_balance_low' && /holds 0 USDC/.test(error.message));
  // An account of another owner at that address holds nothing of the owner's.
  await assert.rejects(prepared({accounts: {[v.ownerTokenAccount]: ownerTokens(v.agent).value}}), error => error.code === 'owner_balance_low');
  // Exactly the amount is enough.
  const {setup} = await prepared({accounts: {[v.ownerTokenAccount]: ownerTokens(v.owner, v.mint, 5_000_000n).value}});
  const message = unbase64(setup.step.payload);
  assert.equal(setupOf(message, readMessage(message)).funding, 5_000_000n);
});

test('message bytes that are cut, extended or versioned are no message', () => {
  const bytes = unbase64(v.setups[0].message);
  assert.equal(readMessage(bytes.subarray(0, bytes.length - 1)), null);
  assert.equal(readMessage(Uint8Array.of(...bytes, 0)), null);
  const versioned = bytes.slice();
  versioned[0] |= 0x80;
  assert.equal(readMessage(versioned), null);
  assert.equal(readWire(Uint8Array.of(2, ...new Uint8Array(128), ...bytes)), null, 'two signatures for one signer');
});

/** A setup as this package prepares it, with the given ledger state. */
async function prepared(state = {}, now = 1_800_000_000_000) {
  const asked = [];
  // The owner's associated token account holds what the setup moves, unless the state says otherwise.
  const accounts = {[v.ownerTokenAccount]: ownerTokens(v.owner).value, ...state.accounts};
  const fetch = node({
    getMinimumBalanceForRentExemption: ([length]) => length === 165 ? 1_488_440 : 2_810_840,
    getAccountInfo: ([at]) => ({context: {slot: 10}, value: accounts[at] ?? null}),
    getLatestBlockhash: {context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: 400}},
    ...freshBank, ...state.answers,
  }, asked);
  const setup = await prepareSetup({network: v.network, owner: v.owner, agent: v.agent, server: v.server, amount: '5', asset: USDC, fetch, now: () => now, ...state.input});
  return {setup, asked};
}
/** Sign prepared setup bytes with a test key: the crate's signed setup gives the owner's key no secret here. */
const tokenAccountData = (mint, owner, delegate = null, allowance = 0n) => {
  const data = new Uint8Array(165);
  data.set(address(mint), 0);
  data.set(address(owner), 32);
  if (delegate) {
    data.set([1, 0, 0, 0], 72);
    data.set(address(delegate), 76);
    new DataView(data.buffer).setBigUint64(121, allowance, true);
  }
  data[108] = 1;
  return data;
};
const rpcAccount = (owner, data, lamports = 2_000_000) => ({lamports, owner, data: [base64(data), 'base64'], executable: false, rentEpoch: 0});

test('a prepared setup opens what the finalized bank lacks and is read back from its bytes', async () => {
  const {setup, asked} = await prepared();
  assert.equal(setup.wallet, v.tokenAccount);
  assert.equal(setup.step.action, SET_UP_WALLET);
  assert.equal(setup.step.expiresAt, 1_800_000_034);
  assert.ok(asked.every(call => call.url === 'https://api.devnet.solana.com'));
  // What the setup is built from is read of the finalized bank. The blockhash is the last read, from the confirmed bank.
  assert.deepEqual(asked.slice(-3).map(call => [call.method, call.params.at(-1).commitment]),
    [['getRecentPerformanceSamples', undefined], ['getEpochInfo', 'processed'], ['getLatestBlockhash', 'confirmed']]);
  for (const call of asked.slice(0, -3)) assert.equal((call.params.at(-1)).commitment, call.method === 'getBalance' ? 'confirmed' : 'finalized', call.method);
  // The step's payload is the message that the owner signs, and its hash names that message.
  const message = unbase64(setup.step.payload);
  assert.equal(messageHash(message), setup.step.hash);
  const facts = setupOf(message, readMessage(message));
  assert.deepEqual({...facts, allowance: String(facts.allowance), funding: String(facts.funding), deposits: String(facts.deposits)}, {
    ...roles, wallet: v.tokenAccount, delegate: v.delegate, allowance: '5000000', funding: '5000000', decimals: 6, deposits: String(1_488_440 + 2_810_840),
    opens: {token: {nothing: 1_488_440n}, delegate: {nothing: 2_810_840n}}, validUntil: 1_800_000_034, blockhash: v.blockhash,
  });
  // The same roles on the crate's tag and deposits give the crate's first message.
  const same = setupMessage({...roles, allowance: 5_000_000n, funding: 5_000_000n, decimals: 6, token: {nothing: 1_488_440n}, delegate: {nothing: 2_810_840n}, tag: v.tag, blockhash: v.blockhash});
  assert.equal(base64(messageBytes(same)), v.fundedSetups[0].message);
});

test('a setup states the life that its blockhash has left', async () => {
  const life = async (answers, now) => {
    const {setup} = await prepared({answers, ...(now ? {input: {now}} : {})});
    return setup.step.expiresAt - 1_800_000_000;
  };
  const samples = (...slots) => ({getRecentPerformanceSamples: slots.map(numSlots => ({numSlots, samplePeriodSecs: 60}))});
  // The fastest of the samples counts: 210 ms.
  assert.equal(await life(samples(250, 285, 260)), 29);
  // Fifty blocks passed since the block of the blockhash.
  assert.equal(await life({getEpochInfo: {blockHeight: 300}}), 22);
  // Slow slots never give more than 60 seconds. A node that is behind gives no more than a whole life.
  assert.equal(await life(samples(60)), 60);
  assert.equal(await life({getEpochInfo: {blockHeight: 10}}), 34);
  // A node without samples or without a height breaks nothing.
  for (const answer of [new Error('no such method'), [], [{numSlots: 0, samplePeriodSecs: 60}], 'busy'])
    assert.equal(await life({getRecentPerformanceSamples: answer}), 28);
  assert.equal(await life({getEpochInfo: new Error('busy')}), 34);
  // A blockhash at its end gives no step.
  await assert.rejects(life({getEpochInfo: {blockHeight: 391}}), /about to expire. Nothing was signed/);
  // Reads that took 20 seconds before the blockhash do not use up its life.
  let clock = 1_800_000_000_000;
  const slow = {getMinimumBalanceForRentExemption: ([length]) => (clock += 10_000, length === 165 ? 1_488_440 : 2_810_840)};
  assert.equal(await life(slow, () => clock), 54);
});

test('a setup reuses accounts that are ready, tops up a funded address and refuses any other account', async () => {
  const SYSTEM = '11111111111111111111111111111111', TOKEN = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
  const multisig = new Uint8Array(355);
  multisig.set([2, 2, 1]);
  multisig.set(address(v.agent), 3);
  multisig.set(address(v.server), 35);
  const ready = await prepared({accounts: {
    [v.tokenAccount]: rpcAccount(TOKEN, tokenAccountData(v.mint, v.owner)), [v.delegate]: rpcAccount(TOKEN, multisig)}});
  const facts = payload => {const message = unbase64(payload); return setupOf(message, readMessage(message));};
  assert.equal(facts(ready.setup.step.payload).deposits, 0n);
  const funded = await prepared({accounts: {[v.tokenAccount]: rpcAccount(SYSTEM, new Uint8Array(), 1_000_000)}});
  assert.equal(facts(funded.setup.step.payload).deposits, 488_440n + 2_810_840n);
  // Another owner's token account, a frozen one, a multisig of other keys and a program account are refused.
  for (const accounts of [
    {[v.tokenAccount]: rpcAccount(TOKEN, tokenAccountData(v.mint, v.agent))},
    {[v.tokenAccount]: rpcAccount(TOKEN, Object.assign(tokenAccountData(v.mint, v.owner), {108: 2}))},
    {[v.delegate]: rpcAccount(TOKEN, Object.assign(multisig.slice(), {0: 1}))},
    {[v.delegate]: rpcAccount(v.agent, new Uint8Array(355))},
  ]) await assert.rejects(prepared({accounts}), /holds another account/);
});

test('a setup is prepared only for a listed token, a readable amount and three keys', async () => {
  const refuse = (input, pattern) => assert.rejects(prepared({input}), pattern);
  await refuse({asset: null}, /token/);
  await refuse({asset: {symbol: 'SOL', issuer: null}}, /token/);
  await refuse({asset: {symbol: 'USDC', issuer: v.agent}}, /token/);
  await refuse({asset: {symbol: 'USDT', issuer: v.mint}}, /token/);
  await refuse({amount: '1.0000001'}, /at most 6 decimals/);
  await refuse({amount: '-1'}, /at most 6 decimals/);
  await refuse({amount: '1e3'}, /at most 6 decimals/);
  await refuse({agent: v.owner}, /three different keys/);
  await refuse({server: v.tokenAccount}, /server key/);
  await refuse({network: 'solana:mainnet'}, /supported Solana network/);
  // A node that answers nothing readable signs nothing.
  await assert.rejects(prepareSetup({network: v.network, owner: v.owner, agent: v.agent, server: v.server, amount: '5', asset: USDC, fetch: node({})}), /refused/);
});

test('signed setup bytes are read only with the owner signature over exactly a setup', () => {
  // The crate signed its own setup, whose tag is not this package's: its bytes are a valid transaction and no setup here.
  const crate = readWire(unbase64(v.signedSetup));
  assert.equal(base58(crate.signatures[0]), v.signedSetupSignature);
  assert.equal(verify(v.owner, crate.message, crate.signatures[0]), true);
  assert.equal(verify(v.agent, crate.message, crate.signatures[0]), false);
  assert.equal(signedSetupOf(v.signedSetup, v.network), null);
  assert.equal(setupOf(crate.message, crate.parsed), null);
});

test('the installation document is the document of the crate', () => {
  assert.deepEqual(walletConfiguration(v.network, v.tokenAccount, v.owner, v.agent, v.server, USDC), v.configuration);
  assert.throws(() => walletConfiguration(v.network, v.delegate, v.owner, v.agent, v.server, USDC), /not the token account/);
  assert.throws(() => walletConfiguration(v.network, v.tokenAccount, v.owner, v.agent, v.server, null), /token/);
  assert.throws(() => walletConfiguration('solana:other', v.tokenAccount, v.owner, v.agent, v.server, USDC), /network/);
});

/** An approval message as the server writes it, for `fields` over the crate's payload. */
function approvalOf(change = {}) {
  const [title, json] = [v.consent.message.slice(0, v.consent.message.indexOf('\n')), v.consent.message.slice(v.consent.message.indexOf('\n') + 1)];
  const source = 'pub fn execute() {}';
  const params = {payment_limit: {Int: '1000000'}};
  const fields = {...JSON.parse(json), source, sourceHash: hex(sha256(utf8(source))), params, paramsHash: hex(sha256(utf8(canonical(params)))), ...change};
  return {message: `${title}\n${JSON.stringify(fields)}`, source, params, fields};
}

test('the approval text of the crate is read, and its signature is the owner signature over the text itself', () => {
  // The crate's own text has placeholder hashes: it has the title and the plain form, and its hashes do not hold.
  assert.equal(policyApproval(v.consent.message, v.network), null);
  const {message, source, params, fields} = approvalOf();
  const read = policyApproval(message, v.network);
  assert.deepEqual([read.policyId, read.revision, read.wallet, read.source], ['policy-1', 3, v.tokenAccount, source]);
  assert.deepEqual(read.params, params);
  assert.deepEqual(read.fields, fields);
  // The wallet signs the message bytes: the crate's signature holds for the crate's text.
  const step = approvalStep(v.consent.message, 1_800_000_000_000);
  assert.deepEqual([step.action, step.expiresAt], [APPROVE_POLICY, 1_800_000_300]);
  assert.equal(approvalMessage(step), v.consent.message);
  assert.equal(approvalMessage({...step, hash: 'ab'.repeat(32)}), null);
  const signature = Array.from(unbase64(v.consent.signature));
  assert.equal(approvalSignedBy(v.owner, step.hash, signature), true);
  assert.equal(approvalSignedBy(v.agent, step.hash, signature), false);
  assert.equal(approvalSignedBy(v.owner, approvalStep(message).hash, signature), false, 'another message');
  assert.equal(approvalSignedBy(v.owner, 'cd'.repeat(32), signature), false, 'a hash that no step of this page has');
});

test('an approval text of another form, network, route or hash is not read', () => {
  const {message} = approvalOf();
  const body = message.slice(message.indexOf('\n') + 1);
  for (const bad of [
    message.replace('Allowit:', 'AllowIt:'), `${message} `, message.replace('{"', '{ "'), `Allowit: I approve this policy source for my wallet.\n[]`,
    // A key twice: the text is not the plain form of its own content.
    message.replace('{"agent"', '{"agent":"x","agent"'),
    approvalOf({network: 'solana:other'}).message, approvalOf({route: 'vault'}).message, approvalOf({revision: 0}).message,
    approvalOf({policyId: ''}).message, approvalOf({wallet: 'x'}).message, approvalOf({sourceHash: 'ab'.repeat(32)}).message,
    approvalOf({paramsHash: 'ab'.repeat(32)}).message, body, 7, null,
  ]) assert.equal(policyApproval(bad, v.network), null, String(bad).slice(0, 80));
  assert.equal(policyApproval(message, 'solana:other'), null);
});

test('an approval holds only for exactly the reviewed policy, wallet and token', () => {
  const {message, source, params} = approvalOf();
  const read = policyApproval(message, v.network);
  const reviewed = {source, params, asset: USDC};
  assert.equal(approvalHolds(read, v.tokenAccount, reviewed, installation), true);
  assert.equal(approvalHolds(read, v.tokenAccount, {...reviewed, rules: ['payment_limit'], tier: null}, installation), true);
  const refused = (change, wallet = v.tokenAccount, policy = reviewed) =>
    assert.equal(approvalHolds(policyApproval(approvalOf(change).message, v.network), wallet, policy, installation), false, JSON.stringify(change));
  refused({}, v.delegate);
  refused({}, v.tokenAccount, {...reviewed, source: `${source} `});
  refused({}, v.tokenAccount, {...reviewed, params: {payment_limit: {Int: '1000001'}}});
  refused({}, v.tokenAccount, {...reviewed, rules: ['daily_spending_limit']});
  refused({}, v.tokenAccount, {...reviewed, tier: 'common'});
  refused({}, v.tokenAccount, {...reviewed, asset: {symbol: 'SOL', issuer: null}});
  refused({}, v.tokenAccount, {...reviewed, asset: null});
  refused({mint: v.agent});
  refused({tier: 'simple'});
  refused({maxFeeLamports: 20_001});
  refused({maxFeeLamports: 0});
  // The rail takes no ceiling below the network's fee of one signature: an approval of one is not signed.
  for (const fee of [1, 4_999]) refused({maxFeeLamports: fee});
  for (const fee of [5_000, 20_000]) assert.equal(approvalHolds(policyApproval(approvalOf({maxFeeLamports: fee}).message, v.network), v.tokenAccount, reviewed, installation), true, String(fee));
  refused({agent: v.server});
  refused({agent: v.tokenAccount});
  refused({language: 'Portable V1'});
  refused({extra: 1});
  refused({toString: 1});
  // The server's own digests may be any value: a Native wallet enforces none of them.
  assert.equal(approvalHolds(policyApproval(approvalOf({irHash: 'ef'.repeat(32)}).message, v.network), v.tokenAccount, reviewed, installation), true);
});

test('an approval holds only for the agent and the server of the installation of the request', () => {
  const {source, params} = approvalOf();
  const reviewed = {source, params, asset: USDC};
  const holds = (change, stated) => approvalHolds(policyApproval(approvalOf(change).message, v.network), v.tokenAccount, reviewed, stated);
  assert.equal(holds({}, installation), true);
  // An approval that names another server T on the real wallet: the wallet's address binds the agent, not the server.
  assert.equal(holds({server: v.recipient}, installation), false);
  // Another agent, the installation's server named as the agent, or the approval of another installation.
  assert.equal(holds({agent: v.recipient}, installation), false);
  assert.equal(holds({}, {...installation, server: v.recipient}), false);
  assert.equal(holds({}, {...installation, wallet: v.delegate}), false);
  // Without the installation of the request, no approval holds: its agent and server would come from the approval itself.
  assert.equal(holds({}, undefined), false);
  assert.equal(holds({}, {wallet: v.tokenAccount}), false);
});

test('the owner of a wallet is the owner of its token account in the finalized bank', async () => {
  const TOKEN = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
  const read = accounts => walletOwner(v.network, v.tokenAccount, node({getAccountInfo: ([at]) => ({context: {slot: 1}, value: accounts[at] ?? null})}));
  assert.equal(await read({[v.tokenAccount]: rpcAccount(TOKEN, tokenAccountData(v.mint, v.owner))}), v.owner);
  assert.equal(await read({}), null);
  assert.equal(await read({[v.tokenAccount]: rpcAccount(v.agent, tokenAccountData(v.mint, v.owner))}), null);
  assert.equal(await walletOwner(v.network, v.tokenAccount, node({})), null);
});

test('a setup whose owner lacks the SOL of the fee and the deposits is refused before a signature', async () => {
  const deposits = 1_488_440 + 2_810_840, least = 890_880, spent = deposits + 5_000;
  const rent = ([length]) => length === 165 ? 1_488_440 : length === 0 ? least : 2_810_840;
  const holding = (lamports, more = {}) => prepared({answers: {getBalance: {context: {slot: 10}, value: lamports}, getMinimumBalanceForRentExemption: rent, ...more}});
  // No account, the fee alone, and what would leave the account below the network's minimum.
  for (const lamports of [0, 4_999, 5_000, spent - 1, spent + 1, spent + least - 1])
    await assert.rejects(holding(lamports), error => {
      assert.equal(error.code, 'owner_balance_low');
      assert.match(error.message, /^Your account holds 0[.0-9]* SOL, and this step needs 0\.00519516 SOL in it: 0\.00429928 SOL for account deposits, 0\.000005 SOL for the network fee and 0\.00089088 SOL that .* Add SOL to your account and try again\. Nothing was signed\.$/);
      return true;
    });
  // Exactly everything, or enough to keep the minimum.
  for (const lamports of [spent, spent + least]) assert.ok((await holding(lamports)).setup.step);
  // A read that fails refuses nothing, nor does a minimum that the node does not say.
  assert.ok((await holding(null)).setup.step);
  assert.ok((await holding(spent + 1, {getMinimumBalanceForRentExemption: ([length]) => length === 0 ? null : rent([length])})).setup.step);
});
