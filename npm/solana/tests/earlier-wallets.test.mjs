// The owner steps of wallets that an earlier release or a pause left on the network: a Custom wallet of an earlier shared
// rules program, and a paused Native wallet, which names its server by the address of its pause.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {keccak_256} from '@noble/hashes/sha3';
import {base64, hex, sha256, utf8} from '../dist/bytes.js';
import {checkStateOf, customInstalledPolicyRefusal} from '../dist/custom.js';
import {address, instructionsOf, messageBytes, readMessage} from '../dist/message.js';
import {messageHash, pausedDelegateOf, setupMessage, walletOf} from '../dist/native-wallet.js';
import {approvalCheck, ownerIntentOf, ownerStepCheck, readStep, stepLines, stepMessage} from '../dist/owner-intent.js';
import {translate} from '../dist/policy-translator.js';
import {RULES_CODES, RULES_PROGRAMS, associatedTokenAccount, programAddress, programDataOf, vaultProgram, vaultStepMessage, vaultStepOf} from '../dist/vault.js';
import {fixture, honest, ledger, v} from './helpers.mjs';

const {network, now} = fixture;
const url = honest('custom fund').reads[0].url;
const read = (at, value, extra = {}) => ({url, body: {jsonrpc: '2.0', id: 1, method: 'getAccountInfo', params: [at, {encoding: 'base64', commitment: 'finalized', ...extra}]},
  reply: {jsonrpc: '2.0', id: 1, result: {context: {slot: 4242}, value}}});
const change = (reads, at, f) => reads.map(r => {
  if (r.body.method !== 'getAccountInfo' || r.body.params[0] !== at) return r;
  const value = r.reply.result.value, data = f(Buffer.from(value.data[0], 'base64'));
  return {...r, reply: {...r.reply, result: {...r.reply.result, value: {...value, data: [Buffer.from(data).toString('base64'), 'base64'], space: data.length}}}};
});
const outcome = async run => {try {return {ok: await run()};} catch (e) {return {code: e.code, message: e.message};}};

for (const [label, code] of [['interim', '9hCQb3sFXYyQUijNVgDFSwoQtYs7QVMSzjmDdVciWtDy'], ['earlier', '35sfAzdJE4nxHBL3Ev4aHX9Nxf3s61GNbrXHvq4mLZBx']]) for (const name of ['custom fund', 'custom resume'])
  test(`${name} is signed for a wallet of the ${label} shared rules program`, async () => {
    const entry = honest(name), known = Object.values(RULES_CODES).flat().find(c => c.program === code);
    const program = label === 'earlier' ? known.vaults[0] : vaultProgram(network);
    const old = readStep(network, stepMessage(entry.step), ownerIntentOf(entry.intent)).vault;
    const wallet = programAddress([utf8('allowit-vault-v3'), address(old.owner), Buffer.from(entry.intent.installation, 'hex')], program);
    if (label === 'interim') assert.equal(wallet.address, old.wallet, 'the derivation of the wallet');
    const tokenAccount = associatedTokenAccount(wallet.address, old.mint);
    const account = at => entry.reads.find(r => r.body.params[0] === at)?.reply.result.value;
    const state = Buffer.from(account(old.wallet).data[0], 'base64');
    state[1] = wallet.bump; state.set(address(code), 208);
    const oldCheck = checkStateOf(old.wallet, RULES_PROGRAMS[network]), check = checkStateOf(wallet.address, code);
    const was = Buffer.from(account(oldCheck).data[0], 'base64');
    let held = Buffer.from(was); held.set(address(wallet.address), 1);
    if (label === 'earlier') held = Buffer.concat([Buffer.from([3]), held.subarray(1, 41), held.subarray(45)]);
    const head = label === 'earlier' ? 43 : 47, end = head + held.readUInt16LE(head - 2);
    const guard = (at, data, start, length) => ({account: at, start, length, digest: hex(keccak_256(data.subarray(start, start + length)))});
    // sanity: the same guards over the untouched fixture are the crate's
    const raw = Buffer.from(account(old.wallet).data[0], 'base64');
    assert.deepEqual(old.step.guards[0], guard(old.wallet, raw, 0, 240));
    assert.deepEqual(old.step.guards[1], guard(old.wallet, raw, 312, raw.length - 312));
    assert.deepEqual(old.step.guards[2], guard(oldCheck, was, 0, 47 + was.readUInt16LE(45)));
    const step = {...old.step, guards: [guard(wallet.address, state, 0, 240), guard(wallet.address, state, 312, state.length - 312), guard(check, held, 0, end)]};
    const ids = {...old, program, wallet: wallet.address, tokenAccount}; delete ids.step;
    const {parsed} = stepMessage(entry.step);
    const memo = instructionsOf(parsed).at(-1);
    const tag = new TextDecoder().decode(memo.data);
    const bytes = messageBytes(vaultStepMessage(ids, step, tag, parsed.blockhash));
    // The programs as Devnet holds them (`tests/fixtures`): the check knows each one by the digest of its code.
    const file = new URL(`./fixtures/allowit_rules_${label}.so`, import.meta.url);
    const programOld = RULES_PROGRAMS[network];
    const exe = Buffer.from(account(programOld).data[0], 'base64'), dataAt = programDataOf(code); exe.set(address(dataAt), 4);
    const standIn = Buffer.from(account(programDataOf(programOld)).data[0], 'base64');
    const pd = Buffer.concat([standIn.subarray(0, 45), readFileSync(file)]);
    const codeHash = hex(sha256(pd.subarray(45)));
    const put = (at, like, data) => ({...account(like), data: [data.toString('base64'), 'base64'], space: data.length});
    const checkValue = {...put(check, oldCheck, held), owner: code};
    const reads = [...entry.reads,
      read(wallet.address, {...put(wallet.address, old.wallet, state), owner: program}),
      read(check, checkValue), read(check, checkValue, {minContextSlot: 4242}),
      read(code, put(code, programOld, exe)), read(dataAt, put(dataAt, programDataOf(programOld), pd))]
      .reverse(); // the changed accounts answer first
    const intent = {...entry.intent, wallet: wallet.address, codeHash};
    const got = await outcome(() => ownerStepCheck(network, {...entry.step, payload: base64(bytes), hash: messageHash(bytes)}, {intent, owner: fixture.owner}, ledger(reads), now));
    // The package's own second check of the same step (vault.ts -> customInstalledPolicyRefusal) takes the wallet.
    const facts = vaultStepOf(bytes, readMessage(bytes), network, wallet.address);
    assert.ok(facts, 'the step reads back');
    const plan = (await translate(intent.reviewed.source, ledger([]))).custom.plan;
    const second = await customInstalledPolicyRefusal(network, facts, state, {kind: 'custom', sourceHash: hex(sha256(utf8(intent.reviewed.source))), params: intent.reviewed.params, plan, codeHash}, ledger(reads));
    assert.equal(second, null, 'customInstalledPolicyRefusal takes the wallet');
    assert.equal(codeHash, known.codeHash, 'the archived code is the program that the package names');
    assert.equal(got.ok, fixture.owner, got.message);
    // The same step for other reviewed values than the wallet holds is refused.
    const params = structuredClone(intent.reviewed.params), limit = Object.keys(params).find(k => params[k].Int);
    params[limit] = {Int: String(BigInt(params[limit].Int) + 1n)};
    const other = await outcome(() => ownerStepCheck(network, {...entry.step, payload: base64(bytes), hash: messageHash(bytes)}, {intent: {...intent, reviewed: {...intent.reviewed, params}}, owner: fixture.owner}, ledger(reads), now));
    assert.equal(other.code, 'wallet_mismatch', other.message);
  });

const nativeEntry = honest('native fund USDC'), ni = nativeEntry.intent;
const roles = {owner: ni.owner, mint: ni.reviewed.asset.issuer, agent: ni.agent, server: v.server};
const park = reads => change(reads, ni.wallet, d => {d.set(address(pausedDelegateOf(roles)), 76); return d;});
const parkedReads = [...park(nativeEntry.reads), read(pausedDelegateOf(roles), null)];

test('the approval of changed values of a paused Native wallet is signed', async () => {
  const stated = {wallet: ni.wallet, agent: ni.agent, server: v.server};
  await approvalCheck(network, stated, ni.owner, ledger(nativeEntry.reads));
  const got = await outcome(() => approvalCheck(network, stated, ni.owner, ledger(parkedReads)));
  assert.equal(got.message, undefined);
  // Another server than the one that the pause names is refused, also one that the owner once set the wallet up with.
  const other = await outcome(() => approvalCheck(network, {...stated, server: v.recipient}, ni.owner, ledger(parkedReads)));
  assert.equal(other.code, 'wallet_mismatch');
  assert.match(other.message, /not the server of this paused wallet/);
});

test('a setup that names an earlier server of a paused wallet is refused', async () => {
  const earlier = v.recipient, other = {...roles, server: earlier};
  const held = nativeEntry.reads.find(r => r.body.params[0] === walletOf(roles).delegate).reply.result.value;
  const sig = Buffer.from(held.data[0], 'base64'); sig.set(address(earlier), 35);
  const multisig = {...held, data: [sig.toString('base64'), 'base64']};
  const setup = (r, amount = 1_500_000n) => {
    const tag = `allowit:setup:${r.agent}:${r.server}:${now + 240}`;
    const bytes = messageBytes(setupMessage({...r, allowance: amount, funding: amount, decimals: 6, token: 'ready', delegate: 'ready', tag, blockhash: v.blockhash}));
    return {action: 'set_up_wallet', payload: base64(bytes), hash: messageHash(bytes), expiresAt: now + 240};
  };
  const all = reads => {
    const out = [...reads, read(walletOf(other).delegate, multisig)];
    // the same accounts, for reads that name a slot
    const rent = {url, body: {jsonrpc: '2.0', id: 1, method: 'getMinimumBalanceForRentExemption', params: [165, {commitment: 'finalized'}]}, reply: {jsonrpc: '2.0', id: 1, result: 2_039_280}};
    const more = out.filter(r => r.body.method === 'getAccountInfo' && !('minContextSlot' in r.body.params[1])).map(r => read(r.body.params[0], r.reply.result.value, {minContextSlot: 4242}));
    return [...out, ...more, rent, {...rent, body: {...rent.body, params: [355, {commitment: 'finalized'}]}, reply: {...rent.reply, result: 3_361_680}}];
  };
  const intent = {...ni, action: 'create_wallet'}; delete intent.wallet;
  const run = (step, reads) => outcome(() => ownerStepCheck(network, step, {intent}, ledger(reads), now));
  const active = await run(setup(other), all(nativeEntry.reads));
  const got = await run(setup(other), all(parkedReads));
  assert.equal(active.code, 'wallet_mismatch');
  assert.equal(got.code, 'wallet_mismatch');
  assert.match(got.message, /is paused with another server than the one of this step/);
  // The wallet's own server sets the paused wallet up again, and the owner reads that this ends the pause.
  const own = setup(roles);
  assert.equal((await run(own, all(parkedReads))).ok, ni.owner);
  assert.match(stepLines(network, readStep(network, stepMessage(own), ownerIntentOf(intent))).join(' '), /if it is paused, this step resumes it/);
});
