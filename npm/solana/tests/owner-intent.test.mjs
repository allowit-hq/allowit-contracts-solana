// The check of an owner step against the owner's intent (`dist/owner-intent.js`), with the steps that the rail crate
// makes (`tests/fixtures/owner-steps.json`) and the rail's own policy translator (`dist/policy-translator.wasm`).
import assert from 'node:assert/strict';
import util from 'node:util';
import test from 'node:test';
import {base64, hex, sha256, utf8} from '../dist/bytes.js';
import {customStepMessage} from '../dist/custom.js';
import {approving} from '../dist/approvals.js';
import {address, compile, instructionsOf, messageBytes, readMessage, readWire} from '../dist/message.js';
import {SYSTEM_PROGRAM, approvalMessage, approvalStep, canonical, messageHash, ownerStepsMessage, pausedDelegateOf, plainJson, prepareSetup, setupMessage, walletAddressOf, walletOf} from '../dist/native-wallet.js';
import {OwnerStepRefused, approvalCheck, asked, ownerIntentOf, ownerStepCheck, readApproval, readStep, stepLines, stepMessage} from '../dist/owner-intent.js';
import {translate} from '../dist/policy-translator.js';
import {RULES_PROGRAMS, associatedTokenAccount, programAddress, vaultProgram, vaultStepMessage} from '../dist/vault.js';
import {fixture, honest, ledger, node, v, withOwnerTokens} from './helpers.mjs';

const {network, now} = fixture;
const check = (entry, more = {}) => ownerStepCheck(network, entry.step, {intent: entry.intent, owner: fixture.owner, installed: entry.installed, ...more}, ledger(entry.reads), now);
/** The refusal of a step, or a failed assertion when it is signed. */
async function refusal(run) {
  try {
    await run();
  } catch (error) {
    assert.ok(error instanceof OwnerStepRefused, String(error?.stack ?? error));
    return error;
  }
  assert.fail('the step passed the check');
}

test('the translator of the package reads a source as the crate reads it', async () => {
  const [sample] = fixture.cases;
  const read = await translate(sample.intent.reviewed.source, ledger([]));
  // The source keeps no state on chain: its check state holds the kept state's length and its count of keys after the values.
  assert.deepEqual(read, {standard: {rules: ['payment_limit']}, custom: {plan: fixture.plan, keys: ['payment_limit'], kept: 4, state: []}});
  // A source that is no policy makes no wallet, and a source whose on-chain part no plan expresses has none.
  const none = await translate('fn main() {}', ledger([]));
  assert.ok('error' in none.standard && 'error' in none.custom, JSON.stringify(none));
  const own = await translate(sample.intent.reviewed.source.replace('    Ok(())', '    let _unused = 1 + 1;\n    Ok(())'), ledger([]));
  assert.ok('refusal' in own.custom && own.custom.kept === 4 && own.custom.state.length === 0, JSON.stringify(own));
  // The room of the state that a policy keeps on chain is the crate's, for a source that keeps none and for sources
  // that keep some: a translator that counted less would let a creation through whose values the check state cannot
  // hold beside that state.
  assert.ok(fixture.kept.length >= 3 && fixture.kept.filter(item => item.kept > 4).length >= 2, JSON.stringify(fixture.kept.map(item => item.kept)));
  for (const {source, kept} of fixture.kept) {
    const read = (await translate(source, ledger([]))).custom;
    assert.equal(read.kept, kept, source);
    // The state keys that it names take that room, as the browser package sizes a check state of them.
    assert.equal(4 + read.state.reduce((room, key) => room + 1 + key.length + 8 + 64, 0), kept, source);
  }
});

test('the translator plans allowit::param and an empty branch as the crate does', async () => {
  // The crate's own tests state these plans (`custom_plan.rs`): a build of older sources makes none.
  const source = body => `use allowit::prelude::*;\npub fn execute(ctx: &AllowitContext) -> allowit::Result {\n${body}\n    Ok(())\n}\n`;
  const read = '    let t: i128 = allowit::param(ctx, "t");\n';
  for (const body of [read, `${read}    if ctx.request.amount > t {}`])
    assert.equal((await translate(source(body), ledger([]))).custom.plan, '010101000174', body);
  // The Wasm has a 32-bit `usize`, and the crate a 64-bit one: a length is counted in 64 bits in both.
  const loop = length => source(`    for key in ["a b"; ${length}] { let _x: u64 = ctx.params[key].ok(); }`);
  assert.deepEqual(await translate(loop('4294967296 - 4294967296'), ledger([])), await translate(loop('0'), ledger([])));
});

test('every honest step of the crate passes the check for its intent, with the reads that the fixture states', async () => {
  const cases = fixture.cases.filter(c => !c.refusal);
  assert.ok(cases.length >= 20, `the fixture holds ${cases.length} honest steps`);
  for (const entry of cases) {
    const unknown = [];
    try {
      assert.equal(await ownerStepCheck(network, entry.step, {intent: entry.intent, owner: fixture.owner, installed: entry.installed}, ledger(entry.reads, unknown), now), fixture.owner);
    } catch (error) {
      assert.fail(`${entry.name}: ${error.message} ${JSON.stringify(unknown)}`);
    }
    // The owner reads what the step does, for the wallet of the request.
    const reading = readStep(network, stepMessage(entry.step), ownerIntentOf(entry.intent));
    assert.ok(reading && stepLines(network, reading).length > 0, entry.name);
    if (entry.intent.wallet) assert.equal(reading.wallet, entry.intent.wallet, entry.name);
  }
  // Each kind has each of its steps.
  for (const kind of ['simple', 'standard', 'custom']) for (const action of ['create_wallet', 'fund', 'pause', 'resume', 'return', 'close']) assert.ok(honest(`${kind} ${action}`), `${kind} ${action}`);
  for (const action of ['fund', 'pause', 'return', 'close']) assert.ok(honest(`native ${action} USDC`), action);
  // The settled record of each honest step is one that the network can take: the Native close empties nothing that
  // holds tokens.
  const close = honest('native close USDC'), wallet = close.reads.find(read => read.body.params[0] === close.intent.wallet);
  assert.equal(Buffer.from(wallet.reply.result.value.data[0], 'base64').readBigUInt64LE(64), 0n);
  for (const name of ['simple update_params', 'standard update_params', 'custom update_params', 'custom create_wallet values']) assert.ok(honest(name), name);
});

test('every changed step is refused with what it does and what the owner asked for', async () => {
  const cases = fixture.cases.filter(c => c.refusal);
  assert.ok(cases.length >= 40, `the fixture holds ${cases.length} changed steps`);
  for (const entry of cases) {
    const error = await refusal(() => check(entry));
    assert.equal(error.code, 'owner_step_differs', `${entry.name}: ${error.message}`);
    assert.ok(error.message.includes(entry.refusal), `${entry.name}: ${error.message}`);
    assert.ok(error.message.includes(asked(ownerIntentOf(entry.intent), network)) && error.message.includes('You asked to '), `${entry.name}: ${error.message}`);
  }
});

/**
 * The leaves in which two readings of a step differ. With `whole`, an operation of another kind is one difference, at
 * the place of the operation; without it, every leaf counts.
 */
function differences(a, b, whole, path = '') {
  if (a instanceof Uint8Array || b instanceof Uint8Array) return a instanceof Uint8Array && b instanceof Uint8Array && Buffer.compare(a, b) === 0 ? [] : [path];
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    if (whole && 'kind' in a && 'kind' in b && a.kind !== b.kind) return [path];
    return [...new Set([...Object.keys(a), ...Object.keys(b)])].flatMap(key => differences(a[key], b[key], whole, `${path}.${key}`));
  }
  return a === b ? [] : [path];
}
/** The signed fields that the `field` cases of the fixture change, one case or more each. */
const FIELDS = [
  '.custom.step.agent', '.custom.step.deposit', '.custom.step.values', '.custom.step.write.values',
  '.vault.step.agent', '.vault.step.amount', '.vault.step.deposit', '.vault.step.policy.params.0.value',
];
/** One instruction as the network runs it: its program, its accounts with their roles, and its data. */
const instructionText = ix => JSON.stringify([ix.program, ix.accounts, Buffer.from(ix.data).toString('hex')]);
/**
 * What a message signs besides its instructions and the roles of their accounts: its signers, its fee payer and its
 * blockhash. A changed step keeps each of them: a second change there, such as of the blockhash, is no one-field case.
 * The count of read-only accounts follows from the instructions: an operation of other accounts changes it.
 */
function sameFrame(entry, of) {
  const [mine, theirs] = [entry, of].map(c => {
    const {bytes, parsed} = stepMessage(c.step);
    const {signers, readonlySigners, keys, blockhash} = parsed;
    const canonical = messageBytes(compile(instructionsOf(parsed), keys[0], blockhash));
    assert.deepEqual(bytes, canonical, `${c.name}: the signed account-key table must match the instructions`);
    return {signers, readonlySigners, payer: keys[0], blockhash};
  });
  assert.deepEqual(mine, theirs, `${entry.name}: the frame of the message changed`);
}

test('every changed step changes one signed field, replaces one operation, or is an honest step under another request', () => {
  const instructions = entry => instructionsOf(stepMessage(entry.step).parsed);
  const fields = new Set(), unread = new Set();
  let operations = 0, requests = 0;
  for (const entry of fixture.cases.filter(c => c.refusal)) {
    const of = honest(entry.of);
    assert.ok(of, `${entry.name}: no honest step ${entry.of}`);
    if (entry.change === 'request') {
      // The honest step's own bytes under the request of another honest step of the same wallet: no signed field
      // changes, and the request is one that the fixture signs a step of.
      assert.equal(entry.step.payload, of.step.payload, entry.name);
      assert.notEqual(entry.intent.action, of.intent.action, entry.name);
      const wallet = entry.name.split(' ')[0];
      assert.ok(fixture.cases.some(c => !c.refusal && c.name.split(' ')[0] === wallet && util.isDeepStrictEqual(c.intent, entry.intent)), `${entry.name}: no honest request`);
      requests++;
      continue;
    }
    assert.ok(entry.change === 'field' || entry.change === 'operation', `${entry.name}: ${entry.change}`);
    // The same request, and the same transaction but for one instruction: the note and every other instruction are
    // the honest step's, byte for byte.
    assert.notEqual(entry.step.payload, of.step.payload, entry.name);
    assert.deepEqual(entry.intent, of.intent, entry.name);
    sameFrame(entry, of);
    const [mine, theirs] = [entry, of].map(c => instructions(c).map(instructionText));
    assert.equal(mine.length, theirs.length, entry.name);
    assert.equal(mine.filter((ix, i) => ix !== theirs[i]).length, 1, entry.name);
    assert.equal(mine.at(-1), theirs.at(-1), `${entry.name}: the note of the step changed`);
    const [read, honestRead] = [entry, of].map(c => readStep(network, stepMessage(c.step), ownerIntentOf(c.intent)));
    if (!read) {
      // Bytes that no builder of the package makes: the step is read as nothing. Its one changed instruction is the
      // honest one with one signed field changed: the same program and data, and one other account at the same place,
      // which the instruction writes or only reads as it did the honest one. The roles of a key are the message's: the
      // owner, who pays, signs wherever it is named, so another key at the owner's place takes no signature there. A
      // second change, such as of the instruction's data or of whether it writes the account, is no such case.
      assert.equal(entry.change, 'field', entry.name);
      assert.match(entry.refusal, /is no step of the wallet/, entry.name);
      const at = mine.findIndex((ix, i) => ix !== theirs[i]);
      const [changedIx, honestIx] = [entry, of].map(c => instructions(c)[at]);
      const changed = differences(changedIx, honestIx, false);
      const place = /^\.accounts\.(\d+)\.address$/.exec(changed[0] ?? '');
      assert.ok(place, `${entry.name}: ${changed.join(', ')}`);
      const payer = stepMessage(of.step).parsed.keys[0];
      const roles = honestIx.accounts[Number(place[1])].address === payer ? [`.accounts.${place[1]}.signer`] : [];
      assert.deepEqual(changed, [place[0], ...roles], entry.name);
      unread.add(`${honestIx.program}:${place[0]}`);
      continue;
    }
    if (entry.change === 'field') {
      // Every leaf of the reading but one is the honest step's: the operation and all its other fields.
      const changed = differences(read, honestRead, false);
      assert.equal(changed.length, 1, `${entry.name}: ${changed.join(', ')}`);
      fields.add(changed[0]);
    } else {
      // The one operation of the step is another operation.
      const changed = differences(read, honestRead, true);
      assert.equal(changed.length, 1, `${entry.name}: ${changed.join(', ')}`);
      assert.match(changed[0], /^\.(vault\.step|steps\.steps\.0)$/, entry.name);
      operations++;
    }
  }
  // The signed fields that the changed steps compare, each in a case of its own; and the fields of an instruction
  // that no builder of the package makes: the destination of a Native close, the destination of a return of a
  // Native wallet or a vault that opens the owner's token account (such a return goes to it, and a return to another
  // account asserts that account's owner), and the source of a Native refill, the owner's token account.
  assert.deepEqual([...fields].sort(), FIELDS);
  assert.deepEqual([...unread].sort(), [`${vaultProgram(network)}:.accounts.4.address`, 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA:.accounts.0.address',
    'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA:.accounts.1.address', 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA:.accounts.2.address'].sort());
  // A refill is no step of the size of another operation: the operations replace the one instruction of a close.
  assert.ok(operations >= 2 && requests >= 15, `${operations} operations, ${requests} requests`);
  // The check of the frame fails for a changed step whose blockhash changed too, and for its honest step with only its
  // blockhash changed.
  const changed = fixture.cases.find(c => c.change === 'field'), of = honest(changed.of);
  const rehashed = (entry, blockhash) => {
    const bytes = messageBytes({...stepMessage(entry.step).parsed, blockhash});
    return {...entry, step: {...entry.step, payload: base64(bytes), hash: messageHash(bytes)}};
  };
  const other = v.recipient;
  assert.notEqual(stepMessage(of.step).parsed.blockhash, other);
  sameFrame(rehashed(changed, stepMessage(of.step).parsed.blockhash), of);
  assert.throws(() => sameFrame(rehashed(changed, other), of), /the frame of the message changed/);
  assert.throws(() => sameFrame(rehashed(of, other), of), /the frame of the message changed/);
});

test('a step without an intent, for another owner or on another wallet than the intent\'s is refused', async () => {
  const entry = honest('standard pause');
  const differs = async (data, word) => {
    const error = await refusal(() => ownerStepCheck(network, entry.step, data, ledger(entry.reads), now));
    assert.equal(error.code, 'owner_step_differs');
    assert.match(error.message, word);
  };
  await differs({}, /did not say what you asked for/);
  await differs({intent: {...entry.intent, reviewed: undefined}}, /did not say what you asked for/);
  await differs({intent: entry.intent, owner: v.agent}, /another account than the signed-in owner/);
  await differs({intent: {...entry.intent, owner: entry.intent.agent}}, /not the signed-in owner/);
  // The wallet follows from the owner's account and the installation: another installation is another wallet.
  await differs({intent: {...entry.intent, installation: 'ab'.repeat(32)}}, /is not the wallet of your account and this policy/);
  await differs({intent: {...entry.intent, installation: undefined}}, /names no installation/);
  await differs({intent: {...entry.intent, wallet: honest('simple pause').intent.wallet}}, /is not the wallet of your account and this policy/);
  await differs({intent: {...entry.intent, walletKind: 'native'}}, /is not the wallet of your account and this policy/);
  await differs({intent: {...entry.intent, walletKind: 'native', wallet: undefined}}, /no step of the wallet of this policy/);
  await differs({intent: {...entry.intent, reviewed: {...entry.intent.reviewed, asset: {symbol: 'USDC', issuer: v.owner}}}}, /a token that this network does not list/);
  // The name of the step is the service's word for it: it must fit the request.
  const named = await refusal(() => ownerStepCheck(network, {...entry.step, action: 'resume'}, {intent: entry.intent}, ledger(entry.reads), now));
  assert.match(named.message, /The step is named resume\. You asked to pause/);
  // A policy that names no asset pays in the asset of the network itself, SOL (Core's `ReviewedPolicy.asset`): no
  // step of a wallet of a token is its step, the honest creation and funding of USDC included.
  for (const name of ['standard create_wallet', 'standard fund', 'standard pause', 'custom create_wallet values', 'native fund USDC', 'native close USDC']) {
    const honestStep = honest(name), {asset: _asset, ...reviewed} = honestStep.intent.reviewed;
    for (const asset of [undefined, null, {symbol: 'SOL', issuer: null}]) {
      const intent = {...honestStep.intent, reviewed: asset === undefined ? reviewed : {...reviewed, asset}};
      const error = await refusal(() => ownerStepCheck(network, honestStep.step, {intent}, ledger(honestStep.reads), now));
      assert.equal(error.code, 'owner_step_differs', `${name}: ${error.message}`);
      assert.match(error.message, /^The policy that you reviewed pays in SOL, the asset of this network itself\./, name);
    }
  }
});

test('vault_creation_rejects_off_curve_server', async () => {
  for (const kind of ['standard', 'simple', 'custom']) {
    const entry = honest(`${kind} create_wallet`);
    const parsed = stepMessage(entry.step).parsed;
    const initialize = parsed.instructions[1]; // The price of zero comes first.
    const vault = parsed.keys[initialize.accounts[0]];
    initialize.data = Uint8Array.from(initialize.data);
    initialize.data.set(address(vault), 66); // Server follows the opcode, instance, kind and agent.
    const bytes = messageBytes(parsed);
    const step = {...entry.step, payload: base64(bytes), hash: messageHash(bytes)};
    const error = await refusal(() => check({...entry, step}));
    assert.equal(error.code, 'owner_step_differs');
    assert.match(error.message, /its server must be an Ed25519 signing key/);
  }
});

test('the reviewed source, values and kind bind what a creation and a change of values write', async () => {
  const other = (entry, intent, word, code = 'owner_step_differs') => refusal(() => ownerStepCheck(network, entry.step, {intent: {...entry.intent, ...intent}}, ledger(entry.reads), now))
    .then(error => {assert.equal(error.code, code, error.message); assert.match(error.message, word);});
  const source = text => ({reviewed: {...honest('standard create_wallet').intent.reviewed, source: text}});
  for (const kind of ['simple', 'standard', 'custom']) {
    const created = honest(`${kind} create_wallet`);
    await other(created, source(`${created.intent.reviewed.source}// another text\n`), /hash of another policy source/);
    await other(created, {amount: '26'}, /its funding is not/);
    await other(created, {amount: undefined}, /names no amount/);
    await other(created, {agent: v.recipient}, /its agent key is not/);
    await other(created, {walletKind: kind === 'simple' ? 'standard' : 'simple'}, /creates a (Simple|Standard) wallet|Create the Custom wallet|set of rules/);
  }
  // A Standard wallet enforces the checks that the reviewed source keeps on chain, each with its reviewed value.
  const standard = honest('standard create_wallet');
  await other(standard, {reviewed: {...standard.intent.reviewed, params: {payment_limit: {Int: '8000001'}}}}, /set of values is not/);
  await other(standard, {reviewed: {...standard.intent.reviewed, params: {}}}, /set of values is not/);
  await other(honest('simple create_wallet'), {walletKind: 'standard'}, /enforce no rules: its set of rules is not the one of the policy that you reviewed \(payment_limit\)/);
  // A Custom wallet of a source with a rules plan runs in the shared rules program, with the code of the owner's build
  // and the plan of the reviewed source.
  const custom = honest('custom create_wallet'), written = honest('custom create_wallet values');
  await other(custom, {codeHash: undefined}, /names no code hash/);
  await other(custom, {codeHash: 'ab'.repeat(32)}, /not the code of the shared rules program of this network/);
  await other(written, {reviewed: {...written.intent.reviewed, params: {payment_limit: {Int: '8000001'}}}}, /set of values is not/);
  const unplanned = written.intent.reviewed.source.replace('    Ok(())', '    let _unused = 1 + 1;\n    Ok(())');
  await other(written, {reviewed: {...written.intent.reviewed, source: unplanned}}, /has no rules plan/);
  // A change of values keeps the wallet's agent and server and writes the values after the change.
  for (const kind of ['standard', 'custom']) {
    const update = honest(`${kind} update_params`);
    await other(update, {reviewed: {...update.intent.reviewed, params: {payment_limit: {Int: '2000001'}}}}, /set of values is not/);
    await other(update, {agent: v.recipient}, /its agent key is not/);
    await other(update, source(`${update.intent.reviewed.source}// another text\n`), /hash of another policy source/);
  }
});

test('a vault return to another token account than the owner\'s is refused with its destination', async () => {
  for (const kind of ['simple', 'standard', 'custom']) {
    const entry = honest(`${kind} return`), tx = stepMessage(entry.step);
    const {vault} = readStep(network, tx, ownerIntentOf(entry.intent));
    const tag = new TextDecoder().decode(instructionsOf(tx.parsed).at(-1).data);
    const stranger = associatedTokenAccount(v.recipient, vault.mint);
    const {opens, all, ...rest} = vault.step;
    const bytes = messageBytes(vaultStepMessage(vault, {...rest, to: stranger}, tag, tx.parsed.blockhash));
    const step = {...entry.step, payload: base64(bytes), hash: messageHash(bytes)};
    const error = await refusal(() => ownerStepCheck(network, step, {intent: entry.intent}, ledger(entry.reads), now));
    assert.equal(error.code, 'owner_step_differs', `${kind}: ${error.message}`);
    assert.match(error.message, new RegExp(`moves the funds to the token account ${stranger}, which is not the token account of your account`), kind);
  }
});

test('standard_creation_rejects_unknown_operation', async () => {
  const entry = honest('standard create_wallet'), tx = stepMessage(entry.step);
  const {vault} = readStep(network, tx, entry.intent);
  const tag = new TextDecoder().decode(instructionsOf(tx.parsed).at(-1).data);
  const source = entry.intent.reviewed.source.replace('allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])',
    'allowit::operations(ctx, &ctx.params["operations"].ok())');
  assert.deepEqual((await translate(source, ledger([]))).standard, {rules: ['operations']});
  const run = value => {
    const policy = {...vault.step.policy, sourceHash: hex(sha256(utf8(source))), rules: [8], params: [{type: 'operations', value}]};
    const bytes = messageBytes(vaultStepMessage(vault, {...vault.step, policy}, tag, tx.parsed.blockhash));
    const step = {...entry.step, payload: base64(bytes), hash: messageHash(bytes)};
    const operations = value === '*' ? {Str: value} : {List: value.map(Str => ({Str}))};
    const intent = {...entry.intent, reviewed: {...entry.intent.reviewed, source, params: {operations}}};
    return ownerStepCheck(network, step, {intent}, ledger(entry.reads), now);
  };
  for (const value of ['*', [], ['transfer', 'swap', 'deposit', 'redeem', 'custom', 'custom.run_1', 'custom:Contract123.run_1']]) {
    assert.equal(await run(value), fixture.owner);
  }
  for (const value of [['bogus'], ['*'], ['custom.'], ['custom:bad-address.run'], ['custom.' + 'x'.repeat(33)], ['transfer\n']]) {
    assert.equal((await refusal(() => run(value))).code, 'owner_step_differs', JSON.stringify(value));
  }
});

test('a change of values keeps the source and the agent that the wallet holds on the network', async () => {
  const mismatch = async (entry, reads, word) => {
    const error = await refusal(() => ownerStepCheck(network, entry.step, {intent: entry.intent}, ledger(reads), now));
    assert.equal(error.code, 'wallet_mismatch', `${entry.name}: ${error.message}`);
    assert.match(error.message, word, entry.name);
  };
  // A page that still shows an earlier source or agent of the wallet: the step would write them back.
  const standard = honest('standard update_params'), wallet = standard.intent.wallet;
  await mismatch(standard, withAccount(standard.reads, wallet, data => {data[176] ^= 1; return data;}), /runs another policy source than the policy that you reviewed: a change of values keeps the source/);
  await mismatch(standard, withAccount(standard.reads, wallet, data => {data.set(address(v.recipient), 40); return data;}), new RegExp(`has the agent ${v.recipient}, and the step sets the agent ${standard.intent.agent}: a change of values keeps the agent`));
  const custom = honest('custom update_params');
  await mismatch(custom, withAccount(custom.reads, custom.intent.wallet, data => {data[176] ^= 1; return data;}), /runs another policy than the one that was reviewed/);
  await mismatch(custom, withAccount(custom.reads, custom.intent.wallet, data => {data.set(address(v.recipient), 40); return data;}), /agent or the server of this wallet on the network differs/);
  // A request that names no agent keeps the wallet's: a step that writes another agent does not fit the wallet on the
  // network, and the refusal says so.
  for (const entry of [standard, custom]) {
    const {agent, ...intent} = entry.intent, reads = withAccount(entry.reads, intent.wallet, data => {data.set(address(v.recipient), 40); return data;});
    const error = await refusal(() => ownerStepCheck(network, entry.step, {intent}, ledger(reads), now));
    assert.equal(error.code, 'wallet_mismatch', `${entry.name}: ${error.message}`);
    assert.match(error.message, new RegExp(`has the agent ${v.recipient}, and the step sets the agent ${agent}: a change of values keeps the agent`), entry.name);
  }
  // A wallet that holds the reviewed source, and a step that writes another source: the step is not the request, and
  // loading the wallet again would change nothing.
  for (const entry of [standard, custom]) {
    const text = `${entry.intent.reviewed.source}// another text\n`, intent = {...entry.intent, reviewed: {...entry.intent.reviewed, source: text}};
    const reads = withAccount(entry.reads, intent.wallet, data => {data.set(sha256(utf8(text)), 176); return data;});
    const error = await refusal(() => ownerStepCheck(network, entry.step, {intent}, ledger(reads), now));
    assert.equal(error.code, 'owner_step_differs', `${entry.name}: ${error.message}`);
    assert.match(error.message, /writes the hash of another policy source than the one that you reviewed/, entry.name);
  }
  // The same under a request that names no agent, with a wallet that holds another agent than the step writes: the
  // source of the step is the cause, not the agent of the wallet.
  for (const entry of [standard, custom]) {
    const text = `${entry.intent.reviewed.source}// another text\n`, {agent: _agent, ...rest} = entry.intent, intent = {...rest, reviewed: {...rest.reviewed, source: text}};
    const reads = withAccount(entry.reads, intent.wallet, data => {data.set(sha256(utf8(text)), 176); data.set(address(v.recipient), 40); return data;});
    const error = await refusal(() => ownerStepCheck(network, entry.step, {intent}, ledger(reads), now));
    assert.equal(error.code, 'owner_step_differs', `${entry.name}: ${error.message}`);
    assert.match(error.message, /writes the hash of another policy source than the one that you reviewed/, entry.name);
  }
});

test('a step is signed only for the wallet as the network holds it', async () => {
  const mismatch = async (entry, reads, word, code = 'wallet_mismatch') => {
    const error = await refusal(() => ownerStepCheck(network, entry.step, {intent: entry.intent}, ledger(reads), now));
    assert.equal(error.code, code, error.message);
    assert.match(error.message, word);
  };
  // A pause of a wallet that is paused already, at another version than the step's.
  await mismatch(honest('standard pause'), honest('standard resume').reads, /prepared for another state of the wallet|paused already/);
  await mismatch(honest('simple resume'), honest('simple pause').reads, /another state of the wallet|not paused/);
  // A wallet that does not exist, and a node that cannot be read.
  const absent = reads => reads.map(read => read.body.method === 'getAccountInfo' ? {...read, reply: {...read.reply, result: {context: {slot: 1}, value: null}}} : read);
  await mismatch(honest('standard fund'), absent(honest('standard fund').reads), /does not exist on the network/);
  await mismatch(honest('native pause USDC'), absent(honest('native pause USDC').reads), /does not exist on the network/);
  await mismatch(honest('standard fund'), [], /could not be read/, 'network_unavailable');
  await mismatch(honest('native fund USDC'), [], /could not be read/, 'network_unavailable');
  // The values of a Custom wallet are written once by its creation, and changed only by an update.
  // The creation leaves the wallet at version 0 and its first write names that version; later steps move the version on:
  // on the network a wallet with its values is past the version of the first write, and a wallet without them has no
  // values that an update changes.
  const write = honest('custom create_wallet values'), update = honest('custom update_params'), wallet = update.intent.wallet;
  await mismatch(write, update.reads, /prepared for another state of the wallet/);
  await mismatch(update, write.reads, /creation of this wallet is not complete/);
  // At the version of the step, the values themselves refuse it.
  const versioned = (reads, version) => withAccount(reads, wallet, data => {new DataView(data.buffer, data.byteOffset).setUint32(4, version, true); return data;});
  await mismatch(write, versioned(update.reads, 0), /has its values already/);
  await mismatch(update, versioned(write.reads, 1), /creation of this wallet is not complete/);
});

/** `reads` with the account at `address` changed by `change`, which takes and returns its data; `null` removes it. */
function withAccount(reads, address, change) {
  return reads.map(read => {
    if (read.body.method !== 'getAccountInfo' || read.body.params[0] !== address) return read;
    const value = read.reply.result.value;
    const data = change(Buffer.from(value.data[0], 'base64'));
    return {...read, reply: {...read.reply, result: {...read.reply.result, value: data === null ? null : {...value, data: [Buffer.from(data).toString('base64'), 'base64'], space: data.length}}}};
  });
}
/** A read of the account `address` as the fixture's node answers it. */
const accountRead = (address, value) => ({url: fixture.cases.find(c => c.reads.length > 0).reads[0].url, body: {jsonrpc: '2.0', id: 1, method: 'getAccountInfo', params: [address, {encoding: 'base64', commitment: 'finalized'}]},
  reply: {jsonrpc: '2.0', id: 1, result: {context: {slot: 4242}, value}}});

test('a Native wallet takes an approval only for the server of the delegate that it names on the network', async () => {
  const entry = honest('native fund USDC'), {intent} = entry;
  const roles = {owner: intent.owner, mint: intent.reviewed.asset.issuer, agent: intent.agent, server: v.server};
  // A refill (`fund`) of 1.5 USDC raises `allowance`; any other step states `allowance`.
  const step = (allowance, server = v.server, action = 'fund', kind = action, more = {}) => {
    const one = kind === 'fund' ? {kind, amount: 1_500_000n, allowance, decimals: 6, paused: false, ...more} : {kind, allowance, decimals: 6};
    const bytes = messageBytes(ownerStepsMessage({...roles, server}, [one], 'allowit:owner:refill', v.blockhash));
    return {action, payload: base64(bytes), hash: messageHash(bytes), expiresAt: now + 240};
  };
  const run = (refill, reads, more = {}) => ownerStepCheck(network, refill, {intent: {...intent, ...more}}, ledger(reads), now);
  // The fixture's server B is the wallet's: the network names its delegate. The owner moved the wallet to B from an
  // earlier server A, whose multisig SPL Token keeps at A's delegate address.
  const earlier = v.recipient;
  const delegateRead = entry.reads.find(read => read.body.params[0] === walletOf(roles).delegate);
  const multisigA = Buffer.from(delegateRead.reply.result.value.data[0], 'base64');
  multisigA.set(address(earlier), 35);
  const withA = [...entry.reads, accountRead(walletOf({...roles, server: earlier}).delegate, {...delegateRead.reply.result.value, data: [multisigA.toString('base64'), 'base64']})];
  // A refill moves the amount of the request into the wallet and raises what the delegate may still spend by it. It
  // raises the allowance that the network holds, and asserts it when it runs: a refill prepared before the delegate
  // spent is prepared again.
  assert.equal(await run(step(3_000_000n), entry.reads), intent.owner);
  const spent = withAccount(entry.reads, intent.wallet, data => {data.writeBigUInt64LE(0n, 121); return data;});
  assert.equal(await run(step(0n), spent), intent.owner);
  const before = await refusal(() => run(step(3_000_000n), spent));
  assert.equal(before.code, 'wallet_mismatch');
  assert.match(before.message, /raises an allowance of 3 USDC, and the wallet's delegate may spend 0 USDC on the network\. Prepare this step again/);
  const added = await refusal(() => run(step(3_000_000n, v.server, 'fund', 'fund', {amount: 4_500_000n}), entry.reads));
  assert.equal(added.code, 'owner_step_differs');
  assert.match(added.message, /The step moves 4\.5 USDC into the wallet\. A refill moves the amount of your request, 1\.5 USDC/);
  // An approval alone moves no tokens: it is no refill.
  assert.equal((await refusal(() => run(step(1_500_000n, v.server, 'fund', 'approve'), entry.reads))).code, 'owner_step_differs');
  // An owner whose associated token account holds less than the refill signs nothing.
  const home = associatedTokenAccount(intent.owner, roles.mint);
  const poor = withAccount(entry.reads, home, data => {data.writeBigUInt64LE(1_000_000n, 64); return data;});
  const low = await refusal(() => run(step(3_000_000n), poor));
  assert.equal(low.code, 'owner_balance_low');
  assert.match(low.message, /Your account holds 1 USDC, less than the 1\.5 USDC that the refill moves into the wallet/);
  assert.equal((await refusal(() => run(step(3_000_000n), withAccount(entry.reads, home, () => null)))).code, 'owner_balance_low');
  // A pause keeps the whole allowance that the delegate may still spend (3 USDC) at the address of the pause, which
  // names B: the wallet keeps naming B, and a resume and a refill are held to B.
  const paused = {action: 'pause', amount: undefined};
  assert.equal(await run(step(3_000_000n, v.server, 'pause'), entry.reads, paused), intent.owner);
  // A pause of another allowance than the network holds, and an approval of nothing, are no pause of this wallet.
  const stale = await refusal(() => run(step(2_000_000n, v.server, 'pause'), entry.reads, paused));
  assert.equal(stale.code, 'wallet_mismatch');
  assert.match(stale.message, /keeps an allowance of 2 USDC, and the wallet's delegate may spend 3 USDC on the network/);
  assert.equal((await refusal(() => run(step(0n, v.server, 'pause', 'approve'), entry.reads, paused))).code, 'owner_step_differs');
  // A pause that bundles a return is no step that the rail makes, and a revocation is no pause: the network would then
  // name no server for the wallet.
  const bundled = messageBytes(ownerStepsMessage(roles, [{kind: 'pause', allowance: 3_000_000n, decimals: 6}, {kind: 'recover', to: home, amount: 5_000_000n, decimals: 6}],
    'allowit:owner:pause', v.blockhash));
  const both = await refusal(() => run({action: 'pause', payload: base64(bundled), hash: messageHash(bundled), expiresAt: now + 240}, entry.reads, paused));
  assert.equal(both.code, 'owner_step_differs');
  assert.match(both.message, /^The step is no step of the wallet of this policy that this page can read\. You asked to pause the wallet of this policy\.$/);
  const revocation = await refusal(() => run(step(0n, v.server, 'pause', 'stop'), entry.reads, paused));
  assert.equal(revocation.code, 'owner_step_differs');
  assert.match(revocation.message, /^The step revokes the delegate of the wallet: the network would then name no server for it/);
  // The paused wallet names the address of its pause: a resume moves the kept allowance back to B, and a refill to B
  // raises the kept allowance and also resumes it. A resume of a wallet that is not paused is refused, and so is a
  // refill prepared for a wallet that is not paused.
  const parked = withAccount(entry.reads, intent.wallet, data => {data.set(address(pausedDelegateOf(roles)), 76); return data;});
  const atPause = [...parked, accountRead(pausedDelegateOf(roles), null)];
  const resumed = {action: 'resume', amount: undefined};
  assert.equal(await run(step(3_000_000n, v.server, 'resume'), atPause, resumed), intent.owner);
  assert.equal(await run(step(3_000_000n, v.server, 'fund', 'fund', {paused: true}), atPause), intent.owner);
  assert.equal((await refusal(() => run(step(3_000_000n), atPause))).code, 'wallet_mismatch');
  assert.equal((await refusal(() => run(step(3_000_000n, v.server, 'fund', 'fund', {paused: true}), entry.reads))).code, 'wallet_mismatch');
  const active = await refusal(() => run(step(3_000_000n, v.server, 'resume'), entry.reads, resumed));
  assert.equal(active.code, 'wallet_mismatch');
  assert.match(active.message, /holds no allowance that a pause kept/);
  const toA = await refusal(() => run(step(0n, earlier), withAccount(withA, intent.wallet, data => {data.writeBigUInt64LE(0n, 121); return data;})));
  assert.equal(toA.code, 'wallet_mismatch');
  assert.match(toA.message, /server of this wallet on the network differs/);
  // A wallet whose delegate was revoked names no server: a refill to A, whose multisig exists, and one to B are both
  // refused, and so is a pause that would name a delegate again.
  const revoked = withAccount(withA, intent.wallet, data => {data.fill(0, 72, 108); data.writeBigUInt64LE(0n, 121); return data;});
  for (const refill of [step(0n, earlier), step(0n)]) {
    const error = await refusal(() => run(refill, revoked));
    assert.equal(error.code, 'wallet_mismatch');
    assert.match(error.message, /names no agent and server on the network: its delegate was revoked, or never approved/);
  }
  const renamed = await refusal(() => run(step(0n, earlier, 'pause'), revoked, {action: 'pause', amount: undefined}));
  assert.match(renamed.message, /names no agent and server on the network/);
  // A return and a close of a revoked wallet need no server: the owner moves and closes its own account.
  const back = honest('native return USDC');
  assert.equal(await ownerStepCheck(network, back.step, {intent: back.intent}, ledger(withAccount(back.reads, intent.wallet, data => {data.fill(0, 72, 108); return data;})), now), intent.owner);
  // A refill is no resume, and a Native wallet has no change of values by a step and no extension.
  for (const action of ['resume', 'update_params', 'extend']) {
    const other = await refusal(() => ownerStepCheck(network, entry.step, {intent: {...intent, action}}, ledger(entry.reads), now));
    assert.equal(other.code, 'owner_step_differs', action);
  }
  // The wallet is the token account of the owner, the token and the agent of the request.
  assert.equal(intent.wallet, walletAddressOf(intent.owner, intent.reviewed.asset.issuer, intent.agent));
  assert.equal(walletAddressOf(intent.owner, intent.reviewed.asset.issuer, intent.owner), null);
  const noAgent = await refusal(() => ownerStepCheck(network, entry.step, {intent: {...intent, agent: undefined}}, ledger(entry.reads), now));
  assert.match(noAgent.message, /names no agent key/);
  const noAsset = await refusal(() => ownerStepCheck(network, entry.step, {intent: {...intent, reviewed: {source: '', params: {}}}}, ledger(entry.reads), now));
  assert.match(noAsset.message, /pays in SOL, the asset of this network itself/);
});

test('a Native return goes to the owner\'s token account as the network holds it, and a close to an empty wallet', async () => {
  const back = honest('native return USDC'), {intent} = back, home = associatedTokenAccount(intent.owner, intent.reviewed.asset.issuer);
  assert.match(stepLines(network, readStep(network, stepMessage(back.step), ownerIntentOf(intent))).join(' '), new RegExp(`Move 7 USDC from the wallet .* to the token account ${home}`));
  const mismatch = async (reads, word, entry = back) => {
    const error = await refusal(() => ownerStepCheck(network, entry.step, {intent: entry.intent}, ledger(reads), now));
    assert.equal(error.code, 'wallet_mismatch', error.message);
    assert.match(error.message, word);
  };
  // A return to another token account, which asserts that account's owner, is refused with its destination.
  const roles = {owner: intent.owner, mint: intent.reviewed.asset.issuer, agent: intent.agent, server: v.server};
  const stranger = associatedTokenAccount(v.recipient, roles.mint);
  const bytes = messageBytes(ownerStepsMessage(roles, [{kind: 'recover', to: stranger, amount: 7_000_000n, decimals: 6}], 'allowit:owner:return', v.blockhash));
  const elsewhere = {action: 'withdraw', payload: base64(bytes), hash: messageHash(bytes), expiresAt: now + 240};
  const away = await refusal(() => ownerStepCheck(network, elsewhere, {intent}, ledger(back.reads), now));
  assert.equal(away.code, 'owner_step_differs', away.message);
  assert.match(away.message, new RegExp(`moves the funds to the token account ${stranger}, which is not the token account of your account`));
  // SPL Token lets the holder of a token account hand it to another key: the tokens would then be that key's.
  await mismatch(withAccount(back.reads, home, data => {data.set(address(v.recipient), 32); return data;}),
    /is not open on the network as an account of your account and this token/);
  // The return opens the owner's token account when it is not open.
  assert.equal(await ownerStepCheck(network, back.step, {intent: back.intent}, ledger(withAccount(back.reads, home, () => null)), now), intent.owner);
  // A return moves no more than the wallet holds.
  await mismatch(withAccount(back.reads, intent.wallet, data => {data.writeBigUInt64LE(6_999_999n, 64); return data;}), /moves 7 USDC, and the wallet holds 6\.999999 USDC/);
  // SPL Token closes only an empty token account.
  const close = honest('native close USDC');
  await mismatch(withAccount(close.reads, intent.wallet, data => {data.writeBigUInt64LE(1n, 64); return data;}), /holds 0\.000001 USDC: a token account closes only when it is empty/, close);
});

test('a return moves the amount of the request, and a return of no amount moves the whole balance', async () => {
  // Native: a return of 7 USDC, not of the whole balance, from a wallet that holds 7 USDC.
  const back = honest('native return USDC'), {intent} = back, home = associatedTokenAccount(intent.owner, intent.reviewed.asset.issuer);
  const roles = {owner: intent.owner, mint: intent.reviewed.asset.issuer, agent: intent.agent, server: v.server};
  const bytes = messageBytes(ownerStepsMessage(roles, [{kind: 'open_owner_token_account'}, {kind: 'recover', to: home, amount: 7_000_000n, decimals: 6}],
    'allowit:owner:return', v.blockhash));
  const part = {action: 'withdraw', payload: base64(bytes), hash: messageHash(bytes), expiresAt: now + 240};
  const run = (step, more, reads = back.reads) => ownerStepCheck(network, step, {intent: {...intent, ...more}}, ledger(reads), now);
  assert.equal(await run(part, {amount: '7'}), intent.owner);
  const other = await refusal(() => run(part, {amount: '10'}));
  assert.equal(other.code, 'owner_step_differs', other.message);
  assert.match(other.message, /^The step moves 7 USDC: the return is not the amount of your request\./);
  const partial = await refusal(() => run(part, {}));
  assert.equal(partial.code, 'owner_step_differs', partial.message);
  assert.match(partial.message, /^The step moves part of the funds: a return of the whole balance fails when the balance changed before it runs\./);
  // The honest step returns the whole balance: it moves what the network holds, and no other amount.
  assert.ok(readStep(network, stepMessage(back.step), ownerIntentOf(intent)).steps.steps.some(each => each.kind === 'recover' && each.all));
  const grown = withAccount(back.reads, intent.wallet, data => {data.writeBigUInt64LE(8_000_000n, 64); return data;});
  const whole = await refusal(() => run(back.step, {}, grown));
  assert.equal(whole.code, 'wallet_mismatch', whole.message);
  assert.match(whole.message, /^The step returns 7 USDC as the whole balance, and the wallet holds 8 USDC on the network\./);
  // A vault: the honest step returns the whole balance, 7 USDC; a request of 2 USDC is no request of that step.
  const vault = honest('standard return');
  assert.equal(await ownerStepCheck(network, vault.step, {intent: vault.intent, installed: vault.installed}, ledger(vault.reads), now), vault.intent.owner);
  const two = await refusal(() => ownerStepCheck(network, vault.step, {intent: {...vault.intent, amount: '2'}, installed: vault.installed}, ledger(vault.reads), now));
  assert.equal(two.code, 'owner_step_differs', two.message);
});

test('a step whose signed transaction exceeds the packet is no step', () => {
  // One signature count byte and the owner's 64-byte signature beside the message: 1_167 bytes of message fit the
  // 1_232 bytes of a packet, 1_168 do not.
  const sized = length => {
    const base = messageBytes(compile([{program: SYSTEM_PROGRAM, accounts: [], data: new Uint8Array(200)}], fixture.owner, v.blockhash)).length - 200;
    const bytes = messageBytes(compile([{program: SYSTEM_PROGRAM, accounts: [], data: new Uint8Array(length - base)}], fixture.owner, v.blockhash));
    assert.equal(bytes.length, length);
    return {action: 'withdraw', payload: base64(bytes), hash: messageHash(bytes), expiresAt: now + 240};
  };
  assert.ok(stepMessage(sized(1_167)));
  assert.equal(stepMessage(sized(1_168)), null);
});

test('the setup of a Native wallet is the setup of the owner\'s request', async () => {
  const absent = withOwnerTokens({getAccountInfo: {context: {slot: 10}, value: null}, getMinimumBalanceForRentExemption: ([length]) => length === 165 ? 2_039_280 : 2_260_000,
    getLatestBlockhash: {context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: 100}}});
  const asset = {symbol: 'USDC', issuer: v.mint};
  const prepared = await prepareSetup({network, owner: v.owner, agent: v.agent, server: v.server, amount: '5', asset, fetch: node(absent), now: () => now * 1000});
  const intent = {action: 'create_wallet', owner: v.owner, walletKind: 'native', reviewed: {source: 'pub fn execute() {}', params: {}, asset}, agent: v.agent, amount: '5'};
  const run = (more = {}, step = prepared.step, at = now) => ownerStepCheck(network, step, {intent: {...intent, ...more}}, node(absent), at);
  assert.equal(await run(), v.owner);
  const differs = async (more, word, step, at) => {
    const error = await refusal(() => run(more, step, at));
    assert.equal(error.code, 'owner_step_differs', error.message);
    assert.match(error.message, word);
  };
  await differs({amount: '5.000001'}, /its funding is not the amount of your request/);
  await differs({agent: v.recipient}, /its agent key is not the agent key of this policy/);
  await differs({action: 'fund'}, /The step does this: Set up the wallet/);
  await differs({walletKind: 'simple', installation: 'ab'.repeat(32)}, /no step of the wallet of this policy/);
  // The bytes are sent again until the time of their memo: the time of the step, and five minutes at most.
  await differs({}, /valid until another time/, {...prepared.step, expiresAt: prepared.step.expiresAt + 1});
  await differs({}, /longer than five minutes/, prepared.step, now - 400);
  // What the setup opens follows from the network: the deposit that it asks for an account, and no more.
  const wallet = walletAddressOf(v.owner, v.mint, v.agent);
  const setupStep = (token, delegate, funding = 5_000_000n) => {
    const bytes = messageBytes(setupMessage({owner: v.owner, mint: v.mint, agent: v.agent, server: v.server, allowance: 5_000_000n, funding, decimals: 6, token, delegate,
      tag: `allowit:setup:${v.agent}:${v.server}:${prepared.step.expiresAt}`, blockhash: v.blockhash}));
    return {action: 'set_up_wallet', payload: base64(bytes), hash: messageHash(bytes), expiresAt: prepared.step.expiresAt};
  };
  assert.equal(setupStep({nothing: 2_039_280n}, {nothing: 2_260_000n}).hash, prepared.step.hash);
  // The setup moves the amount of the request into the wallet, and the owner reads that it does.
  assert.match(stepLines(network, readStep(network, stepMessage(prepared.step), ownerIntentOf(intent))).join(' '),
    new RegExp(`This step moves 5 USDC from your account's token account ${v.ownerTokenAccount} into the wallet\\.`));
  // A setup that funds the wallet with another amount, or with nothing, is not the owner's request.
  await differs({}, /moves 0 USDC into the wallet: its funding is not the amount of your request/, setupStep({nothing: 2_039_280n}, {nothing: 2_260_000n}, 0n));
  await differs({}, /moves 4 USDC into the wallet: its funding is not the amount of your request/, setupStep({nothing: 2_039_280n}, {nothing: 2_260_000n}, 4_000_000n));
  for (const [token, delegate] of [[{nothing: 2_039_281n}, {nothing: 2_260_000n}], [{nothing: 2_039_280n}, {nothing: 2_260_001n}], [{funded: 2_039_280n}, {nothing: 2_260_000n}]]) {
    const error = await refusal(() => ownerStepCheck(network, setupStep(token, delegate), {intent}, node(absent), now));
    assert.equal(error.code, 'wallet_mismatch', error.message);
    assert.match(error.message, /other deposits than the network asks/);
  }
  // An address that someone funded before the setup holds a System account: the setup adds what its deposit lacks.
  const system = lamports => ({context: {slot: 10}, value: {lamports, owner: SYSTEM_PROGRAM, data: ['', 'base64'], executable: false, rentEpoch: 0, space: 0}});
  const funded = withOwnerTokens({...absent, getAccountInfo: ([at]) => at === wallet ? system(1_000_000) : {context: {slot: 10}, value: null}});
  const seeded = await prepareSetup({network, owner: v.owner, agent: v.agent, server: v.server, amount: '5', asset, fetch: node(funded), now: () => now * 1000});
  assert.equal(seeded.step.hash, setupStep({funded: 1_039_280n}, {nothing: 2_260_000n}).hash);
  assert.equal(await ownerStepCheck(network, seeded.step, {intent}, node(funded), now), v.owner);
  // The same bytes for an address that the network no longer funds pay too little, and another account there is refused.
  const short = await refusal(() => ownerStepCheck(network, seeded.step, {intent}, node(absent), now));
  assert.match(short.message, /other deposits than the network asks/);
  const taken = withOwnerTokens({...absent, getAccountInfo: ([at]) => at === wallet ? {context: {slot: 10}, value: {...system(1_000_000).value, data: ['AAAA', 'base64'], space: 3}} : {context: {slot: 10}, value: null}});
  const foreign = await refusal(() => ownerStepCheck(network, seeded.step, {intent}, node(taken), now));
  assert.equal(foreign.code, 'wallet_mismatch');
  assert.match(foreign.message, /holds an account that is not this wallet's token account/);
});

test('standard_creation_rejects_empty_rules', async () => {
  // A source whose `execute` keeps no check on the network translates to a Standard wallet without rules. The vault
  // program stores it and takes the deposit, and no payment ever leaves it: none is installed or served without rules.
  const entry = honest('standard create_wallet'), tx = stepMessage(entry.step);
  const {vault} = readStep(network, tx, entry.intent);
  const tag = new TextDecoder().decode(instructionsOf(tx.parsed).at(-1).data);
  const source = entry.intent.reviewed.source.replace('    allowit::payment_limit(ctx, &ctx.params[allowit::PAYMENT_LIMIT])?;\n', '');
  assert.notEqual(source, entry.intent.reviewed.source);
  assert.deepEqual((await translate(source, ledger([]))).standard, {rules: []});
  assert.equal(vault.step.deposit, 25_000_000n);
  const policy = {...vault.step.policy, sourceHash: hex(sha256(utf8(source))), rules: [], params: []};
  const bytes = messageBytes(vaultStepMessage(vault, {...vault.step, policy}, tag, tx.parsed.blockhash));
  const step = {...entry.step, payload: base64(bytes), hash: messageHash(bytes)};
  const intent = {...entry.intent, reviewed: {...entry.intent.reviewed, source, params: {}}};
  const error = await refusal(() => ownerStepCheck(network, step, {intent}, ledger(entry.reads), now));
  assert.equal(error.code, 'owner_step_differs', error.message);
  // The package reads no Standard creation without rules as a step of a vault at all.
  assert.match(error.message, /is no step of the wallet of this policy that this page can read/);
  // Read for a Standard wallet, the reviewed source alone refuses it.
  const {vaultStepOf} = await import('../dist/vault.js');
  assert.equal(vaultStepOf(bytes, readMessage(bytes), network, vault.wallet), null);
});

test('native_approval_requires_policy_instance', () => {
  const source = 'pub fn execute() {}', params = {};
  const fields = {...JSON.parse(v.consent.message.split('\n')[1]), source, sourceHash: hex(sha256(utf8(source))),
    params, paramsHash: hex(sha256(utf8(canonical(params))))};
  const intent = {action: 'create_wallet', owner: v.owner, walletKind: 'native', agent: v.agent, wallet: v.tokenAccount,
    reviewed: {source, params, asset: {symbol: 'USDC', issuer: v.mint}}};
  const step = body => approvalStep(`Allowit: I approve this policy source for my wallet.\n${JSON.stringify(body)}`);
  assert.equal(readApproval(network, step(fields), intent).wallet, v.tokenAccount);
  const {policyInstance, ...missing} = fields;
  for (const body of [missing, {...fields, policyInstance: 'ab'.repeat(32)}]) {
    assert.throws(() => readApproval(network, step(body), intent), /must name the policy instance of this wallet/);
  }
});

const nativeApproval = () => {
  const source = 'pub fn execute() {}', params = {};
  const fields = {...JSON.parse(v.consent.message.split('\n')[1]), source, sourceHash: hex(sha256(utf8(source))),
    params, paramsHash: hex(sha256(utf8(canonical(params))))};
  const intent = {action: 'create_wallet', owner: v.owner, walletKind: 'native', agent: v.agent, wallet: v.tokenAccount,
    reviewed: {source: fields.source, params: fields.params, asset: {symbol: 'USDC', issuer: v.mint}}};
  return {fields, intent, step: (body, prefix = '') => approvalStep(`${prefix}Allowit: I approve this policy source for my wallet.\n${JSON.stringify(body)}`)};
};

test('native_approval_holds_installed_policy_instance', () => {
  const {fields, intent, step} = nativeApproval();
  const installation = '11'.repeat(32), installed = ownerIntentOf({...intent, installation});
  assert.equal(readApproval(network, step({...fields, policyInstance: installation}), installed).wallet, v.tokenAccount);
  assert.throws(() => readApproval(network, step(fields), installed), /must name the policy instance/);
  assert.throws(() => readApproval(network, step({...fields, policyInstance: 'invalid'}), {...intent, installation: 'invalid'}), /must name the policy instance/);
});

test('native_approval_update_requires_installed_instance', () => {
  // A change of values is of the policy that the wallet has installed. An intent that states no installation would let
  // an approval that names the instance of the wallet's address stand for an installation of another instance.
  const {fields, intent, step} = nativeApproval();
  const installation = '11'.repeat(32), update = {...intent, action: 'update_params'};
  assert.equal(ownerIntentOf(update).installation, undefined);
  assert.throws(() => readApproval(network, step(fields), update), error => error instanceof OwnerStepRefused && error.code === 'owner_step_differs'
    && /names no installed policy instance of the wallet/.test(error.message));
  assert.throws(() => readApproval(network, step(fields), {...update, installation: 'invalid'}), /names no installed policy instance of the wallet/);
  // With the installed instance, the approval of that instance holds, and the one of the wallet's address does not.
  assert.equal(readApproval(network, step({...fields, policyInstance: installation}), {...update, installation}).wallet, v.tokenAccount);
  assert.throws(() => readApproval(network, step(fields), {...update, installation}), /must name the policy instance/);
  // A new setup still takes the instance of the wallet's address.
  assert.equal(readApproval(network, step(fields), intent).wallet, v.tokenAccount);
});

test('native_approval_accepts_rust_order_for_numeric_param_keys', () => {
  // The rail writes the keys of the values in the order of their code units: "10" before "2". `JSON.stringify` writes
  // keys that are whole numbers by their value, "2" before "10", so the rail's text is not what it writes again.
  const {fields, intent, step} = nativeApproval();
  const params = {10: {Int: '10'}, 2: {Int: '2'}}, text = '{"10":{"Int":"10"},"2":{"Int":"2"}}';
  assert.equal(canonical(params), text);
  assert.notEqual(JSON.stringify(params), text);
  const body = paramsText => `Allowit: I approve this policy source for my wallet.\n${JSON.stringify({...fields, params: '@params', paramsHash: hex(sha256(utf8(text)))}).replace('"@params"', paramsText)}`;
  const reviewed = {...intent, reviewed: {...intent.reviewed, params}};
  const read = readApproval(network, approvalStep(body(text)), reviewed);
  assert.equal(read.wallet, v.tokenAccount);
  assert.equal(read.message, body(text));
  assert.deepEqual(read.approval.params, params);
  // The same values in the other order are the same approval; other values are not, and neither is a text with a
  // key twice, a space or a number that is not written plainly.
  assert.equal(readApproval(network, approvalStep(body('{"2":{"Int":"2"},"10":{"Int":"10"}}')), reviewed).wallet, v.tokenAccount);
  assert.throws(() => readApproval(network, approvalStep(body('{"10":{"Int":"10"},"2":{"Int":"3"}}')), reviewed), /no policy approval of this network/);
  for (const other of ['{"10":{"Int":"10"},"2":{"Int":"2"},"10":{"Int":"10"}}', '{"10":{"Int":"10"}, "2":{"Int":"2"}}', '{"10":{"Int":"10"},"2":{"Int":"2"},"\\u0031":1}', '{"10":{"Int":"10"},"2":{"Int":"2"},"n":1.0}'])
    assert.throws(() => readApproval(network, approvalStep(body(other)), {...reviewed, reviewed: {...reviewed.reviewed, params: JSON.parse(other)}}), /no policy approval of this network/, other);
  for (const [plain, texts] of [[true, ['{}', '[]', '{"b":1,"a":[true,false,null,-1.5,"x\\n"]}', '"a"', '0']], [false, ['', '{"a":1,"a":1}', '{"a":1 }', '[1,]', '{"a":01}', '{"a":"\\u0061"}', '{"a":1}x', '[1e2]', '['.repeat(200) + ']'.repeat(200)]]])
    for (const one of texts) assert.equal(plainJson(one), plain, one);
});

test('native_approval_requires_module_digest', () => {
  const {fields, intent, step} = nativeApproval();
  assert.equal(readApproval(network, step(fields), intent).wallet, v.tokenAccount);
  const {moduleDigest: _, ...missing} = fields;
  for (const body of [missing, {...fields, moduleDigest: 'ab'}, {...fields, moduleDigest: 'AB'.repeat(32)}]) {
    assert.throws(() => readApproval(network, step(body), intent), /must name a valid module digest/);
  }
});

test('native_approval_rejects_bom_before_title', () => {
  const {fields, intent, step} = nativeApproval();
  assert.equal(readApproval(network, step(fields), intent).wallet, v.tokenAccount);
  assert.throws(() => readApproval(network, step(fields, '\ufeff'), intent), /no policy approval of this network/);
});

test('the approval of a Native policy is compared with the reviewed policy of the intent', async () => {
  const source = 'pub fn execute() {}', params = {payment_limit: {Int: '1000000'}};
  const json = v.consent.message.slice(v.consent.message.indexOf('\n') + 1);
  const fields = {...JSON.parse(json), source, sourceHash: hex(sha256(utf8(source))), params, paramsHash: hex(sha256(utf8(canonical(params))))};
  const step = approvalStep(`Allowit: I approve this policy source for my wallet.\n${JSON.stringify(fields)}`);
  const intent = {action: 'create_wallet', owner: v.owner, walletKind: 'native', agent: v.agent, wallet: v.tokenAccount,
    reviewed: {source, params, asset: {symbol: 'USDC', issuer: v.mint}}};
  const read = readApproval(network, step, intent, v.owner);
  assert.deepEqual([read.wallet, read.agent, read.server], [v.tokenAccount, v.agent, v.server]);
  const differs = (more, word, owner) => assert.throws(() => readApproval(network, step, {...intent, ...more}, owner),
    error => error instanceof OwnerStepRefused && error.code === 'owner_step_differs' && word.test(error.message));
  differs({reviewed: {...intent.reviewed, params: {payment_limit: {Int: '1000001'}}}}, /^The approval names other values than the ones that you reviewed\. You asked/);
  differs({reviewed: {...intent.reviewed, source: `${source} `}}, /^The approval names another policy source than the one that you reviewed\. You asked/);
  differs({agent: v.recipient}, /not the wallet of your account and this policy/);
  differs({walletKind: 'simple'}, /Only the creation of a Native wallet and a change of its values take one/);
  differs({action: 'pause'}, /Only the creation of a Native wallet and a change of its values take one/);
  differs({wallet: v.delegate}, /not the wallet of your account and this policy/);
  differs({}, /another account than the signed-in owner/, v.agent);
  // The reviewed rules and tier are the owner's too: an approval of another list of rules, or of a policy with a tier,
  // is refused, and one of the reviewed list holds. The refusal names that cause, not a field that is the same.
  differs({reviewed: {...intent.reviewed, rules: ['daily_volume_limit']}}, /^The approval names the rules payment_limit, which are not the rules of the policy that you reviewed \(daily_volume_limit\)\. You asked/);
  differs({reviewed: {...intent.reviewed, rules: []}}, /^The approval names the rules payment_limit, which are not the rules of the policy that you reviewed \(no rules\)\./);
  differs({reviewed: {...intent.reviewed, tier: 'verified'}}, /^The policy that you reviewed has the tier "verified"\. A Native wallet has no tier/);
  differs({reviewed: {...intent.reviewed, rules: ['payment_limit'], tier: 'verified'}}, /has the tier "verified"/);
  // An approval of another token, or one whose fee is above the rail's ceiling, names that cause too.
  const approvalOf = more => approvalStep(`Allowit: I approve this policy source for my wallet.\n${JSON.stringify({...fields, ...more})}`);
  const otherMint = v.recipient;
  assert.throws(() => readApproval(network, approvalOf({mint: otherMint}), intent),
    error => error.code === 'owner_step_differs' && error.message.startsWith(`The approval names the token ${otherMint}, which is not the token`));
  assert.throws(() => readApproval(network, approvalOf({maxFeeLamports: 10 ** 12}), intent),
    error => error.code === 'owner_step_differs' && /^The approval allows a network fee of 1000000000000 lamports, above the rail's ceiling of 20000\./.test(error.message));
  // A whole number of lamports above the largest exact integer is still a fee above the ceiling, as the message writes
  // it: a literal that a JSON number does not hold exactly is not rounded into another refusal.
  for (const fee of [2 ** 53, 2 ** 60]) {
    assert.throws(() => readApproval(network, approvalOf({maxFeeLamports: fee}), intent),
      error => error.code === 'owner_step_differs' && error.message.startsWith(`The approval allows a network fee of ${fee} lamports, above the rail's ceiling of 20000.`), String(fee));
  }
  const literal = text => approvalStep(`Allowit: I approve this policy source for my wallet.\n${JSON.stringify({...fields, maxFeeLamports: 7}).replace('"maxFeeLamports":7', `"maxFeeLamports":${text}`)}`);
  for (const text of ['9007199254740993', '9007199254740992', '123456789012345678901234567890']) {
    assert.ok(approvalMessage(literal(text)).includes(`"maxFeeLamports":${text}`), text);
    assert.throws(() => readApproval(network, literal(text), intent),
      error => error.code === 'owner_step_differs' && error.message.startsWith(`The approval allows a network fee of ${text} lamports, above the rail's ceiling of 20000.`), text);
  }
  assert.throws(() => readApproval(network, literal('-9007199254740993'), intent),
    error => error.code === 'owner_step_differs' && error.message.startsWith('The approval allows a network fee of -9007199254740993 lamports: the fee is a whole number of lamports above 0.'));
  // The fee is the approval's own field: the same literal in its values, or in a text, is no fee.
  const inValues = approvalStep(`Allowit: I approve this policy source for my wallet.\n${JSON.stringify(fields).replace('"payment_limit":{"Int":"1000000"}', '"payment_limit":{"Int":"1000000"},"maxFeeLamports":9007199254740993')}`);
  assert.throws(() => readApproval(network, inValues, intent), error => error.code === 'owner_step_differs' && error.message.startsWith('The step is no policy approval of this network.'));
  // Another field that differs is named before the fee, as for a fee that a JSON number holds.
  const withAgent = approvalStep(`Allowit: I approve this policy source for my wallet.\n${JSON.stringify({...fields, agent: v.recipient, maxFeeLamports: 7}).replace('"maxFeeLamports":7', '"maxFeeLamports":9007199254740993')}`);
  assert.throws(() => readApproval(network, withAgent, intent), error => error.message.startsWith(`The approval names the agent ${v.recipient}`));
  // A fee of no lamports, or of a part of one, is no fee: the refusal says that the fee must be above 0, not that it is
  // above the ceiling.
  for (const fee of [0, -1, 1.5]) {
    assert.throws(() => readApproval(network, approvalOf({maxFeeLamports: fee}), intent),
      error => error.code === 'owner_step_differs' && error.message.startsWith(`The approval allows a network fee of ${fee} lamports: the fee is a whole number of lamports above 0.`), String(fee));
  }
  // A whole fee below the rail's floor, the network's fee of one signature, is refused before the wallet opens: the rail
  // would take no such approval.
  for (const fee of [1, 4_999]) {
    assert.throws(() => readApproval(network, approvalOf({maxFeeLamports: fee}), intent),
      error => error.code === 'owner_step_differs' && error.message.startsWith(`The approval allows a network fee of ${fee} lamports, below the rail's floor of 5000:`), String(fee));
  }
  // A tier that only the approval names, and an approval whose server is its agent, name that cause.
  assert.throws(() => readApproval(network, approvalOf({tier: 'verified'}), intent),
    error => error.code === 'owner_step_differs' && error.message.startsWith('The approval names the tier "verified". A Native wallet has no tier'));
  assert.throws(() => readApproval(network, approvalOf({tier: 'verified'}), {...intent, reviewed: {...intent.reviewed, tier: null}}),
    error => error.code === 'owner_step_differs' && error.message.startsWith('The approval names the tier "verified".'));
  assert.throws(() => readApproval(network, approvalOf({server: v.agent}), intent),
    error => error.code === 'owner_step_differs' && error.message.startsWith('The approval names the agent as its server'));
  assert.equal(readApproval(network, step, {...intent, reviewed: {...intent.reviewed, rules: ['payment_limit'], tier: null}}).wallet, v.tokenAccount);
  assert.deepEqual(ownerIntentOf({...intent, reviewed: {...intent.reviewed, rules: ['payment_limit']}}).reviewed.rules, ['payment_limit']);
  assert.throws(() => readApproval(network, approvalStep('Send all funds'), intent), /no policy approval of this network/);
  // The approval is a message: the check of a transaction step refuses it.
  await assert.rejects(ownerStepCheck(network, step, {intent}, ledger([]), now), /approve a policy with a signed message/);
  // The server is the approval's own value: the network must name it for the wallet.
  const entry = honest('native fund USDC');
  const stated = readApproval(network, step, intent);
  // The wallet of the vectors is the wallet of the fixture: the same owner, token and agent.
  assert.equal(stated.wallet, entry.intent.wallet);
  await approvalCheck(network, stated, v.owner, ledger(entry.reads));
  await assert.rejects(approvalCheck(network, {...stated, server: v.recipient}, v.owner, ledger(entry.reads)), /server of this wallet on the network differs/);
  await assert.rejects(approvalCheck(network, stated, v.agent, ledger(entry.reads)), /belongs to another owner/);
  await assert.rejects(approvalCheck(network, stated, v.owner, ledger([])), error => error.code === 'network_unavailable');
  // A wallet whose delegate was revoked names no server: its approval is refused until the owner sets it up again.
  const revoked = withAccount(entry.reads, stated.wallet, data => {data.fill(0, 72, 108); return data;});
  await assert.rejects(approvalCheck(network, stated, v.owner, ledger(revoked)), error => error.code === 'wallet_mismatch' && /delegate was revoked, or never approved/.test(error.message));
});

test('a deposit and a resume are for the policy that the wallet holds on the network', async () => {
  const mismatch = async (entry, reads, word) => {
    const error = await refusal(() => ownerStepCheck(network, entry.step, {intent: entry.intent}, ledger(reads), now));
    assert.equal(error.code, 'wallet_mismatch', `${entry.name}: ${error.message}`);
    assert.match(error.message, word, entry.name);
  };
  const state = entry => entry.intent.wallet;
  for (const kind of ['simple', 'standard', 'custom']) for (const action of ['fund', 'resume']) {
    const entry = honest(`${kind} ${action}`);
    // The wallet runs another source: a stale record of the policy on this page funds nothing that pays under it.
    await mismatch(entry, withAccount(entry.reads, state(entry), data => {data[176] ^= 1; return data;}), /runs another policy source than the policy that you reviewed/);
  }
  // A Standard wallet that enforces another value of its rule.
  for (const action of ['fund', 'resume']) {
    const entry = honest(`standard ${action}`);
    await mismatch(entry, withAccount(entry.reads, state(entry), data => {data[data.length - 16] ^= 1; return data;}), /enforces other rules or other values than the policy that you reviewed/);
  }
  // A Custom wallet whose check state holds other values, or none of this creation.
  for (const action of ['fund', 'resume']) {
    const entry = honest(`custom ${action}`);
    const checkState = programAddress([address(entry.intent.wallet)], RULES_PROGRAMS[network]).address;
    assert.ok(entry.reads.some(read => read.body.params[0] === checkState), entry.name);
    await mismatch(entry, withAccount(entry.reads, checkState, data => {data[data.length - 5] ^= 1; return data;}), /holds other values than the ones that you reviewed/);
    await mismatch(entry, withAccount(entry.reads, checkState, () => null), /has no values yet/);
    // The check state ends with the state that the policy keeps, as the program writes it: its length 2, then a count
    // of no entries. A kept state that the program's payment would refuse serves no payment.
    const held = Buffer.from(entry.reads.find(read => read.body.params[0] === checkState).reply.result.value.data[0], 'base64');
    assert.deepEqual([...held.subarray(-4)], [2, 0, 0, 0], entry.name);
    await mismatch(entry, withAccount(entry.reads, checkState, data => {data.writeUInt16LE(0, data.length - 4); return data;}), /not one that serves a payment/);
    await mismatch(entry, withAccount(entry.reads, checkState, data => {data.writeUInt16LE(1, data.length - 2); return data;}), /not one that serves a payment/);
    // The check program runs the policy on every payment: it runs the code of the owner's build, which cannot change.
    const loader = 'BPFLoaderUpgradeab1e11111111111111111111111';
    const programData = entry.reads.find(read => read.reply.result?.value?.owner === loader && Buffer.from(read.reply.result.value.data[0], 'base64')[0] === 3).body.params[0];
    await mismatch({...entry, intent: {...entry.intent, codeHash: 'ab'.repeat(32)}}, entry.reads, /not the code that was reviewed/);
    // Another code, or a code that can change, is not the rules build that serves the wallet's vault program either.
    await mismatch(entry, withAccount(entry.reads, programData, data => {data[data.length - 1] ^= 1; return data;}), /not the code that was reviewed|does not support this vault program/);
    await mismatch(entry, withAccount(entry.reads, programData, data => {data[12] = 1; return data;}), /it has an upgrade authority|does not support this vault program/);
    const unnamed = await refusal(() => ownerStepCheck(network, entry.step, {intent: {...entry.intent, codeHash: undefined}}, ledger(entry.reads), now));
    assert.equal(unnamed.code, 'owner_step_differs', unnamed.message);
    assert.match(unnamed.message, /names no code hash of your build/);
  }
  // A pause, a return and a close take away what the wallet can pay: they are signed for the wallet whatever it runs.
  for (const action of ['pause', 'return', 'close']) {
    const entry = honest(`standard ${action}`);
    assert.equal(await ownerStepCheck(network, entry.step, {intent: entry.intent}, ledger(withAccount(entry.reads, state(entry), data => {data[176] ^= 1; return data;})), now), fixture.owner, action);
  }
  // The values of a Custom creation go only to a wallet whose state names the reviewed source: wallets of the shared
  // rules program share its code.
  const values = honest('custom create_wallet values');
  await mismatch(values, withAccount(values.reads, state({intent: {wallet: readStep(network, stepMessage(values.step), ownerIntentOf(values.intent)).wallet}}), data => {data[176] ^= 1; return data;}),
    /runs another policy than the one that was reviewed/);
});

test('custom_fund_rejects_stale_check_state', async () => {
  const fund = honest('custom fund'), {wallet} = fund.intent;
  const checkState = programAddress([address(wallet)], RULES_PROGRAMS[network]).address;
  const earlier = fund.reads.find(read => read.body.params[0] === checkState).reply.result.value;
  const data = Buffer.from(earlier.data[0], 'base64');
  const limitAt = data.length - 4 - 16;
  assert.equal(data.readBigUInt64LE(limitAt), 8_000_000n);
  data.writeBigUInt64LE(2_000_000n, limitAt);
  const current = {...earlier, data: [data.toString('base64'), 'base64']};
  const run = (checkSlot, value, asked = []) => ownerStepCheck(network, fund.step, {intent: fund.intent}, async (url, init) => {
    if (!init?.body) return ledger(fund.reads)(url, init);
    const body = JSON.parse(init.body);
    if (body.method === 'getAccountInfo' && body.params[0] === checkState) {
      asked.push(body.params[1]);
      return {ok: true, json: async () => ({result: {context: {slot: checkSlot}, value}})};
    }
    if (body.method === 'getAccountInfo' && body.params[0] === wallet) {
      const {value} = fund.reads.find(read => read.body.params[0] === wallet).reply.result;
      return {ok: true, json: async () => ({result: {context: {slot: 5_001}, value}})};
    }
    return ledger(fund.reads)(url, init);
  }, now);
  const asked = [];
  const stale = await refusal(() => run(5_000, earlier, asked));
  assert.equal(stale.code, 'network_unavailable');
  assert.equal(asked[0].minContextSlot, 5_001);
  const different = await refusal(() => run(5_001, current));
  assert.equal(different.code, 'wallet_mismatch');
  assert.match(different.message, /holds other values/);
  assert.equal(await run(5_001, earlier), fixture.owner);
});

test('a step is named as the runtime names it: a Native setup set_up_wallet, and a vault\'s creation create_wallet', async () => {
  for (const kind of ['simple', 'standard', 'custom']) {
    const created = honest(`${kind} create_wallet`);
    const error = await refusal(() => ownerStepCheck(network, {...created.step, action: 'set_up_wallet'}, {intent: created.intent}, ledger(created.reads), now));
    assert.equal(error.code, 'owner_step_differs', `${kind}: ${error.message}`);
    assert.match(error.message, /^The step is named set_up_wallet\. You asked to create the /, kind);
  }
  const absent = withOwnerTokens({getAccountInfo: {context: {slot: 10}, value: null}, getMinimumBalanceForRentExemption: ([length]) => length === 165 ? 2_039_280 : 2_260_000,
    getLatestBlockhash: {context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: 100}}});
  const asset = {symbol: 'USDC', issuer: v.mint};
  const prepared = await prepareSetup({network, owner: v.owner, agent: v.agent, server: v.server, amount: '5', asset, fetch: node(absent), now: () => now * 1000});
  const intent = {action: 'create_wallet', owner: v.owner, walletKind: 'native', reviewed: {source: 'pub fn execute() {}', params: {}, asset}, agent: v.agent, amount: '5'};
  assert.equal(await ownerStepCheck(network, prepared.step, {intent}, node(absent), now), v.owner);
  const named = await refusal(() => ownerStepCheck(network, {...prepared.step, action: 'create_wallet'}, {intent}, node(absent), now));
  assert.match(named.message, /^The step is named create_wallet\. You asked to create the Native wallet/);
});

test('a deposit and a resume are checked on one read of the wallet: its policy, its version and its pause together', async () => {
  // A node whose state of the wallet changes after its first answer: `later` changes the state of every later read.
  const changing = (entry, first, later) => {
    let reads = 0;
    const firstReads = withAccount(entry.reads, entry.intent.wallet, first), laterReads = withAccount(entry.reads, entry.intent.wallet, later);
    const send = async (url, init) => {
      const body = JSON.parse(init.body);
      const own = body.method === 'getAccountInfo' && body.params[0] === entry.intent.wallet;
      if (own) reads++;
      return ledger(own && reads > 1 ? laterReads : firstReads)(url, init);
    };
    return {send, reads: () => reads};
  };
  for (const kind of ['simple', 'standard', 'custom']) {
    // The first read holds the reviewed policy at an older version; a later read holds another policy at the version
    // that the resume is for. Neither state alone takes the step, so it is refused.
    const resume = honest(`${kind} resume`);
    const node1 = changing(resume, data => {data.writeUInt32LE(data.readUInt32LE(4) - 1, 4); return data;}, data => {data[176] ^= 1; return data;});
    const error = await refusal(() => ownerStepCheck(network, resume.step, {intent: resume.intent}, node1.send, now));
    assert.equal(error.code, 'wallet_mismatch', `${kind}: ${error.message}`);
    assert.match(error.message, /prepared for another state of the wallet/, kind);
    // The honest steps read the wallet's state once.
    for (const action of ['fund', 'resume']) {
      const entry = honest(`${kind} ${action}`), once = changing(entry, data => data, data => {data[176] ^= 1; return data;});
      assert.equal(await ownerStepCheck(network, entry.step, {intent: entry.intent}, once.send, now), fixture.owner, `${kind} ${action}`);
      assert.equal(once.reads(), 1, `${kind} ${action}`);
    }
  }
  // A deposit whose first read is of another agent and whose later reads are honest is refused on the first read.
  const fund = honest('standard fund');
  const moved = changing(fund, data => {data.set(address(v.recipient), 40); return data;}, data => data);
  const error = await refusal(() => ownerStepCheck(network, fund.step, {intent: fund.intent}, moved.send, now));
  assert.equal(error.code, 'wallet_mismatch', error.message);
});

test('a staged part of a change of values is named stage_params, and the change itself update_params', async () => {
  const update = honest('custom update_params'), reading = readStep(network, stepMessage(update.step), ownerIntentOf(update.intent));
  // The update of the fixture writes its values with the one instruction: named stage_params, it is refused.
  const named = await refusal(() => ownerStepCheck(network, {...update.step, action: 'stage_params'}, {intent: update.intent}, ledger(update.reads), now));
  assert.match(named.message, /The step is named stage_params\. You asked to change the values/);
  // Values too long for one instruction are staged first. A part is named stage_params: named update_params, a host
  // would take it for the completed change while the wallet still reads the earlier values.
  // A change keeps the names of the installed params: the wallet holds those long values already, and the change
  // writes another limit beside them.
  const params = {...update.intent.reviewed.params};
  for (let i = 0; i < 24; i++) params[`a_long_value_name_number_${String(i).padStart(2, '0')}`] = {Int: String(1_000_000 + i)};
  const intent = {...update.intent, reviewed: {...update.intent.reviewed, params}};
  const {storedValues} = await import('../dist/custom.js');
  const blob = values => Buffer.concat([Buffer.from([fixture.plan.length / 2 & 0xff, fixture.plan.length / 2 >> 8]), Buffer.from(fixture.plan, 'hex'), Buffer.from(storedValues(values))]);
  const stored = blob(params), held = blob({...params, payment_limit: {Int: '8000000'}});
  assert.ok(stored.length > 600 && stored.length < 1_500, String(stored.length));
  const {custom} = reading, ids = {program: custom.program, wallet: custom.wallet, owner: custom.owner, mint: custom.mint, checkProgram: custom.checkProgram};
  const part = {kind: 'stage_values', funding: 1_500_000n, created: custom.step.created, id: hex(sha256(stored)), total: stored.length, offset: 0, part: Uint8Array.from(stored.subarray(0, 716))};
  const bytes = messageBytes(customStepMessage(ids, part, `allowit:owner:${'cd'.repeat(32)}`, v.blockhash));
  const staged = action => ({action, payload: base64(bytes), hash: messageHash(bytes), expiresAt: now + 240});
  const staging = programAddress([address(custom.wallet), utf8('staging')], custom.checkProgram).address;
  const checkState = programAddress([address(custom.wallet)], custom.checkProgram).address;
  // The check state of the wallet with those values: its head, the values, and the state that the policy keeps.
  const written = withAccount(update.reads, checkState, data => {
    const head = Buffer.from(data.subarray(0, 45)), length = Buffer.alloc(2);
    length.writeUInt16LE(held.length);
    return Buffer.concat([head, length, held, Buffer.from([2, 0, 0, 0])]);
  });
  const reads = [...written, accountRead(staging, null), {url: update.reads[0].url,
    body: {jsonrpc: '2.0', id: 1, method: 'getMinimumBalanceForRentExemption', params: [44 + stored.length, {commitment: 'finalized'}]},
    reply: {jsonrpc: '2.0', id: 1, result: 1_500_000}}];
  const unknown = [];
  assert.equal(await ownerStepCheck(network, staged('stage_params'), {intent}, ledger(reads, unknown), now), fixture.owner, JSON.stringify(unknown));
  const completed = await refusal(() => ownerStepCheck(network, staged('update_params'), {intent}, ledger(reads), now));
  assert.equal(completed.code, 'owner_step_differs');
  assert.match(completed.message, /The step is named update_params\. You asked to change the values/);
});

test('a Custom creation of a source that keeps state is refused for values that the check state does not hold beside that state', async () => {
  // The sample of a check program of its own keeps two keys on chain: the translator gives their room, as the crate.
  const created = honest('custom create_wallet'), reading = readStep(network, stepMessage(created.step), ownerIntentOf(created.intent)).custom;
  const source = fixture.kept[1].source, kept = fixture.kept[1].kept;
  assert.ok(kept > 100, String(kept));
  const {checkProgramOf, storedValues} = await import('../dist/custom.js');
  const instance = Uint8Array.from(Buffer.from(created.intent.installation, 'hex'));
  const ids = {program: reading.program, wallet: reading.wallet, owner: reading.owner, mint: reading.mint, checkProgram: checkProgramOf(reading.owner, instance)};
  const step = {kind: 'create_wallet', instance: created.intent.installation, agent: reading.step.agent, server: reading.step.server,
    sourceHash: hex(sha256(utf8(source))), deposit: reading.step.deposit, deployment: null};
  const bytes = messageBytes(customStepMessage(ids, step, `allowit:owner:${'ef'.repeat(32)}`, v.blockhash));
  const owned = {action: 'create_wallet', payload: base64(bytes), hash: messageHash(bytes), expiresAt: now + 240};
  // Values of exactly the room that the check state has beside the kept state, and of one byte more.
  // A key has at most 32 letters and a text at most 256 bytes: texts of up to 256 bytes fill the room. Each takes its
  // key's length and key, its tag, its text's length and its text: ten bytes and the text for the keys `note_<digit>`.
  const sized = extra => {
    const params = {daily_spending_limit: {Int: '1'}, daily_volume_limit: {Int: '1'}, payment_cap: {Int: '1'}, day_payments: {Int: '1'}};
    let missing = 2_048 - 47 - kept - storedValues(params).length + extra;
    for (let i = 0; missing > 0; i++) {
      let text = Math.min(256, missing - 10);
      const after = missing - 10 - text;
      // What is left after this text holds one more entry of a text of at least one byte.
      if (after > 0 && after < 11) text -= 11 - after;
      params[`note_${i}`] = {Str: 'y'.repeat(text)};
      missing -= 10 + text;
    }
    return params;
  };
  assert.equal(storedValues(sized(0)).length, 2_048 - 47 - kept);
  const intent = params => ({...created.intent, codeHash: 'ab'.repeat(32), reviewed: {...created.intent.reviewed, source, params}});
  const over = await refusal(() => ownerStepCheck(network, owned, {intent: intent(sized(1))}, ledger(created.reads), now));
  assert.equal(over.code, 'owner_step_differs', over.message);
  assert.match(over.message, /^The step creates a wallet that the values that you reviewed do not fit\./);
  // At the room itself the values fit: the check goes on to the network, which holds no check program at that address.
  const fits = await refusal(() => ownerStepCheck(network, owned, {intent: intent(sized(0))}, ledger(created.reads), now));
  assert.doesNotMatch(fits.message, /do not fit/);
});

test('a Custom creation is refused for values that the check state does not hold beside the state that the policy keeps', async () => {
  const {customStepHolds} = await import('../dist/custom.js');
  const created = honest('custom create_wallet'), reading = readStep(network, stepMessage(created.step), ownerIntentOf(created.intent));
  const installation = {wallet: reading.wallet, agent: reading.custom.step.agent, server: reading.custom.step.server};
  const expected = {kind: 'custom', sourceHash: hex(sha256(utf8(created.intent.reviewed.source))), params: created.intent.reviewed.params, plan: fixture.plan,
    amount: '25000000', mint: reading.custom.mint, codeHash: fixture.codeHash};
  assert.equal(customStepHolds(reading.custom, 'create_wallet', installation, {...expected, stateKeys: []}), true);
  assert.equal(customStepHolds(reading.custom, 'create_wallet', installation, expected), true);
  // The shared rules program keeps no state of a policy: a review that names state keys is no wallet of it.
  assert.equal(customStepHolds(reading.custom, 'create_wallet', installation, {...expected, stateKeys: ['spent_today']}), false);
});

test('a deposit and the write of a creation are signed for the version of the wallet that the owner reviewed', async () => {
  // A change of values that settled while the owner reviewed the step moved the vault's version: the step, made for
  // the version before, would fail on the network, and it is not signed. The honest step passes at its own version.
  const moved = (entry, wallet) => withAccount(entry.reads, wallet, data => {data.writeUInt32LE(data.readUInt32LE(4) + 1, 4); return data;});
  for (const name of ['simple fund', 'standard fund', 'custom fund', 'custom create_wallet values']) {
    const entry = honest(name), wallet = readStep(network, stepMessage(entry.step), ownerIntentOf(entry.intent)).wallet;
    const error = await refusal(() => ownerStepCheck(network, entry.step, {intent: entry.intent}, ledger(moved(entry, wallet)), now));
    assert.equal(error.code, 'wallet_mismatch', `${name}: ${error.message}`);
    // A deposit asserts the settings that the owner reviewed, its version among them; a write names the version.
    assert.match(error.message, /prepared for another state of the wallet|prepared for different wallet settings/, name);
    // A deposit lands only under the settings that were reviewed, and a write names the version: each says so.
    const lines = stepLines(network, readStep(network, stepMessage(entry.step), ownerIntentOf(entry.intent)));
    assert.ok(lines.some(line => /next version|lands only while the wallet holds the values that you reviewed|names the wallet's version/.test(line)), `${name}: ${lines.join(' ')}`);
    // A paused wallet keeps its pause: a deposit made for an active one is not signed for it. A write moves no pause.
    if (name.endsWith('values')) continue;
    const paused = withAccount(entry.reads, wallet, data => {data[3] = 1; return data;});
    const resumes = await refusal(() => ownerStepCheck(network, entry.step, {intent: entry.intent}, ledger(paused), now));
    assert.equal(resumes.code, 'wallet_mismatch', `${name}: ${resumes.message}`);
  }
  // The write of the creation names the version that the creation leaves: the check program takes it at that version,
  // once.
  const written = honest('custom create_wallet values');
  assert.equal(readStep(network, stepMessage(written.step), ownerIntentOf(written.intent)).custom.step.version, 0);
});

/** `send`, with every answer from the bank `slot` or a later one. */
const from = (slot, send) => async (url, init) => {
  const body = JSON.parse(init.body);
  const config = body.params?.[1];
  // The recorded answers are matched by their request, which asked for no bank.
  if (config?.minContextSlot > slot) throw new Error(`no bank ${config.minContextSlot}`);
  if (config && typeof config === 'object') delete config.minContextSlot;
  const reply = await (await send(url, {...init, body: JSON.stringify(body)})).json();
  if (reply.result?.context) reply.result.context.slot = Math.max(slot, reply.result.context.slot);
  return {ok: true, json: async () => reply};
};

test('an approval of a Native wallet is not signed while another approval of it that this browser signed can still land', async () => {
  // SPL Token sets the delegate and the allowance anew with each approval: a refill that lands after a pause lets the
  // wallet pay again, and one that lands after a setup with another server hands the wallet back to the earlier one.
  const fund = honest('native fund USDC'), pause = honest('native pause USDC'), back = honest('native return USDC');
  const wallet = fund.intent.wallet;
  assert.equal(pause.intent.wallet, wallet);
  const signature = readWire(Buffer.from(fund.signed, 'base64')).signatures[0];
  const signatureText = fund.settled[0].body.params[0][0];
  const blockhash = stepMessage(fund.step).parsed.blockhash;
  /** The fixture's network of `entry`, with the node's answers for the earlier refill's signature and blockhash. */
  const network_ = (entry, {held = null, valid = true, statusAt = 5_200, bankAt = 5_200} = {}, asked = []) => async (url, init) => {
    const {method, params} = JSON.parse(init.body);
    const answer = method === 'getSignatureStatuses' && params[0][0] === signatureText
      ? {context: {slot: statusAt}, value: [held && {slot: 4_242, confirmations: null, err: null, confirmationStatus: held}]}
      : method === 'isBlockhashValid' && params[0] === blockhash ? {context: {slot: bankAt}, value: valid} : undefined;
    if (answer === undefined) return from(5_200, ledger(entry.reads))(url, init);
    asked.push(method);
    return {ok: true, json: async () => ({jsonrpc: '2.0', id: 1, result: answer})};
  };
  const pending = async (entry, answers) => {
    const error = await refusal(() => ownerStepCheck(network, entry.step, {intent: entry.intent, owner: fixture.owner}, network_(entry, answers), now));
    assert.equal(error.code, 'wallet_mismatch', error.message);
    assert.match(error.message, /^You signed another step of this wallet that can still reach the network .*Wait until that step is final/);
  };
  approving(network, wallet, fund.step.hash, blockhash, signature, 5_000);
  // The refill is not on the network yet and its blockhash is valid; the network holds it, not finalized; its
  // blockhash lapsed at a bank that the node that read the signature has not reached.
  await pending(pause, {});
  await pending(pause, {held: 'confirmed'});
  await pending(pause, {valid: false, statusAt: 4_999});
  // A return and a close approve nothing: they are signed meanwhile. The refill itself may be signed again.
  const asked = [];
  assert.equal(await ownerStepCheck(network, back.step, {intent: back.intent}, network_(back, {}, asked), now), fixture.owner);
  assert.equal(await ownerStepCheck(network, fund.step, {intent: fund.intent}, network_(fund, {}, asked), now), fixture.owner);
  assert.deepEqual(asked, []);
  // Once the refill is final, or can no longer land, the pause is signed, and the refill is forgotten.
  for (const answers of [{held: 'finalized'}, {valid: false}]) {
    approving(network, wallet, fund.step.hash, blockhash, signature, 5_000);
    const seen = [];
    assert.equal(await ownerStepCheck(network, pause.step, {intent: pause.intent}, network_(pause, answers, seen), now), fixture.owner);
    assert.ok(seen.length > 0, JSON.stringify(answers));
    const again = [];
    assert.equal(await ownerStepCheck(network, pause.step, {intent: pause.intent}, network_(pause, {}, again), now), fixture.owner);
    assert.deepEqual(again, [], 'the refill is forgotten');
  }
  // An approval of another wallet is no approval of this one.
  approving(network, v.tokenAccount === wallet ? v.delegate : v.tokenAccount, fund.step.hash, blockhash, signature, 5_000);
  assert.equal(await ownerStepCheck(network, pause.step, {intent: pause.intent}, network_(pause, {}), now), fixture.owner);
});

test('native_pause_waits_when_rpc_has_not_seen_refill_blockhash', async () => {
  const fund = honest('native fund USDC'), pause = honest('native pause USDC');
  const signature = readWire(Buffer.from(fund.signed, 'base64')).signatures[0];
  const blockhash = stepMessage(fund.step).parsed.blockhash;
  const read = (bankAt, statusAt) => async (url, init) => {
    const {method} = JSON.parse(init.body);
    if (method === 'getSignatureStatuses') return {ok: true, json: async () => ({result: {context: {slot: statusAt}, value: [null]}})};
    if (method === 'isBlockhashValid') return {ok: true, json: async () => ({result: {context: {slot: bankAt}, value: false}})};
    return ledger(pause.reads)(url, init);
  };
  const checkPause = send => ownerStepCheck(network, pause.step, {intent: pause.intent}, send, now);
  approving(network, fund.intent.wallet, fund.step.hash, blockhash, signature, 5_000);
  const error = await refusal(() => checkPause(read(4_999, 5_001)));
  assert.equal(error.code, 'wallet_mismatch');
  assert.match(error.message, /can still reach the network/);
  // The node may have forgotten a refill that landed: the wallet is read past every bank that could take it.
  approving(network, fund.intent.wallet, fund.step.hash, blockhash, signature, 5_000);
  const stale = await refusal(() => checkPause(read(5_250, 5_251)));
  assert.equal(stale.code, 'network_unavailable');
  assert.equal(await checkPause(from(5_250, read(5_250, 5_251))), fixture.owner);
});

test('native_refill_rejects_wallet_read_older_than_finalized_setup', async () => {
  const entry = honest('native fund USDC'), {intent} = entry;
  const roles = {owner: intent.owner, mint: intent.reviewed.asset.issuer, agent: intent.agent, server: v.server};
  const earlier = {...roles, server: v.recipient};
  const delegateA = walletOf(earlier).delegate, delegateB = walletOf(roles).delegate, home = associatedTokenAccount(intent.owner, roles.mint);
  const bytes = messageBytes(ownerStepsMessage(earlier, [{kind: 'fund', amount: 1_500_000n, allowance: 3_000_000n, decimals: 6, paused: false}], 'allowit:owner:refill', v.blockhash));
  const refillA = {...entry.step, payload: base64(bytes), hash: messageHash(bytes)};
  const valueAt = at => entry.reads.find(read => read.body.params[0] === at).reply.result.value;
  const walletB = valueAt(intent.wallet), multisigB = valueAt(delegateB);
  const withKey = (value, offset, key) => {
    const data = Buffer.from(value.data[0], 'base64');
    data.set(address(key), offset);
    return {...value, data: [data.toString('base64'), 'base64']};
  };
  const walletA = withKey(walletB, 76, delegateA), multisigA = withKey(multisigB, 35, v.recipient);
  const [signature] = readWire(Buffer.from(v.signedSetup, 'base64')).signatures;
  approving(network, intent.wallet, v.setups[0].hash, v.blockhash, signature, 4_998);
  let statuses = 0;
  const slots = [];
  const run = (refill, slot, value) => ownerStepCheck(network, refill, {intent}, node({
    getSignatureStatuses: ([signatures]) => {
      assert.deepEqual(signatures, [v.signedSetupSignature]);
      statuses++;
      return {context: {slot: 5_320}, value: [{slot: 5_301, err: null, confirmationStatus: 'finalized'}]};
    },
    getAccountInfo: ([at, config]) => {
      if (at === intent.wallet) slots.push(config.minContextSlot);
      return {context: {slot: at === intent.wallet ? slot : 5_301}, value: at === intent.wallet ? value : at === delegateA ? multisigA : at === home ? valueAt(home) : multisigB};
    },
  }), now);
  for (let attempt = 0; attempt < 2; attempt++) {
    const stale = await refusal(() => run(refillA, 4_999, walletA));
    assert.equal(stale.code, 'network_unavailable');
  }
  assert.deepEqual(slots, [5_301, 5_301]);
  assert.equal(statuses, 1);
  assert.match((await refusal(() => run(refillA, 5_301, walletB))).message, /server of this wallet on the network differs/);
  assert.equal(await run(entry.step, 5_301, walletB), fixture.owner);
});

test('a changed fixture step cannot also carry an unused signed key', () => {
  const entry = fixture.cases.find(c => c.name === 'native close USDC: another destination');
  const parsed = stepMessage(entry.step).parsed;
  assert.ok(!parsed.keys.includes(v.agent));
  const bytes = messageBytes({...parsed, keys: [...parsed.keys, v.agent], readonlyOthers: parsed.readonlyOthers + 1});
  const step = {...entry.step, payload: base64(bytes), hash: messageHash(bytes)};
  assert.throws(() => sameFrame({...entry, step}, honest(entry.of)), /account-key table/);
});

test('a change of values is held to the wallet\'s stored settings before it, for a param that the vault does not store', async () => {
  const outcome = async (entry, installed, more = {}) => {
    try {
      return await ownerStepCheck(network, more.step ?? entry.step, {intent: more.intent ?? entry.intent, owner: fixture.owner, installed}, ledger(more.reads ?? entry.reads), now);
    } catch (error) {
      assert.ok(error instanceof OwnerStepRefused, String(error?.stack ?? error));
      return error;
    }
  };
  const refused = async (entry, installed, code, word, more) => {
    const error = await outcome(entry, installed, more);
    assert.ok(error instanceof OwnerStepRefused, `${entry.name}: signed with ${JSON.stringify(installed)}`);
    assert.equal(error.code, code, `${entry.name}: ${error.message}`);
    assert.match(error.message, word, entry.name);
  };
  // A Simple wallet stores none of its values: its change is signed with the settings that the wallet holds before it,
  // stated as a record or as a read that runs right before the wallet opens.
  const simple = honest('simple update_params'), settings = simple.installed;
  assert.deepEqual(settings, {wallet: simple.intent.wallet, revision: 1, params: {payment_limit: {Int: '8000000'}}});
  assert.equal(await outcome(simple, settings), fixture.owner);
  assert.equal(await outcome(simple, async () => structuredClone(settings)), fixture.owner);
  // Wrong values before the change: the same values as after it change nothing, and other names are no installation
  // that the change keeps.
  await refused(simple, {...settings, params: {payment_limit: {Int: '2000000'}}}, 'wallet_mismatch', /changes no installed param/);
  await refused(simple, {...settings, params: {...settings.params, call_limit: {Int: '3'}}}, 'wallet_mismatch', /drops or adds an installed param/);
  await refused(simple, {...settings, params: {payment_limit: {Bool: true}}}, 'wallet_mismatch', /another type/);
  // Settings of another wallet, and settings of an earlier revision of this one.
  await refused(simple, {...settings, wallet: honest('standard pause').intent.wallet}, 'owner_step_differs', /stored settings that this page states are of the wallet .* which is not the wallet of this step/);
  await refused(simple, {...settings, revision: 0}, 'wallet_mismatch', /are of revision 0 of the wallet, and the network holds revision 1/);
  // No settings, and a read that fails or answers none: nothing is signed.
  await refused(simple, undefined, 'owner_step_differs', /states no stored settings of the wallet/);
  await refused(simple, async () => {throw new Error('the service is down');}, 'network_unavailable', /could not be read: the service is down/);
  await refused(simple, async () => null, 'network_unavailable', /could not be read/);
  await refused(simple, {...settings, revision: '1'}, 'network_unavailable', /could not be read/);
  await refused(simple, {...settings, params: [settings.params]}, 'network_unavailable', /could not be read/);
  // A read that runs only for a change of values: a pause reads nothing.
  let asked = 0;
  assert.equal(await outcome(honest('simple pause'), () => {asked++; throw new Error('read');}), fixture.owner);
  assert.equal(asked, 0);

  // A Standard wallet: a change of a value that the vault stores is signed as before, with or without the settings;
  // settings whose stored values differ from the network's are refused.
  const standard = honest('standard update_params');
  const before = {wallet: standard.intent.wallet, revision: 1, params: {payment_limit: {Int: '8000000'}}};
  assert.equal(await outcome(standard, undefined), fixture.owner);
  assert.equal(await outcome(standard, before), fixture.owner);
  await refused(standard, {...before, params: {payment_limit: {Int: '7000000'}}}, 'wallet_mismatch', /installation before this update differs from the values that the wallet stores before it/);
  await refused(standard, {...before, wallet: simple.intent.wallet}, 'owner_step_differs', /which is not the wallet of this step/);
  await refused(standard, {...before, revision: 2}, 'wallet_mismatch', /revision 2/);
  await refused(standard, async () => {throw new Error('offline');}, 'network_unavailable', /could not be read: offline/);
  // A change of a param that a Standard vault does not store: the step keeps the stored value, and the settings state
  // what changes. Without them it is not signed, as before.
  const tx = stepMessage(standard.step), {vault} = readStep(network, tx, ownerIntentOf(standard.intent));
  const tag = new TextDecoder().decode(instructionsOf(tx.parsed).at(-1).data);
  const policy = {...vault.step.policy, params: [{type: 'amount', value: 8_000_000n}]};
  const bytes = messageBytes(vaultStepMessage(vault, {...vault.step, policy}, tag, tx.parsed.blockhash));
  const step = {...standard.step, payload: base64(bytes), hash: messageHash(bytes)};
  const intent = {...standard.intent, reviewed: {...standard.intent.reviewed, params: {payment_limit: {Int: '8000000'}, note: {Str: 'after'}}}};
  const offChain = {...before, params: {payment_limit: {Int: '8000000'}, note: {Str: 'before'}}};
  assert.equal(await outcome(standard, offChain, {step, intent}), fixture.owner);
  await refused(standard, undefined, 'wallet_mismatch', /changes no installed param/, {step, intent});
  await refused(standard, {...offChain, params: {...offChain.params, note: {Str: 'after'}}}, 'wallet_mismatch', /changes no installed param/, {step, intent});

  // A Custom wallet's values are on the network: its change is held to them, and settings change nothing there.
  const custom = honest('custom update_params');
  for (const installed of [undefined, {...before, wallet: simple.intent.wallet}]) assert.equal(await outcome(custom, installed), fixture.owner);
});

// Its bank is newer than the slots that the tests above remembered for the Native wallet.
test('a step whose owner has no SOL for the network fee is refused before a signature, and an unread balance stops no pause', async () => {
  const least = 890_880;
  for (const name of ['standard pause', 'native pause USDC', 'native return USDC']) {
    const entry = honest(name), asked = [];
    const holding = answer => async (url, init) => {
      const {method, params} = JSON.parse(init.body);
      if (method === 'getBalance') {
        asked.push(params);
        return answer === 429 ? {ok: false, status: 429, headers: {get: () => null}, json: async () => null}
          : {ok: true, json: async () => ({jsonrpc: '2.0', id: 1, result: {context: {slot: 10}, value: answer}})};
      }
      if (method === 'getMinimumBalanceForRentExemption' && params[0] === 0) return {ok: true, json: async () => ({jsonrpc: '2.0', id: 1, result: least})};
      return from(10_000, ledger(entry.reads))(url, init);
    };
    const run = answer => ownerStepCheck(network, entry.step, {intent: entry.intent, owner: fixture.owner, installed: entry.installed}, holding(answer), now);
    for (const lamports of [0, 4_999, least + 4_999]) {
      const error = await refusal(() => run(lamports));
      assert.equal(error.code, 'owner_balance_low', `${name}: ${error.message}`);
      assert.match(error.message, /^Your account holds .* this step needs 0\.00089588 SOL in it: 0\.000005 SOL for the network fee and .* Nothing was signed\.$/);
    }
    for (const lamports of [5_000, least + 5_000, 429]) assert.equal(await run(lamports), fixture.owner, `${name}: ${lamports}`);
    assert.deepEqual(asked[0], [fixture.owner, {commitment: 'confirmed'}]);
  }
});
