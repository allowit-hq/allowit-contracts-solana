// The check of an owner step against the owner's intent (`dist/owner-intent.js`), with the steps that the rail crate
// makes (`tests/fixtures/owner-steps.json`) and the rail's own policy translator (`dist/policy-translator.wasm`).
import assert from 'node:assert/strict';
import test from 'node:test';
import {base64, hex, sha256, utf8} from '../dist/bytes.js';
import {messageBytes} from '../dist/message.js';
import {approvalStep, canonical, messageHash, ownerStepsMessage, prepareSetup, walletAddressOf, walletOf} from '../dist/native-wallet.js';
import {OwnerStepRefused, approvalCheck, asked, ownerIntentOf, ownerStepCheck, readApproval, readStep, stepLines, stepMessage} from '../dist/owner-intent.js';
import {translate} from '../dist/policy-translator.js';
import {associatedTokenAccount} from '../dist/vault.js';
import {fixture, honest, ledger, node, v} from './helpers.mjs';

const {network, now} = fixture;
const check = (entry, more = {}) => ownerStepCheck(network, entry.step, {intent: entry.intent, owner: fixture.owner, ...more}, ledger(entry.reads), now);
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
  assert.deepEqual(read, {standard: {rules: ['payment_limit']}, custom: {plan: fixture.plan, keys: ['payment_limit']}});
  // A source that is no policy makes no wallet, and a source whose on-chain part no plan expresses has none.
  const none = await translate('fn main() {}', ledger([]));
  assert.ok('error' in none.standard && 'error' in none.custom, JSON.stringify(none));
  const own = await translate(sample.intent.reviewed.source.replace('    Ok(())', '    let _unused = 1 + 1;\n    Ok(())'), ledger([]));
  assert.ok('refusal' in own.custom, JSON.stringify(own));
});

test('every honest step of the crate passes the check for its intent, with the reads that the fixture states', async () => {
  const cases = fixture.cases.filter(c => !c.refusal);
  assert.ok(cases.length >= 20, `the fixture holds ${cases.length} honest steps`);
  for (const entry of cases) {
    const unknown = [];
    try {
      assert.equal(await ownerStepCheck(network, entry.step, {intent: entry.intent, owner: fixture.owner}, ledger(entry.reads, unknown), now), fixture.owner);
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
  for (const name of ['standard update_params', 'custom update_params', 'custom create_wallet values']) assert.ok(honest(name), name);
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
  // A host that states no token for a vault leaves it to the step's listed token.
  const {asset: _asset, ...reviewed} = entry.intent.reviewed;
  assert.equal(await ownerStepCheck(network, entry.step, {intent: {...entry.intent, reviewed}}, ledger(entry.reads), now), fixture.owner);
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
  await other(custom, {codeHash: 'ab'.repeat(32)}, /not the code that was reviewed/, 'wallet_mismatch');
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
  await mismatch(honest('custom create_wallet values'), honest('custom update_params').reads, /has its values already/);
  await mismatch(honest('custom update_params'), honest('custom create_wallet values').reads, /creation of this wallet is not complete/);
});

test('a Native wallet takes only the server that the network names for it, or that its owner set it up with', async () => {
  const entry = honest('native fund USDC'), {intent} = entry;
  const at = address => entry.reads.find(read => read.body.params[0] === address);
  const [wallet, delegate] = [at(intent.wallet), entry.reads.find(read => read.body.params[0] !== intent.wallet)];
  const data = Buffer.from(wallet.reply.result.value.data[0], 'base64');
  const withData = (read, bytes) => ({...read, reply: {...read.reply, result: {...read.reply.result, value: {...read.reply.result.value, data: [Buffer.from(bytes).toString('base64'), 'base64']}}}});
  // The step is honest for a wallet whose delegate may still spend 3 USDC: with another allowance on the network the
  // approval is another amount than the owner's funding gives.
  const spent = Buffer.from(data);
  spent.writeBigUInt64LE(2_000_000n, 121);
  const error = await refusal(() => ownerStepCheck(network, entry.step, {intent}, ledger([withData(wallet, spent), delegate]), now));
  assert.equal(error.code, 'owner_step_differs');
  assert.match(error.message, /spend up to 4\.5 USDC\. With your funding, the allowance of this wallet is 3\.5 USDC/);
  // A stopped wallet names no delegate. The step's server is the one that the owner's account set the wallet up with:
  // its delegate account exists. The refill then approves the funding alone.
  const stopped = Buffer.from(data);
  stopped.fill(0, 72, 76);
  stopped.writeBigUInt64LE(0n, 121);
  const roles = {owner: intent.owner, mint: intent.reviewed.asset.issuer, agent: intent.agent, server: v.server};
  const refill = (allowance, server = v.server) => {
    const bytes = messageBytes(ownerStepsMessage({...roles, server}, [{kind: 'approve', allowance, decimals: 6}], 'allowit:owner:refill', v.blockhash));
    return {action: 'fund', payload: base64(bytes), hash: messageHash(bytes), expiresAt: now + 240};
  };
  assert.equal(await ownerStepCheck(network, refill(1_500_000n), {intent}, ledger([withData(wallet, stopped), delegate]), now), intent.owner);
  // Another server's delegate address holds no account: the owner never set the wallet up with it.
  const foreign = walletOf({...roles, server: v.recipient}).delegate;
  const none = {...delegate, body: {...delegate.body, params: [foreign, delegate.body.params[1]]}, reply: {...delegate.reply, result: {context: {slot: 1}, value: null}}};
  const refused = await refusal(() => ownerStepCheck(network, refill(1_500_000n, v.recipient), {intent}, ledger([withData(wallet, stopped), delegate, none]), now));
  assert.equal(refused.code, 'wallet_mismatch');
  assert.match(refused.message, /never set it up with the server that the step names/);
  // A wallet with a delegate keeps that delegate's server.
  const moved = await refusal(() => ownerStepCheck(network, refill(4_500_000n, v.recipient), {intent}, ledger([wallet, delegate, none]), now));
  assert.match(moved.message, /server of this wallet on the network differs/);
  // A Native wallet has no resume and no extension of its own.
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
  assert.match(noAsset.message, /names no token/);
  // A return goes to the owner's own token account of the wallet's token.
  assert.match(stepLines(network, readStep(network, stepMessage(honest('native return USDC').step), ownerIntentOf(honest('native return USDC').intent)))[0],
    new RegExp(associatedTokenAccount(intent.owner, intent.reviewed.asset.issuer)));
});

test('the setup of a Native wallet is the setup of the owner\'s request', async () => {
  const absent = {getAccountInfo: {context: {slot: 10}, value: null}, getMinimumBalanceForRentExemption: ([length]) => length === 165 ? 2_039_280 : 2_260_000,
    getLatestBlockhash: {context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: 100}}};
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
  differs({reviewed: {...intent.reviewed, params: {payment_limit: {Int: '1000001'}}}}, /another policy source, other values/);
  differs({reviewed: {...intent.reviewed, source: `${source} `}}, /another policy source, other values/);
  differs({agent: v.recipient}, /not the wallet of your account and this policy/);
  differs({walletKind: 'simple'}, /Only the creation of a Native wallet and a change of its values take one/);
  differs({action: 'pause'}, /Only the creation of a Native wallet and a change of its values take one/);
  differs({wallet: v.delegate}, /not the wallet of your account and this policy/);
  differs({}, /another account than the signed-in owner/, v.agent);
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
});
