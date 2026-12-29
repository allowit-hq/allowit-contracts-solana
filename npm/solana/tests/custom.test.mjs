import assert from 'node:assert/strict';
import test from 'node:test';
import {existsSync, readFileSync} from 'node:fs';
import {join} from 'node:path';
import {keccak_256} from '@noble/hashes/sha3';
import {creationGuard, node, snapshot, v} from './helpers.mjs';

const {base64, concat, hex, sha256, u32, u64, unbase64} = await import('../dist/bytes.js');
const {address, compileOwnerStep: compile, messageBytes, ownerStepInstructions, readMessage} = await import('../dist/message.js');
/** The instructions of an owner's step after its price of zero, which every step of the crate names first. */
const instructionsOf = message => ownerStepInstructions(message).instructions;
const {UPGRADEABLE_LOADER, checkBufferOf, checkProgramOf, checkStagingOf, checkStateOf, customStepHolds, customStepMessage, customStepOf,
  customStepRefusal, describeCustomStep, planKeys, storedValues} = await import('../dist/custom.js');
const {VAULT_CODES, isRulesCode, isVaultCode, programAddress, vaultPrograms, vaultState} = await import('../dist/vault.js');

const vault = v.vault, custom = v.custom;
const hexBytes = text => Uint8Array.from(text.match(/../g), byte => parseInt(byte, 16));
const u16 = value => Uint8Array.of(value & 0xff, value >> 8);
const instance = hexBytes(vault.instance), stored = hexBytes(custom.stored);
const installation = {wallet: vault.wallet, agent: v.agent, server: v.server};
// A reviewed code hash: the hash of the code that the fake node holds.
const code = Uint8Array.from({length: 300}, (_, i) => i % 251);
/** `count` texts of `length` bytes each, under the keys `note_0` and on: Core's texts are at most 256 bytes. */
const notes = (count, length) => Object.fromEntries(Array.from({length: count}, (_, i) => [`note_${i}`, {Str: 'n'.repeat(length)}]));
// A wallet of its own program states the state keys that its policy keeps: none here.
const reviewed = {kind: 'custom', sourceHash: vault.sourceHash, codeHash: hex(sha256(code)), params: custom.params, currentParams: custom.params, stateKeys: [], amount: '200000'};
const read = (message, wallet = vault.wallet) => {
  const bytes = unbase64(message);
  return customStepOf(bytes, readMessage(bytes), v.network, wallet);
};
// The steps of the vectors, in their order.
const KINDS = ['create_wallet', 'create_wallet', 'write_values', 'stage_values', 'stage_values', 'commit_values', 'update_params', 'update_params', 'stage_values'];
const facts = at => read(custom.steps[at].message);
const rulesFile = process.env.SBF_OUT_DIR ? join(process.env.SBF_OUT_DIR, 'allowit_rules.so')
  : new URL('./fixtures/allowit_rules.so', import.meta.url);

test('refuses_short_nonfinal_staging_part', () => {
  const params = notes(4, 235);
  const blob = storedValues(params);
  const step = {...facts(3).step, id: hex(sha256(blob)), total: blob.length, part: blob.subarray(0, 1)};
  assert.equal(customStepHolds({...facts(3), step}, 'create_wallet', installation, {...reviewed, params}), false);
});

const earlierRulesFile = process.env.EARLIER_RULES_SO ?? new URL('./fixtures/allowit_rules_earlier.so', import.meta.url);
// The earlier build of the shared rules program, which has an address of its own: a node serves its code there only.
const earlierRules = v.rules.codes.find(code => !code.writes && !code.vaults.includes(vault.program));

test('refuses_creation_with_unsignable_agent', () => {
  const create = read(v.rules.steps[0].message);
  const expected = {...reviewed, amount: '0', plan: v.rules.plan, params: v.rules.params, codeHash: v.rules.codeHash};
  assert.ok(customStepHolds(create, 'create_wallet', installation, expected));
  for (const role of ['agent', 'server']) {
    const other = {...installation, [role]: vault.wallet};
    const step = {...create.step, [role]: vault.wallet};
    const candidate = read(base64(messageBytes(customStepMessage(create, step, vault.tag, v.blockhash))));
    assert.ok(candidate);
    assert.equal(customStepHolds(candidate, 'create_wallet', other, expected), false, role);
  }
});

test('refuses_authored_creation_with_shared_rules_digest', () => {
  const ids = facts(1);
  const step = {...ids.step, deposit: 200_000n};
  const create = read(base64(messageBytes(customStepMessage(ids, step, vault.tag, v.blockhash))));
  assert.ok(create);
  assert.equal(customStepHolds(create, 'create_wallet', installation, reviewed), true);
  for (const {codeHash} of v.rules.codes) {
    assert.equal(customStepHolds(create, 'create_wallet', installation, {...reviewed, codeHash}), false);
  }
});

test('refuses_authored_creation_with_vault_program_digest', async () => {
  // The vault programs' codes are the crate's, one for each program that the rail serves.
  assert.deepEqual(Object.entries(VAULT_CODES).map(([program, codeHash]) => ({network: v.network, program, codeHash})), vault.codes);
  assert.deepEqual(Object.keys(VAULT_CODES), [...vaultPrograms(v.network)]);
  // The authored creation with its 200,000-base-unit first deposit, reviewed with the code of a vault program as its
  // check program: the crate refuses such an installation, and the owner would pay for a program that writes nothing.
  const ids = facts(1);
  const create = read(base64(messageBytes(customStepMessage(ids, {...ids.step, deposit: 200_000n}, vault.tag, v.blockhash))));
  assert.ok(create);
  assert.equal(customStepHolds(create, 'create_wallet', installation, reviewed), true);
  for (const {codeHash} of vault.codes) {
    assert.ok(isVaultCode(codeHash));
    assert.equal(customStepHolds(create, 'create_wallet', installation, {...reviewed, codeHash}), false);
    // The creation that deploys it is refused before the buffer is read: the node holds nothing here.
    const refusal = await customStepRefusal(v.network, facts(0), installation, {...reviewed, codeHash}, 'create_wallet', node({}));
    assert.match(refusal, /is a vault program/);
  }
  assert.equal(isVaultCode(reviewed.codeHash), false);
});

test('refuses_noncanonical_custom_integer_before_creation', () => {
  // The authored creation with its 200,000-base-unit first deposit, reviewed with a cap of {Int: "-0"}: Core takes the
  // canonical decimal text only, so no creation is prepared for it.
  const ids = facts(1);
  const create = read(base64(messageBytes(customStepMessage(ids, {...ids.step, deposit: 200_000n}, vault.tag, v.blockhash))));
  assert.ok(create);
  assert.equal(customStepHolds(create, 'create_wallet', installation, {...reviewed, params: {cap: {Int: '0'}}}), true);
  for (const cap of ['-0', '-00', '00', '+1']) {
    assert.equal(customStepHolds(create, 'create_wallet', installation, {...reviewed, params: {cap: {Int: cap}}}), false, cap);
    assert.throws(() => storedValues({cap: {Int: cap}}), /number is unreadable/, cap);
  }
  assert.doesNotThrow(() => storedValues({cap: {Int: '-1'}}));
});

test('refuses_unchanged_custom_params_update', () => {
  const {codeHash, plan, params, program: checkProgram, stored} = v.rules;
  const ids = {...facts(6), checkProgram};
  const step = {...ids.step, funding: 0n, write: {values: hexBytes(stored)}};
  const update = read(base64(messageBytes(customStepMessage(ids, step, vault.tag, v.blockhash))));
  assert.ok(update);
  const currentParams = Object.fromEntries(Object.entries(params).reverse());
  const expected = {...reviewed, codeHash, plan, params, currentParams};
  assert.equal(customStepHolds(update, 'update_params', installation, {
    ...expected, currentParams: {...currentParams, report_limit: {Int: '123'}},
  }), true);
  assert.equal(customStepHolds(update, 'update_params', installation, expected), false);
});

function rulesCloseNode(wallet, owner, state, file, rules = v.rules.program) {
  const dataAt = programAddress([address(rules)], UPGRADEABLE_LOADER).address;
  // The network runs the program account: the loader marks it executable.
  const held = (owner, data) => ({value: {owner, data: [base64(data), 'base64'], lamports: 2_000_000, executable: owner === UPGRADEABLE_LOADER && data[0] === 2}});
  const answers = {
    [wallet]: state ? held(owner, state) : {value: null},
    [rules]: held(UPGRADEABLE_LOADER, concat(u32(2), address(dataAt))),
  };
  if (file && existsSync(file)) answers[dataAt] = held(UPGRADEABLE_LOADER, concat(u32(3), new Uint8Array(41), readFileSync(file)));
  return node({getAccountInfo: ([at]) => answers[at] ?? {value: null}});
}

test('refuses_reinitializing_finalized_vault', async () => {
  const create = read(v.rules.steps[0].message);
  const expected = {...reviewed, amount: '0', plan: v.rules.plan, params: v.rules.params, codeHash: v.rules.codeHash};
  const state = new Uint8Array(314);
  state.set([3, vault.bump, 3]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  state.set(hexBytes(vault.sourceHash), 176);
  state.set(address(v.rules.program), 208);
  const refusal = data => customStepRefusal(v.network, create, installation, expected, 'create_wallet',
    rulesCloseNode(vault.wallet, vault.program, data, rulesFile));
  assert.equal(await refusal(null), null);
  assert.match(await refusal(state), /already holds an account/);
});

test('refuses_rules_close_for_unsupported_vault_program', async () => {
  const {vaultStepOf, vaultStepMessage, vaultStepRefusal} = await import('../dist/vault.js');
  const rules = v.rules;
  const bytes = unbase64(rules.steps[2].message);
  const read = vaultStepOf(bytes, readMessage(bytes), v.network, vault.wallet);
  // The wallet of the vault program of new wallets pins the earlier build, at its own address.
  // The package makes no such close, and refuses one made elsewhere against what the network holds.
  const step = {...read.step, check: {...read.step.check, program: earlierRules.program}};
  assert.throws(() => vaultStepMessage(read, step, vault.tag, v.blockhash), /takes no wallet of this vault program/);
  const closing = {...read, step};
  const data = new Uint8Array(240);
  data.set([3, vault.bump, 3, 1, 3, 0, 0, 0]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
  new DataView(data.buffer).setBigUint64(168, BigInt(rules.created), true);
  data.set(address(earlierRules.program), 208);
  assert.equal(hex(sha256(readFileSync(earlierRulesFile))), earlierRules.codeHash);
  const send = rulesCloseNode(vault.wallet, vault.program, data, earlierRulesFile, earlierRules.program);
  assert.match(await vaultStepRefusal(v.network, closing, installation, send), /does not support this vault program/);
});

test('refuses_funding_rules_wallet_under_incompatible_vault_program', async () => {
  const {vaultStepOf, vaultStepHolds, vaultStepRefusal} = await import('../dist/vault.js');
  const funding = v.vault.steps.find(step => step.action === 'fund');
  const bytes = unbase64(funding.message);
  const facts = vaultStepOf(bytes, readMessage(bytes), v.network, vault.wallet);
  assert.ok(vaultStepHolds(facts, 'fund', installation, {amount: '1500000'}));
  const data = new Uint8Array(240);
  data.set([3, vault.bump, 3]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
  const refusal = (file, rules = v.rules.program) => {
    data.set(address(rules), 208);
    return vaultStepRefusal(v.network, facts, installation, rulesCloseNode(vault.wallet, vault.program, data, file, rules));
  };
  // The earlier build at its address takes no state of this vault program; nor does its code at the current address.
  assert.match(await refusal(earlierRulesFile, earlierRules.program), /does not support this vault program/);
  assert.match(await refusal(earlierRulesFile), /does not support this vault program/);
  assert.match(await refusal(null), /does not support this vault program/);
  // With the rules program that serves the vault program, the fund goes on to the wallet's settings, which its guards
  // assert: this state is not the one that they were prepared for.
  assert.doesNotMatch(await refusal(rulesFile) ?? '', /does not support this vault program/);
});

test('refuses_resume_of_incompatible_rules_wallet', async () => {
  const {vaultStepOf, vaultStepHolds, vaultStepMessage, vaultStepRefusal} = await import('../dist/vault.js');
  const ids = {program: vault.program, wallet: vault.wallet, owner: v.owner, mint: v.mint};
  // A resume asserts the vault's settings and the check state's values; this test reads the rules program's check only.
  const guard = {account: vault.wallet, start: 0, length: 1, digest: '00'.repeat(32)};
  const bytes = messageBytes(vaultStepMessage(ids, {kind: 'resume', version: 5, guards: [guard, guard, guard]}, vault.tag, v.blockhash));
  const facts = vaultStepOf(bytes, readMessage(bytes), v.network, vault.wallet);
  // A paused Custom vault of the program of new wallets, at version 4, that pins the shared rules program.
  const data = new Uint8Array(240);
  data.set([3, vault.bump, 3, 1, 4, 0, 0, 0]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
  data.set(address(v.rules.program), 208);
  const refusal = file => vaultStepRefusal(v.network, facts, installation, rulesCloseNode(vault.wallet, vault.program, data, file));
  assert.match(await refusal(null), /does not support this vault program/);
  if (earlierRulesFile && existsSync(earlierRulesFile)) {
    assert.match(await refusal(earlierRulesFile), /does not support this vault program/);
  }
  // With the rules program that serves the vault program, the resume goes on to the wallet's settings.
  assert.doesNotMatch(await refusal(rulesFile) ?? '', /does not support this vault program/);
  // A pause leaves such a wallet unable to pay: it needs no check of the rules program.
  data.set(u64(BigInt(v.rules.created)), 168);
  const pauseBytes = messageBytes(vaultStepMessage(ids, {kind: 'pause', version: 5, creation: creationGuard(vault.wallet)}, vault.tag, v.blockhash));
  const pause = vaultStepOf(pauseBytes, readMessage(pauseBytes), v.network, vault.wallet);
  const active = data.slice();
  active[3] = 0;
  assert.equal(await vaultStepRefusal(v.network, pause, installation, rulesCloseNode(vault.wallet, vault.program, active, null)), null);
});

test('the addresses of a Custom wallet are the ones that the crate derives', () => {
  assert.equal(checkProgramOf(v.owner, instance), custom.checkProgram);
  assert.equal(checkBufferOf(v.owner, v.server, instance), custom.buffer);
  assert.equal(checkStateOf(vault.wallet, custom.checkProgram), custom.checkState);
  assert.equal(checkStagingOf(vault.wallet, custom.checkProgram), custom.staging);
});

test('the stored form of the values is the one that the crate writes', () => {
  assert.equal(hex(storedValues(custom.params)), custom.stored);
  assert.equal(hex(sha256(stored)), custom.stagingId);
  // The form is canonical: the order of the host's keys does not change it.
  assert.equal(hex(storedValues(Object.fromEntries(Object.entries(custom.params).reverse()))), custom.stored);
  // A value of no known type, a number that is no decimal text, an address in another text and a list with a hole.
  for (const bad of [{a: {Float: '1'}}, {a: {Int: 5}}, {a: {Int: '05'}}, {a: {Addr: `${v.owner} `}}, {a: {List: [, {Int: '1'}]}}, {a: {Int: '1', Bool: true}}, [], null]) {
    assert.throws(() => storedValues(bad));
  }
  let deep = {Int: '1'};
  for (let i = 0; i < 5; i++) deep = {List: [deep]};
  assert.throws(() => storedValues({a: deep}));
});

test('shared rules creation and updates require integers within their declared range', () => {
  const plan = concat([1, 1, 1, 2, 7], Buffer.from('retries'));
  const ids = {program: vault.program, wallet: vault.wallet, owner: v.owner, mint: v.mint, checkProgram: v.rules.program};
  for (const [value, accepted] of [[{Int: '4294967295'}, true], [{Int: '-1'}, false], [{Int: '4294967296'}, false], [{Bool: true}, false]]) {
    const params = {retries: value};
    const values = concat([plan.length, 0], plan, storedValues(params));
    const update = {kind: 'update_params', version: 3, created: 6n, funding: 0n,
      agent: v.agent, server: v.server, sourceHash: vault.sourceHash,
      write: {values}};
    const initial = {kind: 'write_values', first: {notOwned: true}, created: 6n, version: 2, funding: 0n, values};
    for (const [step, action] of [[initial, 'create_wallet'], [update, 'update_params']]) {
      const facts = read(base64(messageBytes(customStepMessage(ids, step, vault.tag, v.blockhash))));
      assert.ok(facts);
      // An update changes the installed value, of the same type.
      const review = {...reviewed, codeHash: v.rules.codeHash, params, plan: hex(plan), currentParams: {retries: {Int: '7'}}};
      assert.equal(customStepHolds(facts, action, installation, review), accepted);
    }
  }
});

// A plan's canonical rule decodes its value first: `allowit::call_limit(ctx, &ctx.params["allowed_calls"].ok())` takes a
// whole number of a u64, so a write or an update to -1 would stop every payment at the rule.
test('shared_custom_update_rejects_negative_aliased_call_limit', () => {
  const ruled = (rule, key) => concat([1, 1, 0, rule, key.length], Buffer.from(key));
  const ids = {program: vault.program, wallet: vault.wallet, owner: v.owner, mint: v.mint, checkProgram: v.rules.program};
  const owner = {Addr: v.owner};
  for (const [rule, key, value, accepted] of [
    [4, 'allowed_calls', {Int: '3'}, true], [4, 'allowed_calls', {Int: '-1'}, false],
    [4, 'allowed_calls', {Int: '18446744073709551615'}, true], [4, 'allowed_calls', {Int: '18446744073709551616'}, false],
    [7, 'until', {Int: '-1'}, false], [0, 'cap', {Int: '0'}, true], [0, 'cap', {Int: '-1'}, false], [3, 'cap', {Str: '1'}, false],
    [5, 'sellers', {List: [owner]}, true], [5, 'sellers', {List: []}, true], [5, 'sellers', {List: [owner, {Str: 'x'}]}, false],
    [6, 'mints', {Addr: v.owner}, false], [8, 'operations', {Str: '*'}, true], [8, 'ops', {Str: 'transfer'}, false],
    [8, 'ops', {List: [{Str: 'transfer'}, {Str: 'custom:Abc1.pay_now'}, {Str: 'custom.go'}]}, true],
    [8, 'ops', {List: [{Str: 'send'}]}, false], [8, 'ops', {List: [{Str: 'custom:a-b.pay'}]}, false],
  ]) {
    const plan = ruled(rule, key);
    const params = {[key]: value};
    const values = concat([plan.length, 0], plan, storedValues(params));
    const update = {kind: 'update_params', version: 3, created: 6n, funding: 0n,
      agent: v.agent, server: v.server, sourceHash: vault.sourceHash, write: {values}};
    const initial = {kind: 'write_values', first: {notOwned: true}, created: 6n, version: 2, funding: 0n, values};
    for (const [step, action] of [[initial, 'create_wallet'], [update, 'update_params']]) {
      const facts = read(base64(messageBytes(customStepMessage(ids, step, vault.tag, v.blockhash))));
      assert.ok(facts);
      // An update changes the installed value, of the same type.
      const current = {[key]: value.List ? {List: value.List.length ? [] : [owner]} : value.Str ? (value.Str === '*' ? {List: [{Str: 'transfer'}]} : {Str: '*'})
        : value.Addr ? {Addr: v.agent} : {Int: '7'}};
      const review = {...reviewed, codeHash: v.rules.codeHash, params, plan: hex(plan), currentParams: current};
      assert.equal(customStepHolds(facts, action, installation, review), accepted, `${rule} ${JSON.stringify(value)}`);
    }
  }
});

test('refuses_non_utf8_custom_text', () => {
  for (const text of ['\uD800', '\uDC00', 'a\uD800b']) {
    assert.throws(() => storedValues({note: {Str: text}}), /text is unreadable/);
  }
  assert.ok(storedValues({note: {Str: '\u{1F600}\uFFFD'}}));
});

test('refuses_rules_plan_comparisons_of_mixed_integer_types', () => {
  const comparedToCap = type => Uint8Array.of(1, 1, 2, 3, 0, 2, 0, 1, type, 3, 99, 97, 112);
  assert.deepEqual(planKeys(comparedToCap(0)), ['cap']);
  assert.equal(planKeys(comparedToCap(1)), null);
  assert.equal(planKeys(comparedToCap(2)), null);
});

test('every step of a Custom wallet is read back and made again byte for byte', () => {
  custom.steps.forEach((made, at) => {
    const step = facts(at);
    assert.ok(step, `step ${at}`);
    assert.equal(step.step.kind, KINDS[at], `step ${at}`);
    assert.equal(step.checkProgram, custom.checkProgram);
    const again = customStepMessage(step, step.step, vault.tag, v.blockhash);
    assert.equal(base64(messageBytes(again)), made.message, `step ${at}`);
    assert.ok(describeCustomStep(step, v.network).length > 0);
  });
  assert.deepEqual(facts(0).step.deployment, {programDeposit: 1_141_440n, codeLength: 107_944n, bufferDeposit: 752_147_520n});
  assert.equal(facts(0).step.deposit, 200_000n);
  assert.equal(facts(1).step.deployment, null);
  assert.deepEqual([facts(3).step.offset, facts(4).step.offset, facts(3).step.total], [0, custom.half, stored.length]);
  assert.equal(facts(5).step.id, custom.stagingId);
  // A step is read for the wallet of the request only.
  assert.equal(read(custom.steps[2].message, v.tokenAccount), null);
  // The write and the commit of a creation name the vault's version: the check program writes the values once at it.
  assert.deepEqual([facts(2).step.version, facts(5).step.version], [4, 4]);
  // A write that the vault's move of its version precedes, as a step that pauses or resumes the wallet would, is no step.
  for (const at of [2, 5]) {
    const parsed = readMessage(unbase64(custom.steps[at].message)), ixs = instructionsOf(parsed);
    const moved = {program: vault.program, accounts: [{address: vault.wallet, signer: false, writable: true}, {address: parsed.keys[0], signer: true, writable: false}],
      data: Uint8Array.of(2, 0, 5, 0, 0, 0)};
    const bound = messageBytes(compile([moved, ...ixs], parsed.keys[0], parsed.blockhash));
    assert.equal(customStepOf(bound, readMessage(bound), v.network, vault.wallet), null, `step ${at}`);
  }
  // A step of another vault kind is no step of this module.
  for (const other of vault.steps) assert.equal(read(other.message), null, other.action);
});

test('a step is held to the reviewed kind, roles, source, code hash and values', () => {
  const holds = (at, action, expected = reviewed, where = installation) => customStepHolds(facts(at), action, where, expected);
  const actions = ['create_wallet', 'create_wallet', 'create_wallet', 'stage_params', 'stage_params', 'create_wallet', 'update_params', 'update_params', 'stage_params'];
  // The vectors' values are short: the rail writes them with the one instruction and stages only longer ones.
  const direct = new Set([0, 1, 2, 6]);
  custom.steps.forEach((_, at) => {
    const expected = at === 1 ? {...reviewed, amount: '0'}
      : at === 6 ? {...reviewed, currentParams: {...custom.params, flag: {Bool: !custom.params.flag.Bool}}} : reviewed;
    assert.equal(holds(at, actions[at], expected), direct.has(at), `step ${at}`);
  });
  // Another kind, no code hash, another source, another deposit, other roles, another wallet.
  assert.equal(holds(0, 'create_wallet', {...reviewed, kind: 'standard'}), false);
  assert.equal(holds(0, 'create_wallet', {...reviewed, codeHash: undefined}), false);
  assert.equal(holds(0, 'create_wallet', {...reviewed, sourceHash: 'ab'.repeat(32)}), false);
  assert.equal(holds(0, 'create_wallet', {...reviewed, amount: '200001'}), false);
  assert.equal(holds(0, 'create_wallet', reviewed, {...installation, agent: v.recipient}), false);
  assert.equal(holds(0, 'create_wallet', reviewed, {...installation, wallet: v.tokenAccount}), false);
  assert.equal(holds(0, 'update_params'), false);
  // Other values than the reviewed ones, and no values.
  const other = {...reviewed, params: {...custom.params, flag: {Bool: false}}};
  for (const [at, action] of [[2, 'create_wallet'], [6, 'update_params']]) {
    assert.equal(holds(at, action, other), false, `step ${at}`);
    assert.equal(holds(at, action, {...reviewed, params: undefined}), false, `step ${at}`);
  }
  assert.equal(holds(2, 'update_params'), false);
  assert.equal(holds(6, 'create_wallet'), false);
});

test('refuses_custom_update_that_changes_installed_param_type', () => {
  const rules = v.rules;
  const plan = concat([1, 1, 1, 0, 3], new TextEncoder().encode('cap'));
  const currentParams = {cap: {Int: '1000000'}};
  const holds = (params, action = 'update_params', stage = false) => {
    const expected = {...reviewed, codeHash: rules.codeHash, plan: hex(plan), currentParams, params};
    const values = concat(u16(plan.length), plan, storedValues(params));
    const step = stage ? {...facts(8).step, total: values.length, offset: 0, id: hex(sha256(values)), part: values.subarray(0, 716)}
      : {...facts(6).step, write: {values}};
    const ids = {...facts(6), checkProgram: rules.program};
    const update = read(base64(messageBytes(customStepMessage(ids, step, vault.tag, v.blockhash))));
    assert.ok(update);
    return customStepHolds(update, action, installation, expected);
  };
  assert.equal(holds({cap: {Int: '2000000'}}), true);
  assert.equal(holds({cap: {Bool: true}}), false);
  assert.equal(holds({cap: {Int: '2000000'}, extra: {Bool: true}}), false);
  currentParams.operations = {Str: '*'};
  assert.equal(holds({...currentParams, operations: {List: [{Str: 'transfer'}]}}), true);
  Object.assign(currentParams, notes(3, 256));
  assert.equal(holds({...currentParams, cap: {Bool: true}}, 'stage_params', true), false);
  assert.equal(holds({...currentParams, cap: {Int: '2000000'}}, 'stage_params', true), true);
});

test('refuses_custom_creation_with_zero_instance', () => {
  const zero = new Uint8Array(32);
  const wallet = vaultState(vault.program, v.owner, zero);
  const ids = {...facts(1), wallet, checkProgram: checkProgramOf(v.owner, zero)};
  const creation = {...facts(1).step, instance: '00'.repeat(32), deposit: 200_000n};
  assert.equal(read(base64(messageBytes(customStepMessage(ids, creation, vault.tag, v.blockhash))), wallet), null);
});

test('values that do not fit one instruction are held part by part and by the id of their commit', () => {
  const ids = {program: vault.program, wallet: vault.wallet, owner: v.owner, mint: v.mint, checkProgram: custom.checkProgram};
  const params = {...custom.params, ...notes(4, 225)};
  const long = storedValues(params), id = hex(sha256(long));
  assert.ok(long.length > 716 && long.length < 1_520);
  const expected = {...reviewed, params, currentParams: {...custom.params, ...notes(4, 224)}};
  const made = (step, action, review = expected) => {
    const bytes = messageBytes(customStepMessage(ids, step, vault.tag, v.blockhash));
    const facts = customStepOf(bytes, readMessage(bytes), v.network, vault.wallet);
    assert.ok(facts, step.kind);
    return customStepHolds(facts, action, installation, review);
  };
  // The creation's first part carries the assertion of the creation's own write; no other part does.
  const part = (offset, end, of = id) => ({kind: 'stage_values', ...(offset === 0 ? {first: {notOwned: true}} : {}),
    funding: offset === 0 ? 7_000_000n : 0n, created: 77n, id: of, total: long.length, offset, part: long.subarray(offset, end)});
  // The assertion takes room in the transaction: the creation's first part is 588 bytes, the others 716.
  assert.equal(made(part(0, 588), 'create_wallet'), true);
  assert.equal(made(part(588, long.length), 'create_wallet'), true);
  assert.equal(made(part(0, 716), 'create_wallet'), false);
  const {first, ...unbound} = part(0, 716);
  assert.equal(made(unbound, 'stage_params'), true);
  assert.equal(made(part(716, long.length), 'stage_params'), true);
  // The parts of an earlier release name no price and are 44 bytes longer: they still hold. No other length does.
  const earlier = (step, action) => {
    const bytes = messageBytes(customStepMessage(ids, step, vault.tag, v.blockhash, false));
    return customStepHolds(customStepOf(bytes, readMessage(bytes), v.network, vault.wallet), action, installation, expected);
  };
  assert.equal(earlier(part(0, 632), 'create_wallet'), true);
  assert.equal(earlier({...part(0, 760), first: undefined}, 'stage_params'), true);
  assert.equal(earlier({...part(0, 759), first: undefined}, 'stage_params'), false);
  // A first part of a creation without the assertion, a later part with it, and a part of an update with it.
  assert.equal(made({...part(0, 588), first: undefined}, 'create_wallet'), false);
  assert.equal(made({...part(588, long.length), first}, 'create_wallet'), false);
  assert.equal(made({...part(716, long.length), first}, 'stage_params'), false);
  assert.equal(made({...part(0, 588), first: {slot: hex(keccak_256(u64(76n)))}}, 'create_wallet'), true);
  assert.equal(made({kind: 'commit_values', first: {notOwned: true}, funding: 1n, created: 77n, version: 4, id}, 'create_wallet'), true);
  assert.equal(made({kind: 'update_params', version: 5, agent: v.agent, server: v.server, sourceHash: vault.sourceHash, funding: 0n, created: 77n, write: {commit: id}}, 'update_params'), true);
  // A part under another id, a part of other bytes, a part at another place, a part that is too long.
  assert.equal(made(part(0, 588, 'cd'.repeat(32)), 'create_wallet'), false);
  assert.equal(made({...part(0, 588), part: long.subarray(1, 589)}, 'create_wallet'), false);
  assert.equal(made({...part(588, long.length), offset: 587}, 'create_wallet'), false);
  assert.equal(made(part(0, 633), 'create_wallet'), false);
  // The commit of another id, and the one write of values that must be staged.
  assert.equal(made({kind: 'commit_values', first: {notOwned: true}, funding: 0n, created: 77n, version: 4, id: 'cd'.repeat(32)}, 'create_wallet'), false);
  assert.equal(made({kind: 'write_values', first: {notOwned: true}, funding: 0n, created: 77n, version: 4, values: long.subarray(0, 100)}, 'create_wallet'), false);
  // Values that no check state holds: the creation is not signed.
  const huge = {...custom.params, ...notes(8, 256)};
  assert.equal(made(facts(0).step, 'create_wallet', {...expected, params: huge}), false);
  // At the bound: the head, the values and the kept state's length and count fill 2,048 bytes exactly; one byte
  // more is refused.
  // Values of exactly `length` stored bytes: the count, then texts of at most 256 bytes, each 10 bytes beside its text.
  const sized = length => {
    const count = Math.ceil((length - 2) / 266), text = length - 2 - 10 * count;
    return Object.fromEntries(Array.from({length: count}, (_, i) =>
      [`note_${i}`, {Str: 'n'.repeat(Math.floor(text / count) + (i === 0 ? text % count : 0))}]));
  };
  assert.equal(storedValues(sized(2_048 - 47 - 4)).length, 2_048 - 47 - 4);
  assert.equal(made(facts(0).step, 'create_wallet', {...expected, params: sized(2_048 - 47 - 4)}), true);
  assert.equal(made(facts(0).step, 'create_wallet', {...expected, params: sized(2_048 - 47 - 3)}), false);
  assert.equal(made(facts(0).step, 'create_wallet', expected), true);
  // The room of the state keys that the policy keeps is part of the check state from the first write on: eight keys
  // of 32 bytes take 842 bytes, and 1,300 bytes of values beside them are more than a check state holds.
  const keys = Array.from({length: 8}, (_, i) => `${i}`.repeat(32));
  const room = 2_048 - 47 - 4 - 8 * (1 + 32 + 8 + 64);
  assert.equal(made(facts(0).step, 'create_wallet', {...expected, params: sized(room), stateKeys: keys}), true);
  assert.equal(made(facts(0).step, 'create_wallet', {...expected, params: sized(room + 1), stateKeys: keys}), false);
  assert.equal(made(facts(0).step, 'create_wallet', {...expected, params: sized(1_300), stateKeys: keys}), false);
  // A wallet of its own program needs the review's state keys: without them, or with keys that no program keeps, its
  // check state has no known size.
  for (const stateKeys of [undefined, null, 'a', [1], ['a', 'a'], ['a-b'], Array.from({length: 9}, (_, i) => `k${i}`)]) {
    assert.equal(made(facts(0).step, 'create_wallet', {...expected, stateKeys}), false, `${stateKeys}`);
  }
  // The reviewed values are others.
  assert.equal(made(part(0, 716), 'create_wallet', reviewed), false);
  assert.equal(made({kind: 'commit_values', first: {notOwned: true}, funding: 0n, created: 77n, version: 4, id}, 'create_wallet', reviewed), false);
});

test('a step is signed only for the code and the wallet that the network holds', async t => {
  const account = (owner, data, lamports = 2_000_000) => ({value: {lamports, owner, data: [base64(data), 'base64']}});
  const dataAt = programAddress([address(custom.checkProgram)], UPGRADEABLE_LOADER).address;
  // The loader's accounts: a buffer that the owner holds, a program account and its data without an authority.
  const buffer = ({holder = v.owner, held = code, tag = 1, lamports = 752_147_520} = {}) =>
    account(UPGRADEABLE_LOADER, concat(u32(tag), holder ? [1] : [0], address(holder ?? v.owner), held), lamports);
  // The network runs a deployed program account: the loader marks it executable.
  const program = {value: {...account(UPGRADEABLE_LOADER, concat(u32(2), address(dataAt))).value, executable: true}};
  const programData = ({held = code, authority = false} = {}) =>
    account(UPGRADEABLE_LOADER, concat(u32(3), new Uint8Array(8), authority ? [1] : [0], authority ? address(v.server) : new Uint8Array(32), held));
  // The slot of the vault's creation that the steps of the vectors name, and a slot as eight bytes.
  const CREATED = 0x0102_0304_0506n;
  const slotBytes = slot => Uint8Array.from({length: 8}, (_, i) => Number(slot >> BigInt(8 * i) & 0xffn));
  const state = ({kind = 3, owner = v.owner, agent = v.agent, server = v.server, mint = v.mint, check = custom.checkProgram, version = 4, created = CREATED,
    source = vault.sourceHash} = {}) => {
    const data = new Uint8Array(240);
    data.set([3, vault.bump, kind, 0, version, 0, 0, 0]);
    [owner, agent, server, mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
    data.set(slotBytes(created), 168);
    data.set(hexBytes(source), 176);
    data.set(address(check), 208);
    return account(vault.program, data);
  };
  const ledger = (accounts, rent = 1_141_440) => {
    const read = ([at]) => accounts[at] ?? {value: null};
    return node({
    getAccountInfo: read,
    getMultipleAccounts: snapshot(read),
    // The deposit of the staging of the vectors' values is the 2,000,000 lamports that their first part sends.
    // The deposit of the check state of the vectors' values (the head, the values and no kept key) is the 1,500,000
    // lamports that their write sends.
    getMinimumBalanceForRentExemption: ([length]) => length === 36 ? rent : length === 44 + stored.length ? 2_000_000
      : length === 47 + stored.length + 4 ? 1_500_000 : 20_000_000,
    });
  };
  const whole = (changes = {}) => ({[custom.checkProgram]: program, [dataAt]: programData(), [vault.wallet]: state(), ...changes});
  const beforeCreation = (changes = {}) => whole({[vault.wallet]: undefined, ...changes});
  const ACTIONS = ['create_wallet', 'create_wallet', 'create_wallet', 'create_wallet', 'create_wallet', 'create_wallet', 'update_params', 'update_params', 'stage_params'];
  const refusal = (at, accounts, rent, action = ACTIONS[at]) => customStepRefusal(v.network, facts(at), installation, reviewed, action, ledger(accounts, rent));

  // A creation that deploys: the buffer is the owner's, with the reviewed code and exactly the lamports that return.
  const deploying = facts(0);
  const fits = {holder: v.owner, held: new Uint8Array(107_944)};
  const withCode = {...reviewed, codeHash: hex(sha256(fits.held))};
  const deploy = (accounts, rent, expected = withCode) => customStepRefusal(v.network, deploying, installation, expected, 'create_wallet', ledger(accounts, rent));
  assert.equal(await deploy({[custom.buffer]: buffer(fits)}), null);
  assert.match(await deploy({[vault.wallet]: state({version: 0}), [custom.buffer]: buffer(fits)}), /already holds an account/);
  await t.test('refuses_custom_deployment_with_occupied_destination', async () => {
    for (const at of [custom.checkProgram, dataAt]) {
      const occupied = account('11111111111111111111111111111111', new Uint8Array(0), 1_000_000);
      assert.match(await deploy({[custom.buffer]: buffer(fits), [at]: occupied}), /already holds an account/);
    }
  });
  assert.match(await deploy({}), /has not written/);
  assert.match(await deploy({[custom.buffer]: buffer({...fits, tag: 3})}), /has not written/);
  assert.match(await deploy({[custom.buffer]: buffer({...fits, holder: v.server})}), /buffer is not yours/);
  assert.match(await deploy({[custom.buffer]: buffer({...fits, holder: null})}), /buffer is not yours/);
  assert.match(await deploy({[custom.buffer]: buffer(fits)}, undefined, reviewed), /not the code that was reviewed/);
  assert.match(await deploy({[custom.buffer]: buffer({...fits, lamports: 752_147_521})}), /does not deploy the code as the network holds it/);
  assert.match(await deploy({[custom.buffer]: buffer(fits)}, 1_141_441), /another deposit/);

  // Every other step: the program at the wallet's own address, immutable, with the reviewed code.
  // The check state with the owner's values: an account of the check program.
  // A check state as the check program writes it: its layout, the vault and the slot of the vault's creation.
  const checkState = ({slot = CREATED, layout = 4, wallet = vault.wallet, lamports = 2_000_000, bytes = stored} = {}) => {
    const data = new Uint8Array(47 + bytes.length + 4);
    data[0] = layout;
    data.set(address(wallet), 1);
    data.set(slotBytes(slot), 33);
    data.set(concat(u16(bytes.length), bytes, u16(2)), 45);
    return account(custom.checkProgram, data, lamports);
  };
  const values = {[custom.checkState]: checkState()};
  // The check state of a closed vault at this address, of the creation one slot before: the vectors' commit is
  // prepared on it, and asserts it.
  const earlier = {[custom.checkState]: checkState({slot: CREATED - 1n, lamports: 0})};
  // The staging account as the check program writes it: the slot, the id, the whole length, the written length.
  const staging = ({slot = CREATED, id = custom.stagingId, total = stored.length, written = custom.half, bytes = stored, lamports} = {}) => {
    const data = new Uint8Array(44 + total);
    data.set(slotBytes(slot), 0);
    data.set(hexBytes(id), 8);
    data.set([total & 0xff, total >> 8, written & 0xff, written >> 8], 40);
    data.set(bytes.subarray(0, Math.min(written, total)), 44);
    return {[custom.staging]: account(custom.checkProgram, data, lamports)};
  };
  const half = staging(), full = staging({written: stored.length});
  await t.test('refuses_authored_update_with_inflated_rent', async () => {
    const currentParams = {note: {Str: 'before'}};
    const current = storedValues(currentParams);
    const valueAccount = checkState({bytes: current, lamports: 10 * (47 + current.length + 4)});
    const readAccount = ([at]) => whole({[custom.checkState]: valueAccount})[at] ?? {value: null};
    const send = node({getAccountInfo: readAccount, getMultipleAccounts: snapshot(readAccount),
      getMinimumBalanceForRentExemption: ([length]) => 10 * length});
    const refusal = (note, funding, stateKeys = []) => {
      const expected = {...reviewed, currentParams, params: {note: {Str: note}}, stateKeys};
      const write = {...facts(6).step, funding, write: {values: storedValues(expected.params)}};
      const ids = {...facts(6), program: vault.program};
      const update = read(base64(messageBytes(customStepMessage(ids, write, vault.tag, v.blockhash))));
      assert.ok(customStepHolds(update, 'update_params', installation, expected));
      return customStepRefusal(v.network, update, installation, expected, 'update_params', send);
    };
    assert.match(await refusal('edited', 800n, ['counter']), /state reserve/);
    assert.equal(await refusal('edited', 0n), null);
    assert.equal(await refusal('longer!', 10n), null);
    assert.match(await refusal('longer!', 0n), /deposit lacks/);
  });
  await t.test('refuses_custom_update_from_stale_values', async () => {
    const currentParams = {cap: {Int: '3'}, note: {Str: 'before'}};
    const expected = {...reviewed, currentParams, params: {...currentParams, note: {Str: 'after'}}};
    const write = {...facts(6).step, funding: 0n, write: {values: storedValues(expected.params)}};
    const ids = {program: vault.program, wallet: vault.wallet, owner: v.owner, mint: v.mint, checkProgram: custom.checkProgram};
    const update = read(base64(messageBytes(customStepMessage(ids, write, vault.tag, v.blockhash))));
    assert.ok(customStepHolds(update, 'update_params', installation, expected));
    assert.equal(customStepHolds(update, 'update_params', installation, {...expected, currentParams: undefined}), false);
    const send = cap => ledger(whole({[custom.checkState]: checkState({
      bytes: storedValues({...currentParams, cap: {Int: cap}}), lamports: 20_000_000,
    })}));
    assert.match(await customStepRefusal(v.network, update, installation, expected, 'update_params', send('1')), /values on the network differ/);
    assert.equal(await customStepRefusal(v.network, update, installation, expected, 'update_params', send('3')), null);
  });
  await t.test('refuses_custom_update_with_older_check_state_snapshot', async () => {
    const currentParams = {cap: {Int: '3'}, note: {Str: 'before'}};
    const expected = {...reviewed, currentParams, params: {...currentParams, note: {Str: 'after'}}};
    const update = {...facts(6), step: {...facts(6).step, funding: 0n, write: {values: storedValues(expected.params)}}};
    const valuesAt = cap => checkState({bytes: storedValues({...currentParams, cap: {Int: cap}}), lamports: 20_000_000}).value;
    const accounts = whole({[custom.checkState]: {value: valuesAt('3')}});
    const asked = [];
    const send = node({
      getAccountInfo: ([at]) => ({context: {slot: at === custom.checkState ? 100 : 101}, ...accounts[at]}),
      getMultipleAccounts: ([addresses]) => ({context: {slot: 101}, value: addresses.map(at =>
        at === custom.checkState ? valuesAt('1') : accounts[at]?.value ?? null)}),
      getMinimumBalanceForRentExemption: 20_000_000,
    }, asked);
    assert.match(await customStepRefusal(v.network, update, installation, expected, 'update_params', send), /values on the network differ/);
    assert.ok(asked.some(({method, params}) => method === 'getMultipleAccounts'
      && params[0].includes(vault.wallet) && params[0].includes(custom.checkState) && params[1].commitment === 'finalized'));
  });
  await t.test('refuses_restarting_complete_staging', async () => {
    const expected = {...reviewed, params: notes(3, 256)};
    const blob = storedValues(expected.params);
    assert.equal(blob.length, 800);
    const id = hex(sha256(blob));
    const ids = {program: vault.program, wallet: vault.wallet, owner: v.owner, mint: v.mint, checkProgram: custom.checkProgram};
    const part = {...facts(3).step, total: blob.length, id, part: blob.subarray(0, 588), funding: 0n};
    const first = read(base64(messageBytes(customStepMessage(ids, part, vault.tag, v.blockhash))));
    assert.ok(customStepHolds(first, 'create_wallet', installation, expected));
    const send = (written, slot = CREATED) => ledger(whole(staging({id, slot, total: blob.length, written, bytes: blob, lamports: 20_000_000})));
    assert.match(await customStepRefusal(v.network, first, installation, expected, 'create_wallet', send(800)), /not the ones that this step goes on with/);
    assert.match(await customStepRefusal(v.network, first, installation, expected, 'create_wallet', send(588)), /not the ones that this step goes on with/);
    assert.equal(await customStepRefusal(v.network, first, installation, expected, 'create_wallet', send(800, 9n)), null);
  });
  assert.equal(await refusal(1, beforeCreation()), null);
  for (const at of [2, 3]) assert.equal(await refusal(at, whole()), null, `step ${at}`);
  assert.equal(await refusal(4, whole(half)), null);
  assert.equal(await refusal(5, whole({...earlier, ...full})), null);
  assert.equal(await refusal(6, whole(values)), null);
  // The update's commit sends 7 lamports: what the check state's deposit lacks.
  assert.equal(await refusal(7, whole({[custom.checkState]: checkState({lamports: 1_499_993}), ...full})), null);
  assert.match(await refusal(7, whole({...values, ...full})), /deposit lacks/);
  assert.equal(await refusal(8, whole({...values, ...half})), null);
  // A part that continues and a commit are signed only for the staging that the network holds: of this creation,
  // of the step's id, written up to the part's place, or whole for a commit. Each alone is refused.
  const notStaged = /not the ones that this step goes on with/;
  for (const other of [{}, staging({slot: 9n}), staging({id: 'cd'.repeat(32)}), staging({written: custom.half - 1}), staging({total: stored.length + 1})]) {
    assert.match(await refusal(4, whole(other)), notStaged);
    assert.match(await refusal(8, whole({...values, ...other})), notStaged);
  }
  // Bytes of other values under the same id, in what a part continues and in what a commit writes.
  const otherBytes = stored.map(byte => byte ^ 1);
  for (const other of [staging({bytes: otherBytes})]) {
    assert.match(await refusal(4, whole(other)), notStaged);
    assert.match(await refusal(8, whole({...values, ...other})), notStaged);
  }
  for (const other of [{}, staging({slot: 9n, written: stored.length}), staging({id: 'cd'.repeat(32), written: stored.length}), half,
    staging({written: stored.length, bytes: otherBytes})]) {
    assert.match(await refusal(5, whole({...earlier, ...other})), notStaged);
    assert.match(await refusal(7, whole({...values, ...other})), notStaged);
  }
  // A creation where a check program of an earlier build left its check state is not signed.
  assert.match(await refusal(1, beforeCreation({[custom.checkState]: checkState({layout: 2})})), /earlier build/);
  assert.match(await refusal(1, beforeCreation({[custom.checkState]: checkState({layout: 3})})), /earlier build/);
  assert.equal(await refusal(1, beforeCreation(values)), null);
  // A transaction of the creation that writes, stages or commits values is not signed for a wallet that has its
  // values: it would replace them without moving the vault's version. A part of an update needs them.
  for (const at of [2, 3, 4, 5]) assert.match(await refusal(at, whole({...values, ...(at === 5 ? full : half)})), /has its values already/, `step ${at}`);
  assert.match(await refusal(8, whole(half)), /not complete/);
  // The check state of a vault at this address that its owner closed names another creation slot: it holds no
  // values of this wallet. The creation writes them, and an update finds none.
  const closed = {[custom.checkState]: checkState({slot: 9n, lamports: 0})};
  // A first part goes to a staging address without lamports: on one that holds its deposit, it would send none.
  assert.equal(await refusal(4, whole({...closed, ...half})), null);
  // The creation's first part is bound to the check state as it was prepared, as the creation's own write is: it
  // asserts that the check program holds none (step 3), so the check state of a closed vault refuses it.
  assert.match(await refusal(3, whole(closed)), /another state of the check state/);
  // The creation's own write is signed only for the check state that it was prepared on: none of the check program
  // (step 2), or the one that names the earlier creation that the commit asserts (step 5). Any other, values that
  // were written for this creation since among them, would make it fail after the owner paid its fee.
  const otherState = /another state of the check state/;
  assert.match(await refusal(2, whole(closed)), otherState);
  assert.match(await refusal(2, whole(earlier)), otherState);
  assert.match(await refusal(5, whole({...closed, ...full})), otherState);
  assert.match(await refusal(5, whole(full)), otherState);
  assert.match(await refusal(5, whole({[custom.checkState]: account('11111111111111111111111111111111', new Uint8Array(0)), ...full})), otherState);
  assert.match(await refusal(8, whole({...closed, ...half})), /not complete/);
  // An update writes values too: it is not signed before the creation wrote them, whatever a closed vault left.
  for (const at of [6, 7]) {
    assert.match(await refusal(at, whole()), /not complete/, `step ${at}`);
    assert.match(await refusal(at, whole(closed)), /not complete/, `step ${at}`);
  }
  // A check state of the program in another layout, or of another vault, takes no write of this build: each alone.
  await t.test('refuses_creation_write_over_layout3_check_state', async () => {
    // Layout 3 of this creation is the wallet's values already, and the program takes no versioned write over it.
    for (const slot of [CREATED, 9n]) {
      for (const at of [2, 3, 4, 5, 6, 7, 8]) {
        const staged = at === 5 || at === 7 ? full : at === 3 ? {} : half;
        assert.match(await refusal(at, whole({[custom.checkState]: checkState({layout: 3, slot, lamports: 0}), ...staged})), /earlier layout/, `step ${at}`);
      }
    }
  });
  for (const other of [{layout: 2}, {wallet: v.recipient}]) {
    assert.match(await refusal(2, whole({[custom.checkState]: checkState({...other, lamports: 0})})), /unreadable/);
    assert.match(await refusal(8, whole({[custom.checkState]: checkState(other)})), /unreadable/);
  }
  // A step names the creation of the vault that it was prepared for. The vault on the network is of another
  // creation: no step after the creation is signed, with the values of this vault there or not.
  const again = {[vault.wallet]: state({created: 9n})};
  for (const at of [2, 3, 4, 5]) assert.match(await refusal(at, whole(again)), /another creation/, `step ${at}`);
  for (const at of [6, 7, 8]) {
    assert.match(await refusal(at, whole({...again, [custom.checkState]: checkState({slot: 9n})})), /another creation/, `step ${at}`);
  }
  // An update, and every write, part and commit of the creation, is signed only for the wallet of the reviewed
  // source: the shared rules program serves many policies.
  for (const at of [6, 7]) {
    assert.match(await refusal(at, whole({...values, [vault.wallet]: state({source: 'cd'.repeat(32)}), ...(at === 7 ? full : {})})), /another policy/, `step ${at}`);
  }
  for (const at of [2, 3, 4, 5]) {
    assert.match(await refusal(at, whole({[vault.wallet]: state({source: 'cd'.repeat(32)}), ...(at === 5 ? full : at === 4 ? half : {})})), /another policy/, `step ${at}`);
  }
  // A write and a commit of the creation name the vault's version now: the check program takes them at that version
  // only, so one that was prepared before an update or a pause is not signed.
  for (const at of [2, 5]) {
    assert.match(await refusal(at, whole({[vault.wallet]: state({version: 5}), ...(at === 5 ? full : {})})), /another state of the wallet/, `step ${at}`);
  }
  // A first part sends exactly what the staging's deposit lacks: less when the address holds lamports already.
  assert.match(await refusal(3, whole({[custom.staging]: {value: {lamports: 1, owner: '11111111111111111111111111111111', data: ['', 'base64']}}})), /deposit lacks/);
  // Lamports that someone sent to the check state's address are no values: the write sends what the deposit lacks.
  assert.match(await refusal(2, whole({[custom.checkState]: account('11111111111111111111111111111111', new Uint8Array(0))})), /deposit lacks/);
  assert.equal(await refusal(2, whole({[custom.checkState]: account('11111111111111111111111111111111', new Uint8Array(0), 0)})), null);
  assert.match(await refusal(2, whole({[custom.checkProgram]: undefined})), /not on the network/);
  // A program account that the network does not run as a program runs no check.
  assert.match(await refusal(2, whole({[custom.checkProgram]: {value: {...program.value, executable: false}}})), /not on the network/);
  assert.match(await refusal(2, whole({[dataAt]: programData({authority: true})})), /upgrade authority/);
  assert.match(await refusal(2, whole({[dataAt]: programData({held: code.subarray(1)})})), /not the code that was reviewed/);
  assert.match(await refusal(1, beforeCreation({[dataAt]: programData({held: code.subarray(1)})})), /not the code that was reviewed/);
  // A step after the creation: a Custom vault of this owner and token that pins the program, with the shown roles.
  assert.match(await refusal(2, whole({[vault.wallet]: undefined})), /does not exist/);
  assert.match(await refusal(2, whole({[vault.wallet]: state({kind: 2})})), /another kind or program/);
  assert.match(await refusal(2, whole({[vault.wallet]: state({check: v.recipient})})), /another kind or program/);
  assert.match(await refusal(2, whole({[vault.wallet]: state({owner: v.recipient})})), /another owner/);
  assert.match(await refusal(2, whole({[vault.wallet]: state({agent: v.recipient})})), /agent or the server/);
  assert.match(await refusal(6, whole({[vault.wallet]: state({version: 5})})), /another state of the wallet/);
  // The lamports that a step sends are exactly what the account's deposit lacks, of the size that the review gives.
  const rich = customStepRefusal(v.network, facts(2), installation, reviewed, 'create_wallet', node({
    getAccountInfo: ([at]) => whole()[at] ?? {value: null},
    getMultipleAccounts: snapshot(([at]) => whole()[at] ?? {value: null}),
    getMinimumBalanceForRentExemption: 1_499_999}));
  assert.match(await rich, /deposit lacks/);

  // A node that cannot be read.
  await assert.rejects(refusal(2, new Proxy({}, {get: () => new Error('away')})));
});

test('values are stored only within the bounds that Core and the check program hold', () => {
  assert.throws(() => storedValues({'extra-field': {Int: '1'}}), /letters, digits or underscores/);
  assert.throws(() => storedValues({['k'.repeat(33)]: {Int: '1'}}), /letters, digits or underscores/);
  assert.throws(() => storedValues({note: {Str: 'n'.repeat(257)}}), /too long/);
  assert.ok(storedValues({note: {Str: 'n'.repeat(256)}}));
  assert.throws(() => storedValues(Object.fromEntries(Array.from({length: 33}, (_, i) => [`k${i}`, {Int: '1'}]))), /too many params/);
  const list = count => ({List: Array.from({length: count}, () => ({Int: '1'}))});
  assert.ok(storedValues({flags: {List: [list(31), list(31)]}}));
  assert.throws(() => storedValues({flags: {List: [list(31), list(32)]}}), /too many items/);
  // The items of each value count for themselves.
  assert.ok(storedValues({a: list(64), b: list(64)}));
  // Core's budget of the params: 40 bytes a key and 80 a value, a list and each of its items too. Three lists of 64
  // numbers are 3 * (40 + 80 + 64 * 80) = 15,720 of the 16,384 bytes; five numbers more fill 16,320, and a sixth is over.
  const lists = Object.fromEntries(['a', 'b', 'c'].map(name => [name, list(64)]));
  const numbers = count => Object.fromEntries(Array.from({length: count}, (_, i) => [`n${i}`, {Int: '1'}]));
  assert.ok(storedValues({...lists, ...numbers(5)}));
  assert.throws(() => storedValues({...lists, ...numbers(6)}), /larger than a wallet stores/);
  // A text counts padded to four bytes: one of 64 bytes beside four numbers is 40 + 80 + 64, the last of the budget.
  assert.ok(storedValues({...lists, ...numbers(4), note: {Str: 'n'.repeat(64)}}));
  assert.throws(() => storedValues({...lists, ...numbers(4), note: {Str: 'n'.repeat(65)}}), /larger than a wallet stores/);
});

test('a wallet of the shared rules program is created without a deployment, written with its plan and closed with its check state', async () => {
  const {RULES_PROGRAMS, isRulesProgram, rulesServe, closeRecovers, describeVaultStep, vaultStepOf, vaultStepHolds, vaultStepMessage, vaultStepRefusal} = await import('../dist/vault.js');
  const rules = v.rules, plan = rules.plan;
  assert.equal(RULES_PROGRAMS[v.network], rules.program);
  assert.ok(isRulesProgram(rules.program) && !isRulesProgram(custom.checkProgram));
  // The shared program takes a wallet of each vault program of its network, and of no other program.
  assert.ok(rulesServe(rules.program, vault.program) && rulesServe(rules.program, vault.earlier.program));
  assert.ok(!rulesServe(rules.program, custom.checkProgram) && !rulesServe(rules.program, rules.program) && !rulesServe(custom.checkProgram, vault.program));
  assert.equal(checkStateOf(vault.wallet, rules.program), rules.checkState);
  const [create, write, close] = rules.steps.slice(0, 3).map(made => read(made.message));
  // The creation names the shared program and deploys nothing; the write is the plan's length, the plan and the values.
  assert.equal(create.checkProgram, rules.program);
  assert.equal(create.step.deployment, null);
  assert.equal(write.step.kind, 'write_values');
  assert.equal(hex(write.step.values), rules.stored);
  assert.equal(rules.stored, hex(concat(Uint8Array.of(plan.length / 2 & 0xff, plan.length / 2 >> 8), hexBytes(plan), storedValues(rules.params))));
  // The plan's keys are the params that it reads: the values hold each of them.
  assert.deepEqual([...new Set(planKeys(hexBytes(plan)))].sort(), Object.keys(rules.params).sort());
  assert.equal(planKeys(hexBytes(`${plan}00`)), null);
  assert.equal(planKeys(hexBytes(plan).subarray(0, plan.length / 2 - 1)), null);
  // A key is what the rules program reads: 1 to 32 ASCII letters, digits or underscores, and no mark before it.
  const readOf = key => concat(Uint8Array.of(1, 1, 1, 0, key.length), key);
  assert.deepEqual(planKeys(readOf(new TextEncoder().encode('floor'))), ['floor']);
  assert.equal(planKeys(readOf(concat(Uint8Array.of(0xef, 0xbb, 0xbf), new TextEncoder().encode('floor')))), null);
  assert.equal(planKeys(readOf(new TextEncoder().encode('a-floor'))), null);
  assert.equal(planKeys(readOf(new TextEncoder().encode('f'.repeat(33)))), null);
  assert.equal(planKeys(Uint8Array.of(1, 1, 1, 0, 0)), null);
  // At most 64 conditions in all: an assertion `amount > 0` is three of them.
  const asserted = count => concat(Uint8Array.of(1, count), ...Array.from({length: count}, () => concat(Uint8Array.of(2, 3, 2, 2, 0, 0), new Uint8Array(16))));
  assert.deepEqual(planKeys(asserted(21)), []);
  assert.equal(planKeys(asserted(22)), null);
  for (const [at, step] of [[0, create], [1, write]]) {
    assert.equal(base64(messageBytes(customStepMessage(step, step.step, vault.tag, v.blockhash))), rules.steps[at].message);
  }
  // Held only with the reviewed plan, and the plan only with the shared program, whose code the review names.
  const planned = {...reviewed, amount: '0', plan, params: rules.params, codeHash: rules.codeHash};
  assert.equal(customStepHolds(create, 'create_wallet', installation, planned), true);
  // The browser package knows the shared rules programs by their code, as the crate does: a review that names the
  // earlier build's code, which takes a state of the earlier vault program only and no write of this package, holds no
  // step; nor does a review of a code that no rules program has.
  const {RULES_CODES, rulesCodeOf} = await import('../dist/vault.js');
  assert.deepEqual(RULES_CODES[v.network].map(code => ({network: v.network, program: code.program, codeHash: code.codeHash, vaults: [...code.vaults], writes: code.writes})), rules.codes);
  assert.equal(rulesCodeOf(rules.program, rules.codeHash).writes, true);
  const earlierCode = rules.codes.find(code => !code.writes);
  assert.ok(earlierCode && !earlierCode.vaults.includes(vault.program));
  assert.equal(isRulesProgram(earlierCode.program), true);
  assert.equal(rulesServe(earlierCode.program, earlierCode.vaults[0]), true);
  for (const codeHash of [earlierCode.codeHash, hex(sha256(code)), undefined]) {
    assert.equal(customStepHolds(create, 'create_wallet', installation, {...planned, codeHash}), false, `${codeHash}`);
    assert.equal(customStepHolds(write, 'create_wallet', installation, {...planned, codeHash}), false, `${codeHash}`);
  }
  // A wallet of the shared rules program keeps no state keys.
  assert.equal(customStepHolds(write, 'create_wallet', installation, {...planned, stateKeys: ['day_count']}), false);
  assert.equal(customStepHolds(write, 'create_wallet', installation, planned), true);
  assert.equal(customStepHolds(write, 'create_wallet', installation, {...planned, plan: undefined}), false);
  assert.equal(customStepHolds(write, 'create_wallet', installation, {...planned, plan: `${plan.slice(0, 2)}0a${plan.slice(4)}`}), false);
  assert.equal(customStepHolds(write, 'create_wallet', installation, {...planned, plan: 'zz'}), false);
  // Values without a param that the plan reads would stop every payment: the write of them is not signed.
  const {report_limit: _, ...short} = rules.params;
  assert.equal(customStepHolds(write, 'create_wallet', installation, {...planned, params: short}), false);
  assert.equal(customStepHolds(read(rules.steps[1].message), 'create_wallet', installation, {...planned, params: custom.params}), false);
  // Nor is the creation: the values that it is created for could never be written.
  assert.equal(customStepHolds(create, 'create_wallet', installation, {...planned, params: short}), false);
  // A param that the values do not write, as one that is not enumerable, is no param of them.
  const hidden = Object.defineProperty({...short}, 'report_limit', {value: rules.params.report_limit, enumerable: false});
  assert.equal(customStepHolds(write, 'create_wallet', installation, {...planned, params: hidden}), false);
  assert.equal(customStepHolds(create, 'create_wallet', installation, {...planned, params: hidden}), false);
  assert.equal(customStepHolds(facts(2), 'create_wallet', installation, planned), false);
  // The close is the one close of every wallet of the vault's program, as the crate makes it: the recovery of the
  // shares of each listed vault, the owner's token account, then the shared program's close of the check state, of
  // the vault's creation, right before the vault's own close.
  assert.equal(close, null);
  const bytes = unbase64(rules.steps[2].message);
  const closing = vaultStepOf(bytes, readMessage(bytes), v.network, vault.wallet);
  assert.equal(closing.program, vault.program);
  assert.deepEqual(closing.step, {kind: 'close', version: 4, creation: creationGuard(vault.wallet), check: {program: rules.program, created: BigInt(rules.created)}});
  assert.equal(base64(messageBytes(vaultStepMessage(closing, closing.step, vault.tag, v.blockhash))), rules.steps[2].message);
  assert.equal(vaultStepHolds(closing, 'close', installation), true);
  const listed = closeRecovers(vault.program).length;
  assert.equal(listed, 3);
  const programsOf = message => instructionsOf(readMessage(unbase64(message))).map(ix => ix.program);
  // The creation assertion, three instructions per listed vault, the token account, the check state, the vault and the memo.
  assert.equal(programsOf(rules.steps[2].message).length, 3 * listed + 5);
  assert.deepEqual(programsOf(rules.steps[2].message).slice(-3, -1), [rules.program, vault.program]);
  // The signed transaction fits a packet: one signature, then the message.
  for (const made of rules.steps) assert.ok(1 + 64 + unbase64(made.message).length <= 1232, made.action);
  const closeLines = describeVaultStep(closing, v.network);
  assert.equal(closeLines.filter(line => /^First every share/.test(line)).length, listed);
  assert.ok(closeLines.some(line => /its check state among them/.test(line)));
  // A shared cleanup serves only the vault programs that the shared program knows.
  assert.throws(() => vaultStepMessage({...closing, program: custom.checkProgram}, closing.step, vault.tag, v.blockhash), /takes no wallet/);
  assert.throws(() => customStepMessage({...write, program: custom.checkProgram}, write.step, vault.tag, v.blockhash), /takes no wallet/);
  // A check-state close that is not right before the vault's close, or that the token account does not precede, is
  // no step: the bytes are held to the one order.
  {
    const made = vaultStepMessage(closing, closing.step, vault.tag, v.blockhash);
    const ixs = instructionsOf(made), body = ixs.slice(0, -1), memo = ixs.at(-1);
    const [open, check, last] = body.slice(-3);
    const reordered = order => {
      const message = compile([...body.slice(0, -3), ...order, memo], v.owner, v.blockhash), raw = messageBytes(message);
      return vaultStepOf(raw, readMessage(raw), v.network, vault.wallet);
    };
    assert.ok(reordered([open, check, last]));
    assert.equal(reordered([check, open, last]), null);
    assert.equal(reordered([open, last, check]), null);
    assert.equal(reordered([open, check, check, last]), null);
  }
  // On the network: the close is held to the program that the wallet pins and to its creation, and a wallet that pins
  // the shared program is not closed without its check state, whose deposit would stay behind.
  const pinned = ({check = rules.program, created = BigInt(rules.created), version = 3, paused = 1, file = rulesFile} = {}) => {
    const data = new Uint8Array(240);
    data.set([3, vault.bump, 3, paused, version, 0, 0, 0]);
    [v.owner, v.agent, v.server, v.mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
    data.set(instance, 136);
    data.set(Uint8Array.from({length: 8}, (_, i) => Number(created >> BigInt(8 * i) & 0xffn)), 168);
    data.set(address(check), 208);
    return rulesCloseNode(vault.wallet, vault.program, data, file);
  };
  if (existsSync(rulesFile)) {
    assert.equal(await vaultStepRefusal(v.network, {...closing, step: {...closing.step, conditionalRecovery: true}}, installation, pinned()), null);
    assert.match(await vaultStepRefusal(v.network, closing, installation, pinned()), /must use conditional share recovery/);
  }
  // The shared program closes the check state only of a paused wallet: a close that does not pause a wallet that is
  // not paused would fail, and the close that pauses it first is one version later.
  assert.match(await vaultStepRefusal(v.network, closing, installation, pinned({paused: 0})), /does not pause the wallet first/);
  const pausingBytes = unbase64(rules.steps[3].message);
  const pausing = vaultStepOf(pausingBytes, readMessage(pausingBytes), v.network, vault.wallet);
  assert.deepEqual(pausing.step, {kind: 'close', version: 5, creation: creationGuard(vault.wallet), check: {program: rules.program, created: BigInt(rules.created), pause: true}});
  assert.equal(base64(messageBytes(vaultStepMessage(pausing, pausing.step, vault.tag, v.blockhash))), rules.steps[3].message);
  assert.equal(vaultStepHolds(pausing, 'close', installation), true);
  // The pause adds one instruction right before the check state's close.
  assert.equal(programsOf(rules.steps[3].message).length, 3 * listed + 6);
  assert.deepEqual(programsOf(rules.steps[3].message).slice(-4, -1), [vault.program, rules.program, vault.program]);
  assert.ok(describeVaultStep(pausing, v.network).some(line => /pauses the wallet before/.test(line)));
  assert.ok(!describeVaultStep(closing, v.network).some(line => /pauses the wallet before/.test(line)));
  if (existsSync(rulesFile)) {
    assert.equal(await vaultStepRefusal(v.network, {...pausing, step: {...pausing.step, conditionalRecovery: true}}, installation, pinned({paused: 0})), null);
  }
  assert.match(await vaultStepRefusal(v.network, pausing, installation, pinned()), /paused already/);
  assert.match(await vaultStepRefusal(v.network, pausing, installation, pinned({paused: 0, version: 4})), /another state/);
  assert.match(await vaultStepRefusal(v.network, closing, installation, pinned({version: 4})), /another state/);
  // The pause is one version before the close: a close at version 0 has no version to pause at.
  assert.throws(() => vaultStepMessage(pausing, {...pausing.step, version: 0}, vault.tag, v.blockhash), /version/);
  assert.match(await vaultStepRefusal(v.network, closing, installation, pinned({created: 9n})), /another creation/);
  assert.match(await vaultStepRefusal(v.network, closing, installation, pinned({check: custom.checkProgram})), /another check program/);
  const plainBytes = unbase64(vault.steps.find(made => made.action === 'close').message);
  const plain = vaultStepOf(plainBytes, readMessage(plainBytes), v.network, vault.wallet);
  assert.equal(plain.step.check, undefined);
  assert.match(await vaultStepRefusal(v.network, plain, installation, pinned({version: plain.step.version - 1})), /rules state of the wallet behind/);
  assert.equal(await vaultStepRefusal(v.network, plain, installation, pinned({check: custom.checkProgram, version: plain.step.version - 1, file: null})), null);
  // The interim deployment on Devnet is a shared rules program too: a wallet that pins it closes its check state with
  // the close, and a review of its code makes no wallet of it, nor of a program of the wallet's own (`isRulesCode`).
  const interim = rules.codes.find(code => code.program === '9hCQb3sFXYyQUijNVgDFSwoQtYs7QVMSzjmDdVciWtDy');
  assert.deepEqual([interim.codeHash, interim.writes], ['98af0ae5e40e14252477cabd8f9ab2f952688815e42804e241970542c1f88226', false]);
  assert.ok(rulesCodeOf(interim.program, interim.codeHash) && rulesServe(interim.program, vault.program));
  assert.match(await vaultStepRefusal(v.network, plain, installation, pinned({check: interim.program, version: plain.step.version - 1, file: null})),
    /rules state of the wallet behind/);
  assert.equal(customStepHolds(create, 'create_wallet', installation, {...planned, codeHash: interim.codeHash}), false);
  assert.equal(isRulesCode(interim.codeHash), true);
  // The write of the plan and values sends exactly what the check state's deposit lacks: its size is the head, the
  // plan's length, the plan, the values and the kept state's length and count.
  const account = (owner, data, lamports = 2_000_000) => ({value: {lamports, owner, data: [base64(data), 'base64']}});
  const dataAt = programAddress([address(rules.program)], UPGRADEABLE_LOADER).address;
  const vaultState = new Uint8Array(240);
  // The vault at the version that the write names.
  vaultState.set([3, vault.bump, 3, 0, 4, 0, 0, 0]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => vaultState.set(address(key), 8 + 32 * i));
  vaultState.set(Uint8Array.from({length: 8}, (_, i) => Number(BigInt(rules.created) >> BigInt(8 * i) & 0xffn)), 168);
  vaultState.set(hexBytes(vault.sourceHash), 176);
  vaultState.set(address(rules.program), 208);
  const size = 47 + rules.stored.length / 2 + 4;
  // The node serves a code of the test: the review names its hash.
  const onNode = {...planned, codeHash: hex(sha256(code))};
  const shared = (held = {}) => {
    const read = ([at]) => ({
      [rules.program]: {value: {...account(UPGRADEABLE_LOADER, concat(u32(2), address(dataAt))).value, executable: true}},
      [dataAt]: account(UPGRADEABLE_LOADER, concat(u32(3), new Uint8Array(8), [0], new Uint8Array(32), code)),
      [vault.wallet]: account(vault.program, vaultState),
      ...held,
    })[at] ?? {value: null};
    return node({
      getAccountInfo: read, getMultipleAccounts: snapshot(read),
      getMinimumBalanceForRentExemption: ([length]) => length === size ? 1_500_000 : 20_000_000,
    });
  };
  assert.equal(await customStepRefusal(v.network, write, installation, onNode, 'create_wallet', shared()), null);
  const someLamports = {[rules.checkState]: account('11111111111111111111111111111111', new Uint8Array(0), 1)};
  assert.match(await customStepRefusal(v.network, write, installation, onNode, 'create_wallet', shared(someLamports)), /deposit lacks/);
});

test('custom_close_requires_supported_check_cleanup', async () => {
  const {vaultStepMessage, vaultStepOf, vaultStepRefusal} = await import('../dist/vault.js');
  const plainBytes = unbase64(vault.steps.find(step => step.action === 'close').message);
  const plain = vaultStepOf(plainBytes, readMessage(plainBytes), v.network, vault.wallet);
  const created = 60n, check = {program: custom.checkProgram, created};
  plain.step.creation = creationGuard(vault.wallet, created);
  const message = vaultStepMessage(plain, {...plain.step, check}, vault.tag, v.blockhash);
  const bytes = messageBytes(message);
  const closing = vaultStepOf(bytes, readMessage(bytes), v.network, vault.wallet);
  assert.deepEqual(closing.step.check, check);

  const state = new Uint8Array(240);
  state.set([3, vault.bump, 3, 1]);
  state.set(u32(plain.step.version - 1), 4);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  state.set(instance, 136);
  state[168] = Number(created);
  state.set(address(custom.checkProgram), 208);
  const dataAt = programAddress([address(custom.checkProgram)], UPGRADEABLE_LOADER).address;
  const account = (owner, data) => ({value: {lamports: 2_000_000, owner, data: [base64(data), 'base64']}});
  const accounts = {
    [vault.wallet]: account(vault.program, state),
    [custom.checkProgram]: account(UPGRADEABLE_LOADER, concat(u32(2), address(dataAt))),
    [dataAt]: account(UPGRADEABLE_LOADER, concat(u32(3), new Uint8Array(41), code)),
    [custom.checkState]: account(custom.checkProgram, new Uint8Array(50)),
    [custom.staging]: account(custom.checkProgram, new Uint8Array(60)),
  };
  const rpc = (err, asked = []) => node({
    getAccountInfo: ([at]) => accounts[at] ?? {value: null},
    simulateTransaction: {value: {err}},
  }, asked);
  const asked = [];
  assert.equal(await vaultStepRefusal(v.network, closing, installation, rpc(null, asked), 'custom', {codeHash: reviewed.codeHash}), null);
  assert.match(await vaultStepRefusal(v.network, plain, installation, rpc(null), 'custom', {codeHash: reviewed.codeHash}), /leaves the deposit/);
  assert.match(await vaultStepRefusal(v.network, closing, installation, rpc(null), 'custom', {codeHash: '00'.repeat(32)}), /not the code that was reviewed/);
  assert.match(await vaultStepRefusal(v.network, closing, installation, rpc(null), 'custom'), /reviewed check program hash/);
  const legacy = {InstructionError: [0, 'NotEnoughAccountKeys']};
  assert.equal(await vaultStepRefusal(v.network, plain, installation, rpc(legacy), 'custom', {codeHash: reviewed.codeHash}), null);
  assert.match(await vaultStepRefusal(v.network, closing, installation, rpc(legacy), 'custom', {codeHash: reviewed.codeHash}), /does not support cleanup/);
  await assert.rejects(vaultStepRefusal(v.network, plain, installation, rpc({BlockhashNotFound: null}), 'custom', {codeHash: reviewed.codeHash}), /could not be verified/);
  const [{params: [wireBytes, options]}] = asked.filter(call => call.method === 'simulateTransaction');
  const {readWire} = await import('../dist/message.js');
  const probe = instructionsOf(readWire(unbase64(wireBytes)).parsed);
  assert.deepEqual(probe.map(ix => ix.program), [custom.checkProgram]);
  assert.deepEqual(probe[0].accounts.map(meta => meta.address), [vault.wallet, v.owner, custom.checkState, custom.staging]);
  assert.deepEqual(options, {encoding: 'base64', commitment: 'finalized', sigVerify: false, replaceRecentBlockhash: true});
});

test('legacy_rules_close_requires_compatible_vault_program', async () => {
  const {vaultStepOf, vaultStepRefusal} = await import('../dist/vault.js');
  const rules = v.rules;
  const bytes = unbase64(rules.steps[2].message);
  const read = vaultStepOf(bytes, readMessage(bytes), v.network, vault.wallet);
  // A wallet of the vault program of new wallets that pins the earlier deployment, which takes only the earlier vault
  // program's states: its close is refused.
  const earlierProgram = '35sfAzdJE4nxHBL3Ev4aHX9Nxf3s61GNbrXHvq4mLZBx';
  const close = {...read, step: {...read.step, check: {...read.step.check, program: earlierProgram}}};
  const state = new Uint8Array(240);
  state.set([3, vault.bump, 3, 1, ...u32(close.step.version - 1)]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  state.set(u64(BigInt(rules.created)), 168);
  state.set(address(earlierProgram), 208);
  const rpc = node({getAccountInfo: {value: {lamports: 2_000_000, owner: vault.program, data: [base64(state), 'base64']}}});
  const archivedDigest = '4d2301e91688f2616ed19cdc9469af7503854650a6d85e8a95c6ec59916e20b4';
  assert.match(await vaultStepRefusal(v.network, close, installation, rpc, 'custom', {codeHash: archivedDigest}), /does not support this vault program/);
});

/** A Custom wallet of its own check program on a fake node whose check state holds `params`, and an update to others. */
function dedicatedUpdate() {
  const created = 600n;
  const state = new Uint8Array(240);
  state.set([3, vault.bump, 3, 0, ...u32(1)]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  state.set(u64(created), 168);
  state.set(hexBytes(vault.sourceHash), 176);
  state.set(address(custom.checkProgram), 208);
  const dataAt = programAddress([address(custom.checkProgram)], UPGRADEABLE_LOADER).address;
  const account = (owner, data) => ({value: {lamports: 2_000_000, owner, data: [base64(data), 'base64']}});
  const ledger = params => {
    const installed = storedValues(params);
    const accounts = {
      [vault.wallet]: account(vault.program, state),
      // The network runs a deployed program account: the loader marks it executable.
      [custom.checkProgram]: {value: {...account(UPGRADEABLE_LOADER, concat(u32(2), address(dataAt))).value, executable: true}},
      [dataAt]: account(UPGRADEABLE_LOADER, concat(u32(3), new Uint8Array(41), code)),
      // This build's layout: the head names the vault, its creation and the version of the last write.
      [custom.checkState]: account(custom.checkProgram, concat([4], address(vault.wallet), u64(created), u32(1),
        [installed.length & 255, installed.length >> 8], installed, [2, 0, 0, 0])),
    };
    const read = ([at]) => accounts[at] ?? {value: null};
    // The installation's current values are the installed ones.
    return Object.assign(node({getAccountInfo: read, getMultipleAccounts: snapshot(read), getMinimumBalanceForRentExemption: 1_500_000}),
      {installed: params});
  };
  const rpc = ledger({cap: {Int: '1000000'}});
  const update = async (params, on = rpc, stated = {}) => {
    const ids = facts(6);
    const step = {...ids.step, created, version: 2, funding: 0n, write: {values: storedValues(params)}};
    const update = read(base64(messageBytes(customStepMessage(ids, step, vault.tag, v.blockhash))));
    const review = {...reviewed, params, currentParams: on.installed, ...stated};
    if (customStepHolds(update, 'update_params', installation, review) !== true) return 'not held';
    return customStepRefusal(v.network, update, installation, review, 'update_params', on);
  };
  // The first staged part of an update whose values do not fit one instruction, and whether the step holds.
  const stage = async (params, on = rpc, stated = {}) => {
    const values = storedValues(params);
    assert.ok(values.length > 716);
    const step = {kind: 'stage_values', funding: 1_500_000n, created, id: hex(sha256(values)), total: values.length, offset: 0, part: values.subarray(0, 716)};
    const part = read(base64(messageBytes(customStepMessage(facts(8), step, vault.tag, v.blockhash))));
    assert.equal(part.step.kind, 'stage_values');
    const review = {...reviewed, params, currentParams: on.installed, ...stated};
    return {holds: customStepHolds(part, 'stage_params', installation, review),
      refusal: await customStepRefusal(v.network, part, installation, review, 'stage_params', on)};
  };
  return {ledger, update, stage};
}

test('browser_custom_update_refuses_removal_of_required_param', async () => {
  const {ledger, update} = dedicatedUpdate();
  // Core declares `operations` as a text (`*`) or a list: where the reviewed reads do not read it with an inferred type,
  // an update keeps either of the two, and no other type.
  const operations = ledger({cap: {Int: '1'}, operations: {Str: '*'}});
  const reads = {reads: [{key: 'cap', type: 'u64'}]};
  assert.equal(await update({cap: {Int: '1'}, operations: {List: [{Str: 'transfer'}]}}, operations, reads), null);
  // Core keeps each installed param's type and name: the review itself holds no such update.
  assert.equal(await update({cap: {Int: '1'}, operations: {Int: '1'}}, operations, reads), 'not held');
  for (const params of [{}, {renamed: {Int: '1000000'}}, {cap: {Int: '2000000'}}, {cap: {Bool: true}}, {cap: {Str: '1000000'}}]) {
    const refusal = await update(params);
    if (params.cap?.Int) assert.equal(refusal, null);
    else assert.equal(refusal, 'not held');
  }
});

// A policy may read `operations` with a type that Rust infers, a `String` as `let name: String = ops;` does: the canonical
// rule takes a text or a list, but the compiled read takes the installed text only. Without the reviewed reads the
// browser cannot tell, and an update keeps the installed type.
test('browser_dedicated_custom_update_preserves_inferred_operations_type', async () => {
  const {ledger, update} = dedicatedUpdate();
  const operations = ledger({operations: {Str: '*'}});
  const list = {operations: {List: [{Str: 'transfer'}]}};
  const inferred = {reads: [{key: 'operations', type: 'unnamed'}]};
  assert.match(await update(list, operations, inferred), /type of each installed parameter/);
  assert.match(await update(list, operations), /type of each installed parameter/);
  assert.equal(await update({operations: {Str: 'transfer'}}, operations, inferred), null);
  // A read that takes any value takes the list.
  assert.equal(await update(list, operations, {reads: [{key: 'operations', type: 'any'}]}), null);
});

// The first write supplies each value that the program reads: the program stops a payment at a read of a param that its
// values lack.
test('dedicated_custom_first_write_refuses_missing_inferred_param', () => {
  const [present] = Object.keys(custom.params);
  const holds = reads => customStepHolds(facts(2), 'create_wallet', installation, {...reviewed, reads});
  assert.equal(holds([{key: present, type: 'any'}]), true);
  assert.equal(holds([{key: present, type: 'any'}, {key: 'retries', type: 'unnamed'}]), false);
  assert.equal(holds([{key: 'retries', type: 'u32'}]), false);
});

// An update changes an installed value: the installation before it holds another daily limit.
const changed = {currentParams: {...custom.params, daily_spending_limit: {Int: '1'}}};

// Rust infers the type of an `unnamed` read from a later use: a `u32` as `let checked: u32 = retries;` makes it, which
// cannot decode a flag, or a `String` as `let checked: String = label;` makes it, which cannot decode a number. No first
// value is one that the read is known to decode. An update keeps the kind of the installed value instead.
test('dedicated_custom_first_write_refuses_bool_for_inferred_u32', () => {
  const holds = (at, action, reads, stated = {}) => customStepHolds(facts(at), action, installation, {...reviewed, reads, ...stated});
  assert.equal(holds(2, 'create_wallet', [{key: 'flag', type: 'unnamed'}]), false);
  assert.equal(holds(2, 'create_wallet', [{key: 'flag', type: 'bool'}]), true);
  assert.equal(holds(6, 'update_params', [{key: 'flag', type: 'unnamed'}], changed), true);
});

test('dedicated_custom_first_write_refuses_integer_for_inferred_string', () => {
  const holds = (at, action, reads, stated = {}) => customStepHolds(facts(at), action, installation, {...reviewed, reads, ...stated});
  assert.equal(holds(2, 'create_wallet', [{key: 'daily_spending_limit', type: 'unnamed'}]), false);
  assert.equal(holds(2, 'create_wallet', [{key: 'daily_spending_limit', type: 'i128'}]), true);
  assert.equal(holds(6, 'update_params', [{key: 'daily_spending_limit', type: 'unnamed'}], changed), true);
});

// A program of the wallet's own runs `allowit::call_limit(ctx, &ctx.params["allowed_calls"].ok())`: the rule takes a whole
// number of a u64, so a first write or an update to -1 would stop every payment at the rule. The reviewed reads name the
// rule's read, and the step holds only values that the rule decodes.
test('browser_dedicated_custom_update_rejects_negative_aliased_call_limit', async () => {
  const {ledger, update} = dedicatedUpdate();
  const on = ledger({allowed_calls: {Int: '3'}, retries: {Int: '3'}});
  const reads = {reads: [{key: 'retries', type: 'u32'}, {key: 'allowed_calls', type: 'rule', rule: 'call_limit'}]};
  assert.equal(await update({allowed_calls: {Int: '-1'}, retries: {Int: '3'}}, on, reads), 'not held');
  assert.equal(await update({allowed_calls: {Int: '18446744073709551616'}, retries: {Int: '3'}}, on, reads), 'not held');
  assert.equal(await update({allowed_calls: {Int: '18446744073709551615'}, retries: {Int: '3'}}, on, reads), null);
  assert.equal(await update({allowed_calls: {Int: '0'}, retries: {Int: '3'}}, on, reads), null);
  // The rule's read needs its value, and names a rule of the crate's list.
  assert.equal(await update({retries: {Int: '3'}}, ledger({retries: {Int: '3'}}), reads), 'not held');
  for (const read of [{key: 'allowed_calls', type: 'rule'}, {key: 'allowed_calls', type: 'rule', rule: 'call_limits'},
    {key: 'allowed_calls', type: 'u64', rule: 'call_limit'}]) {
    assert.equal(await update({allowed_calls: {Int: '3'}, retries: {Int: '3'}}, on, {reads: [read]}), 'not held');
  }
  // The first write is held to the rule alike.
  const ids = facts(2);
  for (const [value, accepted] of [['3', true], ['-1', false]]) {
    const params = {allowed_calls: {Int: value}};
    const step = {kind: 'write_values', first: {notOwned: true}, created: 6n, version: 2, funding: 0n, values: storedValues(params)};
    const write = read(base64(messageBytes(customStepMessage(ids, step, vault.tag, v.blockhash))));
    assert.ok(write);
    const review = {...reviewed, params, reads: [{key: 'allowed_calls', type: 'rule', rule: 'call_limit'}]};
    assert.equal(customStepHolds(write, 'create_wallet', installation, review), accepted, value);
  }
  // Each rule decodes its own value.
  for (const [rule, value, accepted] of [['destinations', {List: [{Addr: v.owner}]}, true], ['destinations', {List: [{Str: 'x'}]}, false],
    ['operations', {Str: '*'}, true], ['operations', {List: [{Str: 'send'}]}, false], ['expires_at', {Int: '-1'}, false],
    ['payment_limit', {Int: '-1'}, false], ['payment_limit', {Int: '5'}, true]]) {
    // The installed value is another one that the update may replace: of the same type, or of another type that Core
    // declares for the param of that name, as it does for `operations`.
    const key = rule === 'operations' ? 'operations' : 'ruled';
    const held = ledger({[key]: value.List ? {List: []} : value.Str ? {List: [{Str: 'transfer'}]} : {Int: '7'}});
    const refusal = await update({[key]: value}, held, {reads: [{key, type: 'rule', rule}]});
    assert.equal(refusal === null, accepted, `${rule} ${JSON.stringify(value)}`);
  }
});

// The program may read a number as a u32, a u64 or an i128 with a type that the browser cannot read: an update keeps
// each number in the narrowest of these ranges that holds the installed one.
test('browser_dedicated_custom_update_refuses_out_of_range_u32', async () => {
  const {ledger, update} = dedicatedUpdate();
  const outOfRange = /range that holds its installed value/;
  const retries = ledger({retries: {Int: '3'}});
  assert.equal(await update({retries: {Int: '0'}}, retries), null);
  assert.equal(await update({retries: {Int: '4294967295'}}, retries), null);
  for (const value of ['-1', '4294967296']) assert.match(await update({retries: {Int: value}}, retries), outOfRange);
  const wide = ledger({retries: {Int: '4294967296'}});
  assert.equal(await update({retries: {Int: '18446744073709551615'}}, wide), null);
  assert.equal(await update({retries: {Int: '1'}}, wide), null);
  for (const value of ['-1', '18446744073709551616']) assert.match(await update({retries: {Int: value}}, wide), outOfRange);
  // A negative installed number is read as an i128: any number fits.
  const signed = ledger({retries: {Int: '-5'}});
  assert.equal(await update({retries: {Int: '170141183460469231731687303715884105727'}}, signed), null);
});

// With the reviewed reads of the program, a read whose type the source names as an i128 takes any whole number: the update
// from 3 to -1 holds, which the range of the installed number alone would refuse.
test('browser_dedicated_custom_update_accepts_signed_offset', async () => {
  const {ledger, update} = dedicatedUpdate();
  const offset = ledger({offset: {Int: '3'}, payment_limit: {Int: '5000000000'}});
  const reads = {reads: [{key: 'offset', type: 'i128'}, {key: 'payment_limit', type: 'i128'}]};
  assert.equal(await update({offset: {Int: '-1'}, payment_limit: {Int: '5000000000'}}, offset, reads), null);
  assert.match(await update({offset: {Int: '-1'}, payment_limit: {Int: '5000000000'}}, offset), /range that holds its installed value/);
  // A read whose type Rust infers takes a whole number that each integer type holds; a read of a u64 none below zero.
  const unnamed = {reads: [{key: 'offset', type: 'unnamed'}]};
  assert.equal(await update({offset: {Int: '4294967295'}, payment_limit: {Int: '5000000000'}}, offset, unnamed), null);
  for (const value of ['-1', '4294967296']) {
    assert.equal(await update({offset: {Int: value}, payment_limit: {Int: '5000000000'}}, offset, unnamed), 'not held');
  }
  assert.equal(await update({offset: {Int: '-1'}, payment_limit: {Int: '5000000000'}}, offset, {reads: [{key: 'offset', type: 'u64'}]}), 'not held');
  // Reads that the module cannot read hold no step.
  for (const reads of [{}, [{key: 'offset', type: 'i64'}], [{key: 1, type: 'u32'}]]) {
    assert.equal(await update({offset: {Int: '3'}, payment_limit: {Int: '5000000000'}}, offset, {reads}), 'not held');
  }
});

// A read of a `Vec<Address>` takes a list of addresses only: an update that keeps the list but puts a flag in it would stop
// every payment at the read. With the reviewed reads the step holds no such values; without them, a list that holds
// addresses only stays one.
test('dedicated_custom_update_refuses_non_address_list_items', async () => {
  const {ledger, update} = dedicatedUpdate();
  const owner = {Addr: v.owner};
  const suppliers = ledger({suppliers: {List: [owner]}});
  const reads = {reads: [{key: 'suppliers', type: 'addresses'}]};
  assert.equal(await update({suppliers: {List: [owner, owner]}}, suppliers, reads), null);
  assert.equal(await update({suppliers: {List: []}}, suppliers, reads), null);
  assert.equal(await update({suppliers: {List: [{Bool: true}]}}, suppliers, reads), 'not held');
  assert.equal(await update({suppliers: {List: [owner, owner]}}, suppliers), null);
  assert.match(await update({suppliers: {List: [{Bool: true}]}}, suppliers), /list of addresses only/);
  assert.match(await update({suppliers: {List: [owner, {Str: 'x'}]}}, suppliers), /list of addresses only/);
  // A read of a list of any values takes the flag; so does a list installed with other items, without the reads.
  assert.equal(await update({suppliers: {List: [{Bool: true}]}}, suppliers, {reads: [{key: 'suppliers', type: 'list'}]}), null);
  const mixed = ledger({suppliers: {List: [owner, {Bool: false}]}});
  assert.equal(await update({suppliers: {List: [{Bool: true}]}}, mixed), null);
  // A reviewed read whose type Rust infers may be a `Vec<Address>`: an update keeps a list of addresses only one.
  const inferred = {reads: [{key: 'suppliers', type: 'unnamed'}]};
  assert.equal(await update({suppliers: {List: [owner, owner]}}, suppliers, inferred), null);
  assert.match(await update({suppliers: {List: [{Bool: true}]}}, suppliers, inferred), /list of addresses only/);
  assert.equal(await update({suppliers: {List: [{Bool: true}]}}, mixed, inferred), null);
  // A list installed empty may be read as a `Vec<Address>` too: an update keeps it a list of addresses only.
  const empty = ledger({suppliers: {List: []}});
  assert.equal(await update({suppliers: {List: [owner]}}, empty, inferred), null);
  assert.match(await update({suppliers: {List: [{Bool: true}]}}, empty, inferred), /list of addresses only/);
  assert.match(await update({suppliers: {List: [{Bool: true}]}}, empty), /list of addresses only/);
  assert.equal(await update({suppliers: {List: [{Bool: true}]}}, empty, {reads: [{key: 'suppliers', type: 'list'}]}), null);
  // The other reads take a value of their type only.
  const flag = ledger({flag: {Bool: true}});
  assert.equal(await update({flag: {Bool: false}}, flag, {reads: [{key: 'flag', type: 'bool'}]}), null);
});

// Values that need staging are held to the program's reads before the first part: the owner never pays the fee and the
// deposit of a staging that the update would refuse to finish.
test('browser_dedicated_custom_staging_refuses_out_of_range_u32', async () => {
  const {ledger, stage} = dedicatedUpdate();
  const installed = {retries: {Int: '3'}, ...notes(3, 240)};
  const on = ledger(installed);
  const reads = {reads: [{key: 'retries', type: 'u32'}]};
  const valid = await stage({...installed, retries: {Int: '4'}}, on, reads);
  assert.deepEqual(valid, {holds: true, refusal: null});
  const invalid = await stage({...installed, retries: {Int: '-1'}}, on, reads);
  assert.equal(invalid.holds, false);
  assert.match(invalid.refusal, /does not fit a read of the check program/);
  // Without the reviewed reads, the part keeps the number in the range that holds the installed one, as the update does.
  const unstated = await stage({...installed, retries: {Int: '-1'}}, on);
  assert.equal(unstated.holds, true);
  assert.match(unstated.refusal, /range that holds its installed value/);
  assert.deepEqual(await stage({...installed, retries: {Int: '4'}}, on), {holds: true, refusal: null});
});

test('a wallet of the shared rules program under the earlier vault program is written and closed with that program', async () => {
  const {closeRecovers, describeVaultStep, vaultStepOf, vaultStepHolds, vaultStepMessage, vaultStepRefusal} = await import('../dist/vault.js');
  const rules = v.rules, earlier = rules.earlier, program = vault.earlier.program;
  assert.equal(earlier.wallet, vault.earlier.wallet);
  assert.equal(checkStateOf(earlier.wallet, rules.program), earlier.checkState);
  assert.notEqual(earlier.checkState, rules.checkState);
  // The write names the check program and the wallet: the same bytes for a wallet of either vault program.
  const write = read(earlier.steps[0].message, earlier.wallet);
  assert.equal(write.step.kind, 'write_values');
  assert.equal(write.checkProgram, rules.program);
  assert.equal(hex(write.step.values), rules.stored);
  assert.equal(base64(messageBytes(customStepMessage(write, write.step, vault.tag, v.blockhash))), earlier.steps[0].message);
  assert.equal(read(earlier.steps[0].message), null);
  // The close has no recovery, since the earlier program holds no shares: the owner's token account, the pause of a
  // wallet that is not paused, the check state's close and the vault's close.
  assert.equal(closeRecovers(program).length, 0);
  const closes = earlier.steps.slice(1).map(made => {
    const bytes = unbase64(made.message), facts = vaultStepOf(bytes, readMessage(bytes), v.network, earlier.wallet);
    assert.equal(facts.program, program);
    assert.equal(base64(messageBytes(vaultStepMessage(facts, facts.step, vault.tag, v.blockhash))), made.message);
    assert.equal(vaultStepHolds(facts, 'close', {...installation, wallet: earlier.wallet}), true);
    assert.equal(instructionsOf(readMessage(bytes)).length, facts.step.check.pause ? 6 : 5);
    // The earlier wallet's close is no step of the wallet of the program of new wallets.
    assert.equal(vaultStepOf(bytes, readMessage(bytes), v.network, vault.wallet), null);
    assert.ok(!describeVaultStep(facts, v.network).some(line => /^First every share/.test(line)));
    return facts;
  });
  assert.deepEqual(closes[0].step, {kind: 'close', version: 4, creation: creationGuard(earlier.wallet), check: {program: rules.program, created: BigInt(rules.created)}});
  assert.deepEqual(closes[1].step, {kind: 'close', version: 5, creation: creationGuard(earlier.wallet), check: {program: rules.program, created: BigInt(rules.created), pause: true}});
  // On the network the state is the earlier program's, and it pins the shared program.
  const pinned = ({owner = program, paused = 1, version = 3, file = rulesFile, at = rules.program} = {}) => {
    const data = new Uint8Array(240);
    data.set([3, 255, 3, paused, version, 0, 0, 0]);
    [v.owner, v.agent, v.server, v.mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
    data.set(Uint8Array.from({length: 8}, (_, i) => Number(BigInt(rules.created) >> BigInt(8 * i) & 0xffn)), 168);
    data.set(address(at), 208);
    return rulesCloseNode(earlier.wallet, owner, data, file, at);
  };
  if (existsSync(rulesFile)) {
    assert.equal(await vaultStepRefusal(v.network, closes[0], installation, pinned()), null);
    assert.equal(await vaultStepRefusal(v.network, closes[1], installation, pinned({paused: 0})), null);
  }
  // A wallet of the earlier build pins that build's address, and its close closes the check state there. The earlier
  // code at the address of the current program is no program that the rail knows: the close is refused.
  if (earlierRulesFile && existsSync(earlierRulesFile)) {
    const atEarlier = closes.map(facts => {
      const bytes = messageBytes(vaultStepMessage(facts, {...facts.step, check: {...facts.step.check, program: earlierRules.program}}, vault.tag, v.blockhash));
      return vaultStepOf(bytes, readMessage(bytes), v.network, earlier.wallet);
    });
    const file = earlierRulesFile, at = earlierRules.program;
    assert.equal(await vaultStepRefusal(v.network, atEarlier[0], installation, pinned({file, at})), null);
    assert.equal(await vaultStepRefusal(v.network, atEarlier[1], installation, pinned({paused: 0, file, at})), null);
    assert.match(await vaultStepRefusal(v.network, closes[0], installation, pinned({file})), /does not support this vault program/);
  }
  assert.match(await vaultStepRefusal(v.network, closes[0], installation, pinned({paused: 0})), /does not pause the wallet first/);
  assert.match(await vaultStepRefusal(v.network, closes[0], installation, pinned({owner: vault.program})), /does not exist/);
  // The plain close of the earlier program for a wallet that pins the shared program leaves the rules state behind.
  const plainBytes = unbase64(vault.earlier.steps.find(made => made.action === 'close').message);
  const plain = vaultStepOf(plainBytes, readMessage(plainBytes), v.network, earlier.wallet);
  assert.match(await vaultStepRefusal(v.network, plain, installation, pinned({version: plain.step.version - 1})), /rules state of the wallet behind/);
});

test('a Custom wallet of the earlier program keeps its steps with that program, and the two programs do not mix', async () => {
  const earlier = custom.earlier, program = vault.earlier.program;
  assert.equal(checkStateOf(earlier.wallet, custom.checkProgram), earlier.checkState);
  assert.equal(checkStagingOf(earlier.wallet, custom.checkProgram), earlier.staging);
  const readEarlier = message => read(message, earlier.wallet);
  const [update, stage] = earlier.steps.map(made => readEarlier(made.message));
  assert.equal(update.step.kind, 'update_params');
  assert.equal(update.program, program);
  assert.equal(stage.step.kind, 'stage_values');
  earlier.steps.forEach((made, at) => {
    const facts = readEarlier(made.message);
    assert.equal(base64(messageBytes(customStepMessage(facts, facts.step, vault.tag, v.blockhash))), made.message, made.action);
  });
  // The earlier wallet's update is no step of the current wallet, and the current wallet's update is none of the
  // earlier one: each names its own state.
  assert.equal(read(earlier.steps[0].message), null);
  assert.equal(readEarlier(custom.steps[6].message), null);
  // The current program's update for the earlier wallet's state reads, but the network's state of that wallet is the
  // earlier program's: it is refused before signing, as the current program would refuse it after the fee.
  const swapped = customStepMessage({...update, program: vault.program}, update.step, vault.tag, v.blockhash);
  const forged = readEarlier(base64(messageBytes(swapped)));
  assert.equal(forged.program, vault.program);
  const stateOf = owner => {
    const data = new Uint8Array(240);
    data.set([3, 255, 3, 0, 4, 0, 0, 0]);
    [v.owner, v.agent, v.server, v.mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
    data.set(Uint8Array.from({length: 8}, (_, i) => Number(0x0102_0304_0506n >> BigInt(8 * i) & 0xffn)), 168);
    data.set(address(custom.checkProgram), 208);
    return {value: {lamports: 2_000_000, owner, data: [base64(data), 'base64']}};
  };
  // The check program on the network, immutable, with the reviewed code.
  const loaderAccount = data => ({value: {lamports: 2_000_000, owner: UPGRADEABLE_LOADER, data: [base64(data), 'base64']}});
  const dataAt = programAddress([address(custom.checkProgram)], UPGRADEABLE_LOADER).address;
  const held = {[custom.checkProgram]: {value: {...loaderAccount(concat(u32(2), address(dataAt))).value, executable: true}},
    [dataAt]: loaderAccount(concat(u32(3), new Uint8Array(8), [0], new Uint8Array(32), code))};
  const ledger = owner => {
    const read = ([at]) => at === earlier.wallet ? stateOf(owner) : held[at] ?? {value: null};
    return node({getAccountInfo: read, getMultipleAccounts: snapshot(read)});
  };
  assert.match(await customStepRefusal(v.network, forged, installation, reviewed, 'update_params', ledger(program)), /does not exist/);
  // The earlier wallet's own update gets past the vault's state to the check program's own checks.
  assert.doesNotMatch(await customStepRefusal(v.network, update, installation, reviewed, 'update_params', ledger(program)) ?? '', /does not exist/);
  // Only the program of new wallets creates one.
  const creation = facts(1);
  const old = customStepMessage({...creation, program, wallet: earlier.wallet}, creation.step, vault.tag, v.blockhash);
  assert.equal(readEarlier(base64(messageBytes(old))), null);
});
