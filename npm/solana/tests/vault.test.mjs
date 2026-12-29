import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {join} from 'node:path';
import test from 'node:test';
import {keccak_256} from '@noble/hashes/sha3';
import {creationGuard, node, v} from './helpers.mjs';

const {base64, concat, hex, u64, unbase64, utf8} = await import('../dist/bytes.js');
const {address, compileOwnerStep: compile, messageBytes, ownerStepInstructions, readMessage} = await import('../dist/message.js');
/** The instructions of an owner's step after its price of zero, which every step of the crate names first. */
const instructionsOf = message => ownerStepInstructions(message).instructions;
const {MEMO_PROGRAM, SYSTEM_PROGRAM, TOKEN_PROGRAM} = await import('../dist/native-wallet.js');
const SYSTEM = SYSTEM_PROGRAM;
const {RULES_PROGRAMS, UPGRADEABLE_LOADER, associatedTokenAccount, closeRecovers, describeVaultStep, policyLines, programAddress, programDataOf, shareMint, vaultStepRefusal, vaultProgram, vaultPrograms,
  vaultState, vaultStepHolds, vaultStepMessage, vaultStepOf} = await import('../dist/vault.js');

const vault = v.vault;
const ids = {program: vault.program, wallet: vault.wallet, owner: v.owner, mint: v.mint};
const installation = {wallet: vault.wallet, agent: v.agent, server: v.server};
// What the host states of the reviewed request for each step of the vectors, in their order: the kind, the rules by
// their canonical names with their values, and the amount that moves in.
const reviewed = {sourceHash: vault.sourceHash, kind: 'standard', amount: '200000',
  rules: ['payment_limit', 'call_limit', 'destinations', 'expires_at', 'operations'],
  params: {payment_limit: '100000', call_limit: '25', destinations: [v.recipient, v.agent], expires_at: '1900000000', operations: ['transfer']}};
const reviewedSimple = {sourceHash: vault.sourceHash, kind: 'simple', amount: '0', rules: [], params: {}};
const reviewedUpdate = {sourceHash: vault.sourceHash, rules: ['daily_spending_limit', 'operations'], params: {daily_spending_limit: '8000000', operations: '*'}};
const reviews = [reviewed, reviewedSimple, {amount: '1500000'}, null, null, {amount: '2500000'}, null, reviewedUpdate];
const hexBytes = text => Uint8Array.from(text.match(/../g), byte => parseInt(byte, 16));
const read = (message, wallet = vault.wallet) => {
  const bytes = unbase64(message);
  return vaultStepOf(bytes, readMessage(bytes), v.network, wallet);
};
const step = (action, at = 0) => vault.steps.filter(s => s.action === action)[at];

test('return can open the owner ATA and leaves the vault open', () => {
  const step = {kind: 'withdraw', to: vault.ownerTokenAccount, amount: 7n, opens: true, creation: creationGuard(vault.wallet)};
  const msg = vaultStepMessage(ids, step, stepTag(), v.blockhash);
  const facts = vaultStepOf(messageBytes(msg), msg, v.network, ids.wallet, ids.mint);
  assert.deepEqual(facts.step, step);
  assert.equal(vaultStepHolds(facts, 'return', installation), false);
  assert.equal(vaultStepHolds(facts, 'return', installation, {amount: '7'}), true);
  assert.equal(vaultStepHolds(facts, 'return', installation, {amount: '10'}), false);
  assert.equal(vaultStepHolds(facts, 'close', installation), false);
  const all = {...step, all: true};
  const guarded = vaultStepMessage(ids, all, stepTag(), v.blockhash);
  const readGuarded = vaultStepOf(messageBytes(guarded), guarded, v.network, ids.wallet, ids.mint);
  assert.deepEqual(readGuarded.step, all);
  assert.equal(vaultStepHolds(readGuarded, 'return', installation), true);
  assert.equal(vaultStepHolds(readGuarded, 'withdraw', installation), true);
  const other = vaultStepMessage(ids, {...step, to: v.recipient, opens: false}, stepTag(), v.blockhash);
  assert.equal(vaultStepHolds(vaultStepOf(messageBytes(other), other, v.network, ids.wallet), 'return', installation), false);
  function stepTag() { return `allowit:owner:${'ab'.repeat(32)}`; }
});

test('refuses_invalid_standard_operation_name', () => {
  const update = read(step('update_params').message).step;
  const withOperation = name => {
    const policy = {...update.policy, params: [update.policy.params[0], {type: 'operations', value: [name]}]};
    return read(base64(messageBytes(vaultStepMessage(ids, {...update, policy}, vault.tag, v.blockhash))));
  };
  for (const name of ['refund', '*', 'custom.', 'custom:bad-contract.send', 'custom.send\n']) {
    assert.equal(withOperation(name), null, name);
  }
  for (const name of ['transfer', 'swap', 'deposit', 'redeem', 'custom', 'custom.send', `custom:${v.recipient}.send`]) {
    assert.ok(withOperation(name), name);
  }
});

const standardUpdate = read(step('update_params').message).step;
const standardPolicy = (cap, calls) => ({
  ...standardUpdate.policy, rules: [0, 4],
  params: [{type: 'amount', value: cap}, {type: 'count', value: calls}],
});
const standardUpdateMessage = policy => vaultStepMessage(ids, {...standardUpdate, policy}, vault.tag, v.blockhash);
// The vault's update of a message: after the assertion of the vault's creation.
const updateOf = message => instructionsOf(message).find(ix => ix.program === vault.program);
const standardState = (cap, calls = 10n) => policyState(calls === null ? paymentLimitPolicy(cap) : standardPolicy(cap, calls));
const policyState = policy => {
  const head = new Uint8Array(312);
  head.set([3, vault.bump, 2, 0, 4, 0, 0, 0]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => head.set(address(key), 8 + 32 * i));
  head.set(u64(BigInt(v.rules.created)), 168);
  head.set(hexBytes(vault.sourceHash), 176);
  const rulesAndParams = updateOf(standardUpdateMessage(policy)).data.subarray(133);
  const data = concat(head, rulesAndParams);
  return node({getAccountInfo: {value: {owner: vault.program, data: [base64(data), 'base64'], lamports: 2_000_000}}});
};

const paymentLimitPolicy = cap => ({...standardUpdate.policy, rules: [0], params: [{type: 'amount', value: cap}]});

test('accepts_standard_update_of_offchain_param', async () => {
  // The installation changes its off-chain call_limit from 10 to 20. Both reviewed
  // projections hold only the on-chain payment_limit, as does the message; the whole
  // installation before and after states the off-chain change.
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit'],
    params: {payment_limit: '1000000'},
    currentRules: ['payment_limit'], currentParams: {payment_limit: 1_000_000},
    currentInstalledParams: {payment_limit: {Int: '1000000'}, call_limit: {Int: '10'}},
    installedParams: {call_limit: {Int: '20'}, payment_limit: {Int: '1000000'}},
  };
  const facts = read(base64(messageBytes(standardUpdateMessage(paymentLimitPolicy(1_000_000n)))));
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, standardState(1_000_000n, null), expected.kind, expected);
  assert.equal(await refusal(reviewed), null);
  // Without the whole installation, or with one that changes nothing, the update changes nothing that the browser can
  // see.
  for (const changed of [
    {installedParams: undefined}, {currentInstalledParams: undefined},
    {installedParams: {payment_limit: {Int: '1000000'}, call_limit: {Int: '10'}}},
    {installedParams: [1]},
  ]) {
    assert.match(await refusal({...reviewed, ...changed}), /changes no installed param/, JSON.stringify(changed));
  }
  // An installation after it that names other params is no update that Core takes.
  assert.match(await refusal({...reviewed, installedParams: {payment_limit: {Int: '1000000'}, report_limit: {Int: '20'}}}),
    /drops or adds an installed param/);
});

test('refuses_unchanged_standard_params_update', async () => {
  // A version-4 wallet whose only params are a 1 USDC payment_limit and a call_limit of 10, and a version-5 update
  // and review that keep both.
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit', 'call_limit'],
    params: {payment_limit: '1000000', call_limit: '10'},
    currentRules: ['payment_limit', 'call_limit'], currentParams: {call_limit: 10, payment_limit: 1_000_000},
  };
  const facts = read(base64(messageBytes(standardUpdateMessage(standardPolicy(1_000_000n, 10n)))));
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, standardState(1_000_000n), expected.kind, expected);
  assert.match(await refusal(reviewed), /changes no installed param/);
  const installed = {payment_limit: {Int: '1000000'}, call_limit: {Int: '10'}};
  assert.match(await refusal({...reviewed, currentInstalledParams: installed, installedParams: {...installed}}), /changes no installed param/);
  // A stored value that changes is a change.
  const raised = read(base64(messageBytes(standardUpdateMessage(standardPolicy(2_000_000n, 10n)))));
  assert.equal(await vaultStepRefusal(v.network, raised, installation, standardState(1_000_000n), 'standard',
    {...reviewed, params: {payment_limit: '2000000', call_limit: '10'}}), null);
});

test('refuses_standard_update_that_drops_an_installed_param', async () => {
  // A version-4 wallet with a live 1 USDC payment_limit and an installed off-chain call_limit of 10, and a version-5
  // update that raises the cap to 2 USDC while the reviewed installation after it drops call_limit: Core keeps the
  // installed names, so it takes no such update.
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit'], params: {payment_limit: '2000000'},
    currentRules: ['payment_limit'], currentParams: {payment_limit: 1_000_000},
    currentInstalledParams: {payment_limit: {Int: '1000000'}, call_limit: {Int: '10'}},
    installedParams: {payment_limit: {Int: '2000000'}},
  };
  const facts = read(base64(messageBytes(standardUpdateMessage(paymentLimitPolicy(2_000_000n)))));
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, standardState(1_000_000n, null), 'standard', expected);
  assert.match(await refusal(reviewed), /drops or adds an installed param/);
  // A param that the installation after it adds is refused as well; the same names are signed.
  assert.match(await refusal({...reviewed, installedParams: {payment_limit: {Int: '2000000'}, call_limit: {Int: '10'}, report_limit: {Int: '1'}}}),
    /drops or adds an installed param/);
  assert.equal(await refusal({...reviewed, installedParams: {payment_limit: {Int: '2000000'}, call_limit: {Int: '10'}}}), null);
});

test('refuses_unchanged_simple_params_update', async () => {
  // A version-4 Simple wallet whose only installed param is the off-chain call_limit of 10, and a version-5 update with
  // the same source and roles that keeps it.
  const policy = {...standardUpdate.policy, rules: [], params: []};
  const message = vaultStepMessage(ids, {...standardUpdate, policy}, vault.tag, v.blockhash);
  const head = new Uint8Array(312);
  head.set([3, vault.bump, 1, 0, 4, 0, 0, 0]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => head.set(address(key), 8 + 32 * i));
  head.set(u64(BigInt(v.rules.created)), 168);
  head.set(hexBytes(vault.sourceHash), 176);
  const data = concat(head, updateOf(message).data.subarray(133));
  const simpleState = node({getAccountInfo: {value: {owner: vault.program, data: [base64(data), 'base64'], lamports: 2_000_000}}});
  const facts = read(base64(messageBytes(message)));
  const installed = {call_limit: {Int: '10'}};
  const reviewed = {sourceHash: vault.sourceHash, rules: [], params: {}, currentInstalledParams: installed, installedParams: {...installed}};
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, simpleState, 'simple', expected);
  assert.match(await refusal(reviewed), /changes no installed param/);
  assert.match(await refusal({...reviewed, currentInstalledParams: undefined, installedParams: undefined}), /changes no installed param/);
  // The installation after the update states another call_limit: a change that the vault does not store.
  assert.equal(await refusal({...reviewed, installedParams: {call_limit: {Int: '20'}}}), null);
});

test('refuses_simple_update_with_33_changed_params', async () => {
  // A live version-4 Simple vault and a version-5 update whose review changes 33 installed Int values from "1" to "2":
  // Core changes at most 32 params in one update, so the fee-bearing version advance would be for no update it takes.
  const policy = {...standardUpdate.policy, rules: [], params: []};
  const message = vaultStepMessage(ids, {...standardUpdate, policy}, vault.tag, v.blockhash);
  const head = new Uint8Array(312);
  head.set([3, vault.bump, 1, 0, 4, 0, 0, 0]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => head.set(address(key), 8 + 32 * i));
  head.set(u64(BigInt(v.rules.created)), 168);
  head.set(hexBytes(vault.sourceHash), 176);
  const data = concat(head, updateOf(message).data.subarray(133));
  const simpleState = node({getAccountInfo: {value: {owner: vault.program, data: [base64(data), 'base64'], lamports: 2_000_000}}});
  const facts = read(base64(messageBytes(message)));
  const installed = Object.fromEntries(Array.from({length: 33}, (_, i) => [`p_${i}`, {Int: '1'}]));
  const changed = count => Object.fromEntries(Object.entries(installed).map(([key, value], i) => [key, i < count ? {Int: '2'} : value]));
  const review = count => ({sourceHash: vault.sourceHash, rules: [], params: {}, currentInstalledParams: installed, installedParams: changed(count)});
  assert.ok(vaultStepHolds(facts, 'update_params', installation, review(33)));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, simpleState, 'simple', expected);
  assert.match(await refusal(review(33)), /more than 32 installed params/);
  assert.equal(await refusal(review(32)), null);
  assert.equal(await refusal(review(1)), null);
});

test('refuses_offchain_update_that_changes_param_type', async () => {
  // A version-4 Standard wallet with its on-chain 1 USDC payment_limit, and a version-5 update that keeps it while the
  // reviewed installation changes only its off-chain call_limit from {Int: "10"} to {Bool: true}: Core refuses it.
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit'], params: {payment_limit: '1000000'},
    currentRules: ['payment_limit'], currentParams: {payment_limit: 1_000_000},
    currentInstalledParams: {payment_limit: {Int: '1000000'}, call_limit: {Int: '10'}},
    installedParams: {payment_limit: {Int: '1000000'}, call_limit: {Bool: true}},
  };
  const facts = read(base64(messageBytes(standardUpdateMessage(paymentLimitPolicy(1_000_000n)))));
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, standardState(1_000_000n, null), expected.kind, expected);
  assert.match(await refusal(reviewed), /another type/);
  assert.equal(await refusal({...reviewed, installedParams: {payment_limit: {Int: '1000000'}, call_limit: {Int: '20'}}}), null);
  // A raised on-chain cap beside the retyped param is refused as well.
  const raised = read(base64(messageBytes(standardUpdateMessage(paymentLimitPolicy(2_000_000n)))));
  assert.match(await vaultStepRefusal(v.network, raised, installation, standardState(1_000_000n, null), 'standard',
    {...reviewed, params: {payment_limit: '2000000'}, installedParams: {payment_limit: {Int: '2000000'}, call_limit: {Bool: true}}}), /another type/);
  // operations takes a text or a list, which Core declares for it.
  assert.equal(await refusal({...reviewed,
    currentInstalledParams: {...reviewed.currentInstalledParams, operations: {Str: 'transfer'}},
    installedParams: {payment_limit: {Int: '1000000'}, call_limit: {Int: '10'}, operations: {List: [{Str: 'transfer'}]}}}), null);
  assert.match(await refusal({...reviewed,
    currentInstalledParams: {...reviewed.currentInstalledParams, report: {Str: 'a'}},
    installedParams: {payment_limit: {Int: '1000000'}, call_limit: {Int: '20'}, report: {List: []}}}), /another type/);

  // The same off-chain retyping on a version-4 Simple wallet.
  const policy = {...standardUpdate.policy, rules: [], params: []};
  const message = vaultStepMessage(ids, {...standardUpdate, policy}, vault.tag, v.blockhash);
  const head = new Uint8Array(312);
  head.set([3, vault.bump, 1, 0, 4, 0, 0, 0]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => head.set(address(key), 8 + 32 * i));
  head.set(u64(BigInt(v.rules.created)), 168);
  head.set(hexBytes(vault.sourceHash), 176);
  const data = concat(head, updateOf(message).data.subarray(133));
  const simpleState = node({getAccountInfo: {value: {owner: vault.program, data: [base64(data), 'base64'], lamports: 2_000_000}}});
  const simpleFacts = read(base64(messageBytes(message)));
  const simple = {sourceHash: vault.sourceHash, rules: [], params: {},
    currentInstalledParams: {call_limit: {Int: '10'}}, installedParams: {call_limit: {Bool: true}}};
  assert.ok(vaultStepHolds(simpleFacts, 'update_params', installation, simple));
  const simpleRefusal = expected => vaultStepRefusal(v.network, simpleFacts, installation, simpleState, 'simple', expected);
  assert.match(await simpleRefusal(simple), /another type/);
  assert.equal(await simpleRefusal({...simple, installedParams: {call_limit: {Int: '20'}}}), null);
});

test('refuses_unchanged_standard_update_with_conflicting_installation_projection', async () => {
  // A version-4 wallet whose only installed params are its on-chain 1 USDC payment_limit and call_limit of 10. The
  // version-5 update keeps both, while the whole installation after it states a 2 USDC cap: no off-chain param changes.
  const rules = ['payment_limit', 'call_limit'], params = {payment_limit: '1000000', call_limit: '10'};
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules, params, currentRules: rules, currentParams: params,
    currentInstalledParams: {payment_limit: {Int: '1000000'}, call_limit: {Int: '10'}},
    installedParams: {payment_limit: {Int: '2000000'}, call_limit: {Int: '10'}},
  };
  const facts = read(base64(messageBytes(standardUpdateMessage(standardPolicy(1_000_000n, 10n)))));
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, standardState(1_000_000n), expected.kind, expected);
  assert.match(await refusal(reviewed), /installation after this update differs from the values that the wallet stores/);
  // Both maps stating another value of a stored param than the vault holds, beside an off-chain change, are no review.
  const off = {payment_limit: {Int: '2000000'}, call_limit: {Int: '10'}};
  assert.match(await refusal({...reviewed, currentInstalledParams: {...off, report_limit: {Int: '1'}},
    installedParams: {...off, report_limit: {Int: '2'}}}), /installation before this update differs/);
  // An off-chain param that changes beside the stored ones, as the vault holds them, is a change.
  const held = {payment_limit: {Int: '1000000'}, call_limit: {Int: '10'}};
  assert.equal(await refusal({...reviewed, currentInstalledParams: {...held, report_limit: {Int: '1'}},
    installedParams: {...held, report_limit: {Int: '2'}}}), null);
});

test('refuses_standard_update_whose_message_disagrees_with_installed_cap', async () => {
  // A live 1 USDC cap; the whole installation after the update states 2 USDC, while the transaction and the on-chain
  // review state 3 USDC. The crate builds the update from the installation's new values: no such update is signed.
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit'], params: {payment_limit: '3000000'},
    currentRules: ['payment_limit'], currentParams: {payment_limit: '1000000'},
    currentInstalledParams: {payment_limit: {Int: '1000000'}, call_limit: {Int: '10'}},
    installedParams: {payment_limit: {Int: '2000000'}, call_limit: {Int: '10'}},
  };
  const facts = read(base64(messageBytes(standardUpdateMessage(paymentLimitPolicy(3_000_000n)))));
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, standardState(1_000_000n, null), expected.kind, expected);
  assert.match(await refusal(reviewed), /installation after this update differs from the values that the wallet stores after it/);
  // The installation before the update holds the live cap too.
  assert.match(await refusal({...reviewed, currentInstalledParams: {payment_limit: {Int: '5000000'}, call_limit: {Int: '10'}},
    installedParams: {payment_limit: {Int: '3000000'}, call_limit: {Int: '10'}}}), /installation before this update differs/);
  // An installation that states the 3 USDC cap, or none at all, holds the transaction.
  assert.equal(await refusal({...reviewed, installedParams: {payment_limit: {Int: '3000000'}, call_limit: {Int: '10'}}}), null);
  assert.equal(await refusal({...reviewed, currentInstalledParams: undefined, installedParams: undefined}), null);
  // A stored list and operations are compared in the form that the crate reads (`{List: [{Addr}]}`, `{Str: "*"}`).
  const listPolicy = {...standardUpdate.policy, rules: [0, 5, 8],
    params: [{type: 'amount', value: 3_000_000n}, {type: 'addresses', value: [v.recipient]}, {type: 'operations', value: '*'}]};
  const listFacts = read(base64(messageBytes(standardUpdateMessage(listPolicy))));
  const listReviewed = {kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit', 'destinations', 'operations'],
    params: {payment_limit: '3000000', destinations: [v.recipient], operations: '*'}};
  assert.ok(vaultStepHolds(listFacts, 'update_params', installation, listReviewed));
  // The live wallet stores the same list and operations with a 1 USDC cap.
  const listState = policyState({...listPolicy, params: [{type: 'amount', value: 1_000_000n}, ...listPolicy.params.slice(1)]});
  const listed = installed => vaultStepRefusal(v.network, listFacts, installation, listState, 'standard', {...listReviewed,
    currentRules: listReviewed.rules, currentParams: {...listReviewed.params, payment_limit: '1000000'}, installedParams: installed});
  assert.equal(await listed({payment_limit: {Int: '3000000'}, destinations: {List: [{Addr: v.recipient}]}, operations: {Str: '*'}}), null);
  assert.match(await listed({payment_limit: {Int: '3000000'}, destinations: {List: [{Addr: v.agent}]}, operations: {Str: '*'}}),
    /installation after this update differs/);
  assert.match(await listed({payment_limit: {Int: '3000000'}, destinations: {List: [{Addr: v.recipient}]}, operations: {List: []}}),
    /installation after this update differs/);
});

test('refuses_noncanonical_offchain_integer_in_unchanged_standard_update', async () => {
  // An unchanged 1 USDC on-chain cap, while the off-chain report_limit goes from {Int: "0"} to {Int: "-0"}: Core takes
  // no such text, and both are the same value. The update changes no installed param.
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit'], params: {payment_limit: '1000000'},
    currentRules: ['payment_limit'], currentParams: {payment_limit: '1000000'},
    currentInstalledParams: {payment_limit: {Int: '1000000'}, report_limit: {Int: '0'}},
    installedParams: {payment_limit: {Int: '1000000'}, report_limit: {Int: '-0'}},
  };
  const facts = read(base64(messageBytes(standardUpdateMessage(paymentLimitPolicy(1_000_000n)))));
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, standardState(1_000_000n, null), expected.kind, expected);
  assert.match(await refusal(reviewed), /form that Core does not take/);
  for (const text of ['00', '+1', '01', '1.0', ' 1', '170141183460469231731687303715884105728']) {
    assert.match(await refusal({...reviewed, installedParams: {payment_limit: {Int: '1000000'}, report_limit: {Int: text}}}),
      /form that Core does not take/, text);
  }
  for (const value of [{Int: 1}, {Bool: 'true'}, {Str: 1}, {List: [1]}, {Int: '1', Bool: true}]) {
    assert.match(await refusal({...reviewed, currentInstalledParams: {payment_limit: {Int: '1000000'}, report_limit: value},
      installedParams: {payment_limit: {Int: '1000000'}, report_limit: value}}), /another type|form that Core does not take/, JSON.stringify(value));
  }
  // A canonical change of the off-chain value is a change, down to the i128 bounds.
  assert.equal(await refusal({...reviewed, installedParams: {payment_limit: {Int: '1000000'}, report_limit: {Int: '-1'}}}), null);
  assert.equal(await refusal({...reviewed, installedParams: {payment_limit: {Int: '1000000'},
    report_limit: {Int: '-170141183460469231731687303715884105728'}}}), null);
});

test('refuses_unpaired_surrogate_in_standard_offchain_param', async () => {
  // An unchanged 1 USDC on-chain cap, while the off-chain note goes from {Str: "old"} to a text of one unpaired UTF-16
  // surrogate: Core takes UTF-8 text only and refuses the update, so it is no change that a version advance makes.
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit'], params: {payment_limit: '1000000'},
    currentRules: ['payment_limit'], currentParams: {payment_limit: '1000000'},
    currentInstalledParams: {payment_limit: {Int: '1000000'}, note: {Str: 'old'}},
    installedParams: {payment_limit: {Int: '1000000'}, note: {Str: '\uD800'}},
  };
  const facts = read(base64(messageBytes(standardUpdateMessage(paymentLimitPolicy(1_000_000n)))));
  const refusal = expected => vaultStepRefusal(v.network, facts, installation, standardState(1_000_000n, null), expected.kind, expected);
  assert.match(await refusal(reviewed), /form that Core does not take/);
  for (const text of ['\uDC00', 'a\uD800b', '\uDC00\uD800', '\uD83D']) {
    assert.match(await refusal({...reviewed, installedParams: {payment_limit: {Int: '1000000'}, note: {Str: text}}}),
      /form that Core does not take/, JSON.stringify(text));
    assert.match(await refusal({...reviewed, installedParams: {payment_limit: {Int: '1000000'}, note: {List: [{Str: text}]}},
      currentInstalledParams: {payment_limit: {Int: '1000000'}, note: {List: [{Str: 'old'}]}}}), /form that Core does not take/);
  }
  // An unpaired surrogate in a param's name is no UTF-8 text either.
  assert.match(await refusal({...reviewed, currentInstalledParams: {payment_limit: {Int: '1000000'}, ['\uD800']: {Str: 'old'}},
    installedParams: {payment_limit: {Int: '1000000'}, ['\uD800']: {Str: 'new'}}}), /form that Core does not take/);
  // A pair of surrogates is one character of UTF-8 text: a change of the note to it is a change.
  assert.equal(await refusal({...reviewed, installedParams: {payment_limit: {Int: '1000000'}, note: {Str: '\uD83D\uDE00'}}}), null);
});

test('refuses_standard_update_from_stale_values', async () => {
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit', 'call_limit'],
    params: {payment_limit: '3000000', call_limit: '20'},
    currentRules: ['payment_limit', 'call_limit'], currentParams: {payment_limit: '3000000', call_limit: '10'},
  };
  const facts = read(base64(messageBytes(standardUpdateMessage(standardPolicy(3_000_000n, 20n)))));
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  const refusal = (cap, expected = reviewed) => vaultStepRefusal(v.network, facts, installation, standardState(cap), expected.kind, expected);
  assert.match(await refusal(1_000_000n), /differ from the installation/);
  assert.match(await refusal(3_000_000n, {...reviewed, currentParams: undefined}), /requires the installation's current rules and values/);
  assert.match(await refusal(3_000_000n, {...reviewed, currentRules: ['call_limit', 'payment_limit']}), /differ from the installation/);
  assert.equal(await refusal(3_000_000n), null);
});

test('refuses_standard_update_that_drops_an_installed_rule', async () => {
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['call_limit'], params: {call_limit: '20'},
    currentRules: ['payment_limit', 'call_limit'], currentParams: {payment_limit: '1000000', call_limit: '10'},
  };
  const policy = {...standardUpdate.policy, rules: [4], params: [{type: 'count', value: 20n}]};
  const facts = read(base64(messageBytes(standardUpdateMessage(policy))));
  assert.ok(vaultStepHolds(facts, 'update_params', installation, reviewed));
  assert.match(await vaultStepRefusal(v.network, facts, installation, standardState(1_000_000n), reviewed.kind, reviewed),
    /must keep the wallet's current rules/);
});

test('refuses_standard_update_that_replaces_agent', async () => {
  const reviewed = {
    kind: 'standard', sourceHash: vault.sourceHash, rules: ['payment_limit', 'call_limit'],
    params: {payment_limit: '2000000', call_limit: '10'},
    currentRules: ['payment_limit', 'call_limit'], currentParams: {payment_limit: '1000000', call_limit: '10'},
  };
  for (const role of ['agent', 'server']) {
    const other = {...installation, [role]: v.recipient};
    const update = {...standardUpdate, [role]: other[role], policy: standardPolicy(2_000_000n, 10n)};
    const facts = read(base64(messageBytes(vaultStepMessage(ids, update, vault.tag, v.blockhash))));
    assert.ok(vaultStepHolds(facts, 'update_params', other, reviewed));
    assert.match(await vaultStepRefusal(v.network, facts, other, standardState(1_000_000n), reviewed.kind, reviewed), /agent or the server/);
  }
});

test('refuses_standard_creation_without_rules', () => {
  const standard = read(step('create_wallet').message).step;
  const empty = {...standard, policy: {...standard.policy, rules: [], params: []}};
  assert.equal(read(base64(messageBytes(vaultStepMessage(ids, empty, vault.tag, v.blockhash)))), null);
});

test('refuses_creation_with_zero_instance', () => {
  const zero = new Uint8Array(32);
  const wallet = vaultState(vault.program, v.owner, zero);
  const simple = read(step('create_wallet', 1).message).step;
  const creation = {...simple, instance: '00'.repeat(32), deposit: 200_000n};
  assert.equal(read(base64(messageBytes(vaultStepMessage({...ids, wallet}, creation, vault.tag, v.blockhash))), wallet), null);
});

test('refuses_creation_with_unsignable_agent', () => {
  for (const [at, review] of [[0, reviewed], [1, reviewedSimple]]) {
    const first = read(step('create_wallet', at).message);
    assert.ok(vaultStepHolds(first, 'create_wallet', installation, review));
    for (const role of ['agent', 'server']) {
      const other = {...installation, [role]: vault.wallet};
      const creation = {...first.step, [role]: vault.wallet};
      const facts = read(base64(messageBytes(vaultStepMessage(ids, creation, vault.tag, v.blockhash))));
      assert.ok(facts);
      assert.equal(vaultStepHolds(facts, 'create_wallet', other, review), false, role);
    }
  }
});

test('refuses_reinitializing_finalized_vault', async () => {
  const facts = read(step('create_wallet', 1).message);
  const state = new Uint8Array(314);
  state.set([3, vault.bump, 1]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  state.set(hexBytes(vault.sourceHash), 176);
  const held = (owner, data) => ({owner, data: [base64(data), 'base64'], lamports: 2_000_000});
  const refusal = value => vaultStepRefusal(v.network, facts, installation, node({getAccountInfo: ([at, config]) => {
    assert.equal(at, vault.wallet);
    assert.equal(config.commitment, 'finalized');
    return {value};
  }}));
  assert.equal(await refusal(null), null);
  assert.equal(await refusal(held(SYSTEM_PROGRAM, new Uint8Array())), null);
  assert.match(await refusal(held(vault.program, state)), /already holds an account/);
});

test('the addresses of a vault are the ones that the crate derives', () => {
  assert.equal(vaultProgram(v.network), vault.program);
  assert.equal(vaultProgram('solana:mainnet'), null);
  const state = programAddress([utf8('allowit-vault-v3'), address(v.owner), hexBytes(vault.instance)], vault.program);
  assert.deepEqual(state, {address: vault.wallet, bump: vault.bump});
  assert.equal(vaultState(vault.program, v.owner, hexBytes(vault.instance)), vault.wallet);
  assert.equal(associatedTokenAccount(vault.wallet, v.mint), vault.tokenAccount);
  assert.equal(associatedTokenAccount(v.owner, v.mint), vault.ownerTokenAccount);
});

test('every owner step of the crate is read back and made again byte for byte', () => {
  const create = instructionsOf(readMessage(unbase64(step('create_wallet').message)))[0];
  const expected = [
    {kind: 'create_wallet', walletKind: 'standard', instance: vault.instance, agent: v.agent, server: v.server, deposit: 200_000n,
      policy: {sourceHash: vault.sourceHash, checkProgram: '11111111111111111111111111111111', rules: [0, 4, 5, 7, 8], params: [
        {type: 'amount', value: 100_000n}, {type: 'count', value: 25n}, {type: 'addresses', value: [v.recipient, v.agent]},
        {type: 'expiry', value: 1_900_000_000n}, {type: 'operations', value: ['transfer']}]}},
    {kind: 'create_wallet', walletKind: 'simple', instance: vault.instance, agent: v.agent, server: v.server, deposit: 0n,
      policy: {sourceHash: vault.sourceHash, checkProgram: '11111111111111111111111111111111', rules: [], params: []}},
    {kind: 'fund', amount: 1_500_000n, guards: fundGuards(installedVault(create.data.subarray(162)))},
    {kind: 'pause', version: 2, creation: creationGuard(vault.wallet)},
    {kind: 'resume', version: 3, guards: fundGuards(installedVault(create.data.subarray(162), {version: 2, paused: true}))},
    {kind: 'withdraw', amount: 2_500_000n, to: v.recipient, creation: creationGuard(vault.wallet)},
    {kind: 'close', version: 4, creation: creationGuard(vault.wallet)},
    {kind: 'update_params', version: 5, agent: v.agent, server: v.server,
      policy: {sourceHash: vault.sourceHash, checkProgram: '11111111111111111111111111111111', rules: [2, 8], params: [
        {type: 'amount', value: 8_000_000n}, {type: 'operations', value: '*'}]}, creation: creationGuard(vault.wallet)},
  ];
  assert.equal(vault.steps.length, expected.length);
  vault.steps.forEach((made, i) => {
    const facts = read(made.message);
    assert.ok(facts, `${made.action} is read`);
    assert.deepEqual(facts.step, expected[i]);
    assert.equal(facts.step.kind, made.action);
    assert.deepEqual([facts.wallet, facts.owner, facts.mint, facts.tokenAccount, facts.ownerTokenAccount],
      [vault.wallet, v.owner, v.mint, vault.tokenAccount, vault.ownerTokenAccount]);
    assert.equal(base64(messageBytes(vaultStepMessage(ids, expected[i], vault.tag, v.blockhash))), made.message);
    assert.ok(vaultStepHolds(facts, made.action, installation, reviews[i]), `${made.action} holds for its review`);
  });
});

test('a step holds only for its action, its wallet and the roles of the installation', () => {
  const create = read(step('create_wallet').message), pause = read(step('pause').message);
  assert.ok(!vaultStepHolds(pause, 'resume', installation));
  const unguarded = vaultStepMessage(ids, {kind: 'resume', version: 3, guards: []}, vault.tag, v.blockhash);
  assert.equal(vaultStepOf(messageBytes(unguarded), unguarded, v.network, vault.wallet), null);
  assert.ok(!vaultStepHolds(pause, 'pause', null));
  assert.ok(!vaultStepHolds(pause, 'pause', {...installation, wallet: v.tokenAccount}));
  // A creation or an update that writes another agent or server than the installation's is refused.
  assert.ok(!vaultStepHolds(create, 'create_wallet', {...installation, agent: v.recipient}, reviewed));
  assert.ok(!vaultStepHolds(create, 'create_wallet', {...installation, server: v.recipient}, reviewed));
  const update = read(step('update_params').message);
  assert.ok(!vaultStepHolds(update, 'update_params', {...installation, server: v.recipient}, reviewedUpdate));
  // A creation or an update holds only with the source hash of the reviewed policy: none, or another, holds nothing.
  for (const facts of [create, update]) {
    assert.ok(!vaultStepHolds(facts, facts.step.kind, installation));
    assert.ok(!vaultStepHolds(facts, facts.step.kind, installation, {sourceHash: 'ab'.repeat(32)}));
  }
  // A withdrawal goes to the recipient of the request when the host states one.
  const withdraw = read(step('withdraw').message);
  assert.ok(!vaultStepHolds(withdraw, 'withdraw', installation));
  assert.ok(vaultStepHolds(withdraw, 'withdraw', installation, {recipient: v.recipient, amount: '2500000'}));
  assert.ok(!vaultStepHolds(withdraw, 'withdraw', installation, {recipient: v.agent, amount: '2500000'}));
});

test('bytes that are not exactly a step of the wallet of the request are no step', () => {
  // Every step is read for the wallet of the request only: another wallet reads none of them.
  for (const made of vault.steps) assert.equal(read(made.message, v.tokenAccount), null, made.action);
  const meta = (address, writable = false, signer = false) => ({address, signer, writable});
  const forge = (message, change) => {
    const parsed = readMessage(unbase64(message));
    const ixs = instructionsOf(parsed);
    change(ixs);
    return base64(messageBytes(compile(ixs, parsed.keys[0], parsed.blockhash)));
  };
  // A funding step whose destination is another token account than the vault's.
  assert.equal(read(forge(step('fund').message, ixs => {ixs.at(-2).accounts[2] = meta(v.tokenAccount, true);})), null);
  // A deposit without the vault's check of its state, with a check that returns an amount, and with the check of
  // another state: none is a funding step.
  assert.equal(read(forge(step('fund').message, ixs => {ixs.shift();})), null);
  assert.equal(read(forge(step('fund').message, ixs => {ixs[0].data = Uint8Array.of(4, 1, 0, 0, 0, 0, 0, 0, 0);})), null);
  assert.equal(read(forge(step('fund').message, ixs => {ixs[0].accounts[0] = meta(v.tokenAccount, true);})), null);
  assert.equal(read(forge(step('fund').message, ixs => {ixs.splice(1, 2);})), null);
  assert.equal(read(forge(step('fund').message, ixs => {ixs.reverse(); ixs.push(ixs.shift());})), null);
  // A withdrawal from another state account, and one to the vault's own token account.
  assert.equal(read(forge(step('withdraw').message, ixs => {ixs[1].accounts[0] = meta(v.tokenAccount, true);})), null);
  assert.equal(read(forge(step('withdraw').message, ixs => {ixs[1].accounts[4] = meta(vault.tokenAccount, true);})), null);
  // A pause and a withdrawal without the assertion of the creation, and with the assertion of another account.
  assert.equal(read(forge(step('pause').message, ixs => {ixs.shift();})), null);
  assert.equal(read(forge(step('withdraw').message, ixs => {ixs.shift();})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs[0].accounts[0] = meta(v.tokenAccount);})), null);
  assert.equal(read(forge(step('withdraw').message, ixs => {ixs[0].accounts[0] = meta(v.tokenAccount);})), null);
  // An extra instruction, a missing memo, another memo, and an account more on a vault instruction.
  assert.equal(read(forge(step('pause').message, ixs => {ixs.splice(2, 0, ixs[1]);})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs.pop();})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs[2] = {program: MEMO_PROGRAM, accounts: [], data: utf8('allowit:steps:x')};})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs[1].accounts.push(meta(v.recipient, true));})), null);
  // Trailing bytes after an instruction's fields, an unknown instruction, and the agent's own `Execute`.
  assert.equal(read(forge(step('pause').message, ixs => {ixs[1].data = Uint8Array.of(...ixs[1].data, 0);})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs[1].data = Uint8Array.of(3, 2, 0, 0, 0);})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs[1].data = Uint8Array.of(1, ...new Uint8Array(36));})), null);
  // A creation for another instance than the wallet's, and a deposit of a token with other decimals.
  assert.equal(read(forge(step('create_wallet').message, ixs => {ixs[0].data = Uint8Array.of(...ixs[0].data.slice(0, 1), 8, ...ixs[0].data.slice(2));})), null);
  assert.equal(read(forge(step('fund').message, ixs => {ixs.at(-2).data = Uint8Array.of(...ixs.at(-2).data.slice(0, 9), 9);})), null);
  // A step that a second signer would sign with the owner.
  assert.equal(read(forge(step('pause').message, ixs => {ixs[1].accounts[0] = meta(vault.wallet, true, true);})), null);
});

test('a policy that the vault would refuse, or that names a check program, is no step', () => {
  const made = (action, at, change) => {
    const facts = read(step(action, at).message);
    const changed = structuredClone(facts.step);
    change(changed);
    try {
      return read(base64(messageBytes(vaultStepMessage(ids, changed, vault.tag, v.blockhash))));
    } catch {
      return null;
    }
  };
  // The crate's own steps are read; each change below makes the same bytes a refusal.
  assert.ok(made('create_wallet', 0, () => {}));
  // A Custom wallet, and a check program on a Standard creation or on an update: the vault would call that program.
  assert.equal(made('create_wallet', 0, s => {s.walletKind = 'custom';}), null);
  assert.equal(made('create_wallet', 0, s => {s.policy.checkProgram = v.recipient;}), null);
  assert.equal(made('update_params', 0, s => {s.policy.checkProgram = v.recipient;}), null);
  // A Simple wallet with a rule, which the vault refuses after the fee is paid.
  assert.equal(made('create_wallet', 1, s => {s.policy.rules = [0]; s.policy.params = [{type: 'amount', value: 1n}];}), null);
  // A rule with a value of another type, a rule named twice, an unknown rule, and rules without their values.
  assert.equal(made('create_wallet', 0, s => {s.policy.params[0] = {type: 'count', value: 1n};}), null);
  assert.equal(made('update_params', 0, s => {s.policy.rules = [2, 2]; s.policy.params = [s.policy.params[0], s.policy.params[0]];}), null);
  assert.equal(made('update_params', 0, s => {s.policy.rules = [9]; s.policy.params = [s.policy.params[0]];}), null);
  assert.equal(made('update_params', 0, s => {s.policy.params.pop();}), null);
  // A negative limit or time, and an operation without a name: the vault refuses them after the fee is paid.
  assert.equal(made('update_params', 0, s => {s.policy.params[0] = {type: 'amount', value: -1n};}), null);
  assert.equal(made('create_wallet', 0, s => {s.policy.params[3] = {type: 'expiry', value: -1n};}), null);
  assert.equal(made('create_wallet', 0, s => {s.policy.params[4] = {type: 'operations', value: ['']};}), null);
  // A long operation name and a time beyond what a date holds are read and shown.
  const name = `custom:${v.recipient}.${'f'.repeat(32)}`;
  const long = made('update_params', 0, s => {s.policy.rules = [7, 8]; s.policy.params = [{type: 'expiry', value: 9_000_000_000_000_000n}, {type: 'operations', value: [name]}];});
  assert.deepEqual(policyLines(long.step.policy, 'USDC'), ['expires_at: 9000000000000000 seconds of Unix time', `operations: ${name}`]);
});

test('a step on an existing vault is signed only for the vault that the network holds', async () => {
  // The head of a state: ABI 3, bump, kind, paused, version, then owner, agent, server and mint.
  // The stored version is one below the version of the step that is asked, and a resume finds the vault paused.
  const versions = {fund: 1, pause: 1, resume: 2, close: 3, update_params: 4};
  let asked = 'fund';
  const stored = {...standardUpdate.policy, params: [{type: 'amount', value: 7_000_000n}, standardUpdate.policy.params[1]]};
  const rulesAndParams = updateOf(standardUpdateMessage(stored)).data.subarray(133);
  const state = ({abi = 3, kind = 2, owner = v.owner, agent = v.agent, server = v.server, mint = v.mint, program = vault.program,
    version = versions[asked] ?? 1, paused = asked === 'resume', created = BigInt(v.rules.created), source = vault.sourceHash,
    length = 312 + rulesAndParams.length} = {}) => {
    const create = instructionsOf(readMessage(unbase64(step('create_wallet').message)))[0];
    const installed = asked === 'resume' && kind === 2;
    const data = installed ? installedVault(create.data.subarray(162), {version, paused}) : new Uint8Array(length);
    data.set([abi, vault.bump, kind, paused ? 1 : 0, version, 0, 0, 0]);
    [owner, agent, server, mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
    if (!installed && length >= 208) data.set(Uint8Array.from(source.match(/../g), byte => parseInt(byte, 16)), 176);
    if (!installed && length >= 312 + rulesAndParams.length) data.set(rulesAndParams, 312);
    if (['close', 'update_params', 'pause', 'withdraw'].includes(asked)) data.set(u64(created), 168);
    // The withdrawal's destination is a token account of the owner.
    return node({getAccountInfo: ([at]) => at === v.recipient ? tokenAccountOf(v.owner)
      : {value: {lamports: 2_000_000, owner: program, data: [base64(data), 'base64']}}});
  };
  const facts = action => read(step(action).message);
  const refusal = (action, make) => {
    asked = action;
    return vaultStepRefusal(v.network, facts(action), installation, typeof make === 'function' && make.length === 0 ? make() : make,
      undefined, {...reviews[0], sourceHash: vault.sourceHash, currentRules: reviewedUpdate.rules,
        currentParams: {...reviewedUpdate.params, daily_spending_limit: '7000000'}});
  };
  for (const action of ['pause', 'resume', 'withdraw', 'close', 'update_params']) assert.equal(await refusal(action, () => state()), null, action);
  // A step for another version than the vault's next one, a pause of a paused vault and a resume of an active one.
  // A deposit asserts the settings that the owner reviewed, its version among them: `fundGuards` cases below.
  for (const action of ['pause', 'resume', 'close', 'update_params']) {
    assert.match(await refusal(action, () => state({version: versions[action] + 1})), /another state of the wallet/, action);
    assert.match(await refusal(action, () => state({version: versions[action] - 1})), /another state of the wallet/, action);
  }
  assert.match(await refusal('pause', () => state({paused: true})), /paused already/);
  // A pause, a withdrawal, a close and an update are bound to the creation that was read: a vault created again at
  // the address, at the same version, takes none of them.
  for (const action of ['pause', 'withdraw', 'close', 'update_params']) {
    assert.match(await refusal(action, () => state({created: BigInt(v.rules.created) + 100n})), /another creation/, action);
  }
  assert.match(await refusal('resume', () => state({paused: false})), /not paused/);
  // A Custom vault takes the steps that write no policy. An update of it names its check program and its values:
  // the update of this module, which names none, is not signed for it. An unknown kind takes no step.
  for (const action of ['pause', 'withdraw']) assert.equal(await refusal(action, () => state({kind: 3})), null, action);
  assert.match(await refusal('resume', () => state({kind: 3})), /different wallet settings/);
  assert.match(await refusal('close', () => state({kind: 3})), /another check program/);
  assert.match(await refusal('update_params', () => state({kind: 3})), /kind that this step does not fit/);
  assert.match(await refusal('fund', () => state({kind: 4})), /kind that this step does not fit/);
  // No account, an account of another program, another ABI, and a node that cannot be read.
  assert.match(await refusal('fund', node({getAccountInfo: {value: null}})), /does not exist/);
  assert.match(await refusal('fund', () => state({program: '11111111111111111111111111111111'})), /does not exist/);
  assert.match(await refusal('fund', () => state({abi: 2})), /does not exist/);
  await assert.rejects(refusal('fund', node({})));
  // Another owner's vault, a vault of another token, and a vault whose agent or server is not the one shown.
  assert.match(await refusal('fund', () => state({owner: v.recipient})), /another owner/);
  assert.match(await refusal('fund', () => state({mint: v.recipient})), /another token/);
  assert.match(await refusal('update_params', () => state({mint: v.recipient})), /another token/);
  assert.match(await refusal('resume', () => state({agent: v.recipient})), /differs from the ones shown/);
  assert.match(await refusal('resume', () => state({server: v.recipient})), /differs from the ones shown/);
  // An update keeps the installed roles. A Simple vault takes no rules.
  assert.match(await refusal('update_params', () => state({agent: v.recipient})), /differs from the ones shown/);
  assert.match(await refusal('update_params', () => state({kind: 1})), /stores no rules/);
  // An update keeps the wallet's source: one that was reviewed for another policy is not signed for this vault, at
  // the expected version or not, nor for a state too short to say.
  assert.match(await refusal('update_params', () => state({source: 'cd'.repeat(32)})), /another policy/);
  assert.match(await refusal('update_params', () => state({length: 200})), /another policy/);
  assert.match(await refusal('update_params', () => state({length: 312})), /current policy is unreadable/);
  // A fund asserts the wallet's settings, which hold the reviewed policy: a wallet of another source is not funded.
  assert.match(await refusal('fund', () => state({source: 'cd'.repeat(32)})), /differs from the one reviewed/);
  // A creation needs no state: the node is not asked.
  await assert.rejects(refusal('create_wallet', node({})), /refused getAccountInfo/);
});

function installedVault(policyBytes = new Uint8Array(8), {version = 1, paused = false} = {}) {
  const head = new Uint8Array(312);
  head.set([3, vault.bump, 2, paused ? 1 : 0, version]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => head.set(address(key), 8 + 32 * i));
  head.set(hexBytes(vault.instance), 136);
  head.set(hexBytes(vault.sourceHash), 176);
  return concat(head, policyBytes);
}

function fundGuards(data) {
  return [[0, data.subarray(0, 240)], [312, data.subarray(312)]].map(([start, bytes]) => ({
    account: ids.wallet, start, length: bytes.length, digest: hex(keccak_256(bytes)),
  }));
}

test('browser_fund_refuses_stale_vault_settings', async () => {
  const data = installedVault(concat([1, 0, 0, 0, 0, 1, 0, 0, 0, 0], u64(5_000_000n), new Uint8Array(8)));
  const send = node({getAccountInfo: {value: {lamports: 2_000_000, owner: vault.program, data: [base64(data), 'base64']}}});
  const funding = {kind: 'fund', amount: 10_000_000n, guards: fundGuards(data)};
  const factsFor = step => {
    const msg = vaultStepMessage(ids, step, vault.tag, v.blockhash);
    return vaultStepOf(messageBytes(msg), msg, v.network, ids.wallet);
  };
  const facts = factsFor(funding);
  const review = {kind: 'standard', sourceHash: vault.sourceHash, amount: '10000000',
    rules: ['payment_limit'], params: {payment_limit: '1000000'}};
  assert.match(await vaultStepRefusal(v.network, facts, installation, send, review.kind, review),
    /policy differs/);
  review.params.payment_limit = '5000000';
  assert.equal(await vaultStepRefusal(v.network, facts, installation, send, review.kind, review), null);
  funding.guards[1].digest = '00'.repeat(32);
  assert.match(await vaultStepRefusal(v.network, factsFor(funding), installation, send, review.kind, review), /different wallet settings/);
});

/** An open token account of the vectors' mint whose owner is `owner`, as the node gives it. */
function tokenAccountOf(owner, mint = v.mint) {
  const data = new Uint8Array(165);
  data.set(address(mint), 0);
  data.set(address(owner), 32);
  data[108] = 1;
  return {value: {lamports: 2_039_280, owner: TOKEN_PROGRAM, data: [base64(data), 'base64']}};
}

test('vault_withdraw_refuses_a_foreign_token_account', async () => {
  const msg = vaultStepMessage(ids, {kind: 'withdraw', to: v.recipient, amount: 7n, creation: creationGuard(ids.wallet, 0n)}, vault.tag, v.blockhash);
  const facts = vaultStepOf(messageBytes(msg), msg, v.network, ids.wallet);
  assert.ok(vaultStepHolds(facts, 'withdraw', installation, {recipient: v.recipient, amount: '7'}));
  const send = destination => node({getAccountInfo: ([at]) => at === ids.wallet
    ? {value: {lamports: 2_000_000, owner: vault.program, data: [base64(installedVault()), 'base64']}}
    : at === v.recipient ? destination : {value: null}});
  assert.equal(await vaultStepRefusal(v.network, facts, installation, send(tokenAccountOf(v.owner))), null);
  // A token account of the same mint that another key controls, one of another mint, and no account at all.
  assert.match(await vaultStepRefusal(v.network, facts, installation, send(tokenAccountOf(v.agent))), /not yours/);
  assert.match(await vaultStepRefusal(v.network, facts, installation, send(tokenAccountOf(v.owner, v.recipient))), /not yours/);
  assert.match(await vaultStepRefusal(v.network, facts, installation, send({value: null})), /not yours/);
});

test('vault_return_refuses_a_missing_owner_ata_without_creation', async () => {
  const msg = vaultStepMessage(ids, {kind: 'withdraw', to: vault.ownerTokenAccount, amount: 7n, all: true, creation: creationGuard(ids.wallet, 0n)}, vault.tag, v.blockhash);
  const facts = vaultStepOf(messageBytes(msg), msg, v.network, ids.wallet);
  const send = node({getAccountInfo: ([at]) => ({
    value: at === ids.wallet ? {lamports: 2_000_000, owner: vault.program, data: [base64(installedVault()), 'base64']} : null,
  })});
  assert.match(await vaultStepRefusal(v.network, facts, installation, send), /associated token account/);
  const opening = vaultStepMessage(ids, {...facts.step, opens: true}, vault.tag, v.blockhash);
  assert.equal(await vaultStepRefusal(v.network, vaultStepOf(messageBytes(opening), opening, v.network, ids.wallet), installation, send), null);
});

test('vault_return_with_ata_creation_refuses_foreign_authority', async () => {
  const msg = vaultStepMessage(ids, {kind: 'withdraw', to: vault.ownerTokenAccount, amount: 7n, opens: true, creation: creationGuard(ids.wallet, 0n)}, vault.tag, v.blockhash);
  const facts = vaultStepOf(messageBytes(msg), msg, v.network, ids.wallet);
  assert.equal(facts.step.opens, true);
  assert.ok(vaultStepHolds(facts, 'return', installation, {amount: '7'}));
  const send = destination => node({getAccountInfo: ([at]) => at === ids.wallet
    ? {value: {lamports: 2_000_000, owner: vault.program, data: [base64(installedVault()), 'base64']}}
    : at === vault.ownerTokenAccount ? destination : {value: null}});
  // The owner's open account and none at all, which the step opens, are signed.
  assert.equal(await vaultStepRefusal(v.network, facts, installation, send(tokenAccountOf(v.owner))), null);
  assert.equal(await vaultStepRefusal(v.network, facts, installation, send({value: null})), null);
  // The derived account whose token authority is the agent, one of another mint, and one that is frozen.
  assert.match(await vaultStepRefusal(v.network, facts, installation, send(tokenAccountOf(v.agent))), /another key controls it/);
  assert.match(await vaultStepRefusal(v.network, facts, installation, send(tokenAccountOf(v.owner, v.recipient))), /another key controls it/);
  const frozen = tokenAccountOf(v.owner);
  const bytes = Uint8Array.from(Buffer.from(frozen.value.data[0], 'base64'));
  bytes[108] = 2;
  frozen.value.data = [base64(bytes), 'base64'];
  assert.match(await vaultStepRefusal(v.network, facts, installation, send(frozen)), /frozen/);
});

test('vault_return_opens_prefunded_owner_ata', async () => {
  const msg = vaultStepMessage(ids, {kind: 'withdraw', to: vault.ownerTokenAccount, amount: 7n, opens: true, creation: creationGuard(ids.wallet, 0n)}, vault.tag, v.blockhash);
  const facts = vaultStepOf(messageBytes(msg), msg, v.network, ids.wallet);
  const send = destination => node({getAccountInfo: ([at]) => at === ids.wallet
    ? {value: {lamports: 2_000_000, owner: vault.program, data: [base64(installedVault()), 'base64']}}
    : at === vault.ownerTokenAccount ? destination : {value: null}});
  // One lamport that someone sent to the owner's associated address: the opening makes the account there.
  const prefunded = {value: {lamports: 1, owner: SYSTEM, data: ['', 'base64']}};
  assert.equal(await vaultStepRefusal(v.network, facts, installation, send(prefunded)), null);
  // An account of the System Program that holds data is no account that the opening makes.
  const filled = {value: {lamports: 1, owner: SYSTEM, data: [base64(new Uint8Array(1)), 'base64']}};
  assert.match(await vaultStepRefusal(v.network, facts, installation, send(filled)), /another key controls it/);
  // A Return that does not open the account needs it open.
  const plain = vaultStepMessage(ids, {kind: 'withdraw', to: vault.ownerTokenAccount, amount: 7n, creation: creationGuard(ids.wallet, 0n)}, vault.tag, v.blockhash);
  const plainFacts = vaultStepOf(messageBytes(plain), plain, v.network, ids.wallet);
  assert.ok(await vaultStepRefusal(v.network, plainFacts, installation, send(prefunded)));
});

test('a step holds only for the token and the standard rules that the host states', () => {
  const create = read(step('create_wallet').message), fund = read(step('fund').message);
  assert.ok(vaultStepHolds(fund, 'fund', installation, {amount: '1500000', mint: v.mint}));
  assert.ok(!vaultStepHolds(fund, 'fund', installation, {amount: '1500000', mint: v.recipient}));
  // A deposit holds only for the reviewed amount: none stated, another one, and text that is no count.
  assert.ok(!vaultStepHolds(fund, 'fund', installation, {mint: v.mint}));
  assert.ok(!vaultStepHolds(fund, 'fund', installation, {amount: '1500001'}));
  assert.ok(!vaultStepHolds(fund, 'fund', installation, {amount: '1.5'}));
  assert.ok(vaultStepHolds(fund, 'fund', installation, {amount: 1_500_000}));
  const rules = reviewed.rules;
  assert.ok(vaultStepHolds(create, 'create_wallet', installation, reviewed));
  // A creation holds only for the reviewed kind, first deposit and values: each of them stated, and each the stored one.
  const simple = read(step('create_wallet', 1).message), update = read(step('update_params').message);
  assert.ok(vaultStepHolds(simple, 'create_wallet', installation, reviewedSimple));
  assert.ok(vaultStepHolds(update, 'update_params', installation, reviewedUpdate));
  for (const key of ['kind', 'amount', 'rules', 'params', 'sourceHash']) {
    assert.ok(!vaultStepHolds(create, 'create_wallet', installation, {...reviewed, [key]: undefined}), `a creation without ${key}`);
    assert.ok(!vaultStepHolds(simple, 'create_wallet', installation, {...reviewedSimple, [key]: undefined}), `a Simple creation without ${key}`);
  }
  for (const key of ['rules', 'params', 'sourceHash']) assert.ok(!vaultStepHolds(update, 'update_params', installation, {...reviewedUpdate, [key]: undefined}), `an update without ${key}`);
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, {...reviewed, kind: 'simple'}));
  assert.ok(!vaultStepHolds(simple, 'create_wallet', installation, {...reviewedSimple, kind: 'standard'}));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, {...reviewed, amount: '0'}));
  assert.ok(!vaultStepHolds(simple, 'create_wallet', installation, {...reviewedSimple, amount: '1'}));
  const valued = (name, value) => ({...reviewed, params: {...reviewed.params, [name]: value}});
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, valued('payment_limit', '100001')));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, valued('destinations', [v.agent, v.recipient])));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, valued('destinations', [v.recipient])));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, valued('operations', '*')));
  // A reviewed list with a hole is no list of the stored values, and neither are rule names with a hole.
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, valued('destinations', new Array(2))));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, valued('operations', new Array(1))));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, {...reviewed, rules: new Array(5)}));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, valued('tokens', [v.mint])));
  assert.ok(!vaultStepHolds(update, 'update_params', installation, {...reviewedUpdate, params: {...reviewedUpdate.params, operations: ['transfer']}}));
  assert.ok(!vaultStepHolds(update, 'update_params', installation, {...reviewedUpdate, params: {...reviewedUpdate.params, daily_spending_limit: '9000000'}}));
  // A rule less, a rule more and another order than the reviewed policy.
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, {...reviewed, rules: [...rules, 'tokens']}));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, {...reviewed, rules: rules.slice(1)}));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, {...reviewed, rules: [...rules].reverse()}));
  assert.ok(!vaultStepHolds(create, 'create_wallet', installation, {...reviewed, rules: 'payment_limit'}));
  // The vault refuses an owner that is also its agent or its server, and one key in both roles.
  assert.ok(!vaultStepHolds(create, 'create_wallet', {...installation, agent: v.owner}, reviewed));
  const doubled = structuredClone(create);
  doubled.step.server = doubled.step.agent;
  assert.ok(!vaultStepHolds(doubled, 'create_wallet', {...installation, server: v.agent}, reviewed));
});

test('a program address is searched as Solana searches it', () => {
  const seeds = Array.from({length: 15}, (_, i) => Uint8Array.of(i));
  assert.ok(programAddress(seeds, vault.program).bump >= 1);
  assert.throws(() => programAddress([...seeds, Uint8Array.of(15)], vault.program));
  assert.throws(() => programAddress([new Uint8Array(33)], vault.program));
});

const forged = (message, change) => {
  const parsed = readMessage(unbase64(message));
  const ixs = instructionsOf(parsed);
  change(ixs);
  return base64(messageBytes(compile(ixs, parsed.keys[0], parsed.blockhash)));
};

test('the close of a wallet of the current program recovers the shares of every vault that the rail knows first', () => {
  assert.deepEqual(closeRecovers(vault.program), vault.knownVaults);
  assert.deepEqual(vault.knownVaults.map(shareMint), vault.shareMints);
  const close = step('close');
  const facts = read(close.message);
  assert.deepEqual(facts.step, {kind: 'close', version: 4, creation: creationGuard(vault.wallet)});
  const ixs = instructionsOf(readMessage(unbase64(close.message)));
  // Per known vault: the wallet's share account opened, the owner's opened, both at the owner's cost, then RecoverShares
  // of the whole balance at execution; then the owner's token account, the Close and the memo.
  assert.equal(ixs.length, 3 * vault.knownVaults.length + 4);
  const [mint] = vault.shareMints;
  const walletShares = associatedTokenAccount(vault.wallet, mint), ownerShares = associatedTokenAccount(v.owner, mint);
  assert.deepEqual(ixs[1].accounts.slice(0, 4).map(a => a.address), [v.owner, walletShares, vault.wallet, mint]);
  assert.deepEqual(ixs[2].accounts.slice(0, 4).map(a => a.address), [v.owner, ownerShares, v.owner, mint]);
  assert.equal(ixs[3].program, vault.program);
  assert.deepEqual([...ixs[3].data], [8, 255, 255, 255, 255, 255, 255, 255, 255]);
  const said = describeVaultStep(facts, v.network);
  assert.match(said[0], new RegExp(`vault ${vault.knownVaults[0]} moves to your share account ${ownerShares}`));
  assert.ok(vaultStepHolds(facts, 'close', installation));
  // A close without the recovery, with a recovery of a part, of another vault, to another account, or twice: none is
  // the close of this wallet.
  const meta = (address, writable = false, signer = false) => ({address, signer, writable});
  assert.equal(read(forged(close.message, ixs => {ixs.splice(1, 3);})), null);
  assert.equal(read(forged(close.message, ixs => {ixs[3].data = Uint8Array.of(8, 1, 0, 0, 0, 0, 0, 0, 0);})), null);
  assert.equal(read(forged(close.message, ixs => {ixs[3].accounts[2] = meta(v.mint);})), null);
  assert.equal(read(forged(close.message, ixs => {ixs[3].accounts[4] = meta(associatedTokenAccount(v.recipient, mint), true);})), null);
  assert.equal(read(forged(close.message, ixs => {ixs.splice(1, 0, ...ixs.slice(1, 4));})), null);
  assert.equal(read(forged(close.message, ixs => {ixs.splice(1, 2);})), null);
  // Only the close carries a recovery: a pause after one is no step.
  assert.equal(read(forged(step('pause').message, ixs => {ixs.splice(0, 0, ...instructionsOf(readMessage(unbase64(close.message))).slice(1, 4));})), null);
});

test('browser_vault_close_requires_the_reviewed_creation', async () => {
  const close = step('close');
  assert.equal(read(forged(close.message, ixs => {ixs.shift();})), null);
  const facts = read(close.message);
  const state = new Uint8Array(240);
  state.set([3, vault.bump, 2, 0, 3]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  const rpc = () => node({getAccountInfo: {value: {lamports: 2_000_000, owner: vault.program, data: [base64(state), 'base64']}}});
  const created = BigInt(v.rules.created);
  state.set(u64(created), 168);
  assert.equal(await vaultStepRefusal(v.network, facts, installation, rpc(), 'standard'), null);
  state.set(u64(created + 100n), 168);
  assert.match(await vaultStepRefusal(v.network, facts, installation, rpc(), 'standard'), /another creation/);
});

test('standard_update_refuses_recreated_vault', async () => {
  // An update writes every rule and value: without the assertion of the creation it is no step of the rail.
  const update = step('update_params');
  assert.equal(read(forged(update.message, ixs => {ixs.shift();})), null);
  const facts = read(update.message);
  assert.deepEqual(facts.step.creation, creationGuard(vault.wallet));
  // The wallet holds a daily limit of 7 USDC at the version before the update's; the update raises it to 8 USDC.
  const stored = {...standardUpdate.policy, params: [{type: 'amount', value: 7_000_000n}, standardUpdate.policy.params[1]]};
  const state = concat(new Uint8Array(312), updateOf(standardUpdateMessage(stored)).data.subarray(133));
  const review = {...reviewedUpdate, kind: 'standard', currentRules: reviewedUpdate.rules,
    currentParams: {...reviewedUpdate.params, daily_spending_limit: '7000000'}};
  state.set([3, vault.bump, 2, 0, 4]);
  state.set(hexBytes(vault.sourceHash), 176);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  const rpc = () => node({getAccountInfo: {value: {lamports: 2_000_000, owner: vault.program, data: [base64(state), 'base64']}}});
  const created = BigInt(v.rules.created);
  state.set(u64(created), 168);
  assert.equal(await vaultStepRefusal(v.network, facts, installation, rpc(), 'standard', review), null);
  // The vault was created again at the address, at the same version: the update is not signed.
  state.set(u64(created + 100n), 168);
  assert.match(await vaultStepRefusal(v.network, facts, installation, rpc(), 'standard', review), /another creation/);
  // An assertion of another account or another part of the state is no update of the rail.
  assert.throws(() => vaultStepMessage(ids, {...facts.step, creation: {...facts.step.creation, start: 160}}, vault.tag, v.blockhash));
  assert.throws(() => vaultStepMessage(ids, {...facts.step, creation: {...facts.step.creation, account: v.recipient}}, vault.tag, v.blockhash));
});

test('a conditional close binds the immutable helper and every listed share account', () => {
  const {message} = vault.conditionalClose;
  const facts = read(message);
  assert.deepEqual(facts.step, {kind: 'close', version: 4, creation: creationGuard(vault.wallet), conditionalRecovery: true});
  assert.equal(base64(messageBytes(vaultStepMessage(ids, facts.step, vault.tag, v.blockhash))), message);
  assert.ok(vaultStepHolds(facts, 'close', installation));
  assert.match(describeVaultStep(facts, v.network)[0], /If shares move and your share account is missing/);
  // The assertion of the creation comes first, then the recoveries.
  assert.equal(read(forged(message, ixs => {ixs.splice(2, 1);})), null);
  assert.equal(read(forged(message, ixs => {ixs[1].program = v.recipient;})), null);
  assert.equal(read(forged(message, ixs => {ixs[1].accounts[4] = ixs[2].accounts[4];})), null);
});

test('close_returns_a_listed_share_mint_as_the_wallet_asset', () => {
  const asset = shareMint(vault.knownVaults[0]);
  for (const conditionalRecovery of [true, false]) {
    const step = {kind: 'close', version: 4, creation: creationGuard(vault.wallet), conditionalRecovery};
    const message = vaultStepMessage({...ids, mint: asset}, step, vault.tag, v.blockhash);
    const expected = vault.knownVaults.slice(1).map(shareMint);
    const instructions = instructionsOf(message);
    const recoveries = instructions.filter(ix =>
      conditionalRecovery ? ix.program === RULES_PROGRAMS[v.network] && ix.data[0] === 5 : ix.program === ids.program && ix.data[0] === 8);
    assert.deepEqual(recoveries.map(ix => ix.accounts[2].address), expected);
    assert.equal(instructions.at(-2).accounts[2].address, asset);
    assert.equal(instructions.at(-2).accounts[4].address, associatedTokenAccount(ids.owner, asset));
  }
});

test('the browser refuses a conditional close without the pinned recovery code', async () => {
  const facts = read(vault.conditionalClose.message);
  const state = new Uint8Array(240);
  state.set([3, vault.bump, 1, 0, 3]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  state.set(u64(BigInt(v.rules.created)), 168);
  const held = (owner, data) => ({value: {owner, lamports: 2_000_000, data: [base64(data), 'base64']}});
  const helper = RULES_PROGRAMS[v.network], dataAt = programDataOf(helper);
  const accounts = {
    [vault.wallet]: held(vault.program, state),
    [helper]: held(UPGRADEABLE_LOADER, concat([2, 0, 0, 0], address(dataAt))),
  };
  const send = node({getAccountInfo: ([at]) => accounts[at] ?? {value: null}});
  for (const [size, authority] of [[0, 0], [46, 1], [46, 0]]) {
    if (size) {
      const data = new Uint8Array(size);
      data[0] = 3;
      data[12] = authority;
      accounts[dataAt] = held(UPGRADEABLE_LOADER, data);
    }
    assert.match(await vaultStepRefusal(v.network, facts, installation, send), /immutable share recovery program is unavailable/);
  }
});

const rulesBinary = process.env.SBF_OUT_DIR ? join(process.env.SBF_OUT_DIR, 'allowit_rules.so')
  : new URL('./fixtures/allowit_rules.so', import.meta.url);
test('refuses_fallback_close_when_pinned_helper_is_available', async () => {
  const state = new Uint8Array(240);
  state.set([3, vault.bump, 1, 0, 3]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  state.set(u64(BigInt(v.rules.created)), 168);
  const held = (owner, data) => ({value: {owner, lamports: 2_000_000, data: [base64(data), 'base64']}});
  const helper = RULES_PROGRAMS[v.network], dataAt = programDataOf(helper);
  const accounts = {
    [vault.wallet]: held(vault.program, state),
    [helper]: held(UPGRADEABLE_LOADER, concat([2, 0, 0, 0], address(dataAt))),
    [dataAt]: held(UPGRADEABLE_LOADER, concat([3], new Uint8Array(44), readFileSync(rulesBinary))),
  };
  const send = node({getAccountInfo: ([at]) => accounts[at] ?? {value: null}});
  const fallback = read(step('close').message), conditional = read(vault.conditionalClose.message);
  assert.equal(await vaultStepRefusal(v.network, conditional, installation, send), null);
  assert.match(await vaultStepRefusal(v.network, fallback, installation, send), /must use conditional share recovery/);
  delete accounts[dataAt];
  assert.equal(await vaultStepRefusal(v.network, fallback, installation, send), null);
});

test('a wallet of the earlier program keeps its steps, and its close recovers no shares', () => {
  const earlier = vault.earlier;
  assert.deepEqual(vaultPrograms(v.network), [vault.program, earlier.program]);
  assert.equal(vaultProgram(v.network), vault.program);
  assert.deepEqual(closeRecovers(earlier.program), []);
  assert.equal(vaultState(earlier.program, v.owner, hexBytes(vault.instance)), earlier.wallet);
  const readEarlier = message => {
    const bytes = unbase64(message);
    return vaultStepOf(bytes, readMessage(bytes), v.network, earlier.wallet);
  };
  const expected = {close: {kind: 'close', version: 4, creation: creationGuard(earlier.wallet)},
    pause: {kind: 'pause', version: 2, creation: creationGuard(earlier.wallet)},
    withdraw: {kind: 'withdraw', amount: 2_500_000n, to: v.recipient, creation: creationGuard(earlier.wallet)}};
  for (const made of earlier.steps) {
    const facts = readEarlier(made.message);
    assert.ok(facts, made.action);
    assert.equal(facts.program, earlier.program);
    assert.equal(facts.tokenAccount, earlier.tokenAccount);
    assert.deepEqual(facts.step, expected[made.action]);
    const ids = {program: earlier.program, wallet: earlier.wallet, owner: v.owner, mint: v.mint};
    assert.equal(base64(messageBytes(vaultStepMessage(ids, facts.step, vault.tag, v.blockhash))), made.message);
  }
  const close = earlier.steps.find(made => made.action === 'close');
  assert.equal(instructionsOf(readMessage(unbase64(close.message))).length, 4);
  assert.equal(describeVaultStep(readEarlier(close.message), v.network).length, 2);
  // The close of the current program's wallet is no step of the earlier one's, and the reverse; a close of the earlier
  // program with a recovery is no step either, nor is a step of a program that the network does not serve.
  assert.equal(readEarlier(step('close').message), null);
  assert.equal(read(close.message), null);
  const withRecovery = forged(close.message, ixs => {
    const recovery = instructionsOf(readMessage(unbase64(step('close').message))).slice(1, 4);
    recovery[2].program = earlier.program;
    ixs.splice(1, 0, ...recovery);
  });
  assert.equal(readEarlier(withRecovery), null);
  assert.equal(readEarlier(forged(close.message, ixs => {ixs[1].program = v.recipient;})), null);
  assert.equal(read(forged(step('pause').message, ixs => {ixs[0].program = v.recipient;})), null);
});

test('the recovery of the shares of one vault is read back only as the rail makes it', async () => {
  const [opening, alone] = vault.recoverShares;
  const [mint] = vault.shareMints, [tv] = vault.knownVaults;
  assert.deepEqual(read(opening.message).step, {kind: 'recover_shares', shareMint: mint, opens: true});
  assert.deepEqual(read(alone.message).step, {kind: 'recover_shares', shareMint: mint, opens: false});
  for (const made of vault.recoverShares) {
    const facts = read(made.message);
    assert.equal(base64(messageBytes(vaultStepMessage(ids, facts.step, vault.tag, v.blockhash))), made.message);
    assert.match(describeVaultStep(facts, v.network)[0], new RegExp(`to your share account ${associatedTokenAccount(v.owner, mint)}`));
    // It holds for the vault that the request names, and for no other or none.
    assert.ok(vaultStepHolds(facts, 'recover_shares', installation, {vault: tv}));
    assert.ok(!vaultStepHolds(facts, 'recover_shares', installation, {vault: v.recipient}));
    assert.ok(!vaultStepHolds(facts, 'recover_shares', installation));
    assert.ok(!vaultStepHolds(facts, 'close', installation, {vault: tv}));
  }
  const meta = (address, writable = false, signer = false) => ({address, signer, writable});
  // Another mint in one account, another destination, a part of the shares, and the recovery of another vault's shares,
  // made whole: the last reads, and holds for no vault that the request names.
  assert.equal(read(forged(opening.message, ixs => {ixs[1].accounts[2] = meta(v.recipient);})), null);
  assert.equal(read(forged(opening.message, ixs => {ixs[1].accounts[4] = meta(associatedTokenAccount(v.recipient, mint), true);})), null);
  assert.equal(read(forged(opening.message, ixs => {ixs[1].data = Uint8Array.of(8, 1, 0, 0, 0, 0, 0, 0, 0);})), null);
  assert.equal(read(forged(alone.message, ixs => {ixs[0].data = Uint8Array.of(8, 255, 255, 255, 255, 255, 255, 255, 127);})), null);
  const other = shareMint(v.recipient);
  const elsewhere = read(base64(messageBytes(vaultStepMessage(ids, {kind: 'recover_shares', shareMint: other, opens: true}, vault.tag, v.blockhash))));
  assert.equal(elsewhere.step.shareMint, other);
  assert.ok(!vaultStepHolds(elsewhere, 'recover_shares', installation, {vault: tv}));
  // The wallet's own token as a share mint: the vault refuses it, and so does this reader.
  const own = compile([
    {program: vault.program, data: concat([8], u64(0xffff_ffff_ffff_ffffn)), accounts: [meta(vault.wallet, true), meta(v.owner, true, true), meta(v.mint),
      meta(vault.tokenAccount, true), meta(vault.ownerTokenAccount, true), meta(TOKEN_PROGRAM)]},
    {program: MEMO_PROGRAM, accounts: [], data: utf8(vault.tag)}], v.owner, v.blockhash);
  assert.equal(read(base64(messageBytes(own))), null);
  // A wallet of the earlier program holds no shares: no recovery is made or read for it.
  const earlier = {program: vault.earlier.program, wallet: vault.earlier.wallet, owner: v.owner, mint: v.mint};
  assert.throws(() => vaultStepMessage(earlier, {kind: 'recover_shares', shareMint: mint, opens: true}, vault.tag, v.blockhash));
  const earlierStep = forged(opening.message, ixs => {
    ixs[1].program = vault.earlier.program;
    ixs[1].accounts[0] = meta(vault.earlier.wallet, true);
    ixs[1].accounts[3] = meta(associatedTokenAccount(vault.earlier.wallet, mint), true);
  });
  const readEarlier = message => {
    const bytes = unbase64(message);
    return vaultStepOf(bytes, readMessage(bytes), v.network, vault.earlier.wallet);
  };
  assert.equal(readEarlier(earlierStep), null);
  // On the network the step is signed for a vault of the current program that holds the installation's roles.
  const state = (program = vault.program) => {
    const data = new Uint8Array(200);
    data.set([3, vault.bump, 1, 0, 1, 0, 0, 0]);
    [v.owner, v.agent, v.server, v.mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
    return node({getAccountInfo: {value: {lamports: 2_000_000, owner: program, data: [base64(data), 'base64']}}});
  };
  assert.match(await vaultStepRefusal(v.network, read(opening.message), installation, state(vault.earlier.program)), /does not exist/);
});

test('refuses_share_account_opening_for_zero_balance', async () => {
  const [opening, alone] = vault.recoverShares.map(made => read(made.message));
  const mint = opening.step.shareMint;
  const state = new Uint8Array(240);
  state.set([3, vault.bump, 1, 0, 1]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  const held = (owner, data) => ({value: {owner, lamports: 2_000_000, data: [base64(data), 'base64']}});
  const sharesAt = associatedTokenAccount(vault.wallet, mint);
  const shares = amount => concat(address(mint), address(vault.wallet), u64(amount), new Uint8Array(93));
  const send = (amount, owner = TOKEN_PROGRAM) => node({getAccountInfo: ([at]) => at === vault.wallet
    ? held(vault.program, state) : at === sharesAt && amount !== null ? held(owner, shares(amount)) : {value: null}});
  assert.match(await vaultStepRefusal(v.network, opening, installation, send(0n)), /holds no shares/);
  assert.equal(await vaultStepRefusal(v.network, alone, installation, send(0n)), null);
  assert.equal(await vaultStepRefusal(v.network, opening, installation, send(1n)), null);
  assert.match(await vaultStepRefusal(v.network, alone, installation, send(1n)), /prepare the recovery again/);
  assert.match(await vaultStepRefusal(v.network, opening, installation, send(null)), /share account/);
  assert.match(await vaultStepRefusal(v.network, opening, installation, send(1n, vault.program)), /share account/);
});
