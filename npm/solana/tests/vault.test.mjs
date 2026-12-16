import assert from 'node:assert/strict';
import test from 'node:test';
import {keccak_256} from '@noble/hashes/sha3';
import {creationGuard, node, v} from './helpers.mjs';

const {base64, concat, hex, u64, unbase64, utf8} = await import('../dist/bytes.js');
const {address, compile, instructionsOf, messageBytes, readMessage} =await import('../dist/message.js');
const {MEMO_PROGRAM, SYSTEM_PROGRAM: SYSTEM, TOKEN_PROGRAM} = await import('../dist/native-wallet.js');
const {associatedTokenAccount, closeRecovers, describeVaultStep, policyLines, programAddress, shareMint, vaultStepRefusal, vaultProgram, vaultPrograms,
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
  const versions = {pause: 1, resume: 2, close: 3, update_params: 4};
  let asked = 'fund';
  const state = ({abi = 3, kind = 2, owner = v.owner, agent = v.agent, server = v.server, mint = v.mint, program = vault.program,
    version = versions[asked] ?? 1, paused = asked === 'resume', created = BigInt(v.rules.created)} = {}) => {
    const create = instructionsOf(readMessage(unbase64(step('create_wallet').message)))[0];
    const data = asked === 'resume' && kind === 2 ? installedVault(create.data.subarray(162), {version, paused}) : new Uint8Array(200);
    data.set([abi, vault.bump, kind, paused ? 1 : 0, version, 0, 0, 0]);
    [owner, agent, server, mint].forEach((key, i) => data.set(address(key), 8 + 32 * i));
    if (['close', 'update_params', 'pause', 'withdraw'].includes(asked)) data.set(u64(created), 168);
    // The withdrawal's destination is a token account of the owner.
    return node({getAccountInfo: ([at]) => at === v.recipient ? tokenAccountOf(v.owner)
      : {value: {lamports: 2_000_000, owner: program, data: [base64(data), 'base64']}}});
  };
  const facts = action => read(step(action).message);
  const refusal = (action, make) => {
    asked = action;
    return vaultStepRefusal(v.network, facts(action), installation, typeof make === 'function' && make.length === 0 ? make() : make,
      undefined, undefined, {...reviews[0], sourceHash: vault.sourceHash});
  };
  for (const action of ['pause', 'resume', 'withdraw', 'close', 'update_params']) assert.equal(await refusal(action, () => state()), null, action);
  // A step for another version than the vault's next one, a pause of a paused vault and a resume of an active one.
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
  assert.match(await refusal('close', () => state({kind: 3})), /another check program or another creation/);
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
  // The update writes the roles, so it is not held to the stored ones; a Simple vault takes no rules.
  assert.equal(await refusal('update_params', () => state({agent: v.recipient})), null);
  assert.match(await refusal('update_params', () => state({kind: 1})), /stores no rules/);
  // A creation needs no state: the node is not asked.
  assert.equal(await refusal('create_wallet', node({})), null);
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
  assert.match(await vaultStepRefusal(v.network, facts, installation, send, review.kind, undefined, review),
    /policy differs/);
  review.params.payment_limit = '5000000';
  assert.equal(await vaultStepRefusal(v.network, facts, installation, send, review.kind, undefined, review), null);
  funding.guards[1].digest = '00'.repeat(32);
  assert.match(await vaultStepRefusal(v.network, factsFor(funding), installation, send, review.kind, undefined, review), /different wallet settings/);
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
  const state = new Uint8Array(240);
  state.set([3, vault.bump, 2, 0, 4]);
  [v.owner, v.agent, v.server, v.mint].forEach((key, i) => state.set(address(key), 8 + 32 * i));
  const rpc = () => node({getAccountInfo: {value: {lamports: 2_000_000, owner: vault.program, data: [base64(state), 'base64']}}});
  const created = BigInt(v.rules.created);
  state.set(u64(created), 168);
  assert.equal(await vaultStepRefusal(v.network, facts, installation, rpc(), 'standard'), null);
  // The vault was created again at the address, at the same version: the update is not signed.
  state.set(u64(created + 100n), 168);
  assert.match(await vaultStepRefusal(v.network, facts, installation, rpc(), 'standard'), /another creation/);
  // An assertion of another account or another part of the state is no update of the rail.
  assert.throws(() => vaultStepMessage(ids, {...facts.step, creation: {...facts.step.creation, start: 160}}, vault.tag, v.blockhash));
  assert.throws(() => vaultStepMessage(ids, {...facts.step, creation: {...facts.step.creation, account: v.recipient}}, vault.tag, v.blockhash));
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
  assert.equal(await vaultStepRefusal(v.network, read(opening.message), installation, state()), null);
  assert.match(await vaultStepRefusal(v.network, read(opening.message), installation, state(vault.earlier.program)), /does not exist/);
});
