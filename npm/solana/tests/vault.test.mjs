import assert from 'node:assert/strict';
import test from 'node:test';
import {v} from './helpers.mjs';

const {base64, unbase64, utf8} = await import('../dist/bytes.js');
const {address, compile, instructionsOf, messageBytes, readMessage} =await import('../dist/message.js');
const {MEMO_PROGRAM} = await import('../dist/native-wallet.js');
const {associatedTokenAccount, programAddress, vaultProgram, vaultState, vaultStepHolds, vaultStepMessage, vaultStepOf} = await import('../dist/vault.js');

const vault = v.vault;
const ids = {program: vault.program, wallet: vault.wallet, owner: v.owner, mint: v.mint};
const installation = {wallet: vault.wallet, agent: v.agent, server: v.server};
const hexBytes = text => Uint8Array.from(text.match(/../g), byte => parseInt(byte, 16));
const read = (message, wallet = vault.wallet) => {
  const bytes = unbase64(message);
  return vaultStepOf(bytes, readMessage(bytes), v.network, wallet);
};
const step = (action, at = 0) => vault.steps.filter(s => s.action === action)[at];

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
  const expected = [
    {kind: 'create_wallet', walletKind: 'standard', instance: vault.instance, agent: v.agent, server: v.server, deposit: 200_000n,
      policy: {sourceHash: vault.sourceHash, checkProgram: '11111111111111111111111111111111', rules: [0, 4, 5, 7, 8], params: [
        {type: 'amount', value: 100_000n}, {type: 'count', value: 25n}, {type: 'addresses', value: [v.recipient, v.agent]},
        {type: 'expiry', value: 1_900_000_000n}, {type: 'operations', value: ['transfer']}]}},
    {kind: 'create_wallet', walletKind: 'simple', instance: vault.instance, agent: v.agent, server: v.server, deposit: 0n,
      policy: {sourceHash: vault.sourceHash, checkProgram: '11111111111111111111111111111111', rules: [], params: []}},
    {kind: 'fund', amount: 1_500_000n},
    {kind: 'pause', version: 2},
    {kind: 'resume', version: 3},
    {kind: 'withdraw', amount: 2_500_000n, to: v.recipient},
    {kind: 'close', version: 4},
    {kind: 'update_params', version: 5, agent: v.agent, server: v.server,
      policy: {sourceHash: vault.sourceHash, checkProgram: '11111111111111111111111111111111', rules: [2, 8], params: [
        {type: 'amount', value: 8_000_000n}, {type: 'operations', value: '*'}]}},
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
    assert.ok(vaultStepHolds(facts, made.action, installation));
  });
});

test('a step holds only for its action, its wallet and the roles of the installation', () => {
  const create = read(step('create_wallet').message), pause = read(step('pause').message);
  assert.ok(!vaultStepHolds(pause, 'resume', installation));
  assert.ok(!vaultStepHolds(pause, 'pause', null));
  assert.ok(!vaultStepHolds(pause, 'pause', {...installation, wallet: v.tokenAccount}));
  // A creation or an update that writes another agent or server than the installation's is refused.
  assert.ok(!vaultStepHolds(create, 'create_wallet', {...installation, agent: v.recipient}));
  assert.ok(!vaultStepHolds(create, 'create_wallet', {...installation, server: v.recipient}));
  assert.ok(!vaultStepHolds(read(step('update_params').message), 'update_params', {...installation, server: v.recipient}));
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
  assert.equal(read(forge(step('fund').message, ixs => {ixs[0].accounts[2] = meta(v.tokenAccount, true);})), null);
  // A withdrawal from another state account, and one to the vault's own token account.
  assert.equal(read(forge(step('withdraw').message, ixs => {ixs[0].accounts[0] = meta(v.tokenAccount, true);})), null);
  assert.equal(read(forge(step('withdraw').message, ixs => {ixs[0].accounts[4] = meta(vault.tokenAccount, true);})), null);
  // An extra instruction, a missing memo, another memo, and an account more on a vault instruction.
  assert.equal(read(forge(step('pause').message, ixs => {ixs.splice(1, 0, ixs[0]);})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs.pop();})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs[1] = {program: MEMO_PROGRAM, accounts: [], data: utf8('allowit:steps:x')};})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs[0].accounts.push(meta(v.recipient, true));})), null);
  // Trailing bytes after an instruction's fields, an unknown instruction, and the agent's own `Execute`.
  assert.equal(read(forge(step('pause').message, ixs => {ixs[0].data = Uint8Array.of(...ixs[0].data, 0);})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs[0].data = Uint8Array.of(3, 2, 0, 0, 0);})), null);
  assert.equal(read(forge(step('pause').message, ixs => {ixs[0].data = Uint8Array.of(1, ...new Uint8Array(36));})), null);
  // A creation for another instance than the wallet's, and a deposit of a token with other decimals.
  assert.equal(read(forge(step('create_wallet').message, ixs => {ixs[0].data = Uint8Array.of(...ixs[0].data.slice(0, 1), 8, ...ixs[0].data.slice(2));})), null);
  assert.equal(read(forge(step('fund').message, ixs => {ixs[0].data = Uint8Array.of(...ixs[0].data.slice(0, 9), 9);})), null);
  // A step that a second signer would sign with the owner.
  assert.equal(read(forge(step('pause').message, ixs => {ixs[0].accounts[0] = meta(vault.wallet, true, true);})), null);
});
