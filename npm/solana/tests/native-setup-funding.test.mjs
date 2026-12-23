import assert from 'node:assert/strict';
import {generateKeyPairSync, randomBytes, sign as ed25519Sign} from 'node:crypto';
import test from 'node:test';
import {base58, base64} from '../dist/bytes.js';
import {messageBytes, wire} from '../dist/message.js';
import {messageHash, ownerStepsMessage, setupMessage, walletOf} from '../dist/native-wallet.js';
import {DEVNET, USDC_DEVNET} from '../dist/networks.js';
import {ownerChain} from '../dist/owner-chain.js';

const USDC = {symbol: 'USDC', issuer: USDC_DEVNET};

/** A Solana key: its address and its private key. */
function keyOf() {
  const {publicKey, privateKey} = generateKeyPairSync('ed25519');
  return {address: base58(Buffer.from(publicKey.export({format: 'jwk'}).x, 'base64url')), privateKey};
}
const owner = keyOf(), agent = keyOf().address, server = keyOf().address;

/** A setup that the owner signed: it approves 5 USDC to the delegate and moves `funding` base units into the wallet. */
function signedSetup(funding) {
  const validUntil = Math.floor(Date.now() / 1000) + 300;
  const message = messageBytes(setupMessage({owner: owner.address, mint: USDC_DEVNET, agent, server, allowance: 5_000_000n, funding, decimals: 6,
    token: {nothing: 2_039_280n}, delegate: {nothing: 3_361_680n}, tag: `allowit:setup:${agent}:${server}:${validUntil}`, blockhash: base58(randomBytes(32))}));
  const signature = new Uint8Array(ed25519Sign(null, message, owner.privateKey));
  return {payload: base64(wire([signature], message)), hash: messageHash(message), validUntil};
}

const roles = {owner: owner.address, mint: USDC_DEVNET, agent, server};
const wallet = walletOf(roles).tokenAccount;

/** An owner step that the server prepared: `steps` as the rail builds them, for the wallet of this policy. */
function ownerStep(steps) {
  const message = messageBytes(ownerStepsMessage(roles, steps, 'refill', base58(randomBytes(32))));
  return {action: 'fund', payload: base64(message), hash: messageHash(message), expiresAt: Math.floor(Date.now() / 1000) + 300};
}
const refill = () => ownerStep([{kind: 'fund', amount: 5_000_000n, allowance: 0n, decimals: 6, paused: false}]);
const approval = () => ownerStep([{kind: 'approve', allowance: 5_000_000n, decimals: 6}]);


test('signed setup reports the exact amount moved, including zero', () => {
  for (const [units, amount] of [[5_000_000n, '5'], [0n, '0']]) {
    const setup = signedSetup(units);
    const read = ownerChain.keypairSetup.read(setup.payload, DEVNET);
    assert.deepEqual(read, {
      hash: setup.hash, owner: owner.address, wallet, agent, server,
      validUntil: setup.validUntil, asset: USDC, amount,
    });
    ownerChain.keypairSetup.checkAsset(setup.payload, DEVNET, USDC);
  }
});

test('refill bytes must move tokens into the installed wallet', () => {
  const installation = {wallet, agent, server};
  ownerChain.keypairSetup.checkAsset(refill().payload, DEVNET, USDC, installation);
  assert.throws(
    () => ownerChain.keypairSetup.checkAsset(approval().payload, DEVNET, USDC, installation),
    {code: 'asset_mismatch'},
  );
});
