// The reads of the RPC node when it limits the page.
import assert from 'node:assert/strict';
import test from 'node:test';
import {MAX_RATE_LIMIT_WAIT_MS, RATE_LIMIT_WAITS_MS, blockhashConfirmed, blockhashValid, call, onRateLimited, recentBlockhash, sendRaw, setRateLimitPause} from '../dist/rpc.js';
import {node, v} from './helpers.mjs';

/** A node that limits the first `limited` calls, as `kind` says: HTTP 429, or a JSON-RPC error of code 429. */
const limiting = (limited, kind = 'http', retryAfter = null) => {
  const asked = [];
  const send = async (_url, init) => {
    asked.push(JSON.parse(init.body).method);
    if (asked.length <= limited) {
      const headers = {get: name => (name === 'Retry-After' ? retryAfter : null)};
      return kind === 'http'
        ? {ok: false, status: 429, headers, json: async () => ({jsonrpc: '2.0', id: 1, error: {code: 429, message: 'Too many requests for a specific RPC call'}})}
        : {ok: true, status: 200, headers, json: async () => ({jsonrpc: '2.0', id: 1, error: {code: 429, message: 'Too many requests'}})};
    }
    return {ok: true, status: 200, json: async () => ({jsonrpc: '2.0', id: 1, result: 7})};
  };
  return {send, asked};
};

/** Runs `run` with the waits recorded and not slept, and the notices that a page hears. */
async function limitedRun(run) {
  const waits = [], notices = [];
  const previous = setRateLimitPause(async ms => void waits.push(ms));
  const quiet = onRateLimited(notice => notices.push(notice));
  try {
    return {result: await run().catch(error => error), waits, notices};
  } finally {
    quiet();
    setRateLimitPause(previous);
  }
}

test('a call that the node limits is made again after waits that grow, and the page hears each wait', async () => {
  for (const kind of ['http', 'json']) {
    const {send, asked} = limiting(2, kind);
    const {result, waits, notices} = await limitedRun(() => call(v.network, 'getAccountInfo', [], send));
    assert.equal(result, 7, kind);
    assert.deepEqual(asked, ['getAccountInfo', 'getAccountInfo', 'getAccountInfo']);
    assert.deepEqual(waits, [1_000, 2_000]);
    assert.deepEqual(notices, [{method: 'getAccountInfo', attempt: 1, waitMs: 1_000}, {method: 'getAccountInfo', attempt: 2, waitMs: 2_000}]);
  }
});

test('a node that names its wait gets that wait, within the bound', async () => {
  const named = await limitedRun(() => call(v.network, 'getBlock', [], limiting(1, 'http', '3').send));
  assert.deepEqual([named.result, named.waits], [7, [3_000]]);
  const long = await limitedRun(() => call(v.network, 'getBlock', [], limiting(1, 'http', '600').send));
  assert.deepEqual([long.result, long.waits], [7, [MAX_RATE_LIMIT_WAIT_MS]]);
  // A wait that is no number of seconds is the rail's own.
  const odd = await limitedRun(() => call(v.network, 'getBlock', [], limiting(1, 'http', 'soon').send));
  assert.deepEqual([odd.result, odd.waits], [7, [1_000]]);
});

test('once its waits are spent, a limited call fails with the code rate_limited and says so', async () => {
  const {send, asked} = limiting(Infinity);
  const {result, waits, notices} = await limitedRun(() => call(v.network, 'getSignatureStatuses', [], send));
  assert.equal(result.code, 'rate_limited');
  assert.match(result.message, /limits the requests of this page/);
  assert.deepEqual(waits, [...RATE_LIMIT_WAITS_MS]);
  assert.equal(notices.length, RATE_LIMIT_WAITS_MS.length);
  assert.equal(asked.length, RATE_LIMIT_WAITS_MS.length + 1);
});

test('another refusal of the node is not asked again', async () => {
  let asked = 0;
  const send = async () => (asked++, {ok: true, status: 200, json: async () => ({jsonrpc: '2.0', id: 1, error: {code: -32602, message: 'Invalid params'}})});
  const {result, waits} = await limitedRun(() => call(v.network, 'getBlock', [], send));
  assert.match(result.message, /refused getBlock: Invalid params/);
  assert.deepEqual([asked, waits], [1, []]);
  // An HTTP failure other than 429 is a refusal too.
  const down = await limitedRun(() => call(v.network, 'getBlock', [], async () => ({ok: false, status: 503, json: async () => null})));
  assert.match(down.result.message, /refused getBlock/);
  assert.deepEqual(down.waits, []);
});

test('a confirmed blockhash is checked and sent on the confirmed bank, and only the finalized bank proves its end', async () => {
  const asked = [];
  const send = node({
    getLatestBlockhash: {context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: 400}},
    isBlockhashValid: ([, {commitment}]) => ({context: {slot: 10}, value: commitment === 'confirmed'}),
    sendTransaction: 'signature',
  }, asked);
  assert.equal(await recentBlockhash(v.network, send), v.blockhash);
  assert.deepEqual(await blockhashConfirmed(v.network, v.blockhash, send), {at: 10, valid: true});
  assert.deepEqual(await blockhashValid(v.network, v.blockhash, send), {at: 10, valid: false});
  assert.equal(await sendRaw(v.network, 'AA==', send), 'signature');
  assert.deepEqual(asked.map(({method, params}) => [method, params.at(-1).commitment ?? params.at(-1).preflightCommitment]), [
    ['getLatestBlockhash', 'confirmed'], ['isBlockhashValid', 'confirmed'], ['isBlockhashValid', 'finalized'], ['sendTransaction', 'confirmed'],
  ]);
});
