// The reads of the RPC node when it limits the page.
import assert from 'node:assert/strict';
import test from 'node:test';
import {MAX_RATE_LIMIT_WAIT_MS, RATE_LIMIT_WAITS_MS, blockhashConfirmed, blockhashValid, call, freshBlockhash, onRateLimited, recentBlockhash, sendRaw, setRateLimitPause} from '../dist/rpc.js';
import {freshBank, node, v} from './helpers.mjs';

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

/**
 * A fresh blockhash from a node of 240 ms a slot on a clock that only the waits move. The node limits the first
 * `limits[method]` calls of a method, each with the wait `retryAfter` in seconds.
 */
async function limitedBlockhash(limits, retryAfter = null) {
  const start = 1_800_000_000_000, left = {...limits}, asked = [];
  let clock = start;
  const height = () => 250 + Math.floor((clock - start) / 240);
  const answers = node({...freshBank, getEpochInfo: () => ({blockHeight: height()}),
    getLatestBlockhash: () => ({context: {slot: 10}, value: {blockhash: v.blockhash, lastValidBlockHeight: height() + 150}})});
  const send = async (url, init) => {
    const {method} = JSON.parse(init.body);
    asked.push(method);
    if ((left[method] ?? 0) <= 0) return answers(url, init);
    left[method]--;
    return {ok: false, status: 429, headers: {get: () => retryAfter}, json: async () => null};
  };
  const previous = setRateLimitPause(async ms => void (clock += ms));
  try {
    const read = () => freshBlockhash(v.network, () => clock, send);
    const {endsAt} = await read();
    return {waited: clock - start, left: endsAt - clock, asked, read, later: ms => void (clock += ms)};
  } finally {
    setRateLimitPause(previous);
  }
}
const READS = ['getRecentPerformanceSamples', 'getEpochInfo', 'getLatestBlockhash'];

test('a node that limits a read that the blockhash can do without delays nothing', async () => {
  for (const retryAfter of [null, '10']) {
    const samples = await limitedBlockhash({getRecentPerformanceSamples: Infinity}, retryAfter);
    // The low slot time of 200 ms counts then: 142 blocks of it.
    assert.deepEqual([samples.waited, samples.left, samples.asked], [0, 28_400, READS]);
    for (const limited of [4, Infinity]) {
      const height = await limitedBlockhash({getEpochInfo: limited}, retryAfter);
      assert.deepEqual([height.waited, height.left, height.asked], [0, 34_080, READS]);
    }
  }
});

test('the waits of a limited blockhash read do not use up the life of the blockhash', async () => {
  // The height was read before the waits, and it counts whole blocks: 62 passed in 15 s and 166 in 40 s. The end is
  // therefore less than one block of 240 ms before the full 34.08 s.
  const own = await limitedBlockhash({getLatestBlockhash: 4});
  assert.deepEqual([own.waited, own.left], [15_000, 33_960]);
  const named = await limitedBlockhash({getLatestBlockhash: 4}, '10');
  assert.deepEqual([named.waited, named.left], [40_000, 33_920]);
});

test('the slot time of a network is read once a minute, also when the node gave none', async () => {
  for (const limits of [{}, {getRecentPerformanceSamples: 1}]) {
    const {asked, read, later} = await limitedBlockhash(limits);
    const reads = () => asked.filter(method => method === 'getRecentPerformanceSamples').length;
    later(59_999);
    await read();
    assert.equal(reads(), 1);
    later(1);
    await read();
    assert.equal(reads(), 2);
  }
});
