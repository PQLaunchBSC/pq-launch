// Tests for the permit issuance API skeleton. Fake signer only; no keys.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createPermitApi } from './permit_api.mjs';
import { IssuanceLog, consumedKey } from './permit_signer.mjs';

const CHAIN_ID = 97;
const PERMIT = '0x1111111111111111111111111111111111111111';
const LAUNCHER = '0x2222222222222222222222222222222222222222';
const NOW = 1_800_000_000;

function makeApi(overrides = {}) {
  const log = new IssuanceLog();
  const signed = [];
  const api = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: (digest) => {
      signed.push(Buffer.from(digest).toString('hex'));
      return '0x' + 'ab'.repeat(64);
    },
    log,
    nowSeconds: () => NOW,
    ...overrides,
  });
  return { api, log, signed };
}

function goodBody(overrides = {}) {
  return {
    name: 'Quantum Cat',
    symbol: 'QCAT',
    totalSupply: '1000000000000000000000000000',
    creator: LAUNCHER,
    launcher: LAUNCHER,
    metadataHash: '0x' + 'cd'.repeat(32),
    ...overrides,
  };
}

test('POST /permits issues, logs before replying, signer sees recomputed digest', async () => {
  const { api, log, signed } = makeApi();
  const res = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(res.status, 201);
  assert.equal(res.json.permit.launcher, LAUNCHER);
  assert.equal(res.json.permit.nonce, '1');
  assert.equal(res.json.permit.expiry, NOW + 24 * 60 * 60);
  assert.equal(res.json.params.totalSupply, goodBody().totalSupply);
  assert.equal(signed.length, 1);
  assert.equal('0x' + signed[0], res.json.digest);
  assert.equal(log.entries.length, 1);
  assert.equal(res.json.logSeq, 1);
  assert.equal(res.json.logEntryHash, log.entries[0].entryHash);
  assert.ok(!('signature' in log.entries[0]));
});

test('screening failure signs and logs nothing', async () => {
  const { api, log, signed } = makeApi();
  const res = await api.handle({
    method: 'POST',
    path: '/permits',
    body: goodBody({ name: 'PQLaunch Official', symbol: 'PQL' }),
  });
  assert.equal(res.status, 422);
  assert.equal(res.json.error.code, 'name_screening_failed');
  assert.ok(res.json.error.reasons.length > 0);
  assert.equal(signed.length, 0);
  assert.equal(log.entries.length, 0);
});

test('duplicate launched name+symbol rejected via injected index', async () => {
  const { api, signed } = makeApi({
    getLaunched: async () => [{ name: 'Quantum Cat', symbol: 'QCAT' }],
  });
  const res = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(res.status, 422);
  assert.deepEqual(res.json.error.reasons, ['duplicate_name_symbol']);
  assert.equal(signed.length, 0);
});

test('unknown/smuggled fields and bad totalSupply rejected', async () => {
  const { api, signed } = makeApi();
  for (const body of [
    goodBody({ nonce: 7 }),
    goodBody({ digest: '0x' + '00'.repeat(32) }),
    goodBody({ totalSupply: '1e27' }),
    goodBody({ totalSupply: 123 }),
    null,
    [],
  ]) {
    const res = await api.handle({ method: 'POST', path: '/permits', body });
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.equal(res.json.error.code, 'invalid_params');
  }
  assert.equal(signed.length, 0);
});

test('second live permit conflicts; consumed frees the slot', async () => {
  const consumed = new Set();
  const { api } = makeApi({ getConsumed: () => consumed });
  const first = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(first.status, 201);
  const second = await api.handle({
    method: 'POST',
    path: '/permits',
    body: goodBody({ name: 'Quantum Dog', symbol: 'QDOG' }),
  });
  assert.equal(second.status, 409);
  assert.equal(second.json.error.code, 'live_permit_exists');
  consumed.add(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 1n));
  const third = await api.handle({
    method: 'POST',
    path: '/permits',
    body: goodBody({ name: 'Quantum Dog', symbol: 'QDOG' }),
  });
  assert.equal(third.status, 201);
  assert.equal(third.json.permit.nonce, '2');
});

test('upstream state failure refuses issuance fail-closed', async () => {
  for (const overrides of [
    { getConsumed: () => { throw new Error('rpc down'); } },
    { getLaunched: async () => { throw new Error('index down'); } },
    { getConsumed: () => [] },
  ]) {
    const { api, log, signed } = makeApi(overrides);
    const res = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
    assert.equal(res.status, 503);
    assert.equal(res.json.error.code, 'upstream_unavailable');
    assert.equal(signed.length, 0);
    assert.equal(log.entries.length, 0);
  }
});

test('signer failure is a generic 503 and logs nothing', async () => {
  const { api, log } = makeApi({
    sign: () => { throw new Error('hsm secret detail'); },
  });
  const res = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(res.status, 503);
  assert.ok(!JSON.stringify(res.json).includes('hsm'));
  assert.equal(log.entries.length, 0);
});

test('health, public log, 404 and 405', async () => {
  const { api } = makeApi();
  await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  const health = await api.handle({ method: 'GET', path: '/health' });
  assert.equal(health.status, 200);
  assert.equal(health.json.logEntries, 1);
  assert.equal(health.json.logValid, true);
  const pub = await api.handle({ method: 'GET', path: '/permits/log' });
  assert.equal(pub.status, 200);
  assert.equal(pub.json.entries.length, 1);
  assert.equal((await api.handle({ method: 'GET', path: '/nope' })).status, 404);
  assert.equal((await api.handle({ method: 'DELETE', path: '/permits' })).status, 405);
});
