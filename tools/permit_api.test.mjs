// Tests for the permit issuance API skeleton. Fake signer only; no keys.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createPermitApi } from './permit_api.mjs';
import { IssuanceLog, consumedKey } from './permit_signer.mjs';
import { keccak256, bytesToHex } from './keccak.mjs';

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
      return '0x' + 'ab'.repeat(3309);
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

test('GET /authority-pk serves the verified blob; unconfigured is 503', async () => {
  const blob = new Uint8Array(38112).fill(0x2a);
  const hash = bytesToHex(keccak256(blob));
  const { api } = makeApi({ authorityPk: blob, authorityPkHash: hash });
  blob[0] ^= 0xff; // caller mutation after startup must not leak
  const res = await api.handle({ method: 'GET', path: '/authority-pk' });
  assert.equal(res.status, 200);
  assert.equal(res.json.bytes, 38112);
  assert.equal(res.json.authorityPkHash, hash);
  assert.equal(res.json.authorityPk, '0x' + '2a'.repeat(38112));
  assert.equal(res.json.chainId, CHAIN_ID);
  assert.equal(res.json.permitAddress, PERMIT);
  const health = await api.handle({ method: 'GET', path: '/health' });
  assert.equal(health.json.authorityPkConfigured, true);
  assert.equal(
    (await api.handle({ method: 'POST', path: '/authority-pk', body: {} })).status,
    405,
  );

  const { api: bare } = makeApi();
  const missing = await bare.handle({ method: 'GET', path: '/authority-pk' });
  assert.equal(missing.status, 503);
  assert.equal(missing.json.error.code, 'authority_pk_unavailable');
  const bareHealth = await bare.handle({ method: 'GET', path: '/health' });
  assert.equal(bareHealth.json.authorityPkConfigured, false);
});

test('authority-pk wiring refuses mismatched, short, or unpaired config', async () => {
  const blob = new Uint8Array(38112).fill(0x2a);
  const hash = bytesToHex(keccak256(blob));
  assert.throws(
    () => makeApi({ authorityPk: blob, authorityPkHash: '0x' + '00'.repeat(32) }),
    /does not hash/,
  );
  assert.throws(
    () => makeApi({ authorityPk: new Uint8Array(10), authorityPkHash: hash }),
    /38112 bytes/,
  );
  assert.throws(() => makeApi({ authorityPk: blob }), /provided together/);
  assert.throws(() => makeApi({ authorityPkHash: hash }), /provided together/);
  assert.throws(
    () => makeApi({ authorityPk: '0xzz', authorityPkHash: hash }),
    /Uint8Array or 0x hex/,
  );
  // Hex input is accepted and normalized.
  const { api } = makeApi({
    authorityPk: bytesToHex(blob),
    authorityPkHash: hash.toUpperCase().replace('0X', '0x'),
  });
  const res = await api.handle({ method: 'GET', path: '/authority-pk' });
  assert.equal(res.status, 200);
  assert.equal(res.json.authorityPkHash, hash);
});

test('GET /tokens serves the launched index; malformed/unavailable is 503', async () => {
  const entry = {
    name: 'Quantum Cat',
    symbol: 'QCAT',
    token: '0x' + 'Aa'.repeat(20),
    creator: LAUNCHER,
    launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1',
    blockNumber: '12345',
    transactionHash: '0x' + 'ef'.repeat(32),
  };
  const { api } = makeApi({ getLaunched: () => [entry] });
  const res = await api.handle({ method: 'GET', path: '/tokens' });
  assert.equal(res.status, 200);
  assert.equal(res.json.chainId, CHAIN_ID);
  assert.equal(res.json.permitAddress, PERMIT);
  assert.equal(res.json.tokens.length, 1);
  assert.equal(res.json.tokens[0].token, entry.token.toLowerCase());
  assert.equal(res.json.tokens[0].name, 'Quantum Cat');
  assert.equal(res.json.count, 1);
  assert.equal(res.json.nextAfter, null);
  assert.equal((await api.handle({ method: 'POST', path: '/tokens', body: {} })).status, 405);

  const empty = makeApi().api;
  const emptyRes = await empty.handle({ method: 'GET', path: '/tokens' });
  assert.equal(emptyRes.status, 200);
  assert.deepEqual(emptyRes.json.tokens, []);
  assert.equal(emptyRes.json.count, 0);
  assert.equal(emptyRes.json.nextAfter, null);

  const broken = makeApi({ getLaunched: () => [{ name: 'X' }] }).api;
  assert.equal((await broken.handle({ method: 'GET', path: '/tokens' })).status, 503);
  const down = makeApi({
    getLaunched: () => {
      throw new Error('stale');
    },
  }).api;
  const downRes = await down.handle({ method: 'GET', path: '/tokens' });
  assert.equal(downRes.status, 503);
  assert.equal(downRes.json.error.code, 'upstream_unavailable');
});

test('GET /tokens is paged; duplicate page params and oversized names refused (pass 18)', async () => {
  const entry = (i) => ({
    name: `Token ${i}`,
    symbol: `TK${i}`,
    token: '0x' + String(i).padStart(40, '0'),
    creator: LAUNCHER,
    launchParamsHash: '0x' + String(i).padStart(64, '0'),
    nonce: String(i),
    blockNumber: '1',
    transactionHash: '0x' + 'ef'.repeat(32),
  });
  const many = Array.from({ length: 1200 }, (_, i) => entry(i + 1));
  const { api } = makeApi({ getLaunched: () => many });
  // Default page is bounded even though the index is not.
  const first = await api.handle({ method: 'GET', path: '/tokens' });
  assert.equal(first.json.tokens.length, 500);
  assert.equal(first.json.count, 1200);
  assert.equal(first.json.nextAfter, 500);
  const last = await api.handle({ method: 'GET', path: '/tokens', query: 'after=1000&limit=500' });
  assert.equal(last.json.tokens.length, 200);
  assert.equal(last.json.nextAfter, null);
  // Limit clamps to the max; cursor past the tip is an empty page.
  const clamped = await api.handle({ method: 'GET', path: '/tokens', query: 'limit=99999' });
  assert.equal(clamped.json.tokens.length, 1000);
  const past = await api.handle({ method: 'GET', path: '/tokens', query: 'after=9999' });
  assert.deepEqual(past.json.tokens, []);
  assert.equal(past.json.nextAfter, null);
  // Duplicate / malformed page params are 400, on both paged GETs.
  for (const [path, query] of [
    ['/tokens', 'after=0&after=1'],
    ['/tokens', 'limit=1&limit=2'],
    ['/tokens', 'after=-1'],
    ['/permits/log', 'after=0&after=999'],
  ]) {
    assert.equal((await api.handle({ method: 'GET', path, query })).status, 400, `${path}?${query}`);
  }
  // A name past the index cap 503s its page instead of being served.
  const bloated = makeApi({
    getLaunched: () => [{ ...entry(1), name: 'X'.repeat(257) }],
  }).api;
  assert.equal((await bloated.handle({ method: 'GET', path: '/tokens' })).status, 503);
});

test('GET /permits/log is paged by after/limit with a cursor', async () => {
  const { api } = makeApi();
  for (let i = 1; i <= 3; i++) {
    const launcher = '0x' + String(i).repeat(40);
    const res = await api.handle({
      method: 'POST',
      path: '/permits',
      body: goodBody({ name: `Token ${i}`, symbol: `TK${i}`, creator: launcher, launcher }),
    });
    assert.equal(res.status, 201);
  }
  const all = await api.handle({ method: 'GET', path: '/permits/log' });
  assert.equal(all.status, 200);
  assert.equal(all.json.entries.length, 3);
  assert.equal(all.json.count, 3);
  assert.equal(all.json.nextAfter, null);

  const page1 = await api.handle({ method: 'GET', path: '/permits/log', query: 'limit=2' });
  assert.deepEqual(page1.json.entries.map((e) => e.seq), [1, 2]);
  assert.equal(page1.json.nextAfter, 2);
  const page2 = await api.handle({
    method: 'GET',
    path: '/permits/log',
    query: `after=${page1.json.nextAfter}&limit=2`,
  });
  assert.deepEqual(page2.json.entries.map((e) => e.seq), [3]);
  assert.equal(page2.json.nextAfter, null);

  // Cursor past the tip: empty page, not an error. limit=0 clamps to 1.
  const past = await api.handle({ method: 'GET', path: '/permits/log', query: 'after=99' });
  assert.deepEqual(past.json.entries, []);
  assert.equal(past.json.nextAfter, null);
  const clamped = await api.handle({ method: 'GET', path: '/permits/log', query: 'limit=0' });
  assert.equal(clamped.json.entries.length, 1);

  for (const query of ['after=-1', 'after=abc', 'limit=1.5', 'after=99999999999999999999']) {
    const bad = await api.handle({ method: 'GET', path: '/permits/log', query });
    assert.equal(bad.status, 400, query);
    assert.equal(bad.json.error.code, 'invalid_params');
  }
});

test('startup rejects a garbage namespace / injections (pass 13)', () => {
  const base = {
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log: new IssuanceLog(),
  };
  // Previously these started and /health reported ok:true.
  assert.throws(() => createPermitApi({ ...base, chainId: '97' }), TypeError);
  assert.throws(() => createPermitApi({ ...base, chainId: 0 }), TypeError);
  assert.throws(() => createPermitApi({ ...base, permitAddress: 'not-an-address' }), TypeError);
  assert.throws(
    () => createPermitApi({ ...base, permitAddress: '0x' + '0'.repeat(40) }),
    TypeError,
  );
  assert.throws(
    () => createPermitApi({ ...base, permitAddress: '0x52908400098527886e0F7030069857D2E4169EE7' }),
    TypeError,
  );
  // Mistyped screening used to throw uncaught out of handle().
  assert.throws(() => createPermitApi({ ...base, screening: { extraReserved: 'binance' } }), TypeError);
  assert.throws(() => createPermitApi({ ...base, getConsumed: 'nope' }), TypeError);
  assert.throws(() => createPermitApi({ ...base, nowSeconds: 123 }), TypeError);
  // A checksummed permit address is normalized in responses.
  const api = createPermitApi({ ...base, permitAddress: '0x52908400098527886E0F7030069857D2E4169EE7' });
  return api.handle({ method: 'GET', path: '/health' }).then((h) => {
    assert.equal(h.json.permitAddress, '0x52908400098527886e0f7030069857d2e4169ee7');
  });
});

test('unknown-field echo is truncated (pass 13)', async () => {
  const { api } = makeApi();
  const res = await api.handle({
    method: 'POST',
    path: '/permits',
    body: { ...goodBody(), ['x'.repeat(500)]: 1 },
  });
  assert.equal(res.status, 400);
  assert.ok(res.json.error.message.length < 100, res.json.error.message);
});

test('pass 17: partial/garbage policy refuses startup instead of disabling caps', () => {
  assert.throws(() => makeApi({ policy: {} }), /policy\.permitTtlSeconds/);
  assert.throws(
    () => makeApi({ policy: { permitTtlSeconds: 3600, rateWindowSeconds: 3600, maxPermitsPerLauncherPerDay: 3, maxNameLength: 64, maxSymbolLength: 16, minTotalSupply: 1n, maxTotalSupply: 10n ** 31n } }),
    /policy supply bounds/,
  );
});

test('pass 19: pending permit reserves its name pair until expiry + grace', async () => {
  let now = NOW;
  const { api, log, signed } = makeApi({ nowSeconds: () => now });
  const other = '0x3333333333333333333333333333333333333333';
  const first = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(first.status, 201);
  // The holder's own live permit still answers 409, not 422.
  const own = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(own.status, 409);
  // Same pair, different launcher, index still empty (not launched):
  // previously 201, and both permits could launch as copycats.
  const dup = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ creator: other, launcher: other }),
  });
  assert.equal(dup.status, 422);
  assert.deepEqual(dup.json.error.reasons, ['duplicate_pending_name_symbol']);
  // Skeleton variant of the pair is the same reservation.
  const variant = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ name: 'quantum-cat', creator: other, launcher: other }),
  });
  assert.equal(variant.status, 422);
  // Same name, different symbol is a different pair.
  const okPair = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ symbol: 'QCAT2', creator: other, launcher: other }),
  });
  assert.equal(okPair.status, 201);
  assert.equal(signed.length, 2);
  assert.equal(log.entries.length, 2);
  // After expiry + grace with no consumption, the pair frees up.
  now = NOW + 24 * 60 * 60 + 60 * 60 + 1;
  const third = '0x4444444444444444444444444444444444444444';
  const freed = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ creator: third, launcher: third }),
  });
  assert.equal(freed.status, 201);
});

test('pass 19: consumed permit reserves its pair permanently (index may lag)', async () => {
  let now = NOW;
  const consumed = new Set();
  const { api } = makeApi({ nowSeconds: () => now, getConsumed: () => consumed });
  const first = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(first.status, 201);
  consumed.add(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, '1'));
  now = NOW + 30 * 24 * 60 * 60; // long past expiry + grace
  const other = '0x3333333333333333333333333333333333333333';
  const dup = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ creator: other, launcher: other }),
  });
  assert.equal(dup.status, 422);
  assert.deepEqual(dup.json.error.reasons, ['duplicate_pending_name_symbol']);
});

test('pass 19: malformed launched index / consumed keys are 503, not fail-open', async () => {
  for (const overrides of [
    { getLaunched: () => [{ name: null, symbol: 'QCAT' }] },
    { getLaunched: () => [null] },
    { getLaunched: () => [{ name: 'x'.repeat(257), symbol: 'QCAT' }] },
    { getLaunched: () => [{ name: 'Quantum Cat', symbol: '' }] },
    // Checksummed launcher in a consumed key never matches
    // consumedKey()'s lowercase form; must not silently free slots.
    { getConsumed: () => new Set([`${CHAIN_ID}:${PERMIT}:0x222222222222222222222222222222222222222A:1`]) },
    { getConsumed: () => new Set(['garbage']) },
    { getConsumed: () => new Set([42]) },
  ]) {
    const { api, signed, log } = makeApi(overrides);
    const res = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
    assert.equal(res.status, 503, JSON.stringify(overrides));
    assert.equal(res.json.error.code, 'upstream_unavailable');
    assert.equal(signed.length, 0);
    assert.equal(log.entries.length, 0);
  }
});

test('pass 23: consumed nonce-0 key does not brick issuance; /tokens shape aligned', async () => {
  // Reader serves this key after a nonce-0 consumption (valid
  // signature, never signer-issued); it must not 503 every POST.
  const { api, signed } = makeApi({
    getConsumed: () => new Set([consumedKey(CHAIN_ID, PERMIT, LAUNCHER, '0')]),
  });
  const res = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(res.status, 201);
  assert.equal(signed.length, 1);
  // Oversized nonce in a consumed key is still malformed state.
  const bad = makeApi({
    getConsumed: () => new Set([`${CHAIN_ID}:${PERMIT}:${LAUNCHER}:${'9'.repeat(79)}`]),
  });
  assert.equal(
    (await bad.api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    503,
  );

  const entry = {
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: LAUNCHER, launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1', blockNumber: '12345', transactionHash: '0x' + 'ef'.repeat(32),
  };
  for (const badEntry of [
    { ...entry, nonce: '9'.repeat(79) },
    { ...entry, nonce: '01' },
    { ...entry, blockNumber: '9'.repeat(21) },
    { ...entry, name: 'Quantum\u202eCat' },
    { ...entry, symbol: 'Q\u200bCAT' },
  ]) {
    const { api: tokensApi } = makeApi({ getLaunched: () => [badEntry] });
    assert.equal(
      (await tokensApi.handle({ method: 'GET', path: '/tokens' })).status, 503,
      JSON.stringify(badEntry),
    );
  }
  const { api: okApi } = makeApi({ getLaunched: () => [{ ...entry, nonce: '0' }] });
  assert.equal((await okApi.handle({ method: 'GET', path: '/tokens' })).status, 200);
});

test('pass 26: health verifies only the appended segment; bad segment flips logValid', async () => {
  const fields = (nonce) => ({
    chainId: CHAIN_ID, permitAddress: PERMIT, issuedAt: NOW, launcher: LAUNCHER,
    nonce, expiry: NOW + 86400, launchParamsHash: '0x' + 'aa'.repeat(32),
    namePairHash: '0x' + 'bb'.repeat(32), digest: '0x' + 'cc'.repeat(32),
  });
  // Good growth through the real log stays valid.
  const { api, log } = makeApi();
  log.append(fields(1));
  assert.equal((await api.handle({ method: 'GET', path: '/health' })).json.logValid, true);
  log.append(fields(2));
  const grown = await api.handle({ method: 'GET', path: '/health' });
  assert.equal(grown.json.logValid, true);
  assert.equal(grown.json.logEntries, 2);

  // A segment that does not chain onto the cached tip is caught by
  // the incremental check (fake log: a real IssuanceLog cannot hold
  // an unverifiable entry, which is the point of the backstop).
  const seed = new IssuanceLog();
  const e1 = seed.append(fields(1));
  const entries = [e1];
  const fakeLog = {
    get entries() { return entries.slice(); },
    get length() { return entries.length; },
    entryAt: (i) => entries[i],
    entriesRange: (a, b) => entries.slice(a, b),
  };
  const { api: fakeApi } = makeApi({ log: fakeLog });
  assert.equal((await fakeApi.handle({ method: 'GET', path: '/health' })).json.logValid, true);
  entries.push({
    seq: 2, chainId: CHAIN_ID, permitAddress: PERMIT, issuedAt: NOW, launcher: LAUNCHER,
    nonce: '2', expiry: NOW + 86400, launchParamsHash: '0x' + 'aa'.repeat(32),
    namePairHash: '0x' + 'bb'.repeat(32), digest: '0x' + 'cc'.repeat(32),
    prevHash: e1.entryHash, entryHash: '0x' + 'ff'.repeat(32),
  });
  assert.equal((await fakeApi.handle({ method: 'GET', path: '/health' })).json.logValid, false);
});

test('pass 26: GET /tokens rejects non-string fields instead of throwing', async () => {
  const entry = {
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: LAUNCHER, launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1', blockNumber: '12345', transactionHash: '0x' + 'ef'.repeat(32),
  };
  // Objects whose toString passes the regexes used to throw out of
  // handle() at .toLowerCase(); malformed index is a 503.
  const evilAddr = { toString: () => '0x' + '11'.repeat(20) };
  const evilHash = { toString: () => '0x' + 'aa'.repeat(32) };
  for (const badEntry of [
    { ...entry, token: evilAddr },
    { ...entry, creator: evilAddr },
    { ...entry, launchParamsHash: evilHash },
    { ...entry, transactionHash: evilHash },
    { ...entry, nonce: { toString: () => '1' } },
    { ...entry, blockNumber: { toString: () => '5' } },
  ]) {
    const { api } = makeApi({ getLaunched: () => [badEntry] });
    assert.equal((await api.handle({ method: 'GET', path: '/tokens' })).status, 503);
  }
  // Plain safe-integer nonce/blockNumber remain acceptable.
  const { api: okApi } = makeApi({ getLaunched: () => [{ ...entry, nonce: 1, blockNumber: 12345 }] });
  const ok = await okApi.handle({ method: 'GET', path: '/tokens' });
  assert.equal(ok.status, 200);
  assert.equal(ok.json.tokens[0].nonce, '1');
});
