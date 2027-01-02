// Tests for the permit issuance API skeleton. Fake signer only; no keys.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createPermitApi } from './permit_api.mjs';
import {
  IssuanceLog, consumedKey, issuePermit, launchParamsHash, namePairHash,
  permitDigest,
} from './permit_signer.mjs';
import { keccak256, bytesToHex } from './keccak.mjs';
import { TEST_ADDRESSES, withOwnershipProof } from './permit_proof_test_helper.mjs';

const CHAIN_ID = 97;
const PERMIT = '0x1111111111111111111111111111111111111111';
const LAUNCHER = TEST_ADDRESSES[0].toLowerCase();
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
  return withOwnershipProof({
    name: 'Quantum Cat',
    symbol: 'QCAT',
    totalSupply: '1000000000000000000000000000',
    creator: LAUNCHER,
    launcher: LAUNCHER,
    metadataHash: '0x' + 'cd'.repeat(32),
    ...overrides,
  }, { chainId: CHAIN_ID, permitAddress: PERMIT, now: NOW });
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
    const launcher = TEST_ADDRESSES[i - 1];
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
    () => makeApi({ policy: { permitTtlSeconds: 3600, rateWindowSeconds: 3600, maxPermitsPerLauncherPerDay: 3, maxNameLength: 64, maxSymbolLength: 16, minTotalSupply: 10n ** 21n, maxTotalSupply: 10n ** 31n } }),
    /policy supply bounds/,
  );
});

test('pass 19: pending permit reserves its name pair until expiry + grace', async () => {
  let now = NOW;
  const { api, log, signed } = makeApi({ nowSeconds: () => now });
  const other = TEST_ADDRESSES[1];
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
  const third = TEST_ADDRESSES[2];
  const freed = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ creator: third, launcher: third, ownershipDeadline: now + 600 }),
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
  const other = TEST_ADDRESSES[1];
  const dup = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ creator: other, launcher: other, ownershipDeadline: now + 600 }),
  });
  assert.equal(dup.status, 422);
  assert.deepEqual(dup.json.error.reasons, ['duplicate_pending_name_symbol']);
});

test('pass 51: pending permit from a previous stack still reserves its pair', async () => {
  // Rotation: the shared log holds a live permit issued under the
  // old stack's namespace; the new stack must not re-issue its pair
  // to someone else while it is live (or consumed, index lagging).
  const OLD_PERMIT = '0x2222222222222222222222222222222222222222';
  let now = NOW;
  const consumed = new Set();
  const { api, log, signed } = makeApi({
    nowSeconds: () => now,
    getConsumed: () => consumed,
  });
  issuePermit({
    request: {
      name: 'Quantum Cat',
      symbol: 'QCAT',
      totalSupply: 10n ** 27n,
      creator: LAUNCHER,
      launcher: LAUNCHER,
      metadataHash: '0x' + 'cd'.repeat(32),
    },
    chainId: CHAIN_ID,
    permitAddress: OLD_PERMIT,
    nowSeconds: NOW,
    sign: () => '0x' + 'ab'.repeat(3309),
    log,
  });
  const other = TEST_ADDRESSES[1];
  const dup = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ creator: other, launcher: other }),
  });
  assert.equal(dup.status, 422);
  assert.deepEqual(dup.json.error.reasons, ['duplicate_pending_name_symbol']);
  assert.equal(signed.length, 0);
  // Pass 52: cross-namespace reservation is permanent, holder
  // included. The production reader never reports old-stack
  // consumption, so expiry+grace freeing the pair let a token
  // launched on the old stack after rotation be re-issued on
  // the new one. The pair is burned; rotation guidance is to
  // pick a new name/symbol (runbook).
  const own = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(own.status, 422);
  assert.deepEqual(own.json.error.reasons, ['duplicate_pending_name_symbol']);
  // Long past expiry + grace, consumed set empty (the production
  // shape): still reserved.
  consumed.add(consumedKey(CHAIN_ID, OLD_PERMIT, LAUNCHER, '1'));
  now = NOW + 30 * 24 * 60 * 60;
  const third = TEST_ADDRESSES[2];
  const stillDup = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ creator: third, launcher: third, ownershipDeadline: now + 600 }),
  });
  assert.equal(stillDup.status, 422);
  assert.deepEqual(stillDup.json.error.reasons, ['duplicate_pending_name_symbol']);
});

test('pass 51: screening.extraLaunched blocks previous-stack pairs, bad shapes refuse startup', async () => {
  const extraLaunched = [{ name: 'Quantum Cat', symbol: 'QCAT' }];
  const { api, signed } = makeApi({ screening: { extraLaunched } });
  // Mutating the caller's array after startup must not un-reserve.
  extraLaunched.length = 0;
  const dup = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(dup.status, 422);
  assert.deepEqual(dup.json.error.reasons, ['duplicate_name_symbol']);
  assert.equal(signed.length, 0);
  // Same name, different symbol is a different pair.
  const ok = await api.handle({
    method: 'POST', path: '/permits', body: goodBody({ symbol: 'QCAT2' }),
  });
  assert.equal(ok.status, 201);
  // Typo'd key and malformed entries fail closed at startup.
  assert.throws(
    () => makeApi({ screening: { extraLaunchedd: [{ name: 'A', symbol: 'B' }] } }),
    /unknown screening option/,
  );
  for (const bad of [
    'Quantum Cat',
    [{ name: 'Quantum Cat' }],
    [{ name: 'Quantum Cat', symbol: 'QCAT', token: PERMIT }],
    [{ name: 42, symbol: 'QCAT' }],
    [{ name: '!!!', symbol: 'QCAT' }],
    [{ name: 'x'.repeat(257), symbol: 'QCAT' }],
    [null],
  ]) {
    assert.throws(
      () => makeApi({ screening: { extraLaunched: bad } }),
      /extraLaunched/,
      JSON.stringify(bad),
    );
  }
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
    entriesForLauncher: (launcher) =>
      entries.filter((e) => e.launcher === launcher.toLowerCase()),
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

test('pass 29: unknown options / screening typos fail at startup', () => {
  const base = {
    chainId: CHAIN_ID, permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309), log: new IssuanceLog(),
  };
  // A typo'd option used to be dropped by destructuring, silently
  // running on the default policy/screen.
  assert.throws(() => createPermitApi({ ...base, polciy: {} }), /unknown createPermitApi option/);
  assert.throws(
    () => createPermitApi({ ...base, screening: { extraReservedd: ['binance'] } }),
    /unknown screening option/);
  // Skeleton-empty extras passed startup, then every POST failed
  // screening as invalid_screening_options.
  assert.throws(
    () => createPermitApi({ ...base, screening: { extraReserved: ['!!!'] } }),
    /non-empty skeleton/);
  assert.throws(
    () => createPermitApi({ ...base, screening: { extraBrands: [''] } }),
    /non-empty skeleton/);
  createPermitApi({ ...base, screening: { extraReserved: ['acme'] } });
  // Pass 53: extras count/length caps (per-POST containment scan
  // inside the serialized queue).
  assert.throws(
    () => createPermitApi({
      ...base,
      screening: { extraBrands: Array.from({ length: 4097 }, (_, i) => `brand${i}`) },
    }),
    /at most 4096/);
  assert.throws(
    () => createPermitApi({ ...base, screening: { extraReserved: ['x'.repeat(513)] } }),
    /at most 4096/);
});

test('pass 29: sparse launched index is 503 on POST and GET /tokens', async () => {
  const entry = {
    name: 'Quantum Cat', symbol: 'QCAT', token: '0x' + '33'.repeat(20),
    creator: LAUNCHER, launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1', blockNumber: '12345', transactionHash: '0x' + 'ef'.repeat(32),
  };
  // .every skips holes: the holed index used to pass POST
  // validation (then 422 inside screening) and GET /tokens served
  // the hole as a null entry with status 200.
  const sparse = [entry, , entry];
  const { api } = makeApi({ getLaunched: () => sparse });
  const post = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(post.status, 503);
  assert.equal(post.json.error.code, 'upstream_unavailable');
  const get = await api.handle({ method: 'GET', path: '/tokens' });
  assert.equal(get.status, 503);
  // Oversized names are refused by length, not spread first.
  const { api: bigApi } = makeApi({
    getLaunched: () => [{ ...entry, name: 'a'.repeat(100_000) }],
  });
  assert.equal((await bigApi.handle({ method: 'GET', path: '/tokens' })).status, 503);
});

test('pass 29: consumed validation memoizes keys, frozen set verdict cached', async () => {
  const consumed = new Set([consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 7)]);
  const { api } = makeApi({ getConsumed: () => consumed });
  const post = (n) => api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({
      name: 'Cat ' + n, symbol: 'C' + n,
      creator: TEST_ADDRESSES[n],
      launcher: TEST_ADDRESSES[n],
    }),
  });
  assert.equal((await post(1)).status, 201);
  // A newly appearing malformed key still fails closed (the memo
  // only ever approves strings that already validated).
  consumed.add('garbage');
  assert.equal((await post(2)).status, 503);
  consumed.delete('garbage');
  assert.equal((await post(3)).status, 201);
  // Same-size in-place swap on a mutable set is revalidated.
  consumed.delete(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 7));
  consumed.add('also-garbage');
  assert.equal((await post(4)).status, 503);

  // Frozen provider output: the whole-set verdict is cached by
  // identity, so the set is not even iterated on later POSTs.
  let iterations = 0;
  class CountingSet extends Set {
    [Symbol.iterator]() {
      iterations++;
      return super[Symbol.iterator]();
    }
  }
  const frozen = Object.freeze(
    new CountingSet([consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 9)]));
  const { api: frozenApi } = makeApi({ getConsumed: () => frozen });
  const frozenPost = (n) => frozenApi.handle({
    method: 'POST', path: '/permits',
    body: goodBody({
      name: 'Dog ' + n, symbol: 'D' + n,
      creator: TEST_ADDRESSES[n + 5],
      launcher: TEST_ADDRESSES[n + 5],
    }),
  });
  assert.equal((await frozenPost(1)).status, 201);
  const afterFirst = iterations;
  assert.ok(afterFirst > 0);
  assert.equal((await frozenPost(2)).status, 201);
  assert.equal(iterations, afterFirst);
});

test('pass 33: oversized supply digits and name refused before conversion/screening', async () => {
  const { api, log, signed } = makeApi();
  // Megabyte digit string: length-capped before BigInt(), refused
  // as invalid_params, nothing signed or logged.
  let res = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ totalSupply: '9'.repeat(100000) }),
  });
  assert.equal(res.status, 400);
  assert.equal(res.json.error.code, 'invalid_params');
  // Oversized name/symbol refused before screening skeletoning.
  res = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ name: 'x'.repeat(100000) }),
  });
  assert.equal(res.status, 400);
  res = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ symbol: 'x'.repeat(100000) }),
  });
  assert.equal(res.status, 400);
  assert.equal(signed.length, 0);
  assert.equal(log.entries.length, 0);
});

test('pass 34: GET /tokens mirrors frontend decoder; shapes fail closed', async () => {
  const good = {
    name: 'Cat', symbol: 'CAT',
    token: '0x3333333333333333333333333333333333333333',
    creator: LAUNCHER,
    launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1', blockNumber: '100',
    transactionHash: '0x' + 'ef'.repeat(32),
  };
  const zeroAddr = '0x' + '00'.repeat(20);
  const zeroHash = '0x' + '00'.repeat(32);
  for (const tok of [
    { ...good, token: zeroAddr },
    { ...good, creator: zeroAddr },
    { ...good, launchParamsHash: zeroHash },
    { ...good, transactionHash: zeroHash },
    { ...good, name: ' Cat ' },
    { ...good, symbol: ' CAT' },
    { ...good, name: 'Cat\ud800' },
  ]) {
    const { api } = makeApi({ getLaunched: () => [tok] });
    const res = await api.handle({ method: 'GET', path: '/tokens' });
    assert.equal(res.status, 503, JSON.stringify(tok));
  }
  // Duplicate token within the served page.
  const { api: dupApi } = makeApi({
    getLaunched: () => [good, { ...good, name: 'Dog', symbol: 'DOG',
      launchParamsHash: '0x' + 'ab'.repeat(32) }],
  });
  assert.equal(
    (await dupApi.handle({ method: 'GET', path: '/tokens' })).status, 503);
  const { api: okApi } = makeApi({ getLaunched: () => [good] });
  assert.equal(
    (await okApi.handle({ method: 'GET', path: '/tokens' })).status, 200);

  // Null request is a coded 404, not a raw TypeError.
  assert.equal((await okApi.handle(null)).status, 404);
  // Non-string name/symbol is a malformed request (400), not a
  // screening verdict, and signs nothing.
  const { api, signed } = makeApi();
  for (const body of [{}, goodBody({ name: 42 }), goodBody({ symbol: null })]) {
    const res = await api.handle({ method: 'POST', path: '/permits', body });
    assert.equal(res.status, 400);
    assert.equal(res.json.error.code, 'invalid_params');
  }
  assert.equal(signed.length, 0);
  // Unknown-field echo neutralizes bidi/control characters.
  const echo = await api.handle({
    method: 'POST', path: '/permits', body: { ['x\u202ey\u0007z']: 1 },
  });
  assert.equal(echo.json.error.message, 'unknown field: x?y?z');
  // Non-string query is refused, not coerced to a default page.
  for (const query of [{}, 5]) {
    const res = await api.handle({ method: 'GET', path: '/permits/log', query });
    assert.equal(res.status, 400);
  }
  // Throwing persistedLogSeq: health stays liveness, log 503s.
  const { api: broken } = makeApi({
    persistLogEntry: () => {},
    persistedLogSeq: () => { throw new Error('disk gone'); },
  });
  const health = await broken.handle({ method: 'GET', path: '/health' });
  assert.equal(health.status, 200);
  assert.equal(health.json.logEntries, 0);
  assert.equal(
    (await broken.handle({ method: 'GET', path: '/permits/log' })).status, 503);
});

test('pass 40: POST query refused, unknown page params refused, provider throws coded', async () => {
  // A query on issuance was silently ignored: ?dryRun=1 issued a
  // real permit. Embedded-in-path and separate forms both refuse,
  // and nothing is signed.
  const { api, signed } = makeApi();
  for (const req of [
    { method: 'POST', path: '/permits', query: 'dryRun=1', body: goodBody() },
    { method: 'POST', path: '/permits?dryRun=1', body: goodBody() },
    { method: 'POST', path: '/permits', query: new URLSearchParams('x=1'), body: goodBody() },
  ]) {
    const res = await api.handle(req);
    assert.equal(res.status, 400);
    assert.equal(res.json.error.code, 'invalid_params');
  }
  assert.equal(signed.length, 0);
  // Empty query still issues; embedded query on a paged GET is
  // honored once, supplying it twice is refused.
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', query: '', body: goodBody() })).status,
    201,
  );
  assert.equal((await api.handle({ method: 'GET', path: '/tokens?after=0&limit=1' })).status, 200);
  assert.equal(
    (await api.handle({ method: 'GET', path: '/tokens?after=0', query: 'limit=1' })).status,
    400,
  );
  // Unknown page parameters: a typo'd AFTER= silently served page 1.
  for (const [path, query] of [
    ['/tokens', 'AFTER=500'],
    ['/tokens', 'after=0&foo=bar'],
    ['/permits/log', 'cursor=2'],
  ]) {
    const res = await api.handle({ method: 'GET', path, query });
    assert.equal(res.status, 400, `${path}?${query}`);
    assert.equal(res.json.error.code, 'invalid_params');
  }
  // Malformed provider output that throws on access (getter /
  // iterator) is the coded 503, not an exception out of handle().
  const evilEntry = { symbol: 'X' };
  Object.defineProperty(evilEntry, 'name', {
    get() { throw new Error('boom-getter'); },
  });
  class EvilSet extends Set {
    [Symbol.iterator]() { throw new Error('boom-iter'); }
  }
  for (const overrides of [
    { getLaunched: () => [evilEntry] },
    { getConsumed: () => new EvilSet() },
  ]) {
    const { api: broken, signed: brokenSigned } = makeApi(overrides);
    const res = await broken.handle({ method: 'POST', path: '/permits', body: goodBody() });
    assert.equal(res.status, 503);
    assert.equal(res.json.error.code, 'upstream_unavailable');
    assert.equal(brokenSigned.length, 0);
  }
});

test('ownership proof: slot-burning for another address is refused, slot intact', async () => {
  let providerCalls = 0;
  const { api, log, signed } = makeApi({
    getLaunched: () => { providerCalls++; return []; },
    getConsumed: () => { providerCalls++; return new Set(); },
  });
  const post = (body) => api.handle({ method: 'POST', path: '/permits', body });
  // No proof at all.
  const unsigned = goodBody();
  delete unsigned.ownershipDeadline;
  delete unsigned.ownershipSignature;
  let res = await post(unsigned);
  assert.equal(res.status, 401);
  assert.equal(res.json.error.code, 'ownership_proof_failed');
  // Attacker signs with their own wallet but names the victim as
  // launcher: signature is real, signer is not the launcher.
  const attackerBody = goodBody({
    creator: TEST_ADDRESSES[1],
    launcher: TEST_ADDRESSES[1],
  });
  res = await post({
    ...attackerBody,
    creator: LAUNCHER,
    launcher: LAUNCHER,
  });
  assert.equal(res.status, 401);
  assert.match(res.json.error.message, /not signed by the launcher/);
  // Tampering with a signed param invalidates the proof.
  res = await post({ ...goodBody(), name: 'Quantum Dog', symbol: 'QDOG' });
  assert.equal(res.status, 401);
  // Expired and too-far deadlines, both validly signed.
  res = await post(goodBody({ ownershipDeadline: NOW - 1 }));
  assert.equal(res.status, 401);
  assert.match(res.json.error.message, /expired/);
  res = await post(goodBody({ ownershipDeadline: NOW + 901 }));
  assert.equal(res.status, 401);
  assert.match(res.json.error.message, /too far ahead/);
  // None of the failures reached providers, screening, signing,
  // or the log — and the victim's slot is untouched.
  assert.equal(providerCalls, 0);
  assert.equal(signed.length, 0);
  assert.equal(log.entries.length, 0);
  res = await post(goodBody());
  assert.equal(res.status, 201);
  // Replaying the exact signed body cannot mint a second permit
  // while the first is live.
  res = await post(goodBody());
  assert.equal(res.status, 409);
  assert.equal(signed.length, 1);
  assert.equal(log.entries.length, 1);
  const health = await api.handle({ method: 'GET', path: '/health' });
  assert.equal(health.json.ownershipProofRequired, true);
});

test('pass 54: persist-outage circuit breaker refuses before signing new entries', async () => {
  let persistDown = true;
  let persisted = 0;
  const persistCalls = [];
  const { api, log, signed } = makeApi({
    persistLogEntry: (entry) => {
      persistCalls.push(entry.seq);
      if (persistDown) throw new Error('disk full');
      persisted = Math.max(persisted, entry.seq);
    },
    persistedLogSeq: () => persisted,
  });
  // First POST signs + appends, persist fails: 503, one entry.
  const first = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(first.status, 503);
  assert.equal(log.length, 1);
  assert.equal(signed.length, 1);

  // Second POST (distinct launcher): the backlog flush fails, so
  // it refuses before proof/screening/signing — no new entry,
  // no new signature, no burned slot.
  const other = TEST_ADDRESSES[1];
  const secondBody = goodBody({
    name: 'Quantum Dog', symbol: 'QDOG', creator: other, launcher: other,
  });
  const second = await api.handle({ method: 'POST', path: '/permits', body: secondBody });
  assert.equal(second.status, 503);
  assert.equal(log.length, 1, 'outage must not grow the undurable backlog');
  assert.equal(signed.length, 1, 'outage must not sign new permits');

  // Persist recovers: the backlog flushes first, then issuance
  // proceeds normally.
  persistDown = false;
  const third = await api.handle({ method: 'POST', path: '/permits', body: secondBody });
  assert.equal(third.status, 201);
  assert.equal(log.length, 2);
  assert.equal(persisted, 2);
  assert.deepEqual(persistCalls, [1, 1, 1, 2]);
});

test('pass 54: screening.extraLaunched count is capped at startup', () => {
  const pair = { name: 'Quantum Cat', symbol: 'QCAT' };
  assert.throws(
    () => makeApi({ screening: { extraLaunched: Array(100_001).fill(pair) } }),
    /extraLaunched.*100000/,
  );
  // At the cap it still starts.
  const { api } = makeApi({ screening: { extraLaunched: Array(100_000).fill(pair) } });
  assert.equal(typeof api.handle, 'function');
});

test('pass 54: widened forbidden-char set applies to /tokens and field echo', async () => {
  const entry = {
    name: 'Quantum Cat',
    symbol: 'QCAT',
    token: '0x' + '44'.repeat(20),
    creator: LAUNCHER,
    launchParamsHash: '0x' + 'cd'.repeat(32),
    nonce: '1',
    blockNumber: '12345',
    transactionHash: '0x' + 'ef'.repeat(32),
  };
  // Tag character, variation selector, annotation anchor: each
  // makes a served name look identical to a clean one.
  for (const bad of ['\u{E0041}', '\uFE0F', '\uFFF9']) {
    const { api } = makeApi({
      getLaunched: () => [{ ...entry, name: `Quantum Cat${bad}` }],
    });
    const res = await api.handle({ method: 'GET', path: '/tokens' });
    assert.equal(res.status, 503, `U+${bad.codePointAt(0).toString(16)} must refuse`);
  }
  const clean = makeApi({ getLaunched: () => [entry] }).api;
  assert.equal((await clean.handle({ method: 'GET', path: '/tokens' })).status, 200);

  // The unknown-field echo neutralizes the same set.
  const { api } = makeApi();
  const res = await api.handle({
    method: 'POST',
    path: '/permits',
    body: { ...goodBody(), ['bad\u{E0041}field']: 1 },
  });
  assert.equal(res.status, 400);
  assert.ok(res.json.error.message.includes('bad?field'), res.json.error.message);
  assert.ok(!res.json.error.message.includes('\u{E0041}'));
});

// --- Lost-201 recovery (POST /permits/recover) ---

function recoverBody(overrides = {}, { now = NOW, chainId = CHAIN_ID, permitAddress = PERMIT } = {}) {
  return withOwnershipProof({
    name: 'Quantum Cat',
    symbol: 'QCAT',
    totalSupply: '1000000000000000000000000000',
    creator: LAUNCHER,
    launcher: LAUNCHER,
    metadataHash: '0x' + 'cd'.repeat(32),
    ...overrides,
  }, { chainId, permitAddress, now, purpose: 'recover' });
}

const recover = (api, body, extra = {}) =>
  api.handle({ method: 'POST', path: '/permits/recover', body, ...extra });

test('recovery re-delivers the lost 201: same permit, no log append, no quota', async () => {
  const consumed = new Set();
  const { api, log, signed } = makeApi({ getConsumed: () => consumed });
  const issued = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(issued.status, 201);
  const entriesBefore = log.entries;

  const res = await recover(api, recoverBody());
  assert.equal(res.status, 200);
  assert.equal(res.json.recovered, true);
  // Identical permit identity to the lost 201.
  assert.deepEqual(res.json.permit, issued.json.permit);
  assert.deepEqual(res.json.params, issued.json.params);
  assert.equal(res.json.digest, issued.json.digest);
  assert.equal(res.json.signature, issued.json.signature);
  assert.equal(res.json.logSeq, issued.json.logSeq);
  assert.equal(res.json.logEntryHash, issued.json.logEntryHash);
  // The signer re-signed the stored digest, nothing else.
  assert.equal(signed.length, 2);
  assert.equal('0x' + signed[1], issued.json.digest);
  // No append: history is byte-identical.
  assert.deepEqual(log.entries, entriesBefore);

  // Quota unmoved: exactly the 3/day budget remains — recovery
  // did not consume a fourth slot, nor refund the first.
  consumed.add(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 1n));
  for (const [name, symbol, nonce] of [
    ['Quantum Dog', 'QDOG', 2n],
    ['Quantum Fox', 'QFOX', 3n],
  ]) {
    const next = await api.handle({
      method: 'POST', path: '/permits', body: goodBody({ name, symbol }),
    });
    assert.equal(next.status, 201, name);
    assert.equal(next.json.permit.nonce, String(nonce));
    consumed.add(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, nonce));
  }
  const fourth = await api.handle({
    method: 'POST',
    path: '/permits',
    body: goodBody({ name: 'Quantum Owl', symbol: 'QOWL' }),
  });
  assert.equal(fourth.status, 429);
  assert.equal(fourth.json.error.code, 'rate_limited');
  assert.equal(log.entries.length, 3);
});

test('recovery refuses wrong params, unknown fields, query, cross-purpose proofs', async () => {
  const { api, log, signed } = makeApi();
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  // Wrong params (valid recovery proof for THOSE params): the
  // generic 404, and nothing is signed.
  const wrong = await recover(api, recoverBody({ name: 'Quantum Dog', symbol: 'QDOG' }));
  assert.equal(wrong.status, 404);
  assert.equal(wrong.json.error.code, 'permit_not_recoverable');
  // Unknown field and query parameters: same refusal as issuance.
  assert.equal((await recover(api, { ...recoverBody(), nonce: 1 })).status, 400);
  assert.equal((await recover(api, recoverBody(), { query: 'x=1' })).status, 400);
  assert.equal(
    (await api.handle({
      method: 'POST', path: '/permits/recover?x=1', body: recoverBody(),
    })).status,
    400,
  );
  // An issuance-purpose proof cannot extract a signature.
  const cross = await recover(api, goodBody());
  assert.equal(cross.status, 401);
  assert.equal(cross.json.error.code, 'ownership_proof_failed');
  assert.equal((await api.handle({ method: 'GET', path: '/permits/recover' })).status, 405);
  assert.equal(signed.length, 1);
  assert.equal(log.entries.length, 1);

  // And a recovery-purpose proof cannot mint a permit.
  const fresh = makeApi();
  const mint = await fresh.api.handle({
    method: 'POST', path: '/permits', body: recoverBody(),
  });
  assert.equal(mint.status, 401);
  assert.equal(fresh.signed.length, 0);
  assert.equal(fresh.log.entries.length, 0);
});

test('recovery is expiry-inclusive; expired and consumed permits are 404', async () => {
  let now = NOW;
  const { api, signed } = makeApi({ nowSeconds: () => now });
  const issued = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(issued.status, 201);
  // At now == expiry the permit is still live on chain.
  now = issued.json.permit.expiry;
  const atExpiry = await recover(
    api,
    recoverBody({ ownershipDeadline: now + 600 }, { now }),
  );
  assert.equal(atExpiry.status, 200);
  // One second later it is gone — same generic 404.
  now += 1;
  const expired = await recover(
    api,
    recoverBody({ ownershipDeadline: now + 600 }, { now }),
  );
  assert.equal(expired.status, 404);
  assert.equal(expired.json.error.code, 'permit_not_recoverable');
  assert.equal(signed.length, 2);

  const consumed = new Set();
  const second = makeApi({ getConsumed: () => consumed });
  assert.equal(
    (await second.api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  consumed.add(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 1n));
  const gone = await recover(second.api, recoverBody());
  assert.equal(gone.status, 404);
  assert.equal(gone.json.error.code, 'permit_not_recoverable');
  assert.equal(second.signed.length, 1);
});

test('recovery reads only the consumed set, fail-closed', async () => {
  let consumedDown = false;
  let launchedDown = false;
  let launchedCalls = 0;
  const { api, signed } = makeApi({
    getConsumed: () => {
      if (consumedDown) throw new Error('rpc down');
      return new Set();
    },
    getLaunched: () => {
      launchedCalls += 1;
      if (launchedDown) throw new Error('index down');
      return [];
    },
  });
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  const callsAfterIssue = launchedCalls;
  // Consumed provider down: 503, nothing signed, proof unburned.
  consumedDown = true;
  const body = recoverBody();
  const refused = await recover(api, body);
  assert.equal(refused.status, 503);
  assert.equal(refused.json.error.code, 'upstream_unavailable');
  assert.equal(signed.length, 1);
  // Index/screening down does not strand the live permit, and
  // the same proof still works (it never released a signature).
  consumedDown = false;
  launchedDown = true;
  const res = await recover(api, body);
  assert.equal(res.status, 200);
  assert.equal(launchedCalls, callsAfterIssue, 'recovery must not read the launched index');
});

test('recovery does not cross namespaces', async () => {
  const { api, log } = makeApi();
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  // Same shared log, rotated deployment / other chain: the old
  // permit is dead by contract binding and must not re-sign.
  for (const ns of [
    { chainId: CHAIN_ID, permitAddress: '0x' + '22'.repeat(20) },
    { chainId: 56, permitAddress: PERMIT },
  ]) {
    let signed = 0;
    const rotated = createPermitApi({
      chainId: ns.chainId,
      permitAddress: ns.permitAddress,
      sign: () => {
        signed += 1;
        return '0x' + 'ab'.repeat(3309);
      },
      log,
      nowSeconds: () => NOW,
    });
    const res = await recover(rotated, recoverBody({}, ns));
    assert.equal(res.status, 404, JSON.stringify(ns));
    assert.equal(res.json.error.code, 'permit_not_recoverable');
    assert.equal(signed, 0);
  }
  assert.equal(log.entries.length, 1);
});

test('recovery persist failure withholds the signature; proof survives', async () => {
  let persistDown = false;
  let persisted = 0;
  const { api, log, signed } = makeApi({
    persistLogEntry: (entry) => {
      if (persistDown) throw new Error('disk full');
      persisted = Math.max(persisted, entry.seq);
    },
    persistedLogSeq: () => persisted,
  });
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  assert.equal(persisted, 1);
  persistDown = true;
  const body = recoverBody();
  const refused = await recover(api, body);
  assert.equal(refused.status, 503);
  assert.equal(signed.length, 1, 'signer must not be called when persist fails');
  persistDown = false;
  const res = await recover(api, body);
  assert.equal(res.status, 200);
  assert.equal(signed.length, 2);
  assert.equal(log.entries.length, 1);
});

test('recovery of a backlog entry persists it before releasing; proof survives outage', async () => {
  let persistDown = true;
  let persisted = 0;
  const { api, log, signed } = makeApi({
    persistLogEntry: (entry) => {
      if (persistDown) throw new Error('disk full');
      persisted = Math.max(persisted, entry.seq);
    },
    persistedLogSeq: () => persisted,
  });
  // Issuance persist fails: 503, entry in memory, signature withheld.
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    503,
  );
  assert.equal(log.entries.length, 1);
  assert.equal(signed.length, 1);
  // Recovery while the disk is still down: the matched entry
  // itself is not durable, so no proof is burned and nothing
  // is signed.
  const body = recoverBody();
  assert.equal((await recover(api, body)).status, 503);
  assert.equal(signed.length, 1);
  // Disk back: the backlog flushes, then the same proof recovers.
  persistDown = false;
  const res = await recover(api, body);
  assert.equal(res.status, 200);
  assert.equal(persisted, 1);
  assert.equal(log.entries.length, 1);
});

test('recovery proofs are single-use, representation twins included', async () => {
  const { api, signed } = makeApi();
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  const body = recoverBody();
  assert.equal((await recover(api, body)).status, 200);
  assert.equal(signed.length, 2);
  // Exact replay: 401, signer untouched.
  const replay = await recover(api, body);
  assert.equal(replay.status, 401);
  assert.equal(replay.json.error.code, 'ownership_proof_failed');
  // The v 27/28 <-> 0/1 twin is the same proof, not a new one.
  const sig = body.ownershipSignature;
  const twin = sig.slice(0, -2) + (sig.endsWith('1b') ? '00' : '01');
  assert.equal(
    (await recover(api, { ...body, ownershipSignature: twin })).status,
    401,
  );
  assert.equal(signed.length, 2);
  // A fresh proof (new deadline) recovers again.
  const fresh = await recover(api, recoverBody({ ownershipDeadline: NOW + 601 }));
  assert.equal(fresh.status, 200);
  assert.equal(signed.length, 3);
});

test('recovery deadline is re-checked after the provider read', async () => {
  let now = NOW;
  let slowReader = false;
  const { api, signed } = makeApi({
    nowSeconds: () => now,
    getConsumed: () => {
      if (slowReader) now = NOW + 601; // proof deadline was NOW + 600
      return new Set();
    },
  });
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  slowReader = true;
  const res = await recover(api, recoverBody());
  assert.equal(res.status, 401);
  assert.equal(signed.length, 1);
});

test('recovery refuses ambiguous or tampered log state with 503, signing nothing', async () => {
  const params = {
    name: 'Quantum Cat',
    symbol: 'QCAT',
    totalSupply: 10n ** 27n,
    creator: LAUNCHER,
    launcher: LAUNCHER,
    metadataHash: '0x' + 'cd'.repeat(32),
  };
  const paramsHash = launchParamsHash(params);
  const expiry = NOW + 24 * 60 * 60;
  const craft = (log, nonce, digest) => log.append({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    issuedAt: NOW,
    launcher: LAUNCHER,
    nonce,
    expiry,
    launchParamsHash: paramsHash,
    namePairHash: namePairHash(params.name, params.symbol),
    digest,
  });
  const digestFor = (nonce) => permitDigest({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    launcher: LAUNCHER,
    paramsHash,
    nonce: BigInt(nonce),
    expiry,
  });

  // Two live entries for one params hash: issuance cannot
  // produce this; recovery must not guess which to release.
  const ambiguousLog = new IssuanceLog();
  craft(ambiguousLog, 1, digestFor(1));
  craft(ambiguousLog, 2, digestFor(2));
  const ambiguous = makeApi({ log: ambiguousLog });
  assert.equal((await recover(ambiguous.api, recoverBody())).status, 503);
  assert.equal(ambiguous.signed.length, 0);

  // Stored digest does not recompute from the entry fields:
  // recovery is not a sign-this-digest oracle.
  const tamperedLog = new IssuanceLog();
  craft(tamperedLog, 1, '0x' + '00'.repeat(32));
  const tampered = makeApi({ log: tamperedLog });
  assert.equal((await recover(tampered.api, recoverBody())).status, 503);
  assert.equal(tampered.signed.length, 0);

  // Malformed signer output is a generic 503, like issuance.
  const goodLog = new IssuanceLog();
  craft(goodLog, 1, digestFor(1));
  const badSigner = makeApi({ log: goodLog, sign: () => '0x1234' });
  assert.equal((await recover(badSigner.api, recoverBody())).status, 503);
});

test('recovery is rate-limited per launcher: burst 5, refill 5/hour, proof unburned', async () => {
  let now = NOW;
  const { api, signed } = makeApi({ nowSeconds: () => now });
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  // Attempts that sign nothing (404 wrong params) cost no token:
  // the full burst is still available afterwards.
  for (let i = 0; i < 3; i++) {
    const wrong = await recover(
      api,
      recoverBody({ name: 'Quantum Dog', symbol: 'QDOG', ownershipDeadline: NOW + 600 + i }),
    );
    assert.equal(wrong.status, 404);
  }
  // Burst of 5 successful recoveries, each with a fresh proof.
  for (let i = 0; i < 5; i++) {
    const res = await recover(api, recoverBody({ ownershipDeadline: NOW + 610 + i }));
    assert.equal(res.status, 200, `recovery ${i + 1} of burst`);
  }
  assert.equal(signed.length, 6);
  // Sixth: 429 rate_limited, signer untouched. The proof uses
  // the maximum deadline so it is still valid after one token
  // refills (720s), proving the refusal did not burn it.
  const sixth = recoverBody({ ownershipDeadline: NOW + 900 });
  const limited = await recover(api, sixth);
  assert.equal(limited.status, 429);
  assert.equal(limited.json.error.code, 'rate_limited');
  assert.equal(signed.length, 6, 'rate-limited recovery must not sign');

  // Another launcher is unaffected, and issuance is unaffected:
  // it can still issue and recover while the first is limited.
  const other = TEST_ADDRESSES[1];
  const otherParams = {
    name: 'Quantum Dog', symbol: 'QDOG', creator: other, launcher: other,
  };
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody(otherParams) })).status,
    201,
  );
  assert.equal((await recover(api, recoverBody(otherParams))).status, 200);

  // One token refills after 720s (5/hour); the unburned sixth
  // proof now succeeds, and the bucket is empty again after it.
  now = NOW + 721;
  assert.equal((await recover(api, sixth)).status, 200);
  const again = await recover(
    api,
    recoverBody({ ownershipDeadline: now + 600 }, { now }),
  );
  assert.equal(again.status, 429);
  assert.equal(again.json.error.code, 'rate_limited');
});

test('recovery of a durable entry is not stranded by a later backlog entry', async () => {
  let backlogDown = false;
  let persisted = 0;
  const { api, log, signed } = makeApi({
    // Models the real store: re-persisting an already-durable
    // entry is idempotent, appending a new one fails while down.
    persistLogEntry: (entry) => {
      if (backlogDown && entry.seq > persisted) throw new Error('disk full');
      persisted = Math.max(persisted, entry.seq);
    },
    persistedLogSeq: () => persisted,
  });
  // Seq 1 issues and persists.
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  assert.equal(persisted, 1);
  // Seq 2 (another launcher) signs + appends but persist fails:
  // 503, signature withheld, entry stuck in the backlog.
  backlogDown = true;
  const other = TEST_ADDRESSES[1];
  const second = await api.handle({
    method: 'POST',
    path: '/permits',
    body: goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: other, launcher: other }),
  });
  assert.equal(second.status, 503);
  assert.equal(log.length, 2);
  assert.equal(persisted, 1);
  // Recovering the already-durable seq 1 succeeds even though
  // seq 2 still cannot persist (best-effort flush only).
  const res = await recover(api, recoverBody());
  assert.equal(res.status, 200);
  assert.equal(res.json.logSeq, 1);
  assert.equal(persisted, 1, 'backlog entry remains undurable');
  // Issuance keeps the hard circuit breaker: a third launcher
  // is refused before signing while the backlog is stuck.
  const third = TEST_ADDRESSES[2];
  const signedBefore = signed.length;
  const refused = await api.handle({
    method: 'POST',
    path: '/permits',
    body: goodBody({ name: 'Quantum Fox', symbol: 'QFOX', creator: third, launcher: third }),
  });
  assert.equal(refused.status, 503);
  assert.equal(log.length, 2);
  assert.equal(signed.length, signedBefore);
  // Disk back: the backlog flushes and issuance proceeds.
  backlogDown = false;
  const issued = await api.handle({
    method: 'POST',
    path: '/permits',
    body: goodBody({ name: 'Quantum Fox', symbol: 'QFOX', creator: third, launcher: third }),
  });
  assert.equal(issued.status, 201);
  assert.equal(persisted, 3);
});

test('pass 59: recovery re-reads consumed after the persist await; flip during persist refuses', async () => {
  const consumed = new Set();
  let persisted = 0;
  let flipDuringPersist = false;
  let readerDownAfterPersist = false;
  let consumedReads = 0;
  const { api, signed } = makeApi({
    getConsumed: () => {
      consumedReads += 1;
      if (readerDownAfterPersist === true) throw new Error('rpc down');
      return consumed;
    },
    persistLogEntry: (entry) => {
      persisted = Math.max(persisted, entry.seq);
      // The launch lands (and reaches the reader) while recovery
      // is confirming durability: the selection snapshot said
      // live, the post-persist re-read must say consumed.
      if (flipDuringPersist) {
        consumed.add(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, 1n));
      }
      if (readerDownAfterPersist === 'arm') readerDownAfterPersist = true;
    },
    persistedLogSeq: () => persisted,
  });
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  assert.equal(persisted, 1);

  flipDuringPersist = true;
  const body = recoverBody();
  const readsBefore = consumedReads;
  const refused = await recover(api, body);
  assert.equal(refused.status, 404);
  assert.equal(refused.json.error.code, 'permit_not_recoverable');
  assert.equal(signed.length, 1, 'consumed during persist must not re-deliver');
  assert.ok(consumedReads > readsBefore + 1, 'consumed set re-read after persist');

  // The proof was not burned by the refusal: once the flip is
  // undone (test-only), the same proof recovers.
  flipDuringPersist = false;
  consumed.clear();
  const res = await recover(api, body);
  assert.equal(res.status, 200);
  assert.equal(signed.length, 2);

  // A consumed re-read that fails after persist is the same
  // fail-closed 503, proof unburned.
  const secondBody = recoverBody({ ownershipDeadline: NOW + 601 });
  readerDownAfterPersist = 'arm';
  const down = await recover(api, secondBody);
  assert.equal(down.status, 503);
  assert.equal(down.json.error.code, 'upstream_unavailable');
  assert.equal(signed.length, 2);
  readerDownAfterPersist = false;
  assert.equal((await recover(api, secondBody)).status, 200);
  assert.equal(signed.length, 3);
});
