// Tests for the permit HTTP adapter + service wiring. Fake signer
// only; no keys. Real node:http server on an ephemeral loopback port.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  createPermitHttpServer, createPermitService, hasDuplicateTopLevelKeys,
  hasDuplicateObjectKeys,
} from './permit_http_server.mjs';
import { createPermitApi } from './permit_api.mjs';
import { IssuanceLog, verifyIssuanceLog } from './permit_signer.mjs';
import { verifyPublicSnapshot } from './issuance_log_store.mjs';
import { TEST_ADDRESSES, withOwnershipProof } from './permit_proof_test_helper.mjs';

const CHAIN_ID = 97;
const PERMIT = '0x1111111111111111111111111111111111111111';
const LAUNCHER = TEST_ADDRESSES[0].toLowerCase();
const LAUNCHER2 = TEST_ADDRESSES[1];
const NOW = 1_800_000_000;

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

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${server.address().port}`;
}

async function close(server) {
  server.closeAllConnections?.();
  await new Promise((resolve) => server.close(resolve));
}

function postJson(base, body, headers = {}) {
  return fetch(`${base}/permits`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

test('service wiring: issue over HTTP is durable before the 201, log + health served', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-permit-http-'));
  const logPath = join(dir, 'issuance.jsonl');
  const { server, store } = createPermitService({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    logPath,
    getConsumed: async () => new Set(),
    getLaunched: async () => [],
    nowSeconds: () => NOW,
  });
  const base = await listen(server);
  try {
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    assert.match(health.headers.get('content-type'), /application\/json/);
    assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
    const healthJson = await health.json();
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.logEntries, 0);

    const res = await postJson(base, goodBody());
    assert.equal(res.status, 201);
    const issued = await res.json();
    assert.equal(issued.permit.nonce, '1');
    assert.equal(issued.logSeq, 1);
    assert.ok(issued.signature);

    // Write-before-release: by the time the 201 arrived, the entry is
    // already the on-disk history, and the snapshot verifies offline.
    const onDisk = readFileSync(logPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(onDisk.length, 1);
    assert.equal(onDisk[0].entryHash, issued.logEntryHash);
    assert.ok(!('signature' in onDisk[0]));
    assert.equal(store.persistedSeq, 1);
    assert.deepEqual(verifyPublicSnapshot(store.publicSnapshot()), { ok: true });

    const logRes = await fetch(`${base}/permits/log`);
    assert.equal(logRes.status, 200);
    const logJson = await logRes.json();
    assert.equal(logJson.entries.length, 1);
    assert.equal(verifyIssuanceLog(logJson.entries).ok, true);
    assert.ok(!JSON.stringify(logJson).includes(issued.signature));
  } finally {
    await close(server);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('service wiring refuses to start without real readers or a log path', () => {
  const base = {
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    logPath: join(tmpdir(), 'pq-permit-never-opened.jsonl'),
    getConsumed: async () => new Set(),
    getLaunched: async () => [],
  };
  assert.throws(() => createPermitService({ ...base, getConsumed: undefined }), /getConsumed/);
  assert.throws(() => createPermitService({ ...base, getLaunched: undefined }), /getLaunched/);
  assert.throws(() => createPermitService({ ...base, logPath: '' }), /logPath/);
  assert.throws(() => createPermitService({ ...base, sign: null }), /sign/);
});

test('adapter rejects malformed, wrong-type, and oversized bodies before the API', async () => {
  const log = new IssuanceLog();
  let signed = 0;
  const api = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => {
      signed += 1;
      return '0x' + 'ab'.repeat(3309);
    },
    log,
    nowSeconds: () => NOW,
  });
  const server = createPermitHttpServer({ api, maxBodyBytes: 1024 });
  const base = await listen(server);
  try {
    const badJson = await postJson(base, '{not json');
    assert.equal(badJson.status, 400);
    assert.equal((await badJson.json()).error.code, 'invalid_json');

    const empty = await postJson(base, '');
    assert.equal(empty.status, 400);
    assert.equal((await empty.json()).error.code, 'invalid_json');

    const wrongType = await fetch(`${base}/permits`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: JSON.stringify(goodBody()),
    });
    assert.equal(wrongType.status, 415);
    assert.equal((await wrongType.json()).error.code, 'unsupported_media_type');

    const oversized = await postJson(base, goodBody({ name: 'x'.repeat(4096) }));
    assert.equal(oversized.status, 413);
    assert.equal((await oversized.json()).error.code, 'body_too_large');

    const wrongMethod = await fetch(`${base}/permits`);
    assert.equal(wrongMethod.status, 405);

    const unknown = await fetch(`${base}/nope`);
    assert.equal(unknown.status, 404);

    // None of the above reached signing or the log.
    assert.equal(signed, 0);
    assert.equal(log.entries.length, 0);

    // A charset parameter on the JSON content type is still JSON.
    const ok = await postJson(base, goodBody(), {
      'content-type': 'application/json; charset=utf-8',
    });
    assert.equal(ok.status, 201);
    assert.equal(signed, 1);
  } finally {
    await close(server);
  }
});

test('concurrent POSTs are serialized: persist order matches log order, one live permit each', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-permit-http-'));
  const logPath = join(dir, 'issuance.jsonl');
  const { server, store } = createPermitService({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    logPath,
    // Slow readers widen the interleaving window the queue must close.
    getConsumed: async () => {
      await new Promise((r) => setTimeout(r, 20));
      return new Set();
    },
    getLaunched: async () => [],
    nowSeconds: () => NOW,
  });
  const base = await listen(server);
  try {
    // Same launcher twice + a second launcher, all at once: exactly
    // one permit for LAUNCHER (the other 409s), one for LAUNCHER2,
    // and the durable log holds seq 1..2 in order.
    const results = await Promise.all([
      postJson(base, goodBody()),
      postJson(base, goodBody({ name: 'Quantum Dog', symbol: 'QDOG' })),
      postJson(
        base,
        goodBody({ name: 'Quantum Fox', symbol: 'QFOX', creator: LAUNCHER2, launcher: LAUNCHER2 }),
      ),
    ]);
    const statuses = results.map((r) => r.status).sort();
    assert.deepEqual(statuses, [201, 201, 409]);
    const bodies = await Promise.all(results.map((r) => r.json()));
    const conflict = bodies.find((b) => b.error);
    assert.equal(conflict.error.code, 'live_permit_exists');
    const seqs = bodies.filter((b) => !b.error).map((b) => b.logSeq).sort();
    assert.deepEqual(seqs, [1, 2]);

    assert.equal(store.persistedSeq, 2);
    const onDisk = readFileSync(logPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.deepEqual(onDisk.map((e) => e.seq), [1, 2]);
    assert.equal(verifyIssuanceLog(onDisk).ok, true);
  } finally {
    await close(server);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('reader failure over HTTP is a generic 503 and signs nothing', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-permit-http-'));
  let signed = 0;
  const { server, store } = createPermitService({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => {
      signed += 1;
      return '0x' + 'ab'.repeat(3309);
    },
    logPath: join(dir, 'issuance.jsonl'),
    getConsumed: async () => {
      throw new Error('rpc exploded at /secret/path');
    },
    getLaunched: async () => [],
    nowSeconds: () => NOW,
  });
  const base = await listen(server);
  try {
    const res = await postJson(base, goodBody());
    assert.equal(res.status, 503);
    const text = await res.text();
    assert.equal(JSON.parse(text).error.code, 'upstream_unavailable');
    assert.ok(!text.includes('rpc exploded'));
    assert.ok(!text.includes('/secret/path'));
    assert.equal(signed, 0);
    assert.equal(store.log.entries.length, 0);
    assert.equal(store.persistedSeq, 0);
  } finally {
    await close(server);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CORS preflight is answered and responses carry allow-origin', async () => {
  const log = new IssuanceLog();
  const api = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log,
    nowSeconds: () => NOW,
  });
  const server = createPermitHttpServer({ api });
  const base = await listen(server);
  try {
    const preflight = await fetch(`${base}/permits`, {
      method: 'OPTIONS',
      headers: {
        origin: 'https://example.invalid',
        'access-control-request-method': 'POST',
        'access-control-request-headers': 'content-type',
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get('access-control-allow-origin'), '*');
    assert.match(preflight.headers.get('access-control-allow-methods'), /POST/);
    assert.match(preflight.headers.get('access-control-allow-headers'), /content-type/);

    const issued = await postJson(base, goodBody());
    assert.equal(issued.status, 201);
    assert.equal(issued.headers.get('access-control-allow-origin'), '*');

    // Query strings reach the API: log pagination over HTTP.
    const page = await fetch(`${base}/permits/log?after=0&limit=1`);
    assert.equal(page.status, 200);
    const pageJson = await page.json();
    assert.equal(pageJson.entries.length, 1);
    assert.equal(pageJson.count, 1);
    assert.equal(pageJson.nextAfter, null);
  } finally {
    await close(server);
  }
});

test('unbounded upload is cut at the drain cap and the server stays up', async () => {
  const log = new IssuanceLog();
  const api = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log,
    nowSeconds: () => NOW,
  });
  const server = createPermitHttpServer({ api, maxBodyBytes: 1024 });
  const base = await listen(server);
  try {
    // ~3 MiB against a 1 KiB cap + 1 MiB drain allowance: the socket
    // is destroyed mid-upload instead of being drained forever.
    await assert.rejects(() => postJson(base, 'x'.repeat(3 * 1024 * 1024)));
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    assert.equal(log.entries.length, 0);
  } finally {
    await close(server);
  }
});

test('invalid UTF-8 and duplicate top-level keys are rejected, nothing issued (pass 13)', async () => {
  const log = new IssuanceLog();
  const api = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log,
    nowSeconds: () => NOW,
  });
  const server = createPermitHttpServer({ api });
  const base = await listen(server);
  try {
    // 0xFF inside the name: previously decoded as U+FFFD and issued
    // (201) for a mangled name the caller never sent.
    const badUtf8 = Buffer.from(
      JSON.stringify(goodBody()).replace('Quantum Cat', 'Cat\xffX'),
      'latin1',
    );
    const r1 = await fetch(`${base}/permits`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: badUtf8,
    });
    assert.equal(r1.status, 400);
    assert.equal((await r1.json()).error.code, 'invalid_json');

    // Duplicate keys: JSON.parse keeps the last; a first-wins reader
    // (proxy/WAF/audit) would see a different request than screened.
    const dup =
      '{"name":"Binance","name":"Quantum Cat","symbol":"QCAT",' +
      '"totalSupply":"1000","creator":"' + LAUNCHER + '","launcher":"' + LAUNCHER +
      '","metadataHash":"0x' + 'cd'.repeat(32) + '"}';
    const r2 = await postJson(base, dup);
    assert.equal(r2.status, 400);
    assert.match((await r2.json()).error.message, /duplicate/);

    // Escaped spelling of the same key still duplicates.
    const dupEscaped = dup.replace('"name":"Binance"', '"na\\u006de":"Binance"');
    const r3 = await postJson(base, dupEscaped);
    assert.equal(r3.status, 400);

    assert.equal(log.entries.length, 0);

    // Scanner robustness: braces/commas/escaped quotes inside string
    // values and a nested object value must not false-positive.
    const tricky = await postJson(base, goodBody({ name: 'Cat, {"x": "y\\"z"}' }));
    assert.equal(tricky.status, 201);
    assert.equal(log.entries.length, 1);
  } finally {
    await close(server);
  }
});

test('pass 18: issuance queue is bounded; a queued disconnect issues nothing', async () => {
  const log = new IssuanceLog();
  let release;
  const gate = new Promise((r) => { release = r; });
  let gated = true;
  const api = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log,
    getConsumed: async () => {
      if (gated) await gate;
      return new Set();
    },
    getLaunched: async () => [],
    nowSeconds: () => NOW,
  });
  const server = createPermitHttpServer({ api, maxQueuedPermits: 2 });
  const base = await listen(server);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    assert.throws(
      () => createPermitHttpServer({ api, maxQueuedPermits: 0 }),
      /maxQueuedPermits/,
    );
    // First POST occupies the queue head (blocked in the reader),
    // second queues behind it, third exceeds the bound -> 429 now,
    // not after the gate opens.
    const first = postJson(base, goodBody());
    await sleep(50);
    const second = postJson(
      base,
      goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: LAUNCHER2, launcher: LAUNCHER2 }),
    );
    await sleep(50);
    const third = await postJson(
      base,
      goodBody({ name: 'Quantum Fox', symbol: 'QFOX', creator: TEST_ADDRESSES[2], launcher: TEST_ADDRESSES[2] }),
    );
    assert.equal(third.status, 429);
    assert.equal((await third.json()).error.code, 'rate_limited');
    gated = false;
    release();
    assert.equal((await first).status, 201);
    assert.equal((await second).status, 201);
    assert.equal(log.entries.length, 2);

  } finally {
    await close(server);
  }

  // Disconnect while queued: the request must not issue (and must
  // not burn the launcher's slot) once it reaches the head.
  const log2 = new IssuanceLog();
  let release3;
  const gate3 = new Promise((r) => { release3 = r; });
  let gated3 = true;
  const api2 = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log: log2,
    getConsumed: async () => {
      if (gated3) await gate3;
      return new Set();
    },
    getLaunched: async () => [],
    nowSeconds: () => NOW,
  });
  const server2 = createPermitHttpServer({ api: api2 });
  const base2 = await listen(server2);
  try {
    const head = postJson(base2, goodBody());
    await sleep(50);
    const controller = new AbortController();
    const queued = fetch(`${base2}/permits`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(
        goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: LAUNCHER2, launcher: LAUNCHER2 }),
      ),
      signal: controller.signal,
    }).catch(() => null);
    await sleep(50); // queued behind the head
    controller.abort();
    await queued;
    await sleep(50); // server observes the disconnect
    gated3 = false;
    release3();
    assert.equal((await head).status, 201);
    await sleep(50);
    assert.equal(log2.entries.length, 1, 'disconnected queued request must not issue');
    // The disconnected launcher's slot was not burned.
    const retry = await postJson(
      base2,
      goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: LAUNCHER2, launcher: LAUNCHER2 }),
    );
    assert.equal(retry.status, 201);
  } finally {
    await close(server2);
  }
});

test('pass 24: maxBodyBytes capped; queue-full refuses before body parse', async () => {
  const log = new IssuanceLog();
  let release;
  const gate = new Promise((r) => { release = r; });
  let gated = true;
  const api = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log,
    getConsumed: async () => {
      if (gated) await gate;
      return new Set();
    },
    getLaunched: async () => [],
    nowSeconds: () => NOW,
  });
  // No upper bound before: a misconfigured cap re-enabled the
  // unbounded body buffering the default exists to prevent.
  assert.throws(
    () => createPermitHttpServer({ api, maxBodyBytes: Number.MAX_SAFE_INTEGER }),
    /maxBodyBytes/,
  );
  assert.throws(
    () => createPermitHttpServer({ api, maxBodyBytes: 1024 * 1024 + 1 }),
    /maxBodyBytes/,
  );
  createPermitHttpServer({ api, maxBodyBytes: 1024 * 1024 }).close();

  const server = createPermitHttpServer({ api, maxQueuedPermits: 1 });
  const base = await listen(server);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    const first = postJson(base, goodBody());
    await sleep(50); // queue head occupied (blocked in the reader)
    // Queue full: even a malformed body gets 429, proving the bound
    // is checked before the body is read/parsed (was 400 pre-fix).
    const malformed = await postJson(base, '{not json');
    assert.equal(malformed.status, 429);
    assert.equal((await malformed.json()).error.code, 'rate_limited');
    gated = false;
    release();
    assert.equal((await first).status, 201);
    assert.equal(log.entries.length, 1);
    // Queue drained: normal validation resumes.
    const after = await postJson(base, '{not json');
    assert.equal(after.status, 400);
  } finally {
    await close(server);
  }
});

test('pass 26: service wiring rejects explicit null/zero config instead of silent defaults', () => {
  // Log path inside a private temp dir: pass 58 refuses a
  // group/other-writable log parent (tmpdir itself is 1777).
  const dir = mkdtempSync(join(tmpdir(), 'pq-permit-config-'));
  const base = {
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    logPath: join(dir, 'pq-permit-never-opened.jsonl'),
    getConsumed: async () => new Set(),
    getLaunched: async () => [],
  };
  for (const over of [
    { policy: null }, { screening: null }, { nowSeconds: null },
    { authorityPk: null, authorityPkHash: null },
    { nowSeconds: 0 }, { policy: 0 }, { screening: 0 },
  ]) {
    assert.throws(() => createPermitService({ ...base, ...over }), TypeError, JSON.stringify(over));
  }
  rmSync(dir, { recursive: true, force: true });
});

test('pass 29: unknown factory options fail before defaults or log open', () => {
  const { api } = (() => {
    const log = new IssuanceLog();
    return {
      api: createPermitApi({
        chainId: CHAIN_ID, permitAddress: PERMIT,
        sign: () => '0x' + 'ab'.repeat(3309), log,
      }),
    };
  })();
  assert.throws(
    () => createPermitHttpServer({ api, maxQueuedPermit: 1 }),
    /unknown createPermitHttpServer option/);
  const dir = mkdtempSync(join(tmpdir(), 'pq-permit-unknown-'));
  const logPath = join(dir, 'log.jsonl');
  try {
    assert.throws(
      () => createPermitService({
        chainId: CHAIN_ID, permitAddress: PERMIT,
        sign: () => '0x' + 'ab'.repeat(3309), logPath,
        getConsumed: async () => new Set(), getLaunched: async () => [],
        polciy: {},
      }),
      /unknown createPermitService option/);
    // The typo must fail before the log file is opened/created.
    assert.throws(() => readFileSync(logPath), /ENOENT/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('pass 34: non-UTF-8 charset refused; duplicate scan skips values', async () => {
  const log = new IssuanceLog();
  const api = createPermitApi({
    chainId: CHAIN_ID, permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309), log, nowSeconds: () => NOW,
  });
  const server = createPermitHttpServer({ api });
  const base = await listen(server);
  try {
    // Declared charset disagrees with the UTF-8 decoder: 415,
    // nothing issued. UTF-8 spellings still work.
    const bad = await postJson(base, goodBody(),
      { 'content-type': 'application/json; charset=utf-16' });
    assert.equal(bad.status, 415);
    assert.equal(log.entries.length, 0);
    const ok = await postJson(base, goodBody(),
      { 'content-type': 'application/json; charset="UTF-8"' });
    assert.equal(ok.status, 201);
  } finally {
    await close(server);
  }
  // Skipped values are scanned, not built: escapes and nested
  // braces inside strings cannot hide or fake a duplicate.
  assert.equal(hasDuplicateTopLevelKeys(
    JSON.stringify({ name: 'a'.repeat(100000), symbol: 'CAT' })), false);
  assert.equal(hasDuplicateTopLevelKeys(
    '{"a":{"b":"}"},"a":1}'), true);
  assert.equal(hasDuplicateTopLevelKeys(
    '{"a":"\\"a\\"","b":[1,{"c":"d"}]}'), false);
  assert.equal(hasDuplicateTopLevelKeys(
    '{"na\\u006de":"x","name":"y"}'), true);
});

test('pass 48: 100-continue only after pre-checks; hung handler socket is cut', async () => {
  let releaseFirst;
  let calls = 0;
  const api = {
    handle: async () => {
      calls += 1;
      if (calls === 1) await new Promise((r) => { releaseFirst = r; });
      return { status: 200, json: { ok: true } };
    },
  };
  const server = createPermitHttpServer({ api, maxQueuedPermits: 1 });
  assert.equal(server.timeout, 60_000, 'socket inactivity bound is set');
  const base = await listen(server);
  const port = server.address().port;
  const raw = (request, waitMs = 600) => new Promise((resolve) => {
    const socket = connect(port, '127.0.0.1', () => socket.write(request));
    let data = '';
    socket.on('data', (chunk) => { data += chunk; });
    socket.on('error', () => {});
    setTimeout(() => { socket.destroy(); resolve(data); }, waitMs);
  });
  try {
    // Wrong content-type + Expect: final 415, no 100 Continue
    // inviting the upload the pre-check exists to refuse.
    const refused = await raw(
      'POST /permits HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\n' +
      'Content-Length: 100000\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n',
    );
    assert.match(refused, /415/);
    assert.ok(!refused.includes('100 Continue'), refused);

    // Fill the single queue slot with a blocked issuance, then a
    // second Expect POST is 429 without a 100 Continue either.
    const first = postJson(base, { any: 'thing' });
    await new Promise((r) => setTimeout(r, 50));
    const queued = await raw(
      'POST /permits HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n' +
      'Content-Length: 2\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n',
    );
    assert.match(queued, /429/);
    assert.ok(!queued.includes('100 Continue'), queued);
    releaseFirst();
    assert.equal((await first).status, 200);

    // A valid Expect POST still gets its 100 Continue, then the
    // body is read and answered.
    const accepted = await new Promise((resolve) => {
      const socket = connect(port, '127.0.0.1', () => {
        socket.write(
          'POST /permits HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n' +
          'Content-Length: 2\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n',
        );
      });
      let data = '';
      socket.on('data', (chunk) => {
        data += chunk;
        if (data.includes('100 Continue') && !socket.wroteBody) {
          socket.wroteBody = true;
          socket.write('{}');
        }
      });
      socket.on('error', () => {});
      socket.on('close', () => resolve(data));
      setTimeout(() => { socket.destroy(); resolve(data); }, 2000);
    });
    assert.match(accepted, /100 Continue/);
    assert.match(accepted, /200 OK/);
  } finally {
    await close(server);
  }

  // Hung handler: with the inactivity bound shortened, the
  // socket is cut instead of pinned forever (requestTimeout
  // alone never fires once the request is received).
  const hung = createPermitHttpServer({ api: { handle: () => new Promise(() => {}) } });
  hung.timeout = 300;
  await listen(hung);
  try {
    const closedAt = await new Promise((resolve) => {
      const started = Date.now();
      const socket = connect(hung.address().port, '127.0.0.1', () => {
        socket.write('GET /tokens HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
      });
      socket.on('error', () => {});
      socket.on('close', () => resolve(Date.now() - started));
      setTimeout(() => { socket.destroy(); resolve(-1); }, 3000);
    });
    assert.ok(closedAt >= 0 && closedAt < 3000, `socket cut, took ${closedAt}ms`);
  } finally {
    await close(hung);
  }
});

test('pass 53: duplicate keys at any depth are detected', () => {
  assert.equal(hasDuplicateObjectKeys(
    '[{"name":"Real","name":"Fake","symbol":"RP"}]'), true);
  assert.equal(hasDuplicateObjectKeys(
    '[{"name":"Real","symbol":"RP"},{"name":"Other","symbol":"OT"}]'), false);
  assert.equal(hasDuplicateObjectKeys(
    '{"a":{"b":1,"b":2}}'), true);
  assert.equal(hasDuplicateObjectKeys(
    '{"na\\u006de":"x","name":"y"}'), true);
  // Braces/quotes inside strings do not fake structure.
  assert.equal(hasDuplicateObjectKeys(
    '[{"name":"}{\\"name\\"","symbol":"RP"}]'), false);
  assert.equal(hasDuplicateObjectKeys('[]'), false);
  assert.equal(hasDuplicateObjectKeys('{"a":[1,2,{"b":null}],"c":true}'), false);
});

// --- Lost-201 recovery over HTTP (POST /permits/recover) ---

function recoverBodyHttp(overrides = {}) {
  return withOwnershipProof({
    name: 'Quantum Cat',
    symbol: 'QCAT',
    totalSupply: '1000000000000000000000000000',
    creator: LAUNCHER,
    launcher: LAUNCHER,
    metadataHash: '0x' + 'cd'.repeat(32),
    ...overrides,
  }, { chainId: CHAIN_ID, permitAddress: PERMIT, now: NOW, purpose: 'recover' });
}

function postJsonTo(base, path, body, headers = {}) {
  return fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

test('recovery over HTTP re-delivers the permit; 415 and 405 apply', async () => {
  const log = new IssuanceLog();
  const api = createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log,
    nowSeconds: () => NOW,
  });
  const server = createPermitHttpServer({ api });
  const base = await listen(server);
  try {
    const issued = await postJson(base, goodBody());
    assert.equal(issued.status, 201);
    const issuedJson = await issued.json();

    const recovered = await postJsonTo(base, '/permits/recover', recoverBodyHttp());
    assert.equal(recovered.status, 200);
    const recoveredJson = await recovered.json();
    assert.equal(recoveredJson.recovered, true);
    assert.deepEqual(recoveredJson.permit, issuedJson.permit);
    assert.equal(recoveredJson.digest, issuedJson.digest);
    assert.equal(recoveredJson.logSeq, issuedJson.logSeq);
    assert.equal(log.entries.length, 1, 'recovery appends nothing');

    const wrongType = await fetch(`${base}/permits/recover`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: JSON.stringify(recoverBodyHttp({ ownershipDeadline: NOW + 601 })),
    });
    assert.equal(wrongType.status, 415);
    assert.equal((await wrongType.json()).error.code, 'unsupported_media_type');

    const wrongMethod = await fetch(`${base}/permits/recover`);
    assert.equal(wrongMethod.status, 405);
    assert.equal((await wrongMethod.json()).error.code, 'method_not_allowed');
  } finally {
    await close(server);
  }
});

test('recovery shares the serialized bounded queue with issuance', async () => {
  const calls = [];
  let active = 0;
  let maxActive = 0;
  let release;
  const gate = new Promise((r) => { release = r; });
  const api = {
    handle: async ({ path }) => {
      calls.push(path);
      active += 1;
      maxActive = Math.max(maxActive, active);
      if (calls.length === 1) await gate; // queue head blocks
      active -= 1;
      return { status: 200, json: { path } };
    },
  };
  const server = createPermitHttpServer({ api, maxQueuedPermits: 2 });
  const base = await listen(server);
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  try {
    const first = postJson(base, goodBody());
    await sleep(50);
    const second = postJsonTo(base, '/permits/recover', recoverBodyHttp());
    await sleep(50);
    // Queue full (running + queued): a third POST is 429 now,
    // whichever of the two routes it targets.
    const third = await postJsonTo(
      base, '/permits/recover', recoverBodyHttp({ ownershipDeadline: NOW + 601 }),
    );
    assert.equal(third.status, 429);
    assert.equal((await third.json()).error.code, 'rate_limited');
    release();
    assert.equal((await first).status, 200);
    assert.equal((await second).status, 200);
    // Serialized, in arrival order, across both routes.
    assert.deepEqual(calls, ['/permits', '/permits/recover']);
    assert.equal(maxActive, 1);
  } finally {
    await close(server);
  }
});
