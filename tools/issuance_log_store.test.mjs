// Tests for durable issuance-log persistence. Fake signer only; no keys.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, statSync, symlinkSync, truncateSync, unlinkSync, writeFileSync, appendFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';

import { openIssuanceLog, verifyPublicSnapshot } from './issuance_log_store.mjs';
import { createPermitApi } from './permit_api.mjs';
import { verifyIssuanceLog } from './permit_signer.mjs';
import { TEST_ADDRESSES, withOwnershipProof } from './permit_proof_test_helper.mjs';

const CHAIN_ID = 97;
const PERMIT = '0x1111111111111111111111111111111111111111';
const LAUNCHER = TEST_ADDRESSES[0].toLowerCase();
const NOW = 1_800_000_000;

function tmpLogPath() {
  return join(mkdtempSync(join(tmpdir(), 'pq-log-')), 'issuance.jsonl');
}

function makeApi(store, overrides = {}) {
  return createPermitApi({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    sign: () => '0x' + 'ab'.repeat(3309),
    log: store.log,
    persistLogEntry: (entry) => store.persist(entry),
    persistedLogSeq: () => store.persistedSeq,
    nowSeconds: () => NOW,
    ...overrides,
  });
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

test('issue -> persist -> reopen: chain intact, rate-limit history survives restart', async () => {
  const path = tmpLogPath();
  const store = openIssuanceLog(path);
  const api = makeApi(store);
  const res = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(res.status, 201);
  assert.equal(store.persistedSeq, 1);
  const onDisk = readFileSync(path, 'utf8');
  assert.ok(onDisk.endsWith('\n'));
  assert.ok(!onDisk.includes(res.json.signature));

  const reopened = openIssuanceLog(path);
  assert.equal(reopened.persistedSeq, 1);
  assert.deepEqual(reopened.log.entries, store.log.entries);
  assert.ok(verifyIssuanceLog(reopened.log.entries).ok);

  // The live permit from before the restart still blocks a second one.
  const api2 = makeApi(reopened);
  const res2 = await api2.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(res2.status, 409);
  assert.equal(res2.json.error.code, 'live_permit_exists');
});

test('persist failure withholds the signature and burns the nonce', async () => {
  const path = tmpLogPath();
  const store = openIssuanceLog(path);
  const api = makeApi(store, {
    persistLogEntry: () => {
      throw new Error('disk full');
    },
  });
  const res = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(res.status, 503);
  assert.ok(!('signature' in res.json));
  assert.equal(store.persistedSeq, 0);
  assert.equal(store.log.entries.length, 1); // in-memory entry stays
  // Pass 10: the unpersisted entry is never published — a restart drops
  // it and reuses its seq, so serving it would fork the public history.
  assert.equal(store.publicSnapshot().count, 0);
  const pub = await api.handle({ method: 'GET', path: '/permits/log' });
  assert.equal(pub.json.count, 0);
  assert.deepEqual(pub.json.entries, []);
  const health = await api.handle({ method: 'GET', path: '/health' });
  assert.equal(health.json.logEntries, 0);
});

test('persist rejects divergent entries; re-persist is idempotent (pass 14)', async () => {
  const path = tmpLogPath();
  const store = openIssuanceLog(path);
  const api = makeApi(store);
  await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  const entry = store.log.entries[0];
  // Double persist is a no-op, not a duplicate line (pass 14: a caller
  // retrying after an ambiguous failure must be safe).
  const before = readFileSync(path, 'utf8');
  assert.equal(store.persist(entry), 1);
  assert.equal(readFileSync(path, 'utf8'), before);
  assert.throws(() => store.persist({ ...entry, seq: 2 }), /divergent history/);
  assert.throws(
    () => store.persist({ ...entry, entryHash: '0x' + '00'.repeat(32) }),
    /divergent history/,
  );
});

test('torn tail (crash mid-append) is truncated; signature was never released', async () => {
  const path = tmpLogPath();
  const store = openIssuanceLog(path);
  const api = makeApi(store);
  await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  appendFileSync(path, '{"seq":2,"chainId":97,"permitAdd'); // torn, no newline

  const reopened = openIssuanceLog(path);
  assert.equal(reopened.persistedSeq, 1);
  assert.ok(readFileSync(path, 'utf8').endsWith('\n'));
  assert.ok(verifyIssuanceLog(reopened.log.entries).ok);
});

test('corrupt or tampered history refuses to open', async () => {
  const path = tmpLogPath();
  const store = openIssuanceLog(path);
  const api = makeApi(store);
  await api.handle({ method: 'POST', path: '/permits', body: goodBody() });

  const good = readFileSync(path, 'utf8');
  // Tampered field, still valid JSON + newline: chain check must catch it.
  const tampered = good.replace('"nonce":"1"', '"nonce":"9"');
  assert.notEqual(tampered, good);
  writeFileSync(path, tampered);
  assert.throws(() => openIssuanceLog(path), /failed verification/);

  // Newline-terminated garbage is corruption, not a torn write.
  writeFileSync(path, good + 'not json\n');
  assert.throws(() => openIssuanceLog(path));
});

test('public snapshot verifies offline and detects tampering', async () => {
  const path = tmpLogPath();
  const store = openIssuanceLog(path);
  assert.deepEqual(verifyPublicSnapshot(store.publicSnapshot()), { ok: true });
  assert.equal(store.publicSnapshot().count, 0);

  const api = makeApi(store);
  await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  const snapshot = store.publicSnapshot();
  assert.equal(snapshot.format, 'pqlaunch-issuance-log');
  assert.equal(snapshot.count, 1);
  assert.equal(snapshot.headHash, snapshot.entries[0].entryHash);
  assert.deepEqual(verifyPublicSnapshot(snapshot), { ok: true });

  const edited = { ...snapshot, entries: [{ ...snapshot.entries[0], nonce: '9' }] };
  assert.equal(verifyPublicSnapshot(edited).ok, false);
  assert.equal(verifyPublicSnapshot({ ...snapshot, count: 2 }).reason, 'count_mismatch');
  assert.equal(verifyPublicSnapshot({ ...snapshot, headHash: '0x' + '00'.repeat(32) }).reason, 'head_mismatch');
  assert.equal(verifyPublicSnapshot(null).ok, false);
});

test('snapshot verification never throws on malformed mirrors; extra fields rejected', async () => {
  const path = tmpLogPath();
  const store = openIssuanceLog(path);
  const api = makeApi(store);
  await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  const snapshot = store.publicSnapshot();

  for (const bad of [
    null, 42, 'x', [],
    { ...snapshot, entries: [null] },
    { ...snapshot, entries: [42] },
    { ...snapshot, entries: [{}] },
    { ...snapshot, entries: [{ ...snapshot.entries[0], signature: '0xdead' }] },
    { ...snapshot, entries: [{ ...snapshot.entries[0], launcher: '0xZZZ' }] },
    { ...snapshot, entries: [{ ...snapshot.entries[0], issuedAt: 'now' }] },
  ]) {
    assert.equal(verifyPublicSnapshot(bad).ok, false);
  }
  // The genuine snapshot still verifies, and is a frozen copy.
  assert.deepEqual(verifyPublicSnapshot(snapshot), { ok: true });
  assert.ok(Object.isFrozen(snapshot.entries));
});

test('persist is idempotent and flushes backlog after a failure (pass 14)', async () => {
  const path = tmpLogPath();
  const store = openIssuanceLog(path);
  // First issuance: persist layer fails, signature withheld, entry
  // stays in memory unpersisted.
  const failing = makeApi(store, {
    persistLogEntry: () => { throw new Error('disk full'); },
  });
  const res1 = await failing.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(res1.status, 503);
  assert.equal(store.persistedSeq, 0);
  assert.equal(store.log.entries.length, 1);

  // Next issuance (different launcher) must not wedge: persist(seq 2)
  // flushes the seq-1 backlog first, in order.
  const other = TEST_ADDRESSES[1];
  const api = makeApi(store);
  const res2 = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ name: 'Other Cat', creator: other, launcher: other }),
  });
  assert.equal(res2.status, 201);
  assert.equal(store.persistedSeq, 2);

  // Idempotent re-persist of a durable entry appends nothing.
  const before = readFileSync(path, 'utf8');
  assert.equal(store.persist(store.log.entries[1]), 2);
  assert.equal(store.persist(store.log.entries[0]), 2);
  assert.equal(readFileSync(path, 'utf8'), before);

  // A divergent entry is still refused.
  assert.throws(() => store.persist({ seq: 2, entryHash: '0x' + '00'.repeat(32) }));
  assert.throws(() => store.persist({ seq: 99, entryHash: '0x' + '00'.repeat(32) }));

  const reopened = openIssuanceLog(path);
  assert.equal(reopened.persistedSeq, 2);
  assert.ok(verifyIssuanceLog(reopened.log.entries).ok);
});

test('pass 19: snapshot envelope is exact; publishSnapshot is atomic', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-log-'));
  const store = openIssuanceLog(join(dir, 'issuance.jsonl'));
  const api = makeApi(store);
  await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  const snapshot = store.publicSnapshot();
  // Unauthenticated envelope metadata must not ride on a valid chain.
  for (const bad of [
    { ...snapshot, signature: '0xdead' },
    { ...snapshot, chainId: 56 },
    { ...snapshot, note: 'official' },
    Object.assign([], snapshot),
  ]) {
    assert.equal(verifyPublicSnapshot(bad).ok, false);
  }
  assert.equal(verifyPublicSnapshot({ ...snapshot, extra: 1 }).reason, 'bad_envelope');
  const { entries, ...missing } = snapshot;
  assert.equal(verifyPublicSnapshot(missing).ok, false);

  // Atomic publication: file parses + verifies, no temp left behind.
  const snapPath = join(dir, 'snapshot.json');
  const published = store.publishSnapshot(snapPath);
  assert.equal(published.count, 1);
  assert.deepEqual(verifyPublicSnapshot(JSON.parse(readFileSync(snapPath, 'utf8'))), { ok: true });
  assert.equal(existsSync(snapPath + '.tmp'), false);

  // A symlink at the target is replaced, not written through; a
  // planted symlink at the temp path is unlinked, not followed.
  const victim = join(dir, 'victim.txt');
  writeFileSync(victim, 'untouched');
  const linkPath = join(dir, 'linked.json');
  symlinkSync(victim, linkPath);
  symlinkSync(victim, linkPath + '.tmp');
  store.publishSnapshot(linkPath);
  assert.equal(readFileSync(victim, 'utf8'), 'untouched');
  assert.deepEqual(verifyPublicSnapshot(JSON.parse(readFileSync(linkPath, 'utf8'))), { ok: true });
  assert.equal(existsSync(linkPath + '.tmp'), false);

  // Republishing after another issuance replaces the whole snapshot.
  const other = TEST_ADDRESSES[1];
  await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: other, launcher: other }),
  });
  assert.equal(store.publishSnapshot(snapPath).count, 2);
  const reread = JSON.parse(readFileSync(snapPath, 'utf8'));
  assert.equal(reread.count, 2);
  assert.deepEqual(verifyPublicSnapshot(reread), { ok: true });
});

test('pass 26: rotated/truncated/foreign-appended log file withholds the signature', async () => {
  const other = TEST_ADDRESSES[1];
  const second = () => goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: other, launcher: other });

  // Rotation: the file is moved away between issuances. The next
  // persist must refuse instead of recreating the path with only
  // seq 2 (a restart would then open a forked/empty history), and
  // must not recreate the path at all.
  {
    const path = tmpLogPath();
    const store = openIssuanceLog(path);
    const api = makeApi(store);
    assert.equal((await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status, 201);
    renameSync(path, path + '.1');
    const res = await api.handle({ method: 'POST', path: '/permits', body: second() });
    assert.equal(res.status, 503);
    assert.equal(store.persistedSeq, 1);
    assert.equal(existsSync(path), false);
    // Idempotent re-persist of the durable entry also refuses: the
    // file holding it is no longer at the path.
    assert.throws(() => store.persist(store.log.entryAt(0)), /changed outside this store|ENOENT/);
  }

  // Foreign append (second writer) and truncation both change the
  // size this store left behind; both withhold.
  for (const tamper of [
    (path) => appendFileSync(path, '{"seq":99}\n'),
    (path) => truncateSync(path, 10),
  ]) {
    const path = tmpLogPath();
    const store = openIssuanceLog(path);
    const api = makeApi(store);
    assert.equal((await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status, 201);
    tamper(path);
    const res = await api.handle({ method: 'POST', path: '/permits', body: second() });
    assert.equal(res.status, 503);
    assert.equal(store.persistedSeq, 1);
  }

  // A log path in a missing directory fails at open, not at first
  // issuance behind an ok health check.
  assert.throws(
    () => openIssuanceLog(join(tmpdir(), 'pq-log-no-such-dir-xyz', 'issuance.jsonl')),
    /directory does not exist/,
  );
});

test('pass 32: unchanged snapshot is not rewritten; deleted/replaced republishes; public mode', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-log-'));
  const store = openIssuanceLog(join(dir, 'issuance.jsonl'));
  const api = makeApi(store);
  await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  const snapPath = join(dir, 'snapshot.json');
  const oldUmask = process.umask(0o022);
  try {
    store.publishSnapshot(snapPath);
    const first = statSync(snapPath);
    // Public log: readable by a mirror running as another user
    // under a normal umask (was 0o600, copied from the state file).
    assert.equal(first.mode & 0o777, 0o644);
    // Unchanged republish (the periodic publisher's steady state)
    // must not rewrite/fsync the whole history or churn the inode.
    store.publishSnapshot(snapPath);
    store.publishSnapshot(snapPath);
    const again = statSync(snapPath);
    assert.equal(again.ino, first.ino);
    assert.equal(again.mtimeMs, first.mtimeMs);
    // Deleted snapshot self-heals on the next publish.
    unlinkSync(snapPath);
    store.publishSnapshot(snapPath);
    assert.deepEqual(verifyPublicSnapshot(JSON.parse(readFileSync(snapPath, 'utf8'))), { ok: true });
    // Replaced snapshot (different inode, e.g. a rolled-back copy)
    // is overwritten, not skipped.
    const replacedIno = statSync(snapPath).ino;
    const foreign = join(dir, 'foreign.json');
    writeFileSync(foreign, '{"format":"pqlaunch-issuance-log"}\n');
    renameSync(foreign, snapPath);
    store.publishSnapshot(snapPath);
    assert.notEqual(statSync(snapPath).ino, replacedIno);
    assert.deepEqual(verifyPublicSnapshot(JSON.parse(readFileSync(snapPath, 'utf8'))), { ok: true });
    // A same-size in-place edit cannot be seen by the skip, so a
    // real rewrite is forced after 60 skips.
    const beforeForce = statSync(snapPath).ino;
    for (let i = 0; i < 61; i++) store.publishSnapshot(snapPath);
    assert.notEqual(statSync(snapPath).ino, beforeForce);
    // Rename failure (target is a directory) leaves no temp behind.
    const dirTarget = join(dir, 'adir');
    mkdirSync(dirTarget);
    assert.throws(() => store.publishSnapshot(dirTarget));
    assert.equal(existsSync(dirTarget + '.tmp'), false);
  } finally {
    process.umask(oldUmask);
  }
});

test('pass 36: non-regular log path refused; snapshot cannot overwrite the log', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-log-'));
  // A directory (and by the same stat gate a FIFO / device) is not
  // a log: previously a raw EISDIR, a startup hang, or appends
  // vanishing into /dev/null while persist reported durable.
  assert.throws(() => openIssuanceLog(dir), /not a regular file/);
  assert.throws(() => openIssuanceLog(null), /non-empty string/);

  const logPath = join(dir, 'issuance.jsonl');
  const store = openIssuanceLog(logPath);
  const api = makeApi(store);
  assert.equal((await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status, 201);
  const before = readFileSync(logPath, 'utf8');
  // Publishing over the log itself destroyed the JSONL history.
  assert.throws(() => store.publishSnapshot(logPath), /over the issuance log/);
  assert.equal(readFileSync(logPath, 'utf8'), before);
  // Alias through a symlinked directory is caught too.
  const linkDir = join(dir, 'link');
  symlinkSync(dir, linkDir);
  assert.throws(
    () => store.publishSnapshot(join(linkDir, 'issuance.jsonl')),
    /over the issuance log/,
  );
  assert.equal(readFileSync(logPath, 'utf8'), before);
  assert.equal(openIssuanceLog(logPath).persistedSeq, 1);

  // A log living at the snapshot's temp sibling was unlinked by
  // the publish before the rename.
  const tmpLogPath2 = join(dir, 'snapshot.json.tmp');
  const store2 = openIssuanceLog(tmpLogPath2);
  const api2 = makeApi(store2);
  assert.equal((await api2.handle({ method: 'POST', path: '/permits', body: goodBody() })).status, 201);
  assert.throws(
    () => store2.publishSnapshot(join(dir, 'snapshot.json')),
    /over the issuance log/,
  );
  assert.equal(openIssuanceLog(tmpLogPath2).persistedSeq, 1);
});

test('pass 41: failed open does not mutate the log; NUL paths and throwing snapshots refuse cleanly', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-log-'));
  const logPath = join(dir, 'issuance.jsonl');
  const store = openIssuanceLog(logPath);
  const api = makeApi(store);
  assert.equal((await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status, 201);
  const good = readFileSync(logPath, 'utf8');

  // Corrupt earlier line + torn tail: verification fails, and the
  // file must be byte-identical afterwards (the truncation used
  // to run before verification and destroy the tail).
  const corrupt = good.replace('"nonce":"1"', '"nonce":"9"') + '{"seq":2,"chai';
  writeFileSync(logPath, corrupt);
  assert.throws(() => openIssuanceLog(logPath), /failed verification/);
  assert.equal(readFileSync(logPath, 'utf8'), corrupt);

  // Invalid UTF-8 in the body + torn tail: same, no offset games.
  const bytes = Buffer.from(good, 'utf8');
  bytes[bytes.indexOf('launcher')] = 0xff;
  const invalidUtf8 = Buffer.concat([bytes, Buffer.from('{"seq":2,"chai')]);
  writeFileSync(logPath, invalidUtf8);
  assert.throws(() => openIssuanceLog(logPath));
  assert.ok(readFileSync(logPath).equals(invalidUtf8));

  // A valid body + torn tail still recovers by truncation.
  writeFileSync(logPath, good + '{"seq":2,"chai');
  assert.equal(openIssuanceLog(logPath).persistedSeq, 1);
  assert.equal(readFileSync(logPath, 'utf8'), good);

  // NUL bytes refuse with a clear error, not a raw TypeError.
  assert.throws(() => openIssuanceLog(join(dir, 'x\0y.jsonl')), /non-empty string/);
  assert.throws(() => store.publishSnapshot(join(dir, 's\0nap.json')), /non-empty string/);

  // verifyPublicSnapshot never throws, even on throwing getters.
  assert.deepEqual(verifyPublicSnapshot({
    get format() { throw new Error('boom'); },
    version: 1, count: 0, headHash: '0x' + '00'.repeat(32), entries: [],
  }), { ok: false, reason: 'malformed' });
  assert.deepEqual(verifyPublicSnapshot({
    format: 'pqlaunch-issuance-log', version: 1, count: 1,
    headHash: '0x' + '11'.repeat(32),
    entries: [Object.defineProperty({}, 'entryHash', {
      get() { throw new Error('boom'); },
    })],
  }), { ok: false, reason: 'malformed' });

  // Rotated-away log: the next persist refuses and does not
  // recreate an empty file a restart would open as an empty log.
  renameSync(logPath, logPath + '.rotated');
  const other = TEST_ADDRESSES[1];
  const res = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: other, launcher: other }),
  });
  assert.equal(res.status, 503);
  assert.equal(existsSync(logPath), false);
  assert.equal(openIssuanceLog(logPath + '.rotated').persistedSeq, 1);
});

const runningAsRoot = typeof process.getuid === 'function' && process.getuid() === 0;

test('pass 41: unwritable log refuses at startup; publish retries a pending directory sync',
  { skip: runningAsRoot && 'running as root: permission bits do not bind' },
  async () => {
    const dir = mkdtempSync(join(tmpdir(), 'pq-log-'));
    // Existing read-only log file: previously opened fine and
    // 503'd every issuance.
    const roPath = join(dir, 'ro.jsonl');
    writeFileSync(roPath, '');
    chmodSync(roPath, 0o444);
    try {
      assert.throws(() => openIssuanceLog(roPath), /not writable/);
    } finally {
      chmodSync(roPath, 0o644);
    }
    // Missing log in a read-only directory: same.
    const roDir = join(dir, 'rodir');
    mkdirSync(roDir);
    chmodSync(roDir, 0o555);
    try {
      assert.throws(() => openIssuanceLog(join(roDir, 'log.jsonl')), /not writable/);
    } finally {
      chmodSync(roDir, 0o755);
    }
    // Directory sync pending: publishSnapshot retries it instead
    // of serving a snapshot missing the last entry forever.
    const logDir = join(dir, 'live');
    mkdirSync(logDir);
    const logPath = join(logDir, 'issuance.jsonl');
    const store = openIssuanceLog(logPath);
    const api = makeApi(store);
    assert.equal((await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status, 201);
    chmodSync(logDir, 0o300); // wx, no read: fsyncDir open fails
    try {
      const other = TEST_ADDRESSES[1];
      const res = await api.handle({
        method: 'POST', path: '/permits',
        body: goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: other, launcher: other }),
      });
      assert.equal(res.status, 503); // signature withheld
      assert.equal(store.persistedSeq, 2);
      assert.equal(store.publicSnapshot().count, 1); // pending entry excluded
    } finally {
      chmodSync(logDir, 0o755);
    }
    const snap = store.publishSnapshot(join(logDir, 'snap.json'));
    assert.equal(snap.count, 2);
    assert.deepEqual(verifyPublicSnapshot(snap), { ok: true });
  });

test('pass 54: FIFO log path refuses promptly; planted symlink blocks first append', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pq-log-'));
  // FIFO at open: non-blocking fd open + fstat refuses instead of
  // blocking startup forever waiting for a writer.
  const fifoPath = join(dir, 'fifo.jsonl');
  execFileSync('mkfifo', [fifoPath]);
  assert.throws(() => openIssuanceLog(fifoPath), /not a regular file/);

  // Symlink planted after open (path did not exist at open): the
  // first append creates exclusively, so it refuses instead of
  // appending the public history into the symlink target.
  const logPath = join(dir, 'issuance.jsonl');
  const victim = join(dir, 'victim.txt');
  writeFileSync(victim, 'victim\n');
  const store = openIssuanceLog(logPath);
  symlinkSync(victim, logPath);
  const api = makeApi(store);
  const res = await api.handle({ method: 'POST', path: '/permits', body: goodBody() });
  assert.equal(res.status, 503, 'signature withheld when first append cannot create the log');
  assert.equal(readFileSync(victim, 'utf8'), 'victim\n', 'symlink target untouched');
  assert.equal(store.persistedSeq, 0);

  // Removing the plant lets the backlog flush and issuance resume
  // (circuit breaker retries the flush before signing anew).
  unlinkSync(logPath);
  const other = TEST_ADDRESSES[1];
  const res2 = await api.handle({
    method: 'POST', path: '/permits',
    body: goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: other, launcher: other }),
  });
  assert.equal(res2.status, 201);
  assert.equal(store.persistedSeq, 2);
  assert.equal(openIssuanceLog(logPath).persistedSeq, 2);
});

test('group/other-writable log or parent directory refuses at open; new log is 0o600', async () => {
  // Recovery re-signs stored digests, so log write access is
  // signing authority: refuse it at open, like the seed file.
  const path = tmpLogPath();
  const store = openIssuanceLog(path);
  const res = await makeApi(store).handle({
    method: 'POST', path: '/permits', body: goodBody(),
  });
  assert.equal(res.status, 201);
  // Newly created log is owner-only; the snapshot remains the
  // public mirror channel (0o644, covered above).
  assert.equal(statSync(path).mode & 0o777, 0o600);
  // A legacy 0o644 log (readable, not group/other-writable)
  // still opens: only writability is refused.
  chmodSync(path, 0o644);
  assert.equal(openIssuanceLog(path).persistedSeq, 1);
  for (const mode of [0o666, 0o620, 0o602]) {
    chmodSync(path, mode);
    assert.throws(
      () => openIssuanceLog(path),
      /group\/other write access; chmod 600/,
      `mode ${mode.toString(8)} must refuse`,
    );
  }
  chmodSync(path, 0o600);
  assert.equal(openIssuanceLog(path).persistedSeq, 1);

  // Group/other-writable parent directory: the log could be
  // replaced wholesale, so refuse even before the file exists.
  const dir = mkdtempSync(join(tmpdir(), 'pq-log-'));
  const nested = join(dir, 'issuance.jsonl');
  for (const mode of [0o777, 0o775, 0o757]) {
    chmodSync(dir, mode);
    assert.throws(
      () => openIssuanceLog(nested),
      /directory permissions .* group\/other write access/,
      `dir mode ${mode.toString(8)} must refuse`,
    );
  }
  chmodSync(dir, 0o755);
  assert.equal(openIssuanceLog(nested).persistedSeq, 0);
});

test('pass 59: symlink at the issuance log path refuses at open', async () => {
  const path = tmpLogPath();
  const dir = join(path, '..');
  const store = openIssuanceLog(path);
  const api = makeApi(store);
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  // Link to the real log: stat follows it to a regular file, but
  // the path itself is a symlink and must refuse.
  const linkPath = join(dir, 'link.jsonl');
  symlinkSync(path, linkPath);
  assert.throws(() => openIssuanceLog(linkPath), /must not be a symlink/);
  // Broken link: previously read as "no log yet" until the first
  // append; now refuses at open.
  const brokenPath = join(dir, 'broken.jsonl');
  symlinkSync(join(dir, 'no-such-target.jsonl'), brokenPath);
  assert.throws(() => openIssuanceLog(brokenPath), /must not be a symlink/);
  // The real log still opens.
  assert.equal(openIssuanceLog(path).persistedSeq, 1);
});

test('pass 59: publishSnapshot skip returns the published snapshot without rebuilding', async () => {
  const path = tmpLogPath();
  const dir = join(path, '..');
  const snapPath = join(dir, 'snapshot.json');
  const store = openIssuanceLog(path);
  const api = makeApi(store);
  assert.equal(
    (await api.handle({ method: 'POST', path: '/permits', body: goodBody() })).status,
    201,
  );
  const first = store.publishSnapshot(snapPath);
  assert.equal(first.count, 1);
  // Unchanged tip: the skip is decided from persistedSeq/head
  // before any entries copy, and returns the exact snapshot
  // object already published (identity proves no rebuild).
  const second = store.publishSnapshot(snapPath);
  assert.equal(second, first);
  assert.equal(second.entries, first.entries);
  // A new durable entry changes the tip: a fresh snapshot is
  // built and published.
  const other = TEST_ADDRESSES[1].toLowerCase();
  assert.equal(
    (await api.handle({
      method: 'POST', path: '/permits',
      body: goodBody({ name: 'Quantum Dog', symbol: 'QDOG', creator: other, launcher: other }),
    })).status,
    201,
  );
  const third = store.publishSnapshot(snapPath);
  assert.notEqual(third, first);
  assert.equal(third.count, 2);
  assert.deepEqual(verifyPublicSnapshot(third), { ok: true });
  assert.equal(store.publishSnapshot(snapPath), third);
});
