// Tests for tools/consumed_nonce_reader.mjs.
// Run: node --test tools/consumed_nonce_reader.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keccak256Hex } from './keccak.mjs';
import { IssuanceLog, consumedKey } from './permit_signer.mjs';
import {
  PERMIT_CONSUMED_TOPIC0,
  ConsumedReaderError,
  decodePermitConsumedLog,
  finalizedThrough,
  nextScanRange,
  reconcileConsumedEvents,
  evaluateFreshness,
} from './consumed_nonce_reader.mjs';

const CHAIN_ID = 97; // Chapel
const PERMIT = '0x3333333333333333333333333333333333333333';
const LAUNCHER = '0x1111111111111111111111111111111111111111';
const PARAMS_HASH = '0x' + 'cd'.repeat(32);
const EXPIRY = 1_800_086_400;
const enc = (s) => new TextEncoder().encode(s);
const word = (n) => BigInt(n).toString(16).padStart(64, '0');

function rawLog(overrides = {}) {
  return {
    address: PERMIT,
    topics: [
      PERMIT_CONSUMED_TOPIC0,
      '0x' + '00'.repeat(12) + LAUNCHER.slice(2),
      PARAMS_HASH,
    ],
    data: '0x' + word(1) + word(EXPIRY),
    blockNumber: '0x64',
    blockHash: '0x' + 'aa'.repeat(32),
    transactionHash: '0x' + 'bb'.repeat(32),
    logIndex: '0x0',
    removed: false,
    ...overrides,
  };
}

function decode(overrides) {
  return decodePermitConsumedLog(rawLog(overrides), {
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
  });
}

function logWithEntry(overrides = {}) {
  const log = new IssuanceLog();
  log.append({
    chainId: CHAIN_ID,
    permitAddress: PERMIT,
    issuedAt: EXPIRY - 86_400,
    launcher: LAUNCHER,
    nonce: '1',
    expiry: EXPIRY,
    launchParamsHash: PARAMS_HASH,
    namePairHash: '0x' + 'cd'.repeat(32),
    digest: '0x' + 'ef'.repeat(32),
    ...overrides,
  });
  return log.entries;
}

test('topic0 is keccak of the canonical event signature', () => {
  assert.equal(
    PERMIT_CONSUMED_TOPIC0,
    keccak256Hex(enc('PermitConsumed(address,bytes32,uint256,uint256)')),
  );
});

test('decodes a well-formed log, normalizing case and quantities', () => {
  const event = decode({ address: PERMIT.toUpperCase().replace('0X', '0x') });
  assert.equal(event.launcher, LAUNCHER);
  assert.equal(event.launchParamsHash, PARAMS_HASH);
  assert.equal(event.nonce, '1');
  assert.equal(event.expiry, String(EXPIRY));
  assert.equal(event.blockNumber, '100');
  assert.equal(
    event.consumedKey,
    consumedKey(CHAIN_ID, PERMIT, LAUNCHER, '1'),
  );
});

test('malformed logs are decode errors, never silently skipped', () => {
  const bad = [
    { removed: true },
    { address: '0x4444444444444444444444444444444444444444' },
    { topics: [PERMIT_CONSUMED_TOPIC0] },
    { topics: ['0x' + '00'.repeat(32), rawLog().topics[1], PARAMS_HASH] },
    // Non-zero address padding in the launcher topic.
    { topics: [PERMIT_CONSUMED_TOPIC0, '0x' + 'ff'.repeat(12) + LAUNCHER.slice(2), PARAMS_HASH] },
    { data: '0x' + word(1) }, // missing expiry word
    { data: '0x' + word(1) + word(EXPIRY) + word(0) }, // trailing word
    { blockNumber: '100' }, // decimal string is not a JSON-RPC quantity
    { transactionHash: '0x1234' },
  ];
  for (const overrides of bad) {
    assert.throws(
      () => decode(overrides),
      (e) => e instanceof ConsumedReaderError && e.code === 'decode_error',
      JSON.stringify(overrides),
    );
  }
});

test('finalizedThrough applies confirmation depth', () => {
  assert.equal(finalizedThrough(100n, 15), 85n);
  assert.equal(finalizedThrough('0x64', 0), 100n);
  assert.equal(finalizedThrough(10n, 15), null);
});

test('nextScanRange bounds ranges and refuses to guess a start block', () => {
  assert.deepEqual(
    nextScanRange({ checkpointBlock: null, startBlock: 50n, finalizedHead: 10_000n }),
    { fromBlock: 50n, toBlock: 2049n },
  );
  assert.deepEqual(
    nextScanRange({ checkpointBlock: 2049n, finalizedHead: 2100n }),
    { fromBlock: 2050n, toBlock: 2100n },
  );
  assert.equal(nextScanRange({ checkpointBlock: 2100n, finalizedHead: 2100n }), null);
  assert.equal(nextScanRange({ checkpointBlock: 1n, finalizedHead: null }), null);
  assert.throws(
    () => nextScanRange({ checkpointBlock: null, finalizedHead: 100n }),
    (e) => e.code === 'invalid_params',
  );
});

test('reconciliation: exact match is normal, nonce counts as consumed', () => {
  const { consumed, alerts, matched } = reconcileConsumedEvents(
    [decode()],
    logWithEntry(),
  );
  assert.equal(matched, 1);
  assert.deepEqual(alerts, []);
  assert.ok(consumed.has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, '1')));
});

test('reconciliation: unmatched consumption is the compromise alarm', () => {
  const { consumed, alerts, matched } = reconcileConsumedEvents([decode()], []);
  assert.equal(matched, 0);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'unmatched_consumption');
  assert.equal(alerts[0].launcher, LAUNCHER);
  // Still consumed for policy: on chain the nonce is burned either way.
  assert.equal(consumed.size, 1);
});

test('reconciliation: params-hash or expiry mismatch alarms like unmatched', () => {
  for (const overrides of [
    { launchParamsHash: '0x' + '99'.repeat(32) },
    { expiry: EXPIRY + 1 },
  ]) {
    const { alerts, matched } = reconcileConsumedEvents(
      [decode()],
      logWithEntry(overrides),
    );
    assert.equal(matched, 0);
    assert.equal(alerts[0].type, 'mismatched_consumption');
  }
});

test('reconciliation: duplicate consumption is an integrity alert', () => {
  const { alerts, matched } = reconcileConsumedEvents(
    [decode(), decode({ logIndex: '0x1' })],
    logWithEntry(),
  );
  assert.equal(matched, 1);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].type, 'duplicate_consumption');
});

test('reconciliation: expired unconsumed entry and broken log chain', () => {
  // No events: an expired-unconsumed entry produces no alert.
  const quiet = reconcileConsumedEvents([], logWithEntry());
  assert.deepEqual(quiet.alerts, []);
  assert.equal(quiet.consumed.size, 0);
  // A tampered log must not be reconciled against at all.
  const tampered = logWithEntry().map((e) => ({ ...e, expiry: e.expiry + 1 }));
  assert.throws(
    () => reconcileConsumedEvents([decode()], tampered),
    (e) => e.code === 'invalid_log',
  );
});

test('reconciliation: other-deployment entry does not match (rotation)', () => {
  const entries = logWithEntry({
    permitAddress: '0x5555555555555555555555555555555555555555',
  });
  const { alerts, matched } = reconcileConsumedEvents([decode()], entries);
  assert.equal(matched, 0);
  assert.equal(alerts[0].type, 'unmatched_consumption');
});

test('freshness fails closed on staleness, silence, and disagreement', () => {
  const head = '0x' + 'aa'.repeat(32);
  const base = {
    nowMs: 1_000_000,
    lastFinalizedScannedAtMs: 990_000,
    finalizedBlockTimestampMs: 990_000,
    stalenessBoundMs: 300_000,
    providerFinalizedHeads: [head, head.toUpperCase().replace('0X', '0x')],
  };
  assert.deepEqual(evaluateFreshness(base), { ok: true, reasons: [] });
  assert.equal(
    evaluateFreshness({ ...base, lastFinalizedScannedAtMs: 600_000 }).ok,
    false,
  );
  assert.equal(
    evaluateFreshness({ ...base, lastFinalizedScannedAtMs: null }).ok,
    false,
  );
  assert.equal(
    evaluateFreshness({ ...base, providerFinalizedHeads: [] }).ok,
    false,
  );
  assert.equal(
    evaluateFreshness({
      ...base,
      providerFinalizedHeads: [head, '0x' + 'bb'.repeat(32)],
    }).ok,
    false,
  );
});

test('pass 11: reconcile recomputes consumedKey; freshness rejects future scans', () => {
  const event = {
    chainId: CHAIN_ID, permitAddress: PERMIT, launcher: LAUNCHER,
    launchParamsHash: PARAMS_HASH, nonce: '7', expiry: String(EXPIRY),
    blockNumber: '110', transactionHash: '0x' + 'ee'.repeat(32), logIndex: '0',
  };
  // A supplied key that disagrees with the fields is corruption,
  // and must not let the same (launcher, nonce) count twice.
  assert.throws(
    () => reconcileConsumedEvents([{ ...event, consumedKey: 'bogus' }], []),
    /consumedKey does not match/,
  );
  const good = { ...event, consumedKey: consumedKey(CHAIN_ID, PERMIT, LAUNCHER, '7') };
  const r = reconcileConsumedEvents(
    [good, { ...good, transactionHash: '0x' + 'dd'.repeat(32) }],
    [],
  );
  assert.deepEqual(
    r.alerts.map((a) => a.type),
    ['unmatched_consumption', 'duplicate_consumption'],
  );
  assert.equal(r.consumed.size, 1);

  const head = '0x' + 'aa'.repeat(32);
  const future = evaluateFreshness({
    nowMs: 1_000_000,
    lastFinalizedScannedAtMs: 2_000_000, // clock moved backwards
    finalizedBlockTimestampMs: 990_000,
    stalenessBoundMs: 300_000,
    providerFinalizedHeads: [head],
  });
  assert.equal(future.ok, false);
  assert.match(future.reasons.join(' '), /in the future/);
});

test('pass 20: freshness gates on finalized block age, not just scan age', () => {
  const head = '0x' + 'aa'.repeat(32);
  const base = {
    nowMs: 10_000_000,
    lastFinalizedScannedAtMs: 9_999_000, // poll just succeeded
    finalizedBlockTimestampMs: 9_990_000,
    stalenessBoundMs: 300_000,
    providerFinalizedHeads: [head],
  };
  assert.equal(evaluateFreshness(base).ok, true);
  // Providers stuck on an old head: every poll succeeds and the
  // scan stays fresh, but the finalized block ages out.
  const stuck = evaluateFreshness({ ...base, finalizedBlockTimestampMs: 9_000_000 });
  assert.equal(stuck.ok, false);
  assert.match(stuck.reasons.join(' '), /finalized block is .* old/);
  // Missing timestamp fails closed; far-future timestamp too,
  // while small clock skew is tolerated.
  assert.equal(evaluateFreshness({ ...base, finalizedBlockTimestampMs: null }).ok, false);
  assert.equal(
    evaluateFreshness({ ...base, finalizedBlockTimestampMs: base.nowMs + 30_000 }).ok,
    true,
  );
  const future = evaluateFreshness({
    ...base,
    finalizedBlockTimestampMs: base.nowMs + 3_600_000,
  });
  assert.equal(future.ok, false);
  assert.match(future.reasons.join(' '), /in the future/);
});

test('pass 23: reconcile/decoder field widths capped like the state loader', () => {
  const event = decode();
  assert.throws(
    () => reconcileConsumedEvents([{ ...event, nonce: '9'.repeat(79) }], []),
    /nonce must be a decimal/,
  );
  assert.throws(
    () => reconcileConsumedEvents([{ ...event, expiry: { evil: true } }], []),
    /expiry must be a decimal/,
  );
  assert.throws(
    () => reconcileConsumedEvents([{ ...event, expiry: '9'.repeat(79) }], []),
    /expiry must be a decimal/,
  );
  // Oversized RPC quantities fail on length, not inside BigInt().
  assert.throws(() => decode({ blockNumber: '0x' + 'f'.repeat(100) }), /quantity/);
  assert.throws(() => decode({ logIndex: '0x' + 'f'.repeat(100) }), /quantity/);
  // Nonce 0 consumption is real chain state: reconciles as an
  // unmatched-consumption alarm, not a decode failure.
  const zero = decode({ data: '0x' + word(0) + word(EXPIRY) });
  const r = reconcileConsumedEvents([zero], []);
  assert.deepEqual(r.alerts.map((a) => a.type), ['unmatched_consumption']);
  assert.ok(r.consumed.has(consumedKey(CHAIN_ID, PERMIT, LAUNCHER, '0')));
});

test('pass 28: quantity value caps (uint64 block/logIndex, uint256 nonce/expiry)', () => {
  // Width alone allowed a logIndex near 2^256: decoded, persisted
  // into reader state, then refused by the state loader on every
  // restart. The decoder caps the value now.
  assert.throws(() => decode({ logIndex: '0x' + 'f'.repeat(64) }), /quantity/);
  assert.throws(() => decode({ blockNumber: '0x1' + '0'.repeat(16) }), /quantity/);
  assert.equal(decode({ logIndex: '0x' + 'f'.repeat(16) }).logIndex,
    ((1n << 64n) - 1n).toString());
  // 78 digits can still exceed uint256.
  const event = decode({});
  assert.throws(
    () => reconcileConsumedEvents([{ ...event, nonce: '9'.repeat(78) }], []),
    /nonce must be a decimal/);
  assert.throws(
    () => reconcileConsumedEvents([{ ...event, expiry: '9'.repeat(78) }], []),
    /expiry must be a decimal/);
});

test('pass 36: sparse shapes, alert type authority, duplicate log entries', () => {
  // Sparse topics crashed with a raw TypeError; removed: 1 was
  // accepted as a live event.
  const sparseTopics = rawLog();
  sparseTopics.topics = [PERMIT_CONSUMED_TOPIC0, , PARAMS_HASH];
  assert.throws(
    () => decodePermitConsumedLog(sparseTopics, { chainId: CHAIN_ID, permitAddress: PERMIT }),
    (e) => e instanceof ConsumedReaderError && e.code === 'decode_error',
  );
  assert.throws(() => decode({ removed: 1 }), (e) => e.code === 'decode_error');
  assert.throws(() => decodePermitConsumedLog(rawLog(), null), (e) => e.code === 'invalid_params');
  assert.throws(() => reconcileConsumedEvents([,], []), (e) => e.code === 'decode_error');

  // An event carrying its own type/extra fields cannot rewrite or
  // bloat the alarm.
  const hostile = { ...decode(), type: 'matched_ok', note: 'x'.repeat(1000) };
  const r = reconcileConsumedEvents([hostile], []);
  assert.equal(r.alerts[0].type, 'unmatched_consumption');
  assert.equal('note' in r.alerts[0], false);
  assert.equal(r.alerts[0].transactionHash, hostile.transactionHash);

  // Duplicate (launcher, nonce) log entries: last-wins matching
  // hid the double issuance; now invalid_log.
  const log = new IssuanceLog();
  const fields = {
    chainId: CHAIN_ID, permitAddress: PERMIT, issuedAt: EXPIRY - 86_400,
    launcher: LAUNCHER, nonce: '1', expiry: EXPIRY,
    namePairHash: '0x' + 'cd'.repeat(32), digest: '0x' + 'ef'.repeat(32),
  };
  log.append({ ...fields, launchParamsHash: PARAMS_HASH });
  // Pass 42: append itself refuses the duplicate, so hand-chain
  // the second entry (as a forged/buggy snapshot would carry it)
  // to keep reconcile's invalid_log verdict covered.
  assert.throws(() => log.append(
    { ...fields, issuedAt: EXPIRY - 86_399, launchParamsHash: '0x' + '99'.repeat(32) }));
  const [first] = log.entries;
  const dup = {
    ...first, seq: 2, issuedAt: EXPIRY - 86_399,
    launchParamsHash: '0x' + '99'.repeat(32), prevHash: first.entryHash,
  };
  dup.entryHash = keccak256Hex(enc([
    dup.seq, dup.chainId, dup.permitAddress, dup.issuedAt, dup.launcher,
    dup.nonce, dup.expiry, dup.launchParamsHash, dup.namePairHash,
    dup.digest, dup.prevHash,
  ].join('|')));
  assert.throws(
    () => reconcileConsumedEvents([decode()], [first, dup]),
    (e) => e.code === 'invalid_log',
  );

  // A sparse provider-heads array read as ok with no head at all.
  const fresh = evaluateFreshness({
    nowMs: 1_000_000, lastFinalizedScannedAtMs: 990_000,
    finalizedBlockTimestampMs: 990_000, stalenessBoundMs: 300_000,
    providerFinalizedHeads: [,],
  });
  assert.equal(fresh.ok, false);
});

test('pass 40: zero launcher/params-hash/expiry/hashes are decode errors', () => {
  const zeroAddrTopic = '0x' + '00'.repeat(32);
  const zeroHash = '0x' + '00'.repeat(32);
  const bad = [
    { topics: [PERMIT_CONSUMED_TOPIC0, zeroAddrTopic, PARAMS_HASH] },
    { topics: [PERMIT_CONSUMED_TOPIC0, rawLog().topics[1], zeroHash] },
    { data: '0x' + word(1) + word(0) }, // expiry 0 can never be consumed
    { transactionHash: zeroHash },
    { blockHash: zeroHash },
  ];
  for (const overrides of bad) {
    assert.throws(
      () => decode(overrides),
      (e) => e instanceof ConsumedReaderError && e.code === 'decode_error',
      JSON.stringify(overrides),
    );
  }
  // Nonce 0 stays decodable (pass 23: compromised-key consumption
  // is real chain state the alarm must see).
  assert.equal(decode({ data: '0x' + word(0) + word(EXPIRY) }).nonce, '0');
});

test('pass 43: zero head/expiry/params and malformed prefix entries fail closed', () => {
  const zeroHash = '0x' + '00'.repeat(32);
  const head = '0x' + 'aa'.repeat(32);
  const base = {
    nowMs: 1_000_000, lastFinalizedScannedAtMs: 990_000,
    finalizedBlockTimestampMs: 990_000, stalenessBoundMs: 300_000,
    providerFinalizedHeads: [head],
  };
  // Providers agreeing on the zero hash is not agreement.
  assert.equal(
    evaluateFreshness({ ...base, providerFinalizedHeads: [zeroHash, zeroHash] }).ok,
    false,
  );
  // Negative epoch-ms timestamps never read as fresh.
  assert.equal(evaluateFreshness({
    ...base, nowMs: 0, lastFinalizedScannedAtMs: -1000,
    finalizedBlockTimestampMs: -1000,
  }).ok, false);
  // Reconcile rejects the zero shapes the decoder rejects.
  const event = decode();
  for (const bad of [{ expiry: '0' }, { launchParamsHash: zeroHash }]) {
    assert.throws(
      () => reconcileConsumedEvents([{ ...event, ...bad }], []),
      (e) => e instanceof ConsumedReaderError && e.code === 'decode_error',
    );
  }
  // Above-uint64 placement / zero hashes are omitted from alerts.
  const r = reconcileConsumedEvents([{
    ...event, blockNumber: '99999999999999999999',
    blockHash: zeroHash, transactionHash: zeroHash,
  }], []);
  assert.equal('blockNumber' in r.alerts[0], false);
  assert.equal('blockHash' in r.alerts[0], false);
  assert.equal('transactionHash' in r.alerts[0], false);
  // A malformed trusted-prefix entry is invalid_log, not a raw
  // error from consumedKey.
  assert.throws(
    () => reconcileConsumedEvents([], [{ entryHash: head }], {
      verifiedLogPrefix: { length: 1, tip: head },
    }),
    (e) => e instanceof ConsumedReaderError && e.code === 'invalid_log',
  );
});
