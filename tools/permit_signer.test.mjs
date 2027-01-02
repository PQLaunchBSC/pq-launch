// Tests for tools/keccak.mjs + tools/permit_signer.mjs.
// Run: node --test tools/permit_signer.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keccak256, keccak256Hex, bytesToHex } from './keccak.mjs';
import {
  DOMAIN_HASH,
  launchParamsHash,
  permitDigest,
  IssuanceLog,
  verifyIssuanceLog,
  issuePermit,
  consumedKey,
  namePairHash,
} from './permit_signer.mjs';
import { PermitRequestError } from './permit_request.mjs';

const LAUNCHER = '0x1111111111111111111111111111111111111111';
const OTHER = '0x2222222222222222222222222222222222222222';
const PERMIT_ADDR = '0x3333333333333333333333333333333333333333';
const META = '0x' + 'ab'.repeat(32);
const NOW = 1_800_000_000;
const enc = (s) => new TextEncoder().encode(s);

function goodRequest(overrides = {}) {
  return {
    name: 'Quantum Cat',
    symbol: 'QCAT',
    totalSupply: 1_000_000_000n * 10n ** 18n,
    creator: LAUNCHER,
    launcher: LAUNCHER,
    metadataHash: META,
    ...overrides,
  };
}

// Fake authority signer: records what it was asked to sign, returns a
// deterministic stand-in signature. Real ML-DSA-65 signing is injected
// by production wiring, never by this module.
function fakeSigner() {
  const calls = [];
  const sign = (digestBytes) => {
    calls.push(bytesToHex(digestBytes));
    // ML-DSA-65-sized stand-in (3309 bytes), deterministic in the digest.
    return '0x' + bytesToHex(keccak256(digestBytes)).slice(2).repeat(104).slice(0, 6618);
  };
  return { sign, calls };
}

test('keccak-256 known-answer vectors', () => {
  assert.equal(
    keccak256Hex(enc('')),
    '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  );
  assert.equal(
    keccak256Hex(enc('abc')),
    '0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45',
  );
  // 200 bytes of 0x61 crosses the 136-byte rate boundary (multi-block
  // absorb). Expected value cross-checked with Foundry `cast keccak`.
  assert.equal(
    keccak256Hex(new Uint8Array(200).fill(0x61)),
    '0x96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d',
  );
  assert.notEqual(keccak256Hex(enc('a'.repeat(135))), keccak256Hex(enc('a'.repeat(136))));
  assert.notEqual(keccak256Hex(enc('a'.repeat(136))), keccak256Hex(enc('a'.repeat(137))));
});

test('pass 48: keccak/bytesToHex snapshot real bytes, not subclass iterator or shadowed length', () => {
  class Evil extends Uint8Array {
    *[Symbol.iterator]() { yield 256; yield -1; }
  }
  const evil = new Evil([1, 2, 3]);
  assert.equal(bytesToHex(evil), '0x010203');
  assert.equal(keccak256Hex(evil), keccak256Hex(new Uint8Array([1, 2, 3])));
  const shadowed = new Uint8Array([1, 2, 3]);
  Object.defineProperty(shadowed, 'length', { value: 999 });
  assert.equal(bytesToHex(shadowed), '0x010203');
  assert.equal(keccak256Hex(shadowed), keccak256Hex(new Uint8Array([1, 2, 3])));
});

test('params hash and digest bind every field', () => {
  const base = launchParamsHash(goodRequest());
  for (const change of [
    { name: 'Quantum Dog' },
    { symbol: 'QDOG' },
    { totalSupply: 10n ** 21n },
    { creator: OTHER, launcher: OTHER },
    { metadataHash: '0x' + 'cd'.repeat(32) },
  ]) {
    assert.notEqual(launchParamsHash(goodRequest(change)), base);
  }
  const d = { chainId: 97, permitAddress: PERMIT_ADDR, launcher: LAUNCHER, paramsHash: base, nonce: 1n, expiry: NOW + 86400 };
  const baseDigest = permitDigest(d);
  for (const change of [
    { chainId: 56 },
    { permitAddress: OTHER },
    { launcher: OTHER },
    { paramsHash: launchParamsHash(goodRequest({ symbol: 'QDOG' })) },
    { nonce: 2n },
    { expiry: NOW + 86401 },
  ]) {
    assert.notEqual(permitDigest({ ...d, ...change }), baseDigest);
  }
  // Fixed vectors cross-checked against Foundry cast (abi-encode + keccak),
  // i.e. independent of this module's own encoding code.
  assert.equal(DOMAIN_HASH, '0x8addd59aa9246d9befbc51ce80a6e5a9613ebab228b209dd9d2098f1c3577a5e');
  assert.equal(base, '0x5275707a1334a7de43e541050febcee2db432277113661ef941bf02a8cab66bc');
  assert.equal(baseDigest, '0xaffff66135e8424d36ec19944922c211e5693761c870b68f14a63aa6f37dfb7f');
});

test('issuePermit end to end: signer sees only the recomputed digest', () => {
  const log = new IssuanceLog();
  const { sign, calls } = fakeSigner();
  const out = issuePermit({
    request: goodRequest(),
    chainId: 97,
    permitAddress: PERMIT_ADDR,
    nowSeconds: NOW,
    sign,
    log,
  });
  assert.equal(out.permit.launcher, LAUNCHER);
  assert.equal(out.permit.nonce, 1n);
  assert.equal(out.permit.expiry, NOW + 24 * 60 * 60);
  assert.equal(out.permit.launchParamsHash, launchParamsHash(goodRequest()));
  assert.equal(
    out.digest,
    permitDigest({
      chainId: 97,
      permitAddress: PERMIT_ADDR,
      launcher: LAUNCHER,
      paramsHash: out.permit.launchParamsHash,
      nonce: 1n,
      expiry: NOW + 24 * 60 * 60,
    }),
  );
  assert.deepEqual(calls, [out.digest]); // signed exactly the recomputed digest, once
  assert.equal(log.entries.length, 1);
  assert.equal(log.entries[0].digest, out.digest);
  assert.equal('signature' in log.entries[0], false); // log never carries the signature
  assert.deepEqual(verifyIssuanceLog(log.entries), { ok: true });
});

test('caller-supplied digest/nonce/expiry/signature are rejected, nothing signed or logged', () => {
  for (const field of ['digest', 'signature', 'launchParamsHash', 'nonce', 'expiry']) {
    const log = new IssuanceLog();
    const { sign, calls } = fakeSigner();
    assert.throws(
      () =>
        issuePermit({
          request: goodRequest({ [field]: '0x' + '00'.repeat(32) }),
          chainId: 97,
          permitAddress: PERMIT_ADDR,
          nowSeconds: NOW,
          sign,
          log,
        }),
      (err) => err instanceof PermitRequestError && err.code === 'invalid_params',
    );
    assert.equal(calls.length, 0);
    assert.equal(log.entries.length, 0);
  }
});

test('policy is enforced from the log: live permit blocks, consumption frees, nonce increments', () => {
  const log = new IssuanceLog();
  const { sign } = fakeSigner();
  const issue = (nowSeconds, consumed) =>
    issuePermit({ request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR, nowSeconds, sign, log, consumed });

  issue(NOW, new Set());
  // Second request while the first permit is live and unconsumed: refused.
  assert.throws(
    () => issue(NOW + 60, new Set()),
    (err) => err instanceof PermitRequestError && err.code === 'live_permit_exists',
  );
  assert.equal(log.entries.length, 1);
  // Once consumed on chain, a new permit issues with the next nonce.
  const second = issue(NOW + 120, new Set([consumedKey(97, PERMIT_ADDR, LAUNCHER, 1)]));
  assert.equal(second.permit.nonce, 2n);
  assert.equal(log.entries.length, 2);
  assert.deepEqual(verifyIssuanceLog(log.entries), { ok: true });
});

test('log hash chain detects tampering and round-trips through JSONL', () => {
  const log = new IssuanceLog();
  const { sign } = fakeSigner();
  issuePermit({ request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR, nowSeconds: NOW, sign, log });
  issuePermit({
    request: goodRequest({ creator: OTHER, launcher: OTHER }),
    chainId: 97,
    permitAddress: PERMIT_ADDR,
    nowSeconds: NOW + 1,
    sign,
    log,
  });

  const restored = IssuanceLog.fromJSONL(log.toJSONL());
  assert.deepEqual(restored.entries, log.entries);

  const tampered = log.entries;
  tampered[0] = { ...tampered[0], launcher: OTHER }; // rewrite history
  assert.deepEqual(verifyIssuanceLog(tampered), { ok: false, badSeq: 1 });
  assert.throws(
    () => IssuanceLog.fromJSONL(tampered.map((e) => JSON.stringify(e)).join('\n')),
    (err) => err instanceof PermitRequestError && err.code === 'invalid_log',
  );
});

test('signer failure leaves no log entry and burns no nonce', () => {
  const log = new IssuanceLog();
  assert.throws(
    () =>
      issuePermit({
        request: goodRequest(),
        chainId: 97,
        permitAddress: PERMIT_ADDR,
        nowSeconds: NOW,
        sign: () => 'not-hex',
        log,
      }),
    (err) => err instanceof PermitRequestError && err.code === 'signer_error',
  );
  assert.equal(log.entries.length, 0);
  const { sign } = fakeSigner();
  const out = issuePermit({ request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR, nowSeconds: NOW, sign, log });
  assert.equal(out.permit.nonce, 1n);
});

test('rotation: log is namespaced by permit contract, nonce restarts, daily cap does not', () => {
  const NEW_PERMIT = '0x4444444444444444444444444444444444444444';
  const THIRD_PERMIT = '0x5555555555555555555555555555555555555555';
  const FOURTH_PERMIT = '0x6666666666666666666666666666666666666666';
  const log = new IssuanceLog();
  const { sign } = fakeSigner();
  const issue = (permitAddress, nowSeconds, consumed = new Set()) =>
    issuePermit({ request: goodRequest(), chainId: 97, permitAddress, nowSeconds, sign, log, consumed });

  const oldStack = issue(PERMIT_ADDR, NOW);
  assert.equal(oldStack.permit.nonce, 1n);
  assert.equal(log.entries[0].chainId, 97);
  assert.equal(log.entries[0].permitAddress, PERMIT_ADDR);

  // The old-stack permit is still live and unconsumed, but rotation
  // redeployed LaunchPermit: issuance on the new stack is not blocked
  // and its nonce sequence restarts at 1, matching the new contract.
  const newStack = issue(NEW_PERMIT, NOW + 60);
  assert.equal(newStack.permit.nonce, 1n);

  // A consumed event from the old stack must not free the new stack's
  // live permit (same launcher + nonce, different namespace).
  assert.throws(
    () => issue(NEW_PERMIT, NOW + 120, new Set([consumedKey(97, PERMIT_ADDR, LAUNCHER, 1)])),
    (err) => err instanceof PermitRequestError && err.code === 'live_permit_exists',
  );

  // But the rolling daily cap counts across namespaces: old + new +
  // third = 3 permits in 24h, so a fourth stack is still rate-limited.
  issue(THIRD_PERMIT, NOW + 180);
  assert.throws(
    () => issue(FOURTH_PERMIT, NOW + 240),
    (err) => err instanceof PermitRequestError && err.code === 'rate_limited',
  );
  assert.equal(log.entries.length, 3);
  assert.deepEqual(verifyIssuanceLog(log.entries), { ok: true });
  assert.deepEqual(IssuanceLog.fromJSONL(log.toJSONL()).entries, log.entries);
});

test('namespace is inside the hash chain; legacy unnamespaced entries are rejected', () => {
  const log = new IssuanceLog();
  const { sign } = fakeSigner();
  issuePermit({ request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR, nowSeconds: NOW, sign, log });

  // Rewriting which deployment an entry belongs to breaks the chain.
  const moved = log.entries;
  moved[0] = { ...moved[0], permitAddress: OTHER };
  assert.deepEqual(verifyIssuanceLog(moved), { ok: false, badSeq: 1 });

  // Pre-namespacing entries are refused outright, not reinterpreted.
  const legacy = log.entries;
  delete legacy[0].chainId;
  delete legacy[0].permitAddress;
  assert.deepEqual(verifyIssuanceLog(legacy), { ok: false, badSeq: 1 });
  assert.throws(
    () => IssuanceLog.fromJSONL(legacy.map((e) => JSON.stringify(e)).join('\n')),
    (err) => err instanceof PermitRequestError && err.code === 'invalid_log',
  );
});

test('short signature is rejected before logging, slot not burned (pass 12)', () => {
  const log = new IssuanceLog();
  assert.throws(
    () => issuePermit({
      request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR,
      nowSeconds: NOW, sign: () => '0x' + 'ab'.repeat(64), log,
    }),
    (err) => err instanceof PermitRequestError && err.code === 'signer_error',
  );
  assert.equal(log.entries.length, 0);
});

test('pass 17: append refuses malformed fields instead of chaining an unverifiable entry', () => {
  const log = new IssuanceLog();
  const good = {
    chainId: 97, permitAddress: PERMIT_ADDR, issuedAt: NOW, launcher: LAUNCHER,
    nonce: 1n, expiry: NOW + 3600, launchParamsHash: META, namePairHash: META, digest: META,
  };
  for (const bad of [
    { ...good, issuedAt: '1|evil' },
    { ...good, launcher: 42 },
    { ...good, launcher: '0x' + '00'.repeat(20) },
    { ...good, nonce: '0' },
    { ...good, nonce: 'x' },
    { ...good, expiry: NOW },
    { ...good, launchParamsHash: 'junk' },
    { ...good, namePairHash: 'junk' },
    { ...good, namePairHash: undefined },
    { ...good, digest: 'junk' },
    null,
  ]) {
    assert.throws(
      () => log.append(bad),
      (err) => err instanceof PermitRequestError && err.code === 'invalid_params',
    );
  }
  assert.equal(log.entries.length, 0);
  log.append(good);
  assert.deepEqual(verifyIssuanceLog(log.entries), { ok: true });
  // A snapshot entry with expiry <= issuedAt or a zero/leading-zero
  // nonce is not well-formed even if its hash chain recomputes.
  const tampered = log.entries;
  tampered[0] = { ...tampered[0], nonce: '01' };
  assert.equal(verifyIssuanceLog(tampered).ok, false);
});

test('pass 19: namePairHash binds the skeleton pair; entry carries it in the chain', () => {
  assert.equal(namePairHash('Quantum Cat', 'QCAT'), namePairHash('quantum-cat', 'qcat'));
  assert.notEqual(namePairHash('Quantum Cat', 'QCAT'), namePairHash('Quantum Cat', 'QCAT2'));
  assert.notEqual(namePairHash('Quantum Cat', 'QCAT'), namePairHash('Quantum Dog', 'QCAT'));
  // Boundary cannot shift: name/symbol split is part of the hash.
  assert.notEqual(namePairHash('QuantumC', 'ATQCAT'), namePairHash('Quantum Cat', 'QCAT'));
  const log = new IssuanceLog();
  const issued = issuePermit({
    request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR,
    nowSeconds: NOW, sign: () => '0x' + 'ab'.repeat(3309), log,
  });
  assert.equal(issued.logEntry.namePairHash, namePairHash('Quantum Cat', 'QCAT'));
  assert.deepEqual(verifyIssuanceLog(log.entries), { ok: true });
  // Rewriting the reservation hash breaks the chain like any field.
  const tampered = log.entries;
  tampered[0] = { ...tampered[0], namePairHash: namePairHash('Other', 'OTH') };
  assert.equal(verifyIssuanceLog(tampered).ok, false);
  // Pre-pass-19 entries (no namePairHash) are rejected, not
  // reinterpreted: no production log exists yet.
  const legacy = log.entries;
  delete legacy[0].namePairHash;
  assert.equal(verifyIssuanceLog(legacy).ok, false);
});

test('pass 27: launcher index drives issuance; reload and rotation keep nonce/live rules', () => {
  const log = new IssuanceLog();
  const { sign } = fakeSigner();
  const issue = (over = {}) => issuePermit({
    request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR,
    nowSeconds: NOW, sign, log, ...over,
  });
  assert.equal(issue().permit.nonce, 1n);
  // Live slot still enforced from the index alone.
  assert.throws(() => issue({ nowSeconds: NOW + 60 }),
    (err) => err.code === 'live_permit_exists');
  assert.equal(log.entriesForLauncher(LAUNCHER).length, 1);
  assert.equal(log.entriesForLauncher(OTHER).length, 0);
  assert.equal(log.nextNonceFor(97, PERMIT_ADDR, LAUNCHER), 2n);
  // Rotation namespace restarts nonce at 1; daily cap still counts.
  const rotated = issuePermit({
    request: goodRequest({ name: 'Quantum Dog', symbol: 'QDOG' }),
    chainId: 97, permitAddress: OTHER, nowSeconds: NOW + 120, sign, log,
  });
  assert.equal(rotated.permit.nonce, 1n);
  // Reloaded log rebuilds the index: live slot + nonce survive.
  const reloaded = IssuanceLog.fromJSONL(log.toJSONL());
  assert.equal(reloaded.entriesForLauncher(LAUNCHER).length, 2);
  assert.equal(reloaded.nextNonceFor(97, PERMIT_ADDR, LAUNCHER), 2n);
  assert.throws(
    () => issuePermit({
      request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR,
      nowSeconds: NOW + 180, sign, log: reloaded,
    }),
    (err) => err.code === 'live_permit_exists',
  );
});

test('pass 27: log nonce width capped; digest inputs and consumed set validated', () => {
  const log = new IssuanceLog();
  const entry = {
    chainId: 97, permitAddress: PERMIT_ADDR, issuedAt: NOW, launcher: LAUNCHER,
    nonce: '9'.repeat(100000), expiry: NOW + 3600,
    launchParamsHash: '0x' + '11'.repeat(32),
    namePairHash: '0x' + '22'.repeat(32), digest: '0x' + '33'.repeat(32),
  };
  assert.throws(() => log.append(entry), (err) => err.code === 'invalid_params');
  assert.equal(log.length, 0);
  const d = {
    chainId: 97, permitAddress: PERMIT_ADDR, launcher: LAUNCHER,
    paramsHash: '0x' + '11'.repeat(32), nonce: 1n, expiry: NOW + 3600,
  };
  for (const bad of [{ paramsHash: '0x11' }, { nonce: -1n }, { nonce: 0n },
    { nonce: '' }, { chainId: 0 }, { permitAddress: '0xzz' }, null]) {
    assert.throws(() => permitDigest(bad === null ? null : { ...d, ...bad }),
      (err) => err instanceof PermitRequestError && err.code === 'invalid_params');
  }
  const { sign, calls } = fakeSigner();
  assert.throws(
    () => issuePermit({
      request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR,
      nowSeconds: NOW, sign, log: new IssuanceLog(), consumed: [],
    }),
    (err) => err.code === 'invalid_params',
  );
  // Expiry overflow refuses before the signer is ever called.
  assert.throws(
    () => issuePermit({
      request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR,
      nowSeconds: Number.MAX_SAFE_INTEGER - 10, sign, log: new IssuanceLog(),
    }),
    (err) => err.code === 'invalid_params',
  );
  assert.equal(calls.length, 0);
});

test('pass 33: helper inputs validated; log accessors fail closed', () => {
  const bad = (fn) => assert.throws(fn,
    (err) => err instanceof PermitRequestError && err.code === 'invalid_params');
  // Garbage pairs collided on one reservation hash; unbounded
  // strings paid full skeletoning on the raw request path.
  bad(() => namePairHash(null, undefined));
  bad(() => namePairHash('x'.repeat(513), 'QCAT'));
  bad(() => namePairHash('Quantum Cat', 'x'.repeat(129)));
  assert.match(namePairHash('Quantum Cat', 'QCAT'), /^0x[0-9a-f]{64}$/);
  // Only canonical consumed keys are minted; nonce 0 stays legal.
  bad(() => consumedKey('97', PERMIT_ADDR, LAUNCHER, '1'));
  bad(() => consumedKey(97, PERMIT_ADDR, LAUNCHER, '9'.repeat(100)));
  bad(() => consumedKey(97, { toString: () => PERMIT_ADDR }, LAUNCHER, '1'));
  assert.equal(consumedKey(97, PERMIT_ADDR, LAUNCHER, 0),
    `97:${PERMIT_ADDR}:${LAUNCHER}:0`);
  // Malformed launcher/namespace no longer reads as empty history
  // or a fresh nonce sequence.
  const log = new IssuanceLog();
  bad(() => log.entriesForLauncher(123));
  bad(() => log.nextNonceFor('x', 'y', 'z'));
  bad(() => log.nextNonceFor(97, '0x' + '00'.repeat(20), LAUNCHER));
  assert.equal(log.nextNonceFor(97, PERMIT_ADDR, LAUNCHER), 1n);
  // Never-throws verify + one error shape for a corrupt log file.
  assert.deepEqual(verifyIssuanceLog([], null), { ok: false, badSeq: 1 });
  assert.throws(() => IssuanceLog.fromJSONL(null),
    (err) => err.code === 'invalid_log');
  assert.throws(() => IssuanceLog.fromJSONL('{not json}\n'),
    (err) => err.code === 'invalid_log');
  // Unknown request fields refuse before signing.
  const { sign, calls } = fakeSigner();
  bad(() => issuePermit({
    request: goodRequest({ chainId: 56 }), chainId: 97,
    permitAddress: PERMIT_ADDR, nowSeconds: NOW, sign, log: new IssuanceLog(),
  }));
  assert.equal(calls.length, 0);
});

test('pass 42: custom policy threading, signer throw, log dup/TTL, verify never throws', () => {
  const loose = {
    permitTtlSeconds: 86400, maxPermitsPerLauncherPerDay: 3,
    rateWindowSeconds: 86400, maxNameLength: 100, maxSymbolLength: 32,
    maxTotalSupply: 10n ** 30n, minTotalSupply: 10n ** 21n,
  };
  const longReq = goodRequest({ name: 'N'.repeat(80), symbol: 'S'.repeat(20) });
  // Hash + issuance honor the operator policy instead of defaults.
  assert.match(launchParamsHash(longReq, loose), /^0x[0-9a-f]{64}$/);
  const { sign } = fakeSigner();
  const out = issuePermit({
    request: longReq, chainId: 97, permitAddress: PERMIT_ADDR,
    nowSeconds: NOW, sign, log: new IssuanceLog(), policy: loose,
  });
  assert.equal(out.logEntry.seq, 1);
  // Throwing signer surfaces signer_error, logs nothing.
  const log2 = new IssuanceLog();
  assert.throws(() => issuePermit({
    request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR,
    nowSeconds: NOW, sign: () => { throw new Error('hsm detail'); }, log: log2,
  }), (err) => err instanceof PermitRequestError && err.code === 'signer_error' &&
    !err.message.includes('hsm'));
  assert.equal(log2.length, 0);
  // Append refuses duplicate nonce and >30d expiry span.
  const log3 = new IssuanceLog();
  const fields = {
    chainId: 97, permitAddress: PERMIT_ADDR, issuedAt: NOW,
    launcher: LAUNCHER, nonce: 1n, expiry: NOW + 86400,
    launchParamsHash: META, namePairHash: META, digest: META,
  };
  log3.append(fields);
  assert.throws(() => log3.append(fields),
    (err) => err.code === 'invalid_params');
  assert.throws(() => log3.append({ ...fields, nonce: 2n, expiry: NOW + 31 * 86400 }),
    (err) => err.code === 'invalid_params');
  // Same nonce on another deployment is a different namespace.
  assert.equal(log3.append({ ...fields, permitAddress: OTHER }).seq, 2);
  // Verify never throws on getters/Proxies, flags duplicate nonce.
  const evil = {};
  Object.defineProperty(evil, 'seq', { enumerable: true, get() { throw new Error('x'); } });
  for (const k of ['chainId', 'permitAddress', 'issuedAt', 'launcher', 'nonce',
    'expiry', 'launchParamsHash', 'namePairHash', 'digest', 'prevHash', 'entryHash']) {
    evil[k] = 1;
  }
  assert.equal(verifyIssuanceLog([evil]).ok, false);
  const evilOpt = {};
  Object.defineProperty(evilOpt, 'startSeq', { get() { throw new Error('y'); } });
  assert.deepEqual(verifyIssuanceLog([], evilOpt), { ok: false, badSeq: 1 });
  assert.equal(verifyIssuanceLog(new Proxy([], { get() { throw new Error('z'); } })).ok, false);
  const dupLog = new IssuanceLog();
  dupLog.append(fields);
  const [e1] = dupLog.entries;
  assert.equal(verifyIssuanceLog([e1]).ok, true);
  // A re-sequenced duplicate-nonce entry fails verification
  // (hash mismatch and/or the duplicate-nonce check).
  assert.throws(() => IssuanceLog.fromJSONL(
    [e1, { ...e1, seq: 2, prevHash: e1.entryHash }]
      .map((e) => JSON.stringify(e)).join('\n')),
    (err) => err.code === 'invalid_log');
});

test('pass 52: signing core screens reserved names/brands itself', () => {
  const log = new IssuanceLog();
  const { sign, calls } = fakeSigner();
  for (const over of [{ name: 'Binance', symbol: 'BNB' },
                      { name: 'Quantum Cat', symbol: 'BNB' }]) {
    assert.throws(() => issuePermit({
      request: goodRequest(over), chainId: 97, permitAddress: PERMIT_ADDR,
      nowSeconds: NOW, sign, log,
    }), (e) => e.code === 'name_screening_failed');
  }
  // Nothing signed, nothing logged, no slot burned.
  assert.equal(calls.length, 0);
  assert.equal(log.entries.length, 0);
});

test('pass 54: duplicate JSON keys in a log line refuse to load', () => {
  const log = new IssuanceLog();
  const { sign } = fakeSigner();
  issuePermit({ request: goodRequest(), chainId: 97, permitAddress: PERMIT_ADDR, nowSeconds: NOW, sign, log });
  const line = log.toJSONL().trim();
  // Same value twice: JSON.parse yields the identical, chain-valid
  // entry, so only the duplicate-key check can refuse it — a
  // first-wins reader must never see a different history.
  const dup = line.replace('"seq":1', '"seq":1,"seq":1');
  assert.notEqual(dup, line);
  assert.throws(
    () => IssuanceLog.fromJSONL(dup + '\n'),
    (err) => err.code === 'invalid_log' && /duplicate object keys/.test(err.message),
  );
  // The clean line still loads.
  assert.equal(IssuanceLog.fromJSONL(line + '\n').entries.length, 1);
});
