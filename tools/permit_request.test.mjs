// Tests for tools/permit_request.mjs. Run: node --test tools/permit_request.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  POLICY,
  PermitRequestError,
  validateLaunchParams,
  checkIssuanceAllowed,
  nextNonce,
} from './permit_request.mjs';

const LAUNCHER = '0x1111111111111111111111111111111111111111';
const OTHER = '0x2222222222222222222222222222222222222222';
const META = '0x' + 'ab'.repeat(32);
const NOW = 1_800_000_000;

function goodParams(overrides = {}) {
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

function expectCode(code, fn) {
  assert.throws(fn, (err) => err instanceof PermitRequestError && err.code === code);
}

test('valid params pass and are normalized', () => {
  const p = validateLaunchParams(goodParams({ creator: LAUNCHER.toUpperCase().replace('0X', '0x') }));
  assert.equal(p.name, 'Quantum Cat');
  assert.equal(p.launcher, LAUNCHER);
  assert.equal(p.metadataHash, META);
});

test('rejects empty/oversized/invisible-char name and symbol', () => {
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ name: '  ' })));
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ name: 'x'.repeat(65) })));
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ symbol: 'X'.repeat(17) })));
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ name: 'USD\u202ET' })));
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ symbol: ' QCAT' })));
});

test('rejects bad supply', () => {
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ totalSupply: 0n })));
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams({ totalSupply: 10n ** 30n + 1n })));
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ totalSupply: 1e27 })));
});

test('rejects creator != launcher, zero addresses, zero metadata hash', () => {
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ creator: OTHER })));
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams({ creator: '0x' + '0'.repeat(40), launcher: '0x' + '0'.repeat(40) })));
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams({ metadataHash: '0x' + '0'.repeat(64) })));
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ metadataHash: 'ipfs://x' })));
});

test('issuance: expiry is now + TTL with empty history', () => {
  const grant = checkIssuanceAllowed([], LAUNCHER, NOW);
  assert.equal(grant.expiry, NOW + POLICY.permitTtlSeconds);
  assert.equal(grant.launcher, LAUNCHER);
});

test('issuance: a live unconsumed permit blocks a second one', () => {
  const history = [{ launcher: LAUNCHER, issuedAt: NOW - 60, expiry: NOW + 3600, consumed: false, nonce: 1n }];
  expectCode('live_permit_exists', () => checkIssuanceAllowed(history, LAUNCHER, NOW));
  // Consumed or expired permits free the slot.
  history[0].consumed = true;
  assert.equal(checkIssuanceAllowed(history, LAUNCHER, NOW).issuedAt, NOW);
  history[0].consumed = false;
  history[0].expiry = NOW - 1;
  assert.equal(checkIssuanceAllowed(history, LAUNCHER, NOW).issuedAt, NOW);
  // Another launcher is unaffected.
  history[0].expiry = NOW + 3600;
  assert.equal(checkIssuanceAllowed(history, OTHER, NOW).issuedAt, NOW);
});

test('issuance: rolling daily cap counts consumed permits too', () => {
  const history = [0, 1, 2].map((i) => ({
    launcher: LAUNCHER,
    issuedAt: NOW - 3600 - i,
    expiry: NOW - 60,
    consumed: true,
    nonce: BigInt(i + 1),
  }));
  expectCode('rate_limited', () => checkIssuanceAllowed(history, LAUNCHER, NOW));
  // Records older than the window stop counting.
  history.forEach((r) => { r.issuedAt = NOW - POLICY.rateWindowSeconds - 1; });
  assert.equal(checkIssuanceAllowed(history, LAUNCHER, NOW).issuedAt, NOW);
});

test('nextNonce is monotonic per launcher and starts at 1', () => {
  assert.equal(nextNonce([], LAUNCHER), 1n);
  const history = [
    { launcher: LAUNCHER, nonce: 1n },
    { launcher: LAUNCHER, nonce: 5 },
    { launcher: OTHER, nonce: 99n },
  ];
  assert.equal(nextNonce(history, LAUNCHER), 6n);
  assert.equal(nextNonce(history, OTHER), 100n);
});

test('future-dated history still counts toward the daily cap (pass 12)', () => {
  // Clock rollback / restored backup: records issued "in the future"
  // relative to now must not reset the anti-spam budget.
  const history = [1, 2, 3].map(() => ({
    launcher: LAUNCHER,
    issuedAt: NOW + 3600,
    expiry: NOW + 3600 + 86400,
    consumed: true,
  }));
  expectCode('rate_limited', () => checkIssuanceAllowed(history, LAUNCHER, NOW));
});

test('rejects lone surrogates in name/symbol (pass 13)', () => {
  // JSON can carry "\ud800"; it has no UTF-8 encoding and TextEncoder
  // would silently sign the U+FFFD-mangled name instead.
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ name: 'Cat\uD800X' })));
  expectCode('invalid_params', () => validateLaunchParams(goodParams({ symbol: 'Q\uDC00' })));
  // A well-formed astral character (surrogate pair) is fine.
  assert.equal(validateLaunchParams(goodParams({ name: 'Cat \u{1F431}' })).name, 'Cat \u{1F431}');
});

test('mixed-case addresses must carry a valid EIP-55 checksum (pass 13)', () => {
  const checksummed = '0x52908400098527886E0F7030069857D2E4169EE7';
  const badChecksum = '0x52908400098527886e0F7030069857D2E4169EE7'; // one letter's case flipped
  const p = validateLaunchParams(goodParams({ creator: checksummed, launcher: checksummed }));
  assert.equal(p.launcher, checksummed.toLowerCase());
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams({ creator: badChecksum, launcher: badChecksum })));
  // All-lower / all-upper carry no checksum and stay accepted.
  validateLaunchParams(goodParams({
    creator: checksummed.toLowerCase(),
    launcher: '0x' + checksummed.slice(2).toUpperCase(),
  }));
});

test('pass 27: bidi isolates / separators / invisible fillers rejected in name', () => {
  for (const ch of ['\u2066', '\u2069', '\u061c', '\u2028', '\u2029', '\u00ad',
    '\u3164', '\u115f', '\u2800', '\u180e', '\u034f', '\uffa0']) {
    expectCode('invalid_params', () =>
      validateLaunchParams(goodParams({ name: `Moon${ch}Cat` })));
  }
});

test('pass 54: tag chars / variation selectors / annotation anchors rejected', () => {
  for (const ch of ['\u{e0001}', '\u{e0061}', '\u{e007f}', '\ufe00', '\ufe0f',
    '\ufff9', '\ufffa', '\ufffb']) {
    expectCode('invalid_params', () =>
      validateLaunchParams(goodParams({ name: `Moon${ch}Cat` })));
    expectCode('invalid_params', () =>
      validateLaunchParams(goodParams({ symbol: `Q${ch}CAT` })));
  }
});

test('pass 27: partial policy cannot silently disable caps; malformed history fails closed', () => {
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams({ name: 'x'.repeat(5000) }),
      { ...POLICY, maxNameLength: undefined }));
  expectCode('invalid_params', () =>
    checkIssuanceAllowed([], LAUNCHER, NOW, { ...POLICY, permitTtlSeconds: NaN }));
  // Expiry overflow refuses before any signing happens upstream.
  expectCode('invalid_params', () =>
    checkIssuanceAllowed([], LAUNCHER, Number.MAX_SAFE_INTEGER - 10));
  expectCode('invalid_history', () =>
    checkIssuanceAllowed(
      [{ launcher: LAUNCHER, issuedAt: NOW - 60, expiry: '9999999999', consumed: false }],
      LAUNCHER, NOW));
  expectCode('invalid_history', () =>
    checkIssuanceAllowed([{ launcher: 'not-an-address' }], LAUNCHER, NOW));
  expectCode('invalid_history', () => nextNonce([{ launcher: LAUNCHER }], LAUNCHER));
  expectCode('invalid_history', () =>
    nextNonce([{ launcher: LAUNCHER, nonce: '9'.repeat(100000) }], LAUNCHER));
  expectCode('invalid_history', () =>
    nextNonce([{ launcher: LAUNCHER, nonce: -5 }], LAUNCHER));
  assert.equal(nextNonce([{ launcher: LAUNCHER, nonce: '41' }], LAUNCHER), 42n);
});

test('pass 33: unknown policy/params fields and nonce exhaustion fail closed', () => {
  // Typo'd policy key silently kept the default TTL it meant to replace.
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams(), { ...POLICY, permitTtlSecond: 60 }));
  // Request-carried binding fields (chainId) are the signer's to choose.
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams({ chainId: 56 })));
  expectCode('invalid_params', () => validateLaunchParams([goodParams()]));
  // Oversized name rejected on length, before trim/spread.
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams({ name: 'x'.repeat(100000) })));
  // Nonce space exhaustion returns no unencodable max + 1.
  expectCode('invalid_history', () =>
    nextNonce([{ launcher: LAUNCHER, nonce: (2n ** 256n - 1n).toString() }], LAUNCHER));
});

test('pass 42/54: supply floor 1e21, byte caps, history expiry sanity', () => {
  // Pass 54: floor is 1e21 (1000 whole tokens), matching
  // Launchpad/TokenFactory MIN_TOTAL_SUPPLY; issuance below it must
  // refuse instead of burning a slot on a launch that reverts.
  for (const supply of [1n, 2n, 10n ** 21n - 1n]) {
    expectCode('invalid_params', () =>
      validateLaunchParams(goodParams({ totalSupply: supply })));
  }
  assert.equal(
    validateLaunchParams(goodParams({ totalSupply: 10n ** 21n })).totalSupply,
    10n ** 21n);
  // Operator policy cannot lower the floor back.
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams(), { ...POLICY, minTotalSupply: 10n ** 21n - 1n }));
  // Loosened code-point caps still obey on-chain byte caps:
  // 100 CJK chars = 300 bytes > 256; 30 CJK symbol chars = 90 > 64.
  const loose = { ...POLICY, maxNameLength: 256, maxSymbolLength: 64 };
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams({ name: '\u732b'.repeat(100) }), loose));
  expectCode('invalid_params', () =>
    validateLaunchParams(goodParams({ symbol: '\u732b'.repeat(30) }), loose));
  assert.equal(
    validateLaunchParams(goodParams({ name: 'N'.repeat(80) }), loose).name.length, 80);
  // History record expiring at/before issuance is malformed.
  expectCode('invalid_history', () => checkIssuanceAllowed(
    [{ launcher: LAUNCHER, issuedAt: NOW, expiry: NOW - 1, consumed: false }],
    LAUNCHER, NOW + 10));
  expectCode('invalid_history', () => checkIssuanceAllowed(
    [{ launcher: LAUNCHER, issuedAt: NOW, expiry: NOW, consumed: true }],
    LAUNCHER, NOW + 10));
});

test('pass 52: expiry second itself still holds the live slot', () => {
  // LaunchPermit reverts only when block.timestamp > expiry, so a
  // permit expiring exactly now can still launch this second.
  const history = [{
    launcher: LAUNCHER, issuedAt: NOW - 3600, expiry: NOW,
    consumed: false, nonce: 1n,
  }];
  expectCode('live_permit_exists', () => checkIssuanceAllowed(history, LAUNCHER, NOW));
  assert.equal(checkIssuanceAllowed(history, LAUNCHER, NOW + 1).issuedAt, NOW + 1);
});
