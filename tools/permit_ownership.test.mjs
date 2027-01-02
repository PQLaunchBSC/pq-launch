// Tests for the wallet ownership proof (permit_ownership.mjs).
// The digest + signature vector below was produced independently
// with Foundry: `cast wallet sign --data --from-file typed.json
// --private-key 0x00..01` over permitOwnershipTypedData(BASE),
// which also equals `cast wallet sign --no-hash <digest>` — so
// the EIP-712 encoding is pinned against an external
// implementation, not just against itself.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import {
  OWNERSHIP_PROOF_MAX_WINDOW_SECONDS,
  attachOwnershipProof,
  permitOwnershipDigest,
  permitOwnershipTypedData,
  recoverOwnershipSigner,
  verifyPermitOwnershipProof,
} from './permit_ownership.mjs';
import {
  TEST_ADDRESSES, signDigestWithTestKey, withOwnershipProof,
} from './permit_proof_test_helper.mjs';

const NOW = 1_800_000_000;
const BASE = {
  chainId: 97,
  permitAddress: '0x1111111111111111111111111111111111111111',
  deadline: NOW + 600,
  params: {
    name: 'Quantum Cat',
    symbol: 'QCAT',
    totalSupply: '1000000000000000000000000000',
    creator: TEST_ADDRESSES[0],
    launcher: TEST_ADDRESSES[0],
    metadataHash: '0x' + 'cd'.repeat(32),
  },
};
const CAST_DIGEST =
  '0x0e081e747a314ac1dd2df5152583284d14e91534956eb1da7a844fd8b57567c7';
const CAST_SIGNATURE =
  '0xfadc3123f60d3d66b25b117555fc4a0fd77159117f5f7dae93a74d52be720df052' +
  '7353d794e64c0f251a898885718b744f45478da0306b22fdf6e3b6fb0fca971b';
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

function verify(overrides = {}) {
  return verifyPermitOwnershipProof({
    ...BASE,
    signature: CAST_SIGNATURE,
    nowSeconds: NOW,
    ...overrides,
    params: { ...BASE.params, ...(overrides.params ?? {}) },
  });
}

test('EIP-712 digest and recovery match the Foundry cast vector', () => {
  assert.equal(permitOwnershipDigest(BASE), CAST_DIGEST);
  assert.equal(
    recoverOwnershipSigner(CAST_DIGEST, CAST_SIGNATURE),
    TEST_ADDRESSES[0].toLowerCase(),
  );
  assert.deepEqual(verify(), {
    ok: true,
    launcher: TEST_ADDRESSES[0].toLowerCase(),
  });
  const typed = permitOwnershipTypedData(BASE);
  assert.equal(typed.primaryType, 'PermitRequest');
  assert.deepEqual(typed.domain, {
    name: 'PQLaunch Permit Request',
    version: '1',
    chainId: 97,
    verifyingContract: BASE.permitAddress,
  });
  assert.equal(typed.message.totalSupply, BASE.params.totalSupply);
  assert.equal(typed.message.deadline, NOW + 600);
  // bigint supply (server side) and decimal string (frontend)
  // must hash identically.
  assert.equal(
    permitOwnershipDigest({
      ...BASE,
      params: { ...BASE.params, totalSupply: 10n ** 27n },
    }),
    CAST_DIGEST,
  );
});

test('every test key recovers to its pinned address', () => {
  for (let i = 0; i < TEST_ADDRESSES.length; i++) {
    const sig = signDigestWithTestKey(BigInt(i + 1), CAST_DIGEST);
    assert.equal(
      recoverOwnershipSigner(CAST_DIGEST, sig),
      TEST_ADDRESSES[i].toLowerCase(),
      `key ${i + 1}`,
    );
  }
});

test('proof binds every param, the chain, and the deployment', () => {
  const tampered = [
    { params: { name: 'Quantum Dog' } },
    { params: { symbol: 'QDOG' } },
    { params: { totalSupply: '2000000000000000000000000000' } },
    { params: { metadataHash: '0x' + 'ef'.repeat(32) } },
    {
      params: {
        creator: TEST_ADDRESSES[1],
        launcher: TEST_ADDRESSES[1],
      },
    },
    { deadline: NOW + 601 },
    { chainId: 56 },
    { permitAddress: '0x2222222222222222222222222222222222222222' },
  ];
  for (const overrides of tampered) {
    assert.deepEqual(
      verify(overrides),
      { ok: false, reason: 'signer_mismatch' },
      JSON.stringify(overrides),
    );
  }
  // Signed by a different wallet than the launcher.
  const body = withOwnershipProof(
    { ...BASE.params, launcher: TEST_ADDRESSES[1], creator: TEST_ADDRESSES[1] },
    { chainId: 97, permitAddress: BASE.permitAddress, now: NOW },
  );
  assert.deepEqual(
    verify({ signature: body.ownershipSignature }),
    { ok: false, reason: 'signer_mismatch' },
  );
});

test('deadline window is enforced on the server clock', () => {
  assert.deepEqual(
    verify({ nowSeconds: BASE.deadline + 1 }),
    { ok: false, reason: 'expired' },
  );
  // Exactly at the deadline still verifies.
  assert.equal(verify({ nowSeconds: BASE.deadline }).ok, true);
  // A deadline beyond the max window is refused even with a
  // valid signature over it (no stockpiled standing credential).
  const farBody = withOwnershipProof(BASE.params, {
    chainId: 97,
    permitAddress: BASE.permitAddress,
    now: NOW,
  });
  const farDeadline = NOW + OWNERSHIP_PROOF_MAX_WINDOW_SECONDS + 1;
  const farSig = signDigestWithTestKey(
    1n,
    permitOwnershipDigest({ ...BASE, deadline: farDeadline }),
  );
  assert.deepEqual(
    verify({ deadline: farDeadline, signature: farSig }),
    { ok: false, reason: 'deadline_too_far' },
  );
  const edgeDeadline = NOW + OWNERSHIP_PROOF_MAX_WINDOW_SECONDS;
  const edgeSig = signDigestWithTestKey(
    1n,
    permitOwnershipDigest({ ...BASE, deadline: edgeDeadline }),
  );
  assert.equal(
    verify({ deadline: edgeDeadline, signature: edgeSig }).ok,
    true,
  );
  assert.ok(farBody.ownershipSignature);
  for (const deadline of [String(BASE.deadline), NOW + 0.5, 0, -1, null]) {
    assert.deepEqual(
      verify({ deadline }),
      { ok: false, reason: 'malformed' },
      String(deadline),
    );
  }
});

test('malformed and malleated signatures are refused', () => {
  const r = CAST_SIGNATURE.slice(2, 66);
  const s = BigInt('0x' + CAST_SIGNATURE.slice(66, 130));
  const wordHex = (v) => v.toString(16).padStart(64, '0');
  const bad = [
    undefined,
    null,
    42,
    '',
    '0x1234',
    CAST_SIGNATURE.slice(0, -2), // 64 bytes
    CAST_SIGNATURE + '00', // 66 bytes
    '0x' + 'zz'.repeat(65),
    '0x' + wordHex(0n) + wordHex(s) + '1b', // r = 0
    '0x' + r + wordHex(0n) + '1b', // s = 0
    '0x' + wordHex(N) + wordHex(s) + '1b', // r = n
    // High-s malleated twin (same signer, other representation).
    '0x' + r + wordHex(N - s) + '1c',
    CAST_SIGNATURE.slice(0, -2) + '1d', // v = 29
    CAST_SIGNATURE.slice(0, -2) + 'ff',
  ];
  for (const signature of bad) {
    assert.deepEqual(
      verify({ signature }),
      { ok: false, reason: 'malformed' },
      String(signature).slice(0, 40),
    );
    assert.equal(recoverOwnershipSigner(CAST_DIGEST, signature), null);
  }
  // v as 0/1 recovery id is the same signature some signers emit.
  assert.equal(
    verify({ signature: CAST_SIGNATURE.slice(0, -2) + '00' }).ok,
    true,
  );
  // Garbage argument shapes never throw.
  for (const args of [null, undefined, 42, {}, { params: null }]) {
    assert.equal(verifyPermitOwnershipProof(args).ok, false);
  }
  const evil = { ...BASE, signature: CAST_SIGNATURE, nowSeconds: NOW };
  Object.defineProperty(evil, 'params', {
    get() { throw new Error('boom'); },
  });
  assert.deepEqual(
    verifyPermitOwnershipProof(evil),
    { ok: false, reason: 'malformed' },
  );
});

test('typed-data builder refuses doomed or ambiguous requests', () => {
  const bad = [
    { chainId: 0 },
    { chainId: 97.5 },
    { permitAddress: '0x' + '00'.repeat(20) },
    { deadline: 0 },
    { params: { ...BASE.params, creator: TEST_ADDRESSES[1] } },
    // Pass 54: just below the 1e21 launch floor.
    { params: { ...BASE.params, totalSupply: 10n ** 21n - 1n } },
    { params: { ...BASE.params, totalSupply: (10n ** 21n - 1n).toString() } },
    { params: { ...BASE.params, totalSupply: '01' } },
    { params: { ...BASE.params, totalSupply: '9'.repeat(79) } },
    { params: { ...BASE.params, metadataHash: '0x' + '00'.repeat(32) } },
    { params: { ...BASE.params, name: 'Bad\uD800Name' } },
    { params: { ...BASE.params, name: 'x'.repeat(513) } },
    { params: { ...BASE.params, launcher: '0x1234' } },
  ];
  for (const overrides of bad) {
    assert.throws(
      () => permitOwnershipTypedData({ ...BASE, ...overrides }),
      JSON.stringify(overrides, (k, v) =>
        typeof v === 'bigint' ? v.toString() : v).slice(0, 60),
    );
  }
  // Pass 54: exactly at the 1e21 floor is accepted (bigint + string).
  for (const totalSupply of [10n ** 21n, (10n ** 21n).toString()]) {
    assert.equal(
      permitOwnershipTypedData({
        ...BASE, params: { ...BASE.params, totalSupply },
      }).message.totalSupply,
      (10n ** 21n).toString(),
    );
  }
});

test('attachOwnershipProof shape-checks the wallet return', () => {
  const request = { ...BASE.params };
  const attached = attachOwnershipProof(request, {
    deadline: BASE.deadline,
    signature: CAST_SIGNATURE.toUpperCase().replace('0X', '0x'),
  });
  assert.equal(attached.ownershipDeadline, BASE.deadline);
  assert.equal(attached.ownershipSignature, CAST_SIGNATURE);
  assert.equal(attached.name, BASE.params.name);
  for (const proof of [
    { deadline: BASE.deadline, signature: '0x1234' },
    { deadline: BASE.deadline, signature: null },
    { deadline: 'soon', signature: CAST_SIGNATURE },
    null,
  ]) {
    assert.throws(() => attachOwnershipProof(request, proof));
  }
});

test('page signs the proof before POSTing and verifies locally', () => {
  const app = readFileSync(new URL('../web/app.mjs', import.meta.url), 'utf8');
  const launchBody = app.slice(app.indexOf('async function launch()'));
  const signAt = launchBody.indexOf('eth_signTypedData_v4');
  const postAt = launchBody.indexOf('/permits`');
  assert.ok(signAt !== -1 && signAt < postAt);
  // Authority-pk fetch precedes the wallet popup; account/chain
  // re-asserted immediately before signing; signer recovered
  // locally before the POST.
  assert.ok(launchBody.indexOf('/authority-pk') < signAt);
  assert.ok(launchBody.lastIndexOf('await assertWallet()', signAt) !== -1);
  const recoverAt = launchBody.indexOf('recoverOwnershipSigner');
  assert.ok(recoverAt !== -1 && recoverAt < postAt);
  assert.match(app, /from '\.\.\/tools\/permit_ownership\.mjs'/);
});

// Pass 46: getter-backed args must not show one deadline to the
// window check and another to the digest.
test('getter deadline cannot split window check from digest', () => {
  const far = { ...BASE, deadline: NOW + 99999 };
  const sig = signDigestWithTestKey(1n, permitOwnershipDigest(far));
  let reads = 0;
  const args = {
    chainId: BASE.chainId,
    permitAddress: BASE.permitAddress,
    params: { ...BASE.params },
    signature: sig,
    nowSeconds: NOW,
    get deadline() { reads += 1; return reads === 1 ? NOW + 600 : NOW + 99999; },
  };
  assert.equal(verifyPermitOwnershipProof(args).ok, false);
});

test('purpose separates issuance and recovery proofs', () => {
  const issueDigest = permitOwnershipDigest(BASE);
  const recoverDigest = permitOwnershipDigest({ ...BASE, purpose: 'recover' });
  assert.notEqual(recoverDigest, issueDigest);
  // Default purpose is issuance, byte-identical to the pinned vector.
  assert.equal(permitOwnershipDigest({ ...BASE, purpose: 'issue' }), CAST_DIGEST);
  assert.equal(issueDigest, CAST_DIGEST);

  const issueTyped = permitOwnershipTypedData(BASE);
  const recoverTyped = permitOwnershipTypedData({ ...BASE, purpose: 'recover' });
  assert.equal(issueTyped.primaryType, 'PermitRequest');
  assert.equal(recoverTyped.primaryType, 'PermitRecovery');
  assert.deepEqual(Object.keys(recoverTyped.types), ['EIP712Domain', 'PermitRecovery']);
  // Same fields, same domain, same message — only the primary
  // type (hence the type hash) separates the purposes.
  assert.deepEqual(recoverTyped.types.PermitRecovery, issueTyped.types.PermitRequest);
  assert.deepEqual(recoverTyped.domain, issueTyped.domain);
  assert.deepEqual(recoverTyped.message, issueTyped.message);

  const recoverSig = signDigestWithTestKey(1n, recoverDigest);
  assert.deepEqual(
    verify({ purpose: 'recover', signature: recoverSig }),
    { ok: true, launcher: TEST_ADDRESSES[0].toLowerCase() },
  );
  // Cross-purpose presentation fails both ways: an issuance
  // proof cannot recover, a recovery proof cannot issue.
  assert.deepEqual(
    verify({ purpose: 'recover', signature: CAST_SIGNATURE }),
    { ok: false, reason: 'signer_mismatch' },
  );
  assert.deepEqual(
    verify({ purpose: 'issue', signature: recoverSig }),
    { ok: false, reason: 'signer_mismatch' },
  );
  // Unknown purposes are refused, never defaulted.
  for (const purpose of ['Recover', 'recovery', '', 42, null]) {
    assert.throws(
      () => permitOwnershipDigest({ ...BASE, purpose }),
      /purpose/,
      String(purpose),
    );
    assert.deepEqual(
      verify({ purpose, signature: recoverSig }),
      { ok: false, reason: 'malformed' },
      String(purpose),
    );
  }
});
