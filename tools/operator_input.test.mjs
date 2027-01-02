// Pass 37: operator-script input parsing + precompile-probe verdicts.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  parseOperatorAddress, parseOperatorUint, parseTestSeedChainId,
  operatorWordHex, classifyPrecompileProbe,
} from './operator_input.mjs';

const ADDR = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';

test('pass 37: blank/malformed operator addresses fail closed', () => {
  // BigInt('') === 0n: blank env used to sign for the zero address.
  for (const bad of ['', ' ', undefined, '0x0', '1234',
                     '0x0000000000000000000000000000000000000000',
                     ADDR + 'ff', ' ' + ADDR, ADDR + '\n']) {
    assert.throws(() => parseOperatorAddress('LAUNCHER', bad), /LAUNCHER/);
  }
  assert.equal(parseOperatorAddress('LAUNCHER', ADDR), ADDR);
});

test('pass 37: operator uints are decimal-only and safe-integer capped', () => {
  for (const bad of ['', ' ', '-1', '+1', '0x10', '1e3', '01', '1.0',
                     '9007199254740992', undefined]) {
    assert.throws(() => parseOperatorUint('NONCE', bad), /NONCE/);
  }
  assert.equal(parseOperatorUint('NONCE', '0'), 0n);
  assert.equal(parseOperatorUint('NONCE', undefined, { defaultValue: '1' }), 1n);
  assert.equal(parseOperatorUint('NONCE', '9007199254740991'),
    BigInt(Number.MAX_SAFE_INTEGER));
});

test('pass 37: public test seed refuses mainnet and unknown chains', () => {
  assert.equal(parseTestSeedChainId('CHAIN_ID', '31337'), 31337n);
  assert.equal(parseTestSeedChainId('CHAIN_ID', '97'), 97n);
  for (const bad of ['56', '1', '0', '', undefined]) {
    assert.throws(() => parseTestSeedChainId('CHAIN_ID', bad), /CHAIN_ID/);
  }
});

test('pass 37: ABI words cannot widen past 32 bytes or go negative', () => {
  assert.equal(operatorWordHex('w', 1n).length, 64);
  assert.equal(operatorWordHex('w', 2n ** 256n - 1n), 'f'.repeat(64));
  assert.throws(() => operatorWordHex('w', 2n ** 256n), /uint256/);
  assert.throws(() => operatorWordHex('w', -1n), /uint256/);
});

const ONE = '0x' + '0'.repeat(63) + '1';
const ZERO = '0x' + '0'.repeat(64);
test('pass 37: precompile verdict needs verify+reject, no contradictions', () => {
  assert.equal(classifyPrecompileProbe([]), 'unreachable');
  assert.equal(classifyPrecompileProbe([null, null]), 'unreachable');
  assert.equal(classifyPrecompileProbe(
    [{ empty: ZERO, good: ONE, bad: ZERO }]), 'confirmed');
  assert.equal(classifyPrecompileProbe(
    [{ empty: ZERO, good: ONE, bad: ZERO }, null]), 'confirmed');
  // One endpoint confirms, another disagrees: never "active".
  assert.equal(classifyPrecompileProbe(
    [{ empty: ZERO, good: ONE, bad: ZERO },
     { empty: '0x', good: '0x', bad: '0x' }]), 'conflicting');
  assert.equal(classifyPrecompileProbe(
    [{ empty: '0x', good: '0x', bad: '0x' }]), 'inactive');
  // Empty-input returning 0 alone (the old mainnet ACTIVE trigger)
  // proves only that something responds at 0x71.
  assert.equal(classifyPrecompileProbe(
    [{ empty: ZERO, good: ZERO, bad: ZERO }]), 'inconclusive');
  assert.equal(classifyPrecompileProbe(
    [{ empty: ZERO, good: ONE, bad: ONE }]), 'inconclusive');
});

test('pass 37: operator scripts keep their fail-closed guards', () => {
  const read = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
  const sig = read('./gen_permit_sig.mjs');
  assert.match(sig, /parseTestSeedChainId\('CHAIN_ID'/);
  assert.match(sig, /parseOperatorAddress\('PERMIT_ADDRESS'/);
  assert.match(sig, /authorityPkHash; vendored signer drifted/);
  const e2e = read('./chapel_e2e_launch.mjs');
  assert.match(e2e, /flag: 'wx', mode: 0o600/);
  assert.match(e2e, /deployments\/chapel\.json/);
  const vector = read('./gen_e2e_vector.mjs');
  assert.match(vector, /refusing to re-pin silently/);
  const probe = read('./check_precompile_chapel.mjs');
  assert.match(probe, /classifyPrecompileProbe\(results\)/);
  assert.ok(!probe.includes("empty === zero"), 'old empty-input ACTIVE check gone');
  const smoke = read('./anvil_smoke.sh');
  assert.match(smoke, /mktemp -d/);
  assert.match(smoke, /expected anvil chain 31337/);
  assert.ok(!smoke.includes('/tmp/anvil-pqbsc'), 'no fixed /tmp paths');
  const vendor = read('./setup_vendor.sh');
  assert.match(vendor, /\[ -L vendor-verity \]/);
  assert.match(vendor, /protocol\.file\.allow=never/);
  // Pass 47: porcelain status (staged+modified+untracked+submodule)
  // superseded the tracked-only `diff --quiet` pair.
  assert.match(vendor, /status --porcelain=v1/);
  assert.match(vendor, /ls-files -v/);
});

// ---- Pass 44 residuals ----
import {
  refuseSameAddress, validateChapelDeployment,
} from './operator_input.mjs';

test('pass 44: ABI word values are never coerced', () => {
  // BigInt('') === 0n, BigInt(true) === 1n: coercion encoded garbage.
  for (const bad of ['', '0x10', '1', true, null, undefined, 1.5, NaN,
                     { valueOf: () => 5n }, 2 ** 53]) {
    assert.throws(() => operatorWordHex('w', bad), /bigint or safe-integer/);
  }
  assert.equal(operatorWordHex('w', 5).slice(-1), '5');
  assert.equal(operatorWordHex('w', 5n).slice(-1), '5');
});

test('pass 44: operator uint length/options/default hardening', () => {
  assert.throws(() => parseOperatorUint('N', '9'.repeat(100)), /decimal/);
  assert.throws(() => parseOperatorUint('N', undefined, null), /options/);
  assert.throws(() => parseOperatorUint('N', undefined, 'x'), /options/);
  assert.equal(parseOperatorUint('N', undefined, { defaultValue: 7 }), 7n);
  assert.equal(parseOperatorUint('N', undefined, { defaultValue: 7n }), 7n);
  assert.throws(
    () => parseOperatorUint('N', undefined, { defaultValue: -1 }), /decimal/);
  assert.throws(
    () => parseOperatorUint('N', undefined, { defaultValue: 1.5 }), /decimal/);
});

test('pass 44: malformed probe entries can never confirm', () => {
  assert.equal(classifyPrecompileProbe('x'), 'inconclusive');
  assert.equal(classifyPrecompileProbe([42]), 'inconclusive');
  assert.equal(classifyPrecompileProbe(
    [{ empty: ZERO, good: ONE, bad: ZERO }, 'garbage']), 'conflicting');
  // Pass 52: missing empty is malformed; with no confirming
  // endpoint the verdict is inconclusive, never confirmed.
  assert.equal(classifyPrecompileProbe(
    [{ good: ONE, bad: ZERO }, { good: 1, bad: ZERO }]), 'inconclusive');
  // Empty answer must be the zero word: '0x' (no code) or garbage
  // beside good=1/bad=0 is a contradiction, not a confirmation.
  assert.equal(classifyPrecompileProbe(
    [{ empty: '0x', good: ONE, bad: ZERO }]), 'inconclusive');
  assert.equal(classifyPrecompileProbe(
    [{ empty: 'garbage!!', good: ONE, bad: ZERO }]), 'inconclusive');
  assert.equal(classifyPrecompileProbe(
    [{ empty: ONE, good: ONE, bad: ZERO }]), 'inconclusive');
  assert.equal(classifyPrecompileProbe(
    [{ empty: ZERO, good: ONE, bad: ZERO },
     { empty: '0x', good: ONE, bad: ZERO }]), 'conflicting');
  // Uppercase hex answers still classify.
  assert.equal(classifyPrecompileProbe(
    [{ empty: ZERO, good: ONE.toUpperCase(), bad: ZERO }]), 'confirmed');
});

test('pass 44: chapel deployment record is shape-validated', () => {
  const expected = {
    chainId: 97n,
    permitAddress: '0x431CD7ccd0CC31561024D4A76817E35380992769',
    launchpad: '0x4E3562a9974Bff01b578014Be61887721cc082Dc',
  };
  const good = {
    chainId: 97,
    launchPermit: expected.permitAddress.toLowerCase(),
    launchpad: expected.launchpad,
    authorityPkHash: '0x' + 'AB'.repeat(32),
  };
  assert.equal(validateChapelDeployment(good, expected),
    '0x' + 'ab'.repeat(32));
  for (const bad of [null, [], {}, { ...good, chainId: '97.0' },
                     { ...good, chainId: true },
                     { ...good, launchPermit: undefined },
                     { ...good, launchpad: '0x1234' },
                     { ...good, authorityPkHash: undefined },
                     { ...good, authorityPkHash: '0x1234' }]) {
    assert.throws(() => validateChapelDeployment(bad, expected),
      /chapel\.json/);
  }
  assert.throws(
    () => refuseSameAddress('LAUNCHER', ADDR, 'LAUNCHPAD', ADDR.toLowerCase()),
    /must not equal/);
  refuseSameAddress('LAUNCHER', ADDR, 'LAUNCHPAD',
    '0x1111111111111111111111111111111111111111');
});

test('pass 44: gen scripts keep their new guards', () => {
  const read = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
  const sig = read('./gen_permit_sig.mjs');
  assert.match(sig, /EXPIRY: must be in the future/);
  assert.match(sig, /refuseSameAddress\('LAUNCHER'/);
  assert.match(sig, /authorityPkHash\.toLowerCase\(\)/);
  const e2e = read('./chapel_e2e_launch.mjs');
  assert.match(e2e, /validateChapelDeployment\(chapel/);
  const vector = read('./gen_e2e_vector.mjs');
  assert.match(vector, /isSymbolicLink/);
  assert.match(vector, /signature \$\{signature\.length\} != 3309/);
  const wire = read('./gen_wire_fixture.py');
  assert.ok(!/^\s*assert\s/m.test(wire), 'no assert statements (python -O)');
  assert.match(wire, /refusing to re-pin silently/);
  assert.match(wire, /timeout=60/);
  const probe = read('./check_precompile_chapel.mjs');
  assert.match(probe, /JSON-RPC id mismatch/);
  assert.match(probe, /response too large/);
});
