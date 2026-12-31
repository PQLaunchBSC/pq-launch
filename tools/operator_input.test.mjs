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
  assert.match(vendor, /diff --quiet/);
});
