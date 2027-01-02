// Pass 37: strict input parsing for the operator scripts that sign with
// the PUBLIC fixed test seed (gen_permit_sig, chapel_e2e_launch).
//
// Before this, env values went straight into BigInt(): BigInt('') and
// BigInt(' ') are 0n, so a missing/blank PERMIT_ADDRESS or LAUNCHER
// silently signed a permit for the zero address instead of failing;
// a negative nonce produced a "-1" hex word; and a value >= 2^256
// produced a 33-byte "word" that silently shifted every following ABI
// offset in the calldata. CHAIN_ID was unrestricted, so the public
// test seed would happily sign a mainnet (56) permit digest — useless
// against a correctly deployed LaunchPermit (deploy refuses the test
// authority hash on 56), but exactly the kind of artifact that must
// never exist if a future deployment ever pinned the wrong hash.
//
// Rules: decimal digits only (no sign, hex, whitespace, or empty),
// addresses are 0x + 40 hex and non-zero, and test-seed signing is
// limited to the two chains where the test key is documented to live:
// local anvil (31337) and Chapel testnet (97).

import { hasValidAddressChecksum } from './permit_request.mjs';

export const TEST_SEED_CHAIN_IDS = Object.freeze([31337n, 97n]);

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const DECIMAL_RE = /^(0|[1-9][0-9]*)$/;
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);

function fail(name, why) {
  throw new Error(`${name}: ${why}`);
}

export function parseOperatorAddress(name, value) {
  if (typeof value !== 'string' || !ADDRESS_RE.test(value)) {
    fail(name, 'must be a 0x-prefixed 20-byte hex address');
  }
  if (BigInt(value) === 0n) fail(name, 'must not be the zero address');
  // Pass 52: mixed-case addresses must carry a valid EIP-55
  // checksum — a one-digit typo in a checksummed address
  // otherwise silently points signing at the wrong contract.
  if (!hasValidAddressChecksum(value)) {
    fail(name, 'has an invalid EIP-55 checksum (typo?)');
  }
  return value;
}

// Decimal uint that must survive JSON Number metadata exactly, so it is
// capped at MAX_SAFE_INTEGER (nonces/expiries/chain ids all fit).
// Pass 44: length is capped before BigInt() (a multi-MB digit string
// from env otherwise burns CPU before the range check), a null/garbage
// options bag fails with the field name instead of a raw destructure
// TypeError, and numeric defaults are accepted only when exact.
export function parseOperatorUint(name, value, options = {}) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    fail(name, 'options must be an object');
  }
  let raw = value === undefined ? options.defaultValue : value;
  if (typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= 0) {
    raw = String(raw);
  } else if (typeof raw === 'bigint' && raw >= 0n && raw <= MAX_SAFE) {
    raw = raw.toString();
  }
  if (typeof raw !== 'string' || raw.length > 16 || !DECIMAL_RE.test(raw)) {
    fail(name, 'must be a decimal integer (digits only, no sign/hex/space)');
  }
  const n = BigInt(raw);
  if (n > MAX_SAFE) fail(name, `must be <= ${Number.MAX_SAFE_INTEGER}`);
  return n;
}

// Pass 44: a launcher equal to the permit/launchpad contract can never
// call launch/consumePermit as msg.sender, so signing for it only
// produces a dead permit (and a token whose creator is a contract).
export function refuseSameAddress(nameA, a, nameB, b) {
  if (typeof a === 'string' && typeof b === 'string' &&
      a.toLowerCase() === b.toLowerCase()) {
    fail(nameA, `must not equal ${nameB}`);
  }
}

const HASH32_RE = /^0x[0-9a-fA-F]{64}$/;

// Pass 44: deployments/chapel.json is operator-edited JSON; a missing or
// mistyped field used to crash chapel_e2e_launch with a raw TypeError /
// SyntaxError (BigInt(undefined), undefined.toLowerCase()) instead of
// naming the bad field, and authorityPkHash was trusted shape-blind.
// Validate the whole stack record up front and return the normalized
// authority hash. Throws with the field name on any mismatch.
export function validateChapelDeployment(chapel, expected) {
  if (chapel === null || typeof chapel !== 'object' || Array.isArray(chapel)) {
    fail('deployments/chapel.json', 'must be a JSON object');
  }
  const chainOk = chapel.chainId === Number(expected.chainId) ||
    chapel.chainId === expected.chainId.toString();
  if (!chainOk) {
    fail('deployments/chapel.json chainId',
      `must be ${expected.chainId}, got ${JSON.stringify(chapel.chainId)}`);
  }
  for (const [field, want] of [['launchPermit', expected.permitAddress],
                               ['launchpad', expected.launchpad]]) {
    const got = chapel[field];
    if (typeof got !== 'string' || !ADDRESS_RE.test(got) ||
        got.toLowerCase() !== want.toLowerCase()) {
      fail(`deployments/chapel.json ${field}`,
        `must be ${want}; refusing to sign for a stale stack`);
    }
  }
  if (typeof chapel.authorityPkHash !== 'string' ||
      !HASH32_RE.test(chapel.authorityPkHash)) {
    fail('deployments/chapel.json authorityPkHash',
      'must be a 0x-prefixed 32-byte hex hash');
  }
  return chapel.authorityPkHash.toLowerCase();
}

export function parseTestSeedChainId(name, value) {
  const chainId = parseOperatorUint(name, value);
  if (!TEST_SEED_CHAIN_IDS.includes(chainId)) {
    fail(name,
      `refusing to sign with the public test seed for chain ${chainId}; ` +
      'only local anvil (31337) and Chapel testnet (97) are allowed');
  }
  return chainId;
}

// One ABI word as hex (no 0x), range-checked so an out-of-range value
// can never widen the word and shift calldata offsets.
// Pass 44: BigInt(value) coerced silently — '' became word 0, '0x10'
// and true and {valueOf} all encoded, and null/1.5 threw raw. Only a
// bigint or an exact safe-integer number is a word value here.
export function operatorWordHex(name, value) {
  let n;
  if (typeof value === 'bigint') n = value;
  else if (typeof value === 'number' && Number.isSafeInteger(value)) {
    n = BigInt(value);
  } else {
    fail(name, 'word value must be a bigint or safe-integer number');
  }
  if (n < 0n || n >= 2n ** 256n) fail(name, 'outside uint256 range');
  return n.toString(16).padStart(64, '0');
}

// Classify precompile-probe outcomes across RPC endpoints (pass 37).
// Each entry is { empty, good, bad } hex strings from one endpoint, or
// null when that endpoint failed. "Confirmed" requires a valid vector
// returning 1 AND a tampered vector returning 0, with no other
// endpoint contradicting either answer. An endpoint that merely
// returns 0 for empty input proves something responds at 0x71, not
// that it verifies ML-DSA-65 — that is inconclusive, never "active".
export function classifyPrecompileProbe(results) {
  // Pass 44: a non-array input threw raw, and a malformed entry (string,
  // number, missing fields) silently read as a plain contradiction-free
  // "inconclusive" — or, beside a confirming endpoint, was counted only
  // by accident of undefined !== one. Malformed entries now count as
  // contradictions explicitly: they can never help confirm, and a
  // confirming endpoint beside one reads "conflicting", never active.
  // Hex answers are case-normalized (RPCs may return uppercase digits).
  if (!Array.isArray(results)) return 'inconclusive';
  const done = results.filter((r) => r !== null && r !== undefined);
  if (done.length === 0) return 'unreachable';
  const one = '0x' + '0'.repeat(63) + '1';
  const zero = '0x' + '0'.repeat(64);
  const norm = (r) => {
    if (r === null || typeof r !== 'object' || Array.isArray(r) ||
        typeof r.good !== 'string' || typeof r.bad !== 'string' ||
        typeof r.empty !== 'string') return null;
    return {
      empty: r.empty.toLowerCase(),
      good: r.good.toLowerCase(),
      bad: r.bad.toLowerCase(),
    };
  };
  const entries = done.map(norm);
  // Pass 52: the empty-input answer must be the zero word too.
  // It was type-checked then discarded, so {empty:'0x', good:1,
  // bad:0} (no code, yet a valid vector "verifies") and even
  // empty:'garbage' confirmed the precompile.
  const confirms = entries.filter(
    (r) => r !== null && r.empty === zero && r.good === one && r.bad === zero);
  const contradicts = entries.filter(
    (r) => r === null || r.empty !== zero || r.good !== one || r.bad !== zero);
  if (confirms.length > 0 && contradicts.length === 0) return 'confirmed';
  if (confirms.length > 0) return 'conflicting';
  if (entries.every((r) => r !== null && r.empty === '0x' && r.good === '0x' && r.bad === '0x')) {
    return 'inactive';
  }
  return 'inconclusive';
}
