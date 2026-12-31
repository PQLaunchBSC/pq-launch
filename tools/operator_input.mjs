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
  return value;
}

// Decimal uint that must survive JSON Number metadata exactly, so it is
// capped at MAX_SAFE_INTEGER (nonces/expiries/chain ids all fit).
export function parseOperatorUint(name, value, { defaultValue } = {}) {
  const raw = value === undefined ? defaultValue : value;
  if (typeof raw !== 'string' || !DECIMAL_RE.test(raw)) {
    fail(name, 'must be a decimal integer (digits only, no sign/hex/space)');
  }
  const n = BigInt(raw);
  if (n > MAX_SAFE) fail(name, `must be <= ${Number.MAX_SAFE_INTEGER}`);
  return n;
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
export function operatorWordHex(name, value) {
  const n = BigInt(value);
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
  const done = results.filter((r) => r !== null && r !== undefined);
  if (done.length === 0) return 'unreachable';
  const one = '0x' + '0'.repeat(63) + '1';
  const zero = '0x' + '0'.repeat(64);
  const confirms = done.filter((r) => r.good === one && r.bad === zero);
  const contradicts = done.filter((r) => r.good !== one || r.bad !== zero);
  if (confirms.length > 0 && contradicts.length === 0) return 'confirmed';
  if (confirms.length > 0) return 'conflicting';
  if (done.every((r) => r.good === '0x' && r.bad === '0x')) return 'inactive';
  return 'inconclusive';
}
