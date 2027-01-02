// Pure-JS keccak-256 (original Keccak padding, NOT FIPS SHA3-256).
//
// Why hand-rolled: the permit signer must recompute LaunchPermit's digest
// off chain, and Node's crypto only offers sha3-256 (different padding,
// different hashes). This implementation has no imports and no dependency
// on vendored code, so the issuance tooling stays auditable in one file.
// Correctness is pinned by known-answer tests in permit_signer.test.mjs
// (empty string, "abc", and multi-block inputs) — do not change the
// permutation without re-running them.

const MASK64 = (1n << 64n) - 1n;

// Round constants for Keccak-f[1600].
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an,
  0x8000000080008000n, 0x000000000000808bn, 0x0000000080000001n,
  0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an,
  0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n,
  0x000000000000800an, 0x800000008000000an, 0x8000000080008081n,
  0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

// Rotation offsets r[x][y], flattened as [x + 5*y] with x outer below.
const ROT = [
  // y = 0        y = 1        y = 2        y = 3        y = 4
  [0, 36, 3, 41, 18], // x = 0
  [1, 44, 10, 45, 2], // x = 1
  [62, 6, 43, 15, 61], // x = 2
  [28, 55, 25, 21, 56], // x = 3
  [27, 20, 39, 8, 14], // x = 4
];

function rotl(v, n) {
  if (n === 0) return v;
  const s = BigInt(n);
  return ((v << s) | (v >> (64n - s))) & MASK64;
}

function keccakF(state) {
  for (let round = 0; round < 24; round++) {
    // Theta
    const c = [];
    for (let x = 0; x < 5; x++) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
      for (let y = 0; y < 5; y++) state[x + 5 * y] ^= d;
    }
    // Rho + Pi: B[y][2x+3y] = ROT(A[x][y], r[x][y])
    const b = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(state[x + 5 * y], ROT[x][y]);
      }
    }
    // Chi
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        state[x + 5 * y] =
          b[x + 5 * y] ^ (~b[((x + 1) % 5) + 5 * y] & MASK64 & b[((x + 2) % 5) + 5 * y]);
      }
    }
    // Iota
    state[0] ^= RC[round];
  }
}

/// keccak-256 of a Uint8Array. Returns a fresh 32-byte Uint8Array.
export function keccak256(input) {
  if (!(input instanceof Uint8Array)) throw new TypeError('keccak256 input must be a Uint8Array');
  // Snapshot through the TypedArray constructor (pass 48): it
  // copies the internal elements, ignoring a subclass iterator
  // override and a shadowed `length` own property — both made
  // this hash bytes other than the ones in the array (a length
  // shadow of 999 hashed 999 mostly-zero bytes for a 3-byte
  // input). The copy also freezes the input against mutation
  // during hashing. A Proxy around a Uint8Array passes
  // instanceof but throws here, fail-closed.
  const bytes = new Uint8Array(input);
  const RATE = 136; // bytes, for 256-bit output / 512-bit capacity
  const state = new Array(25).fill(0n);

  // pad10*1 with Keccak domain bit 0x01 (SHA3 would use 0x06).
  const paddedLength = bytes.length + (RATE - (bytes.length % RATE));
  const padded = new Uint8Array(paddedLength);
  padded.set(bytes);
  padded[bytes.length] |= 0x01;
  padded[paddedLength - 1] |= 0x80;

  for (let offset = 0; offset < paddedLength; offset += RATE) {
    for (let i = 0; i < RATE; i++) {
      const lane = i >> 3;
      state[lane] ^= BigInt(padded[offset + i]) << BigInt(8 * (i & 7));
    }
    keccakF(state);
  }

  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number((state[i >> 3] >> BigInt(8 * (i & 7))) & 0xffn);
  }
  return out;
}

export function bytesToHex(bytes) {
  // Uint8Array only (pass 28): a plain array/string used to encode
  // silently to invalid hex ([256, -1] -> '0x100-1', 'ab' ->
  // '0x0a0b'), and a caller comparing that against a pinned hash or
  // selector would fail somewhere far from the actual bug.
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('bytesToHex input must be a Uint8Array');
  }
  // Same snapshot as keccak256 (pass 48): spreading the input
  // used its iterator, so a Uint8Array subclass yielding
  // [256, -1] re-opened the invalid-hex hole pass 28 closed
  // ('0x100-1'). The constructor copy yields only real bytes.
  return '0x' + [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(hex)) {
    // Never echo the whole input (pass 28): callers pass authority
    // pk / signature hex, and a malformed megabyte string landed
    // verbatim in the error the page renders and the operator logs.
    const shown = typeof hex === 'string' ? `${hex.slice(0, 66)} (${hex.length} chars)` : typeof hex;
    throw new TypeError(`invalid hex string: ${shown}`);
  }
  const body = hex.slice(2);
  const out = new Uint8Array(body.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(body.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function keccak256Hex(input) {
  return bytesToHex(keccak256(input));
}
