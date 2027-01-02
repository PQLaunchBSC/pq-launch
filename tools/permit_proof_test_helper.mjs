// TEST-ONLY ownership-proof signer. The private keys are the
// small integers 1..12 — public, worthless, and known to every
// reader of this repo. Never import this from production code
// and never sign anything of value with these keys; it exists so
// the permit API tests can present real EIP-712 proofs (the API
// now refuses unsigned requests) without a wallet. Production
// verification lives in permit_ownership.mjs and is pinned
// against a Foundry `cast wallet sign --data` vector in
// permit_ownership.test.mjs, so this helper cannot silently
// agree with a broken verifier on the digest format.
import { keccak256, bytesToHex, hexToBytes } from './keccak.mjs';
import { permitOwnershipDigest } from './permit_ownership.mjs';

/// Addresses for private keys 1..12 (index 0 = key 1), derived
/// with `cast wallet address` and re-verified by signature
/// recovery in permit_ownership.test.mjs.
export const TEST_ADDRESSES = Object.freeze([
  '0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf',
  '0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF',
  '0x6813Eb9362372EEF6200f3b1dbC3f819671cBA69',
  '0x1efF47bc3a10a45D4B230B5d10E37751FE6AA718',
  '0xe1AB8145F7E55DC933d51a18c793F901A3A0b276',
  '0xE57bFE9F44b819898F47BF37E5AF72a0783e1141',
  '0xd41c057fd1c78805AAC12B0A94a405c0461A6FBb',
  '0xF1F6619B38A98d6De0800F1DefC0a6399eB6d30C',
  '0xF7Edc8FA1eCc32967F827C9043FcAe6ba73afA5c',
  '0x4CCeBa2d7D2B4fdcE4304d3e09a1fea9fbEb1528',
  '0x3DA8D322CB2435dA26E9C9fEE670f9fB7Fe74E49',
  '0xDbc23AE43a150ff8884B02Cea117b22D1c3b9796',
]);

const P = (1n << 256n) - (1n << 32n) - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};

const mod = (a, m) => ((a % m) + m) % m;

function modInverse(a, m) {
  let [oldR, r] = [mod(a, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  return mod(oldS, m);
}

// Affine arithmetic: slow (an inverse per step) but short, and
// only ever runs in tests.
function pointAdd(a, b) {
  if (a === null) return b;
  if (b === null) return a;
  let slope;
  if (a.x === b.x) {
    if (mod(a.y + b.y, P) === 0n) return null;
    slope = mod(3n * a.x * a.x * modInverse(2n * a.y, P), P);
  } else {
    slope = mod((b.y - a.y) * modInverse(b.x - a.x, P), P);
  }
  const x = mod(slope * slope - a.x - b.x, P);
  return { x, y: mod(slope * (a.x - x) - a.y, P) };
}

function scalarMul(k, pt) {
  let result = null;
  let addend = pt;
  let scalar = k;
  while (scalar > 0n) {
    if (scalar & 1n) result = pointAdd(result, addend);
    addend = pointAdd(addend, addend);
    scalar >>= 1n;
  }
  return result;
}

const wordHex = (v) => v.toString(16).padStart(64, '0');

/// Sign a 32-byte digest with a small-integer test key.
/// Deterministic k from keccak(key || digest): fine for public
/// test keys, not a general-purpose signer.
export function signDigestWithTestKey(privateKey, digest) {
  const k = (BigInt(bytesToHex(keccak256(
    hexToBytes('0x' + wordHex(privateKey) + digest.slice(2)),
  ))) % (N - 1n)) + 1n;
  const rPoint = scalarMul(k, G);
  const r = mod(rPoint.x, N);
  let s = mod(
    modInverse(k, N) * (BigInt(digest) + r * privateKey),
    N,
  );
  let recId = Number(rPoint.y & 1n);
  if (s > N / 2n) {
    s = N - s;
    recId ^= 1;
  }
  return '0x' + wordHex(r) + wordHex(s) + (27 + recId).toString(16);
}

/// Attach a real ownership proof to a permit request body, signed
/// by the test key matching body.launcher. Options: chainId,
/// permitAddress, now (deadline defaults to now + 600, or to a
/// body.ownershipDeadline override the caller already set),
/// purpose ('issue' default, or 'recover' for POST
/// /permits/recover proofs).
/// Bodies that cannot carry a real proof (unknown launcher,
/// params the digest builder refuses) get a dummy proof instead:
/// the API validates params before the proof, so malformed-body
/// tests still see their 400, while a test that expects success
/// fails loudly on the resulting 401 if it used a launcher with
/// no test key.
export function withOwnershipProof(body, { chainId, permitAddress, now, purpose }) {
  const deadline = body.ownershipDeadline ?? now + 600;
  const keyIndex = TEST_ADDRESSES.findIndex(
    (a) => typeof body.launcher === 'string' &&
      a.toLowerCase() === body.launcher.toLowerCase(),
  );
  try {
    if (keyIndex === -1) throw new Error('no test key for launcher');
    const digest = permitOwnershipDigest({
      chainId,
      permitAddress,
      params: body,
      deadline,
      purpose,
    });
    return {
      ...body,
      ownershipDeadline: deadline,
      ownershipSignature: signDigestWithTestKey(BigInt(keyIndex + 1), digest),
    };
  } catch {
    return {
      ...body,
      ownershipDeadline: deadline,
      ownershipSignature: '0x' + '00'.repeat(64) + '1b',
    };
  }
}
