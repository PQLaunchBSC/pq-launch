// Wallet ownership proof for permit requests (CC decision
// 2027-01-01: permit application must prove launcher-address
// ownership, closing the slot-burning residual — requesting a
// permit for someone else's address to burn their 1-live slot and
// daily budget). Off-chain + frontend only; no contract change.
//
// Mechanism: EIP-712 typed data signed by the launcher wallet via
// eth_signTypedData_v4, verified by ECDSA public-key recovery
// (secp256k1, hand-rolled with BigInt — zero dependencies, same
// audit posture as keccak.mjs). The signed struct binds EVERY
// launch parameter (launcher, name, symbol, totalSupply, creator,
// metadataHash), so a captured proof cannot be redirected to a
// different token name or supply, plus a short deadline. The
// EIP-712 domain binds chainId + the LaunchPermit contract
// address, so a proof cannot replay across chains or across a
// rotation redeploy. The contract itself never verifies this
// signature — the permit API does, before screening/signing, so a
// failed proof burns no slot, no nonce, and no name reservation.
//
// Replay bound: the server accepts a deadline at most
// OWNERSHIP_PROOF_MAX_WINDOW_SECONDS ahead of its own clock and
// not in the past, so a proof is presentable for at most ~15
// minutes from first sight regardless of when it was signed.
// Within that window an issuance ('issue' purpose) replay can
// only re-ask for the identical permit: while it is live the
// answer is 409, after consumption the name pair stays
// reserved, and after expiry the deadline is long past. There
// is no server-side challenge/nonce state to exhaust or
// desynchronize for issuance. Recovery ('recover' purpose,
// POST /permits/recover — re-delivering the signature of an
// already-issued live permit whose 201 was lost) is different:
// the answer is the signature itself, so the API additionally
// makes each recovery proof single-use (an in-memory set of
// proof hashes, pruned at the proof deadline; permit_api.mjs).
//
// Purpose separation: 'issue' signs a PermitRequest struct,
// 'recover' a PermitRecovery struct — same fields, same domain,
// different primary type, hence different digests. A proof
// captured for one purpose cannot be presented for the other:
// an issuance proof cannot extract a signature via recovery,
// and a recovery proof cannot mint a permit.
//
// Limits, deliberate:
// - EOA launchers only. A contract wallet (EIP-1271) cannot be
//   verified by recovery; supporting it needs an RPC call in the
//   API and is a separate decision. EIP-7702 delegated EOAs still
//   sign with the EOA key and verify fine.
// - The signature authorizes nothing on chain: no contract uses
//   this EIP-712 domain, and LaunchPermit verifies ML-DSA-65, not
//   ECDSA. It cannot move funds or approve a spender. The residual
//   phishing risk is a lookalike site asking for this exact typed
//   data; the wallet shows the domain name and every field, and
//   the worst outcome is the slot burn this proof exists to gate.
import { keccak256, bytesToHex, hexToBytes } from './keccak.mjs';

export const OWNERSHIP_DOMAIN_NAME = 'PQLaunch Permit Request';
export const OWNERSHIP_DOMAIN_VERSION = '1';

/// Server-side acceptance window for the proof deadline: deadline
/// must lie in [now, now + MAX] on the SERVER clock. 15 minutes
/// covers wallet-popup time and modest clock skew while keeping
/// the replay window short; a deadline further out is refused
/// rather than honored, so a far-future signature (signed under a
/// skewed clock, or stockpiled) is not a standing credential.
export const OWNERSHIP_PROOF_MAX_WINDOW_SECONDS = 15 * 60;

/// What the frontend sets: now + 10 minutes, leaving 5 minutes of
/// headroom under the server cap for clock skew in either
/// direction plus time spent in the wallet popup.
export const OWNERSHIP_PROOF_DEFAULT_WINDOW_SECONDS = 10 * 60;

export class OwnershipProofError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OwnershipProofError';
    this.code = code;
  }
}

function fail(message) {
  throw new OwnershipProofError('invalid_ownership_proof', message);
}

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_ADDRESS = '0x' + '00'.repeat(20);
const UINT256_MAX = (1n << 256n) - 1n;
// Issuance supply bounds mirrored from permit_request POLICY /
// frontend_core (pass 41/42; floor raised to 1e21 = 1000 whole
// tokens pass 54, matching Launchpad/TokenFactory): asking a
// wallet to sign a request the signer must refuse wastes the
// popup; refusing here keeps the builder honest for direct
// callers too.
const MIN_TOTAL_SUPPLY = 10n ** 21n;
const MAX_TOTAL_SUPPLY = 10n ** 30n;

const utf8 = (s) => new TextEncoder().encode(s);

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

function word(value) {
  return hexToBytes('0x' + value.toString(16).padStart(64, '0'));
}

function hasLoneSurrogate(value) {
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/// Normalize + validate the inputs both sides must agree on.
/// totalSupply may be a bigint (server, post-validation) or a
/// canonical decimal string (frontend request body). Name/symbol
/// are length-bounded before hashing so a hostile megabyte string
/// is refused on length, not hashed first; lone surrogates are
/// refused because TextEncoder would substitute U+FFFD and the
/// digest would bind a different name than the wallet displayed.
function normalizeArgs(args) {
  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    fail('ownership proof arguments must be an object');
  }
  const { chainId, permitAddress, params, deadline } = args;
  // Purpose picks the EIP-712 primary type (see header). Absent
  // means 'issue' — the original issuance proof — so existing
  // callers and already-signed issuance proofs are unchanged.
  const purpose = args.purpose === undefined ? 'issue' : args.purpose;
  if (purpose !== 'issue' && purpose !== 'recover') {
    fail("purpose must be 'issue' or 'recover'");
  }
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    fail('chainId must be a positive integer');
  }
  if (
    typeof permitAddress !== 'string' || !ADDRESS_RE.test(permitAddress) ||
    permitAddress.toLowerCase() === ZERO_ADDRESS
  ) {
    fail('permitAddress must be a non-zero address');
  }
  if (!Number.isSafeInteger(deadline) || deadline <= 0) {
    fail('deadline must be a positive integer (unix seconds)');
  }
  if (params === null || typeof params !== 'object' || Array.isArray(params)) {
    fail('params must be an object');
  }
  const { name, symbol, creator, launcher, metadataHash } = params;
  for (const [field, value, maxUtf16] of [
    ['name', name, 512],
    ['symbol', symbol, 128],
  ]) {
    if (
      typeof value !== 'string' || value === '' ||
      value.length > maxUtf16 || hasLoneSurrogate(value)
    ) {
      fail(`${field} must be a bounded non-empty string`);
    }
  }
  for (const [field, value] of [['creator', creator], ['launcher', launcher]]) {
    if (
      typeof value !== 'string' || !ADDRESS_RE.test(value) ||
      value.toLowerCase() === ZERO_ADDRESS
    ) {
      fail(`${field} must be a non-zero address`);
    }
  }
  if (creator.toLowerCase() !== launcher.toLowerCase()) {
    fail('creator must equal launcher');
  }
  if (
    typeof metadataHash !== 'string' || !BYTES32_RE.test(metadataHash) ||
    BigInt(metadataHash) === 0n
  ) {
    fail('metadataHash must be a non-zero bytes32 hash');
  }
  let totalSupply = params.totalSupply;
  if (typeof totalSupply === 'string') {
    // Cap digits before BigInt() (cf. permit_api pass 33).
    if (totalSupply.length > 78 || !/^(0|[1-9][0-9]*)$/.test(totalSupply)) {
      fail('totalSupply must be a canonical decimal integer');
    }
    totalSupply = BigInt(totalSupply);
  }
  if (
    typeof totalSupply !== 'bigint' ||
    totalSupply < MIN_TOTAL_SUPPLY || totalSupply > MAX_TOTAL_SUPPLY
  ) {
    fail('totalSupply outside the launchable range');
  }
  return {
    chainId,
    permitAddress: permitAddress.toLowerCase(),
    purpose,
    deadline,
    name,
    symbol,
    totalSupply,
    creator: creator.toLowerCase(),
    launcher: launcher.toLowerCase(),
    metadataHash: metadataHash.toLowerCase(),
  };
}

const DOMAIN_TYPE =
  'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)';
const REQUEST_TYPE =
  'PermitRequest(address launcher,string name,string symbol,uint256 totalSupply,address creator,bytes32 metadataHash,uint256 deadline)';
// Same fields, different primary type: the type hash is what
// separates a recovery proof from an issuance proof.
const RECOVERY_TYPE =
  'PermitRecovery(address launcher,string name,string symbol,uint256 totalSupply,address creator,bytes32 metadataHash,uint256 deadline)';

function domainSeparator(chainId, permitAddress) {
  return keccak256(concat(
    keccak256(utf8(DOMAIN_TYPE)),
    keccak256(utf8(OWNERSHIP_DOMAIN_NAME)),
    keccak256(utf8(OWNERSHIP_DOMAIN_VERSION)),
    word(BigInt(chainId)),
    word(BigInt(permitAddress)),
  ));
}

function structHash(n) {
  return keccak256(concat(
    keccak256(utf8(n.purpose === 'recover' ? RECOVERY_TYPE : REQUEST_TYPE)),
    word(BigInt(n.launcher)),
    keccak256(utf8(n.name)),
    keccak256(utf8(n.symbol)),
    word(n.totalSupply),
    word(BigInt(n.creator)),
    hexToBytes(n.metadataHash),
    word(BigInt(n.deadline)),
  ));
}

/// The EIP-712 digest the wallet signs: 0x1901 || domainSeparator
/// || structHash, keccak256'd. Exported so the page can recover
/// the signer locally and refuse a wrong-account signature before
/// POSTing, and so tests can pin known answers.
export function permitOwnershipDigest(args) {
  const n = normalizeArgs(args);
  return bytesToHex(keccak256(concat(
    new Uint8Array([0x19, 0x01]),
    domainSeparator(n.chainId, n.permitAddress),
    structHash(n),
  )));
}

/// The eth_signTypedData_v4 payload for the launcher wallet.
/// totalSupply travels as a decimal string (uint256 exceeds JS
/// number range; wallets accept the string form), deadline as a
/// number (safe integer by construction). Field order matches
/// REQUEST_TYPE / RECOVERY_TYPE so what the wallet displays is
/// what is hashed; the primary type names the purpose, so the
/// wallet popup itself shows PermitRequest vs PermitRecovery.
export function permitOwnershipTypedData(args) {
  const n = normalizeArgs(args);
  const primaryType = n.purpose === 'recover' ? 'PermitRecovery' : 'PermitRequest';
  return {
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      [primaryType]: [
        { name: 'launcher', type: 'address' },
        { name: 'name', type: 'string' },
        { name: 'symbol', type: 'string' },
        { name: 'totalSupply', type: 'uint256' },
        { name: 'creator', type: 'address' },
        { name: 'metadataHash', type: 'bytes32' },
        { name: 'deadline', type: 'uint256' },
      ],
    },
    primaryType,
    domain: {
      name: OWNERSHIP_DOMAIN_NAME,
      version: OWNERSHIP_DOMAIN_VERSION,
      chainId: n.chainId,
      verifyingContract: n.permitAddress,
    },
    message: {
      launcher: n.launcher,
      name: n.name,
      symbol: n.symbol,
      totalSupply: n.totalSupply.toString(),
      creator: n.creator,
      metadataHash: n.metadataHash,
      deadline: n.deadline,
    },
  };
}

// --- secp256k1 recovery (Jacobian coordinates; one modular
// inverse at the end instead of one per point operation, so a
// verification stays in the low milliseconds — this runs on the
// unauthenticated POST path, inside the issuance queue). ---

const P = (1n << 256n) - (1n << 32n) - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const HALF_N = N >> 1n;

const mod = (a, m) => ((a % m) + m) % m;

function modInverse(a, m) {
  let [oldR, r] = [mod(a, m), m];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }
  if (oldR !== 1n) return null;
  return mod(oldS, m);
}

function modPow(base, exp, m) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

const INFINITY = Object.freeze({ x: 0n, y: 1n, z: 0n });

function pointDouble(pt) {
  if (pt.z === 0n || pt.y === 0n) return INFINITY;
  const yy = mod(pt.y * pt.y, P);
  const s = mod(4n * pt.x * yy, P);
  const m = mod(3n * pt.x * pt.x, P); // curve a = 0
  const x = mod(m * m - 2n * s, P);
  const y = mod(m * (s - x) - 8n * yy * yy, P);
  const z = mod(2n * pt.y * pt.z, P);
  return { x, y, z };
}

function pointAdd(a, b) {
  if (a.z === 0n) return b;
  if (b.z === 0n) return a;
  const z1z1 = mod(a.z * a.z, P);
  const z2z2 = mod(b.z * b.z, P);
  const u1 = mod(a.x * z2z2, P);
  const u2 = mod(b.x * z1z1, P);
  const s1 = mod(a.y * b.z * z2z2, P);
  const s2 = mod(b.y * a.z * z1z1, P);
  if (u1 === u2) {
    return s1 === s2 ? pointDouble(a) : INFINITY;
  }
  const h = mod(u2 - u1, P);
  const r = mod(s2 - s1, P);
  const hh = mod(h * h, P);
  const hhh = mod(h * hh, P);
  const x = mod(r * r - hhh - 2n * u1 * hh, P);
  const y = mod(r * (u1 * hh - x) - s1 * hhh, P);
  const z = mod(h * a.z * b.z, P);
  return { x, y, z };
}

/// u1*A + u2*B by simultaneous double-and-add (Shamir): one
/// doubling chain for both scalars instead of two, roughly
/// halving recovery time on the unauthenticated POST path. The
/// scalars derive from the public digest/signature, so the
/// bit-dependent adds leak nothing secret.
function scalarMulPair(u1, a, u2, b) {
  const table = [INFINITY, a, b, pointAdd(a, b)];
  let result = INFINITY;
  for (let i = 255; i >= 0; i--) {
    result = pointDouble(result);
    const idx =
      Number((u1 >> BigInt(i)) & 1n) | (Number((u2 >> BigInt(i)) & 1n) << 1);
    if (idx !== 0) result = pointAdd(result, table[idx]);
  }
  return result;
}

function toAffine(pt) {
  if (pt.z === 0n) return null;
  const zInv = modInverse(pt.z, P);
  if (zInv === null) return null;
  const zInv2 = mod(zInv * zInv, P);
  return {
    x: mod(pt.x * zInv2, P),
    y: mod(pt.y * zInv2 * zInv, P),
  };
}

/// Parse a 65-byte r||s||v signature. Returns { r, s, recId } or
/// null. Low-s is enforced (EIP-2): the malleated (r, n-s, v^1)
/// twin recovers the same address, and accepting both forms
/// would give one proof two byte representations for no benefit.
/// v is 27/28 from eth_signTypedData_v4; 0/1 is accepted as the
/// same recovery id some signers emit. v 29/30 (x = r + n) is
/// refused: it cannot occur for a real signature short of a
/// ~2^-128 event, and wallets never emit it.
function parseSignature(signature) {
  if (typeof signature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
    return null;
  }
  const bytes = hexToBytes(signature);
  const r = BigInt(bytesToHex(bytes.slice(0, 32)));
  const s = BigInt(bytesToHex(bytes.slice(32, 64)));
  const v = bytes[64];
  if (r === 0n || r >= N || s === 0n || s > HALF_N) return null;
  let recId;
  if (v === 27 || v === 0) recId = 0;
  else if (v === 28 || v === 1) recId = 1;
  else return null;
  return { r, s, recId };
}

/// Recover the signer address (lowercase) of `signature` over the
/// 32-byte `digest`, or null for any malformed input. Never
/// throws: both inputs are attacker-shaped on the server path.
export function recoverOwnershipSigner(digest, signature) {
  try {
    if (typeof digest !== 'string' || !BYTES32_RE.test(digest)) return null;
    const parsed = parseSignature(signature);
    if (parsed === null) return null;
    const { r, s, recId } = parsed;
    if (r >= P) return null;
    // R = (r, y) with y parity = recId; p % 4 == 3, so the
    // square root is alpha^((p+1)/4) when it exists.
    const alpha = mod(r * r * r + 7n, P);
    const beta = modPow(alpha, (P + 1n) / 4n, P);
    if (mod(beta * beta, P) !== alpha) return null;
    const y = Number(beta & 1n) === recId ? beta : mod(-beta, P);
    const rPoint = { x: r, y, z: 1n };
    const e = mod(BigInt(digest), N);
    const rInv = modInverse(r, N);
    if (rInv === null) return null;
    const u1 = mod(-e * rInv, N);
    const u2 = mod(s * rInv, N);
    const q = toAffine(
      scalarMulPair(u1, { x: GX, y: GY, z: 1n }, u2, rPoint),
    );
    if (q === null) return null;
    const pub = concat(word(q.x), word(q.y));
    return '0x' + bytesToHex(keccak256(pub)).slice(-40);
  } catch {
    return null;
  }
}

/// Verify an ownership proof for `purpose` ('issue' default, or
/// 'recover' — see header; a proof signed for the other purpose
/// recovers a different signer and fails as signer_mismatch).
/// Returns { ok: true, launcher } or { ok: false, reason } with
/// reason 'malformed' | 'expired' | 'deadline_too_far' |
/// 'signer_mismatch'. Never throws on attacker-shaped input; a
/// broken server clock (nowSeconds not a positive safe integer)
/// is 'malformed' here and the API layer maps its own clock
/// check to 503 before calling, so a clock fault never reads as
/// a client proof failure in production wiring.
export function verifyPermitOwnershipProof(args) {
  try {
    const { deadline, signature, nowSeconds } = args ?? {};
    if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) {
      return { ok: false, reason: 'malformed' };
    }
    if (!Number.isSafeInteger(deadline) || deadline <= 0) {
      return { ok: false, reason: 'malformed' };
    }
    if (deadline < nowSeconds) return { ok: false, reason: 'expired' };
    if (deadline > nowSeconds + OWNERSHIP_PROOF_MAX_WINDOW_SECONDS) {
      return { ok: false, reason: 'deadline_too_far' };
    }
    // Capture the purpose once, like the deadline below: a
    // getter-backed args object must not verify as one purpose
    // and hash as the other.
    const purpose = args.purpose === undefined ? 'issue' : args.purpose;
    if (purpose !== 'issue' && purpose !== 'recover') {
      return { ok: false, reason: 'malformed' };
    }
    // Pass 46: snapshot args with the already-window-checked
    // deadline pinned — a getter-backed args object must not present
    // one deadline to the window check and another to the digest.
    const n = normalizeArgs({ ...args, deadline, purpose });
    if (n.deadline !== deadline || n.purpose !== purpose) {
      return { ok: false, reason: 'malformed' };
    }
    const digest = bytesToHex(keccak256(concat(
      new Uint8Array([0x19, 0x01]),
      domainSeparator(n.chainId, n.permitAddress),
      structHash(n),
    )));
    const signer = recoverOwnershipSigner(digest, signature);
    if (signer === null) return { ok: false, reason: 'malformed' };
    if (signer !== n.launcher) return { ok: false, reason: 'signer_mismatch' };
    return { ok: true, launcher: n.launcher };
  } catch {
    return { ok: false, reason: 'malformed' };
  }
}

/// Attach a wallet signature to a buildPermitRequest body,
/// producing the POST /permits body. Shape-checks the signature
/// (65 bytes, low-s, v in {0,1,27,28}) so a garbage wallet return
/// fails in the page with a clear message instead of as a server
/// 401; the server re-verifies everything regardless.
export function attachOwnershipProof(request, proof) {
  if (request === null || typeof request !== 'object' || Array.isArray(request)) {
    fail('request must be an object');
  }
  const { deadline, signature } = proof ?? {};
  if (!Number.isSafeInteger(deadline) || deadline <= 0) {
    fail('deadline must be a positive integer (unix seconds)');
  }
  if (parseSignature(signature) === null) {
    fail('wallet returned a malformed ownership signature');
  }
  return {
    ...request,
    ownershipDeadline: deadline,
    ownershipSignature: signature.toLowerCase(),
  };
}
