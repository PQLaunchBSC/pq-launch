// Permit issuance request validation (item 2, off-chain half).
//
// This module is deliberately key-free: it validates a launch-permit
// request against the issuance policy and decides whether the authority
// signer may sign it. It never sees, derives, or stores any private key
// material; signing itself stays in a separate, isolated step (see
// docs/PERMIT_ISSUANCE.md). Pure functions only (the one import is the
// dependency-free keccak, for EIP-55 checksum verification), so the
// policy can be unit-tested and reused by whatever frontend/API ends up
// collecting requests.

import { keccak256, bytesToHex } from './keccak.mjs';
//
// Policy defaults below are proposals pending CC's decision, not presets
// baked into the contracts: on chain, LaunchPermit enforces only expiry,
// nonce single-use, and the authority key pin. Everything stricter than
// that lives here, at issuance time, where it can be changed without a
// redeploy.

export const POLICY = Object.freeze({
  // A signed permit is a bearer instrument for one launch until expiry;
  // keep the window short so a leaked/unused permit ages out fast and
  // there is no on-chain revocation to rely on.
  permitTtlSeconds: 24 * 60 * 60, // 24h
  // Anti-spam: at most this many permits issued per launcher per window,
  // and at most one still-unexpired permit per launcher at a time (a new
  // request while one is live is refused, not queued).
  maxPermitsPerLauncherPerDay: 3,
  rateWindowSeconds: 24 * 60 * 60,
  // Parameter bounds mirrored from the on-chain floors (Launchpad /
  // BondingCurve) plus sanity caps so the signer never authorizes a
  // launch the factory would reject or that breaks curve accounting.
  maxNameLength: 64,
  maxSymbolLength: 16,
  // BondingCurve caps supply at 1e30; keep issuance at or below that.
  maxTotalSupply: 10n ** 30n,
  // Pass 42: floor mirrors the on-chain minimum (cf. frontend_core
  // MIN_TOTAL_SUPPLY, pass 41). Pass 54: raised to 1e21 (1000 whole
  // tokens) with Launchpad/TokenFactory MIN_TOTAL_SUPPLY — a dust
  // supply's curve can never graduate, so issuing below it only
  // burns the launcher's live slot + daily budget on a permit whose
  // launch must revert. A direct API caller could still ask for it
  // after the page stopped.
  minTotalSupply: 10n ** 21n,
});

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
// Control characters and zero-width / bidi-override code points enable
// impersonation ("USD\u202ET" style) in token names; reject them at
// issuance. Pass 27 widened the set past the original overrides: bidi
// isolates (U+2066-2069) and the Arabic letter mark reorder displayed
// text the same way, line/paragraph separators break listing layout,
// and soft hyphen / Hangul fillers / braille blank / Khmer inherent
// vowels render as invisible or blank space inside a name that
// skeletons to a different token. This is a floor, not a brand review.
// Pass 54: tag characters (U+E0000-E007F), variation selectors
// (U+FE00-FE0F) and annotation anchors (U+FFF9-FFFB) added, in sync
// with frontend_core FORBIDDEN_NAME_RE — invisible carriers that
// make a name look identical to another token's while differing
// byte-wise must be refused at issuance, not only in the listing.
const FORBIDDEN_CHARS_RE =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}]/u;

export class PermitRequestError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'PermitRequestError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new PermitRequestError(code, message);
}

/// Validate an operator-supplied policy (pass 17). Every comparison
/// against an undefined/NaN bound is false, so a partial policy
/// ({ ...POLICY, maxTotalSupply: undefined } from a config typo)
/// silently disabled the caps it meant to set, and a NaN TTL only
/// surfaced as a digest-computation crash per request. Bounds are
/// sanity ceilings, not the decided values: TTL/window within 30d,
/// name/symbol within what listings render, supply within the
/// BondingCurve 1e30 cap the signer must never authorize past.
const POLICY_FIELDS = new Set([
  'permitTtlSeconds', 'maxPermitsPerLauncherPerDay', 'rateWindowSeconds',
  'maxNameLength', 'maxSymbolLength', 'maxTotalSupply', 'minTotalSupply',
]);

export function validatePolicy(policy) {
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) {
    fail('invalid_params', 'policy must be an object');
  }
  // Pass 33: an unknown key is a typo'd intended change
  // ({ ...POLICY, permitTtlSecond: 60 }) that silently kept the
  // default it meant to replace — the same silent-default class
  // pass 29 removed from the factories.
  for (const field of Object.keys(policy)) {
    if (!POLICY_FIELDS.has(field)) {
      fail('invalid_params', `policy has unknown field: ${field.slice(0, 64)}`);
    }
  }
  const intIn = (field, lo, hi) => {
    if (!Number.isSafeInteger(policy[field]) || policy[field] < lo || policy[field] > hi) {
      fail('invalid_params', `policy.${field} must be an integer in [${lo}, ${hi}]`);
    }
  };
  intIn('permitTtlSeconds', 1, 30 * 24 * 60 * 60);
  intIn('rateWindowSeconds', 1, 30 * 24 * 60 * 60);
  intIn('maxPermitsPerLauncherPerDay', 1, 1000);
  intIn('maxNameLength', 1, 256);
  intIn('maxSymbolLength', 1, 64);
  if (
    typeof policy.minTotalSupply !== 'bigint' ||
    typeof policy.maxTotalSupply !== 'bigint' ||
    // Pass 42: an operator policy may raise the supply floor but
    // not lower it below the launchable minimum (pass 54: 1e21,
    // see POLICY).
    policy.minTotalSupply < 10n ** 21n ||
    policy.maxTotalSupply < policy.minTotalSupply ||
    policy.maxTotalSupply > 10n ** 30n
  ) {
    fail('invalid_params', 'policy supply bounds must be bigints with 1e21 <= min <= max <= 1e30');
  }
  return policy;
}

/// EIP-55 checksum check (pass 13). All-lowercase / all-uppercase
/// addresses carry no checksum and are accepted as-is; a mixed-case
/// address claims a checksum, and a wrong one means a transcription
/// error somewhere — issuing a permit bound to that launcher would
/// burn the slot on an address nobody can launch from (creator ==
/// launcher == msg.sender on chain). Wallets always emit valid
/// checksums, so rejecting a bad one only catches typos.
export function hasValidAddressChecksum(address) {
  if (typeof address !== 'string' || !ADDRESS_RE.test(address)) return false;
  const hex = address.slice(2);
  if (hex === hex.toLowerCase() || hex === hex.toUpperCase()) return true;
  const lower = hex.toLowerCase();
  const hash = bytesToHex(keccak256(new TextEncoder().encode(lower))).slice(2);
  for (let i = 0; i < 40; i++) {
    if (/[a-f]/i.test(hex[i]) && (parseInt(hash[i], 16) >= 8) !== (hex[i] === hex[i].toUpperCase())) {
      return false;
    }
  }
  return true;
}

/// True iff the string contains an unpaired UTF-16 surrogate. JSON can
/// carry one ("\ud800"), but it has no UTF-8 encoding: TextEncoder
/// silently substitutes U+FFFD, so the params hash would bind a
/// different name than the caller sent, and distinct inputs would
/// collapse to the same signed name (pass 13).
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

const PARAM_FIELDS = new Set([
  'name', 'symbol', 'totalSupply', 'creator', 'launcher', 'metadataHash',
]);

/// Validate the launch parameters exactly as they will be hashed into
/// launchParamsHash. `creator` must equal `launcher`: Launchpad enforces
/// creator == launcher == msg.sender on chain, so signing anything else
/// would issue a permit that can never be consumed.
export function validateLaunchParams(params, policy = POLICY) {
  // Pass 27: a partial policy compared every cap against undefined
  // (always false), so a config typo silently disabled the name /
  // supply caps this function exists to enforce. issuePermit already
  // validated; direct callers now get the same fail-closed check.
  validatePolicy(policy);
  if (params === null || typeof params !== 'object' || Array.isArray(params)) {
    fail('invalid_params', 'params must be an object');
  }
  // Pass 33: unknown fields were silently ignored, so a request
  // carrying its own chainId/permitAddress (fields the signer, not
  // the requester, chooses) looked accepted while meaning nothing.
  // The API layer already whitelists body fields; the signer core
  // now refuses them itself instead of relying on that.
  for (const field of Object.keys(params)) {
    if (!PARAM_FIELDS.has(field)) {
      fail('invalid_params', `params has unknown field: ${field.slice(0, 64)}`);
    }
  }
  const { name, symbol, totalSupply, creator, launcher, metadataHash } = params;

  for (const [field, value, max, maxBytes] of [
    ['name', name, policy.maxNameLength, 256],
    ['symbol', symbol, policy.maxSymbolLength, 64],
  ]) {
    if (typeof value !== 'string') {
      fail('invalid_params', `${field} must be a non-empty string`);
    }
    // Length before trim/spread (pass 33, cf. frontend_core pass
    // 28): a megabyte name was trimmed and spread into a
    // million-entry array before the cap could reject it. UTF-16
    // length > 2*max already proves > max code points.
    if (value.length > max * 2 || [...value].length > max) {
      fail('invalid_params', `${field} exceeds ${max} characters`);
    }
    if (value.trim().length === 0) {
      fail('invalid_params', `${field} must be a non-empty string`);
    }
    if (value !== value.trim()) {
      fail('invalid_params', `${field} must not have leading/trailing whitespace`);
    }
    if (FORBIDDEN_CHARS_RE.test(value)) {
      fail('invalid_params', `${field} contains control or invisible characters`);
    }
    if (hasLoneSurrogate(value)) {
      fail('invalid_params', `${field} contains an unpaired surrogate (not valid Unicode)`);
    }
    // Pass 42: the on-chain caps are BYTE caps (Launchpad /
    // TokenFactory: name <= 256 B, symbol <= 64 B, pass 38). The
    // default code-point caps (64/16) imply them at worst-case
    // UTF-8 width, but a loosened operator policy (validatePolicy
    // allows 256/64 code points) authorized e.g. a 100-char CJK
    // name = 300 bytes whose launch must revert. Enforce the
    // byte cap regardless of policy; value is already length-
    // bounded above, so the encode is small.
    if (new TextEncoder().encode(value).length > maxBytes) {
      fail('invalid_params', `${field} exceeds ${maxBytes} bytes (on-chain cap)`);
    }
  }

  if (typeof totalSupply !== 'bigint') {
    fail('invalid_params', 'totalSupply must be a bigint (wei-denominated)');
  }
  if (totalSupply < policy.minTotalSupply || totalSupply > policy.maxTotalSupply) {
    fail(
      'invalid_params',
      `totalSupply must be between ${policy.minTotalSupply} and ${policy.maxTotalSupply}`,
    );
  }

  for (const [field, value] of [
    ['creator', creator],
    ['launcher', launcher],
  ]) {
    if (typeof value !== 'string' || !ADDRESS_RE.test(value)) {
      fail('invalid_params', `${field} must be a 20-byte hex address`);
    }
    if (BigInt(value) === 0n) {
      fail('invalid_params', `${field} must not be the zero address`);
    }
    if (!hasValidAddressChecksum(value)) {
      fail('invalid_params', `${field} has an invalid EIP-55 checksum`);
    }
  }
  if (creator.toLowerCase() !== launcher.toLowerCase()) {
    fail('invalid_params', 'creator must equal launcher (Launchpad enforces this on chain)');
  }

  if (typeof metadataHash !== 'string' || !BYTES32_RE.test(metadataHash)) {
    fail('invalid_params', 'metadataHash must be a 32-byte hex hash');
  }
  if (BigInt(metadataHash) === 0n) {
    fail('invalid_params', 'metadataHash must not be zero (metadata must be pinned before signing)');
  }

  return Object.freeze({
    name,
    symbol,
    totalSupply,
    creator: creator.toLowerCase(),
    launcher: launcher.toLowerCase(),
    metadataHash: metadataHash.toLowerCase(),
  });
}

/// Decide whether a new permit may be issued to `launcher` at `nowSeconds`
/// given the issuance history (array of { launcher, issuedAt, expiry,
/// consumed } records the signer service keeps). Returns the expiry the
/// new permit must carry; throws PermitRequestError otherwise.
///
/// Rules: no second live (unexpired, unconsumed) permit for the same
/// launcher, and a rolling per-launcher daily cap. Consumed permits free
/// the live slot immediately but still count toward the daily cap.
export function checkIssuanceAllowed(history, launcher, nowSeconds, policy = POLICY) {
  // Pass 27: same partial-policy hole as validateLaunchParams — a NaN
  // TTL returned expiry NaN instead of refusing before signing.
  validatePolicy(policy);
  if (!Array.isArray(history)) fail('invalid_history', 'history must be an array');
  if (typeof launcher !== 'string' || !ADDRESS_RE.test(launcher)) {
    fail('invalid_params', 'launcher must be a 20-byte hex address');
  }
  if (!Number.isSafeInteger(nowSeconds) || nowSeconds <= 0) {
    fail('invalid_params', 'nowSeconds must be a positive integer (unix seconds)');
  }
  const who = launcher.toLowerCase();
  let issuedInWindow = 0;
  for (const record of history) {
    // Pass 27: a record whose launcher is not an address could be a
    // mangled entry for THIS launcher, so skipping it could hide a
    // live permit; malformed matching records likewise fail closed
    // instead of coercing (expiry "9999999999" compared as a number).
    if (!record || typeof record.launcher !== 'string' || !ADDRESS_RE.test(record.launcher)) {
      fail('invalid_history', 'history record launcher is malformed');
    }
    if (record.launcher.toLowerCase() !== who) continue;
    if (
      !Number.isSafeInteger(record.issuedAt) || record.issuedAt <= 0 ||
      !Number.isSafeInteger(record.expiry) || record.expiry <= 0 ||
      // Pass 42: expiry at/before issuedAt is a record no issuance
      // could have produced (the log demands expiry > issuedAt);
      // treating it as a spent permit could hide a live one behind
      // a mangled expiry, so fail closed like other malformations.
      record.expiry <= record.issuedAt ||
      typeof record.consumed !== 'boolean'
    ) {
      fail('invalid_history', 'history record for launcher is malformed');
    }
    // Pass 52: expiry is inclusive on chain (LaunchPermit
    // reverts only when block.timestamp > expiry), so at
    // now == expiry the old permit can still launch and must
    // still hold the live slot.
    if (!record.consumed && record.expiry >= nowSeconds) {
      fail(
        'live_permit_exists',
        'launcher already holds an unexpired, unconsumed permit; wait for it to expire or be consumed',
      );
    }
    // No upper bound: a future-dated record (clock rollback, restored
    // backup) must still count, or moving the clock backwards resets
    // the daily cap (pass 12).
    if (record.issuedAt > nowSeconds - policy.rateWindowSeconds) {
      issuedInWindow += 1;
    }
  }
  if (issuedInWindow >= policy.maxPermitsPerLauncherPerDay) {
    fail(
      'rate_limited',
      `launcher reached the cap of ${policy.maxPermitsPerLauncherPerDay} permits per ${policy.rateWindowSeconds}s`,
    );
  }
  const expiry = nowSeconds + policy.permitTtlSeconds;
  // Pass 27: near MAX_SAFE_INTEGER the expiry left the safe-integer
  // range the log demands, so issuePermit signed first and only then
  // failed at append — a signature computed for an unloggable permit.
  if (!Number.isSafeInteger(expiry)) {
    fail('invalid_params', 'nowSeconds + permit TTL exceeds the safe-integer range');
  }
  return Object.freeze({ launcher: who, issuedAt: nowSeconds, expiry });
}

/// Next nonce for a launcher: strictly greater than every nonce ever
/// issued to them, so a re-issued permit can never collide with a burned
/// or still-live (launcher, nonce) pair on chain. Nonces start at 1.
const MAX_UINT256 = 2n ** 256n - 1n;

export function nextNonce(history, launcher) {
  if (!Array.isArray(history)) fail('invalid_history', 'history must be an array');
  if (typeof launcher !== 'string' || !ADDRESS_RE.test(launcher)) {
    fail('invalid_params', 'launcher must be a 20-byte hex address');
  }
  const who = launcher.toLowerCase();
  let max = 0n;
  for (const record of history) {
    if (!record || typeof record.launcher !== 'string' || !ADDRESS_RE.test(record.launcher)) {
      fail('invalid_history', 'history record launcher is malformed');
    }
    if (record.launcher.toLowerCase() !== who) continue;
    // Pass 27: BigInt(record.nonce) threw raw TypeError/SyntaxError
    // on malformed history and happily converted a 100k-digit string
    // (unbounded work, a nonce no uint256 can hold). Canonical forms
    // only: bigint / safe-integer number / decimal string <= 78
    // digits, all within uint256.
    const raw = record.nonce;
    let nonce;
    if (typeof raw === 'bigint') nonce = raw;
    else if (Number.isSafeInteger(raw)) nonce = BigInt(raw);
    else if (typeof raw === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(raw)) nonce = BigInt(raw);
    else fail('invalid_history', 'history record nonce is malformed');
    if (nonce < 0n || nonce > MAX_UINT256) {
      fail('invalid_history', 'history record nonce is outside uint256');
    }
    if (nonce > max) max = nonce;
  }
  // Pass 33: max == uint256 max returned max + 1, a nonce no
  // permit can carry; fail closed instead of handing back an
  // unencodable value for a later layer to trip over.
  if (max >= MAX_UINT256) {
    fail('invalid_history', 'history nonce space exhausted for launcher');
  }
  return max + 1n;
}
