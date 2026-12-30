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
  minTotalSupply: 1n,
});

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
// Control characters and zero-width / bidi-override code points enable
// impersonation ("USD\u202ET" style) in token names; reject them at
// issuance. This is a floor, not a brand/trademark review.
const FORBIDDEN_CHARS_RE =
  /[\u0000-\u001f\u007f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]/u;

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
export function validatePolicy(policy) {
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) {
    fail('invalid_params', 'policy must be an object');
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
    policy.minTotalSupply < 1n ||
    policy.maxTotalSupply < policy.minTotalSupply ||
    policy.maxTotalSupply > 10n ** 30n
  ) {
    fail('invalid_params', 'policy supply bounds must be bigints with 1 <= min <= max <= 1e30');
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

/// Validate the launch parameters exactly as they will be hashed into
/// launchParamsHash. `creator` must equal `launcher`: Launchpad enforces
/// creator == launcher == msg.sender on chain, so signing anything else
/// would issue a permit that can never be consumed.
export function validateLaunchParams(params, policy = POLICY) {
  if (params === null || typeof params !== 'object') {
    fail('invalid_params', 'params must be an object');
  }
  const { name, symbol, totalSupply, creator, launcher, metadataHash } = params;

  for (const [field, value, max] of [
    ['name', name, policy.maxNameLength],
    ['symbol', symbol, policy.maxSymbolLength],
  ]) {
    if (typeof value !== 'string' || value.trim().length === 0) {
      fail('invalid_params', `${field} must be a non-empty string`);
    }
    if (value !== value.trim()) {
      fail('invalid_params', `${field} must not have leading/trailing whitespace`);
    }
    if ([...value].length > max) {
      fail('invalid_params', `${field} exceeds ${max} characters`);
    }
    if (FORBIDDEN_CHARS_RE.test(value)) {
      fail('invalid_params', `${field} contains control or invisible characters`);
    }
    if (hasLoneSurrogate(value)) {
      fail('invalid_params', `${field} contains an unpaired surrogate (not valid Unicode)`);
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
    if (!record || typeof record.launcher !== 'string') continue;
    if (record.launcher.toLowerCase() !== who) continue;
    if (!record.consumed && record.expiry > nowSeconds) {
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
  return Object.freeze({
    launcher: who,
    issuedAt: nowSeconds,
    expiry: nowSeconds + policy.permitTtlSeconds,
  });
}

/// Next nonce for a launcher: strictly greater than every nonce ever
/// issued to them, so a re-issued permit can never collide with a burned
/// or still-live (launcher, nonce) pair on chain. Nonces start at 1.
export function nextNonce(history, launcher) {
  if (!Array.isArray(history)) fail('invalid_history', 'history must be an array');
  const who = String(launcher).toLowerCase();
  let max = 0n;
  for (const record of history) {
    if (!record || typeof record.launcher !== 'string') continue;
    if (record.launcher.toLowerCase() !== who) continue;
    const nonce = BigInt(record.nonce);
    if (nonce > max) max = nonce;
  }
  return max + 1n;
}
