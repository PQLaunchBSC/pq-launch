// Permit issuance request validation (item 2, off-chain half).
//
// This module is deliberately key-free: it validates a launch-permit
// request against the issuance policy and decides whether the authority
// signer may sign it. It never sees, derives, or stores any private key
// material; signing itself stays in a separate, isolated step (see
// docs/PERMIT_ISSUANCE.md). Pure functions only, no imports, so the
// policy can be unit-tested and reused by whatever frontend/API ends up
// collecting requests.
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
