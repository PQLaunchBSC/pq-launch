// Permit issuance HTTP API skeleton (item 2, open application).
//
// Framework-free request handler wiring the three key-free pieces
// together: name screening (name_screening.mjs) -> validation + rate
// limits + digest recomputation + hash-chained log (permit_signer.mjs).
// Everything stateful or secret is injected: the authority `sign`
// function, the IssuanceLog, the consumed-nonce set provider, and the
// launched-token index. This module holds no key material and opens no
// socket; a thin server adapter (node:http or a host framework) only
// has to parse JSON and pass { method, path, body } in.
//
// Routes:
//   POST /permits       open application; 201 + permit + signature
//   GET  /permits/log   public issuance log entries (no signatures),
//                       paged: ?after=<seq>&limit=<n> (default 1000,
//                       max 5000) with count + nextAfter cursor
//   GET  /authority-pk  expanded ML-DSA-65 authority public-key blob
//                       (public data; launch calldata needs all of it)
//   GET  /tokens        launched-token index (public listing; same
//                       fail-closed index the name screen reads)
//   GET  /health        liveness + deployment namespace
//
// Fail-closed rules:
// - Screening runs before signing and cannot be skipped by the caller;
//   a screening failure signs nothing and logs nothing.
// - Unknown body fields are rejected, so a caller cannot smuggle a
//   digest/nonce/expiry past the signer core's own guard.
// - If the consumed-nonce provider or launched index throws (stale or
//   unavailable chain data), issuance is refused with 503 rather than
//   guessing: a wrong "nothing consumed / nothing launched" answer
//   would break the one-live-permit and duplicate-name rules.
// - Write-before-release: when `persistLogEntry` is injected
//   (issuance_log_store.mjs), the log entry must be durably persisted
//   before the 201 reply carries the signature. A persist failure
//   withholds the signature (503); the in-memory entry stays, so the
//   nonce is burned and the rate limit still counts the attempt.
// - Error responses carry machine-readable codes only; signer/internal
//   failures never echo internal messages to the caller.

import { PermitRequestError, POLICY, hasValidAddressChecksum, validatePolicy } from './permit_request.mjs';
import { issuePermit, verifyIssuanceLog } from './permit_signer.mjs';
import { screenTokenName } from './name_screening.mjs';
import { keccak256, bytesToHex, hexToBytes } from './keccak.mjs';

/// Expanded ML-DSA-65 authority public-key blob size. LaunchPermit
/// pins keccak256(blob) on chain and Launchpad.launch takes the whole
/// blob as calldata, so the frontend must fetch it from somewhere;
/// serving it here is safe because both sides verify the hash — the
/// API refuses to start on a blob whose hash is not the pinned one,
/// and the page re-checks before use (frontend_core.mjs).
export const AUTHORITY_PK_BYTES = 38112;

/// Public-log page bounds. The log only grows; an unbounded
/// GET /permits/log would let any unauthenticated caller force
/// O(log size) serialization per request. Snapshots remain the
/// bulk-mirroring channel (issuance_log_store.mjs).
export const LOG_PAGE_DEFAULT_LIMIT = 1000;
export const LOG_PAGE_MAX_LIMIT = 5000;

const BODY_FIELDS = new Set([
  'name',
  'symbol',
  'totalSupply',
  'creator',
  'launcher',
  'metadataHash',
]);

const STATUS_BY_CODE = {
  invalid_params: 400,
  name_screening_failed: 422,
  live_permit_exists: 409,
  rate_limited: 429,
  signer_error: 503,
  authority_pk_unavailable: 503,
  invalid_log: 503,
  invalid_history: 503,
  upstream_unavailable: 503,
};

function reply(status, json) {
  return Object.freeze({ status, json: Object.freeze(json) });
}

function errorReply(code, message, extra = {}) {
  return reply(STATUS_BY_CODE[code] ?? 500, { error: { code, message, ...extra } });
}

/// Create the handler. Required injections: chainId, permitAddress,
/// sign(digestBytes)->0x-hex, log (IssuanceLog). Optional:
/// getConsumed() -> Set of consumedKey strings (sync or async),
/// getLaunched() -> [{name, symbol}] (sync or async),
/// persistLogEntry(entry) -> durable write of the log entry (sync or
/// async; production wires issuance_log_store.mjs, local dev may omit),
/// persistedLogSeq() -> how many log entries are durably persisted;
/// the public log endpoint never serves entries past it (pass 10: an
/// entry whose persist failed is dropped by a restart and its seq
/// reused, so serving it would fork the public history). Required
/// whenever persistLogEntry is wired; omit only for local dev,
/// authorityPk + authorityPkHash (both or neither: the expanded blob
/// as Uint8Array/0x hex and the hash pinned in LaunchPermit; a blob
/// that does not hash to it refuses startup rather than serving a key
/// every launch would revert on), nowSeconds() -> unix seconds,
/// policy, screening {extraReserved, extraBrands}. Defaults: empty
/// consumed/launched (local dev only — production must wire the real
/// readers), wall clock, POLICY.
export function createPermitApi({
  chainId,
  permitAddress,
  sign,
  log,
  getConsumed = () => new Set(),
  getLaunched = () => [],
  persistLogEntry = null,
  persistedLogSeq = null,
  authorityPk = null,
  authorityPkHash = null,
  nowSeconds = () => Math.floor(Date.now() / 1000),
  policy = POLICY,
  screening = {},
} = {}) {
  // Namespace + injection validation at startup (pass 13): previously
  // a garbage chainId/permitAddress started happily and /health
  // reported ok:true for a namespace no permit could ever be issued
  // in (or, worse, the wrong chain's), and a mistyped screening list
  // threw uncaught out of handle() on the first request. Operator
  // config errors must fail at startup, not per-request.
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new TypeError('chainId must be a positive integer');
  }
  if (
    typeof permitAddress !== 'string' ||
    !/^0x[0-9a-fA-F]{40}$/.test(permitAddress) ||
    BigInt(permitAddress) === 0n ||
    !hasValidAddressChecksum(permitAddress)
  ) {
    throw new TypeError(
      'permitAddress must be a non-zero 20-byte hex address with a valid EIP-55 checksum',
    );
  }
  const permit = permitAddress.toLowerCase();
  if (typeof sign !== 'function') throw new TypeError('sign must be a function');
  if (!log || !Array.isArray(log.entries)) throw new TypeError('log must be an IssuanceLog');
  for (const [name, fn] of [
    ['getConsumed', getConsumed],
    ['getLaunched', getLaunched],
    ['nowSeconds', nowSeconds],
  ]) {
    if (typeof fn !== 'function') throw new TypeError(`${name} must be a function`);
  }
  if (screening === null || typeof screening !== 'object' || Array.isArray(screening)) {
    throw new TypeError('screening must be an object');
  }
  for (const field of ['extraReserved', 'extraBrands']) {
    const value = screening[field];
    if (value !== undefined && (!Array.isArray(value) || value.some((v) => typeof v !== 'string'))) {
      throw new TypeError(`screening.${field} must be an array of strings`);
    }
  }
  // A partial/garbage policy must fail at startup, not silently
  // disable caps per request (pass 17; see validatePolicy).
  try {
    validatePolicy(policy);
  } catch (err) {
    throw new TypeError(err.message);
  }
  if (persistLogEntry !== null && typeof persistLogEntry !== 'function') {
    throw new TypeError('persistLogEntry must be a function or null');
  }
  if (persistedLogSeq !== null && typeof persistedLogSeq !== 'function') {
    throw new TypeError('persistedLogSeq must be a function or null');
  }
  if (persistLogEntry !== null && persistedLogSeq === null) {
    throw new TypeError('persistedLogSeq is required when persistLogEntry is wired');
  }
  // Precompute the served hex once from a private copy, so later
  // mutation of the caller's buffer cannot change what is served.
  let authorityPkHex = null;
  let authorityPkHashHex = null;
  if ((authorityPk === null) !== (authorityPkHash === null)) {
    throw new TypeError('authorityPk and authorityPkHash must be provided together');
  }
  if (authorityPk !== null) {
    if (typeof authorityPkHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(authorityPkHash)) {
      throw new TypeError('authorityPkHash must be a bytes32 hex string');
    }
    let blob;
    if (authorityPk instanceof Uint8Array) {
      blob = Uint8Array.from(authorityPk);
    } else if (typeof authorityPk === 'string' && /^0x(?:[0-9a-fA-F]{2})*$/.test(authorityPk)) {
      blob = hexToBytes(authorityPk);
    } else {
      throw new TypeError('authorityPk must be a Uint8Array or 0x hex string');
    }
    if (blob.length !== AUTHORITY_PK_BYTES) {
      throw new TypeError(
        `authorityPk must be ${AUTHORITY_PK_BYTES} bytes, got ${blob.length}`,
      );
    }
    authorityPkHashHex = authorityPkHash.toLowerCase();
    if (bytesToHex(keccak256(blob)) !== authorityPkHashHex) {
      throw new TypeError('authorityPk does not hash to authorityPkHash');
    }
    authorityPkHex = bytesToHex(blob);
  }

  async function handlePostPermits(body) {
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      return errorReply('invalid_params', 'body must be a JSON object');
    }
    for (const field of Object.keys(body)) {
      if (!BODY_FIELDS.has(field)) {
        // Truncate the echo: the field name is attacker-controlled and
        // up to the whole body cap; reflecting it verbatim bloats the
        // response and any log that records it (pass 13).
        const shown = field.length > 64 ? field.slice(0, 64) + '…' : field;
        return errorReply('invalid_params', `unknown field: ${shown}`);
      }
    }
    // JSON cannot carry bigint; totalSupply arrives as a decimal string.
    let totalSupply = body.totalSupply;
    if (typeof totalSupply === 'string' && /^[0-9]+$/.test(totalSupply)) {
      totalSupply = BigInt(totalSupply);
    }
    const request = { ...body, totalSupply };

    let launched;
    let consumed;
    try {
      launched = await getLaunched();
      consumed = await getConsumed();
    } catch {
      return errorReply(
        'upstream_unavailable',
        'issuance state unavailable; retry later',
      );
    }
    if (!Array.isArray(launched) || !(consumed instanceof Set)) {
      return errorReply('upstream_unavailable', 'issuance state unavailable; retry later');
    }

    const screen = screenTokenName(request.name, request.symbol, {
      launched,
      extraReserved: screening.extraReserved ?? [],
      extraBrands: screening.extraBrands ?? [],
    });
    if (!screen.ok) {
      return errorReply('name_screening_failed', 'token name/symbol rejected by screening', {
        reasons: [...screen.reasons],
      });
    }

    try {
      const issued = issuePermit({
        request,
        chainId,
        permitAddress,
        nowSeconds: nowSeconds(),
        sign,
        log,
        consumed,
        policy,
      });
      if (persistLogEntry) {
        try {
          await persistLogEntry(issued.logEntry);
        } catch {
          // Signature withheld: it must never leave without a durable
          // public log entry. The in-memory entry remains, burning the
          // nonce and counting against the rate limit.
          return errorReply('signer_error', 'issuance unavailable; retry later');
        }
      }
      return reply(201, {
        permit: {
          launcher: issued.permit.launcher,
          launchParamsHash: issued.permit.launchParamsHash,
          nonce: String(issued.permit.nonce),
          expiry: issued.permit.expiry,
        },
        params: {
          name: issued.params.name,
          symbol: issued.params.symbol,
          totalSupply: String(issued.params.totalSupply),
          creator: issued.params.creator,
          launcher: issued.params.launcher,
          metadataHash: issued.params.metadataHash,
        },
        digest: issued.digest,
        signature: issued.signature,
        logSeq: issued.logEntry.seq,
        logEntryHash: issued.logEntry.entryHash,
      });
    } catch (err) {
      if (err instanceof PermitRequestError) {
        // Policy codes are safe to surface; signer/internal detail is not.
        if (err.code === 'invalid_params' || err.code === 'live_permit_exists' || err.code === 'rate_limited') {
          return errorReply(err.code, err.message);
        }
        return errorReply(err.code, 'issuance unavailable; retry later');
      }
      return errorReply('signer_error', 'issuance unavailable; retry later');
    }
  }

  // Public token listing: serve exactly the index the duplicate-name
  // screen reads, after strict shape validation. A malformed or
  // unavailable index is 503, never a partial/guessed listing — the
  // page must not present a token set the screen would not see.
  async function handleGetTokens() {
    let launched;
    try {
      launched = await getLaunched();
    } catch {
      return errorReply('upstream_unavailable', 'token index unavailable; retry later');
    }
    const addr = /^0x[0-9a-fA-F]{40}$/;
    const hash = /^0x[0-9a-fA-F]{64}$/;
    const decimal = /^[0-9]+$/;
    const valid =
      Array.isArray(launched) &&
      launched.every(
        (t) =>
          t !== null &&
          typeof t === 'object' &&
          typeof t.name === 'string' && t.name !== '' &&
          typeof t.symbol === 'string' && t.symbol !== '' &&
          addr.test(t.token ?? '') &&
          addr.test(t.creator ?? '') &&
          hash.test(t.launchParamsHash ?? '') &&
          decimal.test(String(t.nonce ?? '')) &&
          decimal.test(String(t.blockNumber ?? '')) &&
          hash.test(t.transactionHash ?? ''),
      );
    if (!valid) {
      return errorReply('upstream_unavailable', 'token index unavailable; retry later');
    }
    return reply(200, {
      chainId,
      permitAddress: permit,
      tokens: launched.map((t) => ({
        name: t.name,
        symbol: t.symbol,
        token: t.token.toLowerCase(),
        creator: t.creator.toLowerCase(),
        launchParamsHash: t.launchParamsHash.toLowerCase(),
        nonce: String(t.nonce),
        blockNumber: String(t.blockNumber),
        transactionHash: t.transactionHash.toLowerCase(),
      })),
    });
  }

  // Health must not re-verify the whole hash chain per request:
  // unauthenticated O(n) keccak work per call is a CPU amplifier as
  // the log grows. The log is append-only in-process (the store
  // verifies the full chain at open; snapshots are the audit
  // channel), so cache the verdict keyed by (length, tip hash) and
  // re-verify only when the log actually grew.
  let healthCache = null;
  function logValid() {
    const entries = log.entries;
    const tip = entries.length ? entries[entries.length - 1].entryHash : null;
    if (healthCache && healthCache.length === entries.length && healthCache.tip === tip) {
      return healthCache.ok;
    }
    const ok = verifyIssuanceLog(entries).ok;
    healthCache = { length: entries.length, tip, ok };
    return ok;
  }

  /// Entries safe to publish: everything in local dev (no persist
  /// layer), otherwise only the durably persisted prefix.
  function publicLogCount() {
    const total = log.entries.length;
    if (persistedLogSeq === null) return total;
    const persisted = persistedLogSeq();
    if (!Number.isSafeInteger(persisted) || persisted < 0) return 0;
    return Math.min(persisted, total);
  }

  function handleGetLog(query) {
    const params =
      query instanceof URLSearchParams ? query : new URLSearchParams(query ?? '');
    const afterRaw = params.get('after');
    const limitRaw = params.get('limit');
    if (
      (afterRaw !== null && !/^[0-9]+$/.test(afterRaw)) ||
      (limitRaw !== null && !/^[0-9]+$/.test(limitRaw))
    ) {
      return errorReply('invalid_params', 'after/limit must be non-negative integers');
    }
    const after = afterRaw === null ? 0 : Number(afterRaw);
    const limit =
      limitRaw === null
        ? LOG_PAGE_DEFAULT_LIMIT
        : Math.min(Math.max(Number(limitRaw), 1), LOG_PAGE_MAX_LIMIT);
    if (!Number.isSafeInteger(after)) {
      return errorReply('invalid_params', 'after is too large');
    }
    // seq is index+1, so entries after seq N start at index N. A
    // cursor past the tip is an empty page, not an error (the log
    // may have rotated since the cursor was taken).
    const count = publicLogCount();
    const entries = log.entries.slice(after, Math.min(after + limit, count));
    const consumed = after + entries.length;
    return reply(200, {
      entries,
      count,
      nextAfter: consumed < count ? consumed : null,
    });
  }

  async function handle({ method, path, body, query } = {}) {
    const route = String(path ?? '').split('?')[0];
    if (method === 'GET' && route === '/health') {
      return reply(200, {
        ok: true,
        chainId,
        permitAddress: permit,
        logEntries: publicLogCount(),
        logValid: logValid(),
        authorityPkConfigured: authorityPkHex !== null,
      });
    }
    if (method === 'GET' && route === '/permits/log') {
      return handleGetLog(query);
    }
    if (method === 'GET' && route === '/authority-pk') {
      if (authorityPkHex === null) {
        return errorReply(
          'authority_pk_unavailable',
          'authority public key not configured; retry later',
        );
      }
      return reply(200, {
        chainId,
        permitAddress: permit,
        authorityPkHash: authorityPkHashHex,
        authorityPk: authorityPkHex,
        bytes: AUTHORITY_PK_BYTES,
      });
    }
    if (method === 'GET' && route === '/tokens') {
      return handleGetTokens();
    }
    if (method === 'POST' && route === '/permits') {
      return handlePostPermits(body);
    }
    if (
      route === '/permits' ||
      route === '/permits/log' ||
      route === '/authority-pk' ||
      route === '/tokens' ||
      route === '/health'
    ) {
      return reply(405, { error: { code: 'method_not_allowed', message: 'method not allowed' } });
    }
    return reply(404, { error: { code: 'not_found', message: 'not found' } });
  }

  return Object.freeze({ handle });
}
