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
//                       fail-closed index the name screen reads),
//                       paged like the log: ?after=<n>&limit=<n>
//                       (default 500, max 1000) with count +
//                       nextAfter cursor (pass 18)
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
//   would break the one-live-permit and duplicate-name rules. The
//   same applies to malformed provider output (pass 19): index
//   entries without string name/symbol, or consumed keys in a format
//   that can never match (e.g. checksummed addresses), are 503, not
//   silently screened/policy-checked against as if absent.
// - The duplicate-name screen also checks pending permits (pass 19):
//   the launched index only reflects finalized launches, so a pair
//   reserved by a live (or consumed-but-not-yet-indexed) permit in
//   this deployment's log is rejected too, via the entry's
//   namePairHash. Without this, two permits for one pair issued
//   before either launched would both launch as copycats.
// - Write-before-release: when `persistLogEntry` is injected
//   (issuance_log_store.mjs), the log entry must be durably persisted
//   before the 201 reply carries the signature. A persist failure
//   withholds the signature (503); the in-memory entry stays, so the
//   nonce is burned and the rate limit still counts the attempt.
// - Error responses carry machine-readable codes only; signer/internal
//   failures never echo internal messages to the caller.

import { PermitRequestError, POLICY, hasValidAddressChecksum, validatePolicy } from './permit_request.mjs';
import { consumedKey, issuePermit, namePairHash, verifyIssuanceLog } from './permit_signer.mjs';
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

/// Token-list page bounds (pass 18). Same reasoning as the log: the
/// launched index only grows, so an unbounded GET /tokens let any
/// unauthenticated caller force O(index) validation + serialization
/// per request. The frontend pages through with nextAfter.
export const TOKENS_PAGE_DEFAULT_LIMIT = 500;
export const TOKENS_PAGE_MAX_LIMIT = 1000;

/// How long a permit's (name, symbol) pair stays reserved after the
/// permit expires (pass 19). A launch must land before expiry, but
/// it enters the launched index only once finalized (15
/// confirmations) and polled, and issuance already stops when the
/// reader is stale (5-minute bound) — so a fresh index missing a
/// pre-expiry launch is a finality-lag window of minutes. One hour
/// covers it generously without letting an abandoned permit squat a
/// name pair indefinitely. Consumed permits reserve permanently:
/// their token exists, whether or not the index has caught up.
export const NAME_RESERVATION_GRACE_SECONDS = 60 * 60;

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
/// policy, screening {extraReserved, extraBrands},
/// logVerifiedAtOpen (internal: the store already verified the full
/// chain at open, so health need not re-hash it on first call;
/// appended segments are still verified incrementally). Defaults: empty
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
  logVerifiedAtOpen = false,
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
  if (
    !log || !Array.isArray(log.entries) ||
    !Number.isSafeInteger(log.length) || log.length < 0 ||
    typeof log.entryAt !== 'function' || typeof log.entriesRange !== 'function'
  ) {
    throw new TypeError('log must be an IssuanceLog');
  }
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

  // Shared ?after=&limit= parsing for the paged GETs. Duplicate
  // parameters are rejected (pass 18): URLSearchParams.get silently
  // takes the first, so ?after=0&after=999 would mean different
  // pages to a last-wins proxy/audit layer than to this handler.
  function parsePageParams(query, defaultLimit, maxLimit) {
    const params =
      query instanceof URLSearchParams ? query : new URLSearchParams(query ?? '');
    const afterValues = params.getAll('after');
    const limitValues = params.getAll('limit');
    if (afterValues.length > 1 || limitValues.length > 1) {
      return { error: errorReply('invalid_params', 'after/limit must not repeat') };
    }
    const afterRaw = afterValues[0] ?? null;
    const limitRaw = limitValues[0] ?? null;
    if (
      (afterRaw !== null && !/^[0-9]+$/.test(afterRaw)) ||
      (limitRaw !== null && !/^[0-9]+$/.test(limitRaw))
    ) {
      return { error: errorReply('invalid_params', 'after/limit must be non-negative integers') };
    }
    const after = afterRaw === null ? 0 : Number(afterRaw);
    if (!Number.isSafeInteger(after)) {
      return { error: errorReply('invalid_params', 'after is too large') };
    }
    const limit =
      limitRaw === null
        ? defaultLimit
        : Math.min(Math.max(Number(limitRaw), 1), maxLimit);
    return { after, limit };
  }

  // Incremental name-pair index for the pending-permit reservation
  // (pass 26): the scan used to copy and walk the whole log on every
  // POST. The log is append-only in-process, so index each entry
  // once (only the fields the reservation check reads) and answer
  // from the candidate pair's bucket. A shrunk log (never for a real
  // IssuanceLog) rebuilds from scratch.
  let pairIndex = new Map();
  let pairIndexLength = 0;
  function pairBucket(candidatePair) {
    if (log.length < pairIndexLength) {
      pairIndex = new Map();
      pairIndexLength = 0;
    }
    for (const e of log.entriesRange(pairIndexLength, log.length)) {
      const bucket = pairIndex.get(e.namePairHash);
      const slim = {
        chainId: e.chainId, permitAddress: e.permitAddress,
        launcher: e.launcher, nonce: e.nonce, expiry: e.expiry,
      };
      if (bucket) bucket.push(slim);
      else pairIndex.set(e.namePairHash, [slim]);
    }
    pairIndexLength = log.length;
    return pairIndex.get(candidatePair) ?? [];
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
    // Malformed provider output fails closed (pass 19), for the same
    // reason a throwing provider does: an index entry whose name is
    // not a string used to be skipped by the screen (duplicate
    // detection silently off for that token, while GET /tokens 503s
    // on the same index), and a consumed key in a non-canonical
    // format (checksummed address, wrong separator) never matches
    // consumedKey(), silently freeing live slots. Caps mirror
    // buildLaunchedIndex / GET /tokens; the code-point count only
    // runs when UTF-16 length alone cannot prove the cap.
    const withinCap = (v, cap) =>
      typeof v === 'string' && v !== '' &&
      (v.length <= cap || (v.length <= cap * 2 && [...v].length <= cap));
    const launchedValid = launched.every(
      (t) =>
        t !== null && typeof t === 'object' &&
        withinCap(t.name, 256) && withinCap(t.symbol, 64),
    );
    // Nonce 0 is allowed here (pass 23): the signer never issues
    // it, but LaunchPermit accepts any uint256 nonce with a valid
    // signature, so a consumed nonce-0 permit (compromised key —
    // the reader's unmatched-consumption alarm fires for it) is a
    // real consumed key the reader serves. Rejecting its format
    // bricked every POST /permits with 503 forever, while the key
    // itself can never match a live signer permit (nonces start
    // at 1), so accepting it frees no slot. Width capped at the
    // uint256 maximum (78 digits), matching the reader.
    const consumedKeyRe = /^[0-9]+:0x[0-9a-f]{40}:0x[0-9a-f]{40}:(0|[1-9][0-9]{0,77})$/;
    let consumedValid = true;
    for (const key of consumed) {
      if (typeof key !== 'string' || !consumedKeyRe.test(key)) {
        consumedValid = false;
        break;
      }
    }
    if (!launchedValid || !consumedValid) {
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
      const now = nowSeconds();
      // Pending-permit reservation (pass 19): same deployment, same
      // screened pair, and either consumed (token exists; index may
      // lag) or not yet past expiry + finality grace.
      const candidatePair = namePairHash(request.name, request.symbol);
      const requester =
        typeof request.launcher === 'string' ? request.launcher.toLowerCase() : null;
      const reservedPair = pairBucket(candidatePair).some((e) => {
        if (e.chainId !== chainId || e.permitAddress !== permit) {
          return false;
        }
        const isConsumed = consumed.has(
          consumedKey(e.chainId, e.permitAddress, e.launcher, e.nonce),
        );
        // The requester's own live permit is not a name reservation
        // against themselves: the live-slot policy below answers
        // 409 for it, as before pass 19. Their consumed or expired
        // permits still reserve (token exists / may be finalizing).
        if (e.launcher === requester && !isConsumed && e.expiry > now) return false;
        return isConsumed || e.expiry + NAME_RESERVATION_GRACE_SECONDS > now;
      });
      if (reservedPair) {
        return errorReply('name_screening_failed', 'token name/symbol rejected by screening', {
          reasons: ['duplicate_pending_name_symbol'],
        });
      }
      const issued = issuePermit({
        request,
        chainId,
        permitAddress,
        nowSeconds: now,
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
  async function handleGetTokens(query) {
    const page = parsePageParams(query, TOKENS_PAGE_DEFAULT_LIMIT, TOKENS_PAGE_MAX_LIMIT);
    if (page.error) return page.error;
    let launched;
    try {
      launched = await getLaunched();
    } catch {
      return errorReply('upstream_unavailable', 'token index unavailable; retry later');
    }
    if (!Array.isArray(launched)) {
      return errorReply('upstream_unavailable', 'token index unavailable; retry later');
    }
    const count = launched.length;
    // Validate only the served page (pass 18): validating the whole
    // index per request was the O(n) amplifier pagination exists to
    // remove. The full index is still validated where it is built
    // (buildLaunchedIndex) and where the name screen reads it; a
    // malformed entry 503s the page containing it, and the frontend
    // additionally rejects duplicate tokens/params across pages.
    const slice = launched.slice(page.after, page.after + page.limit);
    const addr = /^0x[0-9a-fA-F]{40}$/;
    const hash = /^0x[0-9a-fA-F]{64}$/;
    // Same shape the frontend decoder enforces (pass 23): canonical
    // decimal within reader field widths (nonce <= 78 digits,
    // blockNumber <= 20), and no control/invisible characters in
    // name/symbol. Serving entries the page then rejects wholesale
    // made a malformed index a silently broken listing instead of
    // the diagnosable 503 every other malformed shape gets.
    const decimalWithin = (v, maxDigits) =>
      typeof v === 'string' && v.length <= maxDigits &&
      /^(0|[1-9][0-9]*)$/.test(v);
    // typeof before regex (pass 26): RegExp.test coerces, so an
    // object with a crafted toString passed the address/hash checks
    // and then threw out of handle() at .toLowerCase() instead of
    // getting the malformed-index 503 every other bad shape gets.
    const isAddr = (v) => typeof v === 'string' && addr.test(v);
    const isHash = (v) => typeof v === 'string' && hash.test(v);
    const isDecimal = (v, maxDigits) =>
      decimalWithin(typeof v === 'number' && Number.isSafeInteger(v) ? String(v) : v, maxDigits);
    const displayForbidden =
      /[\u0000-\u001f\u007f\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u206f\u2800\u3164\ufeff\uffa0]/u;
    const valid = slice.every(
      (t) =>
        t !== null &&
        typeof t === 'object' &&
        typeof t.name === 'string' && t.name !== '' && [...t.name].length <= 256 &&
        !displayForbidden.test(t.name) &&
        typeof t.symbol === 'string' && t.symbol !== '' && [...t.symbol].length <= 64 &&
        !displayForbidden.test(t.symbol) &&
        isAddr(t.token) &&
        isAddr(t.creator) &&
        isHash(t.launchParamsHash) &&
        isDecimal(t.nonce, 78) &&
        isDecimal(t.blockNumber, 20) &&
        isHash(t.transactionHash),
    );
    if (!valid) {
      return errorReply('upstream_unavailable', 'token index unavailable; retry later');
    }
    const consumed = page.after + slice.length;
    return reply(200, {
      chainId,
      permitAddress: permit,
      tokens: slice.map((t) => ({
        name: t.name,
        symbol: t.symbol,
        token: t.token.toLowerCase(),
        creator: t.creator.toLowerCase(),
        launchParamsHash: t.launchParamsHash.toLowerCase(),
        nonce: String(t.nonce),
        blockNumber: String(t.blockNumber),
        transactionHash: t.transactionHash.toLowerCase(),
      })),
      count,
      nextAfter: consumed < count ? consumed : null,
    });
  }

  // Health must not re-verify the whole hash chain per request:
  // unauthenticated O(n) keccak work per call is a CPU amplifier as
  // the log grows. The log is append-only in-process (the store
  // verifies the full chain at open; snapshots are the audit
  // channel), so cache the verdict keyed by (length, tip hash).
  // Growth alone used to re-hash the entire chain (pass 26: ~8 s of
  // event-loop-blocking keccak at 20k entries, re-triggerable after
  // every issuance by alternating POST + GET /health); now only the
  // appended segment is verified, chained onto the cached tip, and
  // only after proving the cached prefix tip is still in place. A
  // shrunk log or a changed prefix tip falls back to full verify.
  let healthCache = logVerifiedAtOpen === true
    ? {
        length: log.length,
        tip: log.length ? log.entryAt(log.length - 1).entryHash : null,
        ok: true,
      }
    : null;
  function logValid() {
    const length = log.length;
    const tip = length ? log.entryAt(length - 1).entryHash : null;
    if (healthCache && healthCache.length === length && healthCache.tip === tip) {
      return healthCache.ok;
    }
    let ok;
    if (
      healthCache && healthCache.ok && length > healthCache.length &&
      (healthCache.length === 0 ||
        log.entryAt(healthCache.length - 1)?.entryHash === healthCache.tip)
    ) {
      ok = verifyIssuanceLog(log.entriesRange(healthCache.length, length), {
        startSeq: healthCache.length + 1,
        startPrevHash: healthCache.tip ?? ('0x' + '00'.repeat(32)),
      }).ok;
    } else if (healthCache && !healthCache.ok && length >= healthCache.length &&
        (healthCache.length === 0 ||
          log.entryAt(healthCache.length - 1)?.entryHash === healthCache.tip)) {
      ok = false; // a broken prefix stays broken under appends
    } else {
      ok = verifyIssuanceLog(log.entriesRange(0, length)).ok;
    }
    healthCache = { length, tip, ok };
    return ok;
  }

  /// Entries safe to publish: everything in local dev (no persist
  /// layer), otherwise only the durably persisted prefix.
  function publicLogCount() {
    const total = log.length;
    if (persistedLogSeq === null) return total;
    const persisted = persistedLogSeq();
    if (!Number.isSafeInteger(persisted) || persisted < 0) return 0;
    return Math.min(persisted, total);
  }

  function handleGetLog(query) {
    const page = parsePageParams(query, LOG_PAGE_DEFAULT_LIMIT, LOG_PAGE_MAX_LIMIT);
    if (page.error) return page.error;
    // seq is index+1, so entries after seq N start at index N. A
    // cursor past the tip is an empty page, not an error (the log
    // may have rotated since the cursor was taken).
    const count = publicLogCount();
    // Copy only the served page (pass 26): log.entries copies the
    // whole log, which silently undid the pagination bound.
    const entries = log.entriesRange(page.after, Math.min(page.after + page.limit, count));
    const consumed = page.after + entries.length;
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
      return handleGetTokens(query);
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
